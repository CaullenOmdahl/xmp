//! Capability-gated XMP v1.0 C11 ABI host, isolated module loader, and runtime callback dispatch.
//!
//! # Ownership, Threading, and Dataflow
//! - [`XmpRuntime`] owns one heap-pinned [`PluginSlot`] per package in `plugins.lock.json` plus
//!   fine-grained `Mutex`-guarded subsystems (`patcher`, `detours`, `ticks`, `pad_filters`,
//!   `overlay`, `lifecycles`).
//! - No lock is ever held while invoking foreign C callbacks (`xmp_plugin_init`,
//!   `xmp_plugin_shutdown`, `XmpTickCb`, `XmpPadFilterCb`, `XmpOverlayDrawCb`, `XmpLifecycleCb`),
//!   so re-entrant plugin service calls (`set_input_captured`, `chain_detour`, `create_texture_rgba8`,
//!   etc.) cannot deadlock.
//! - Fast atomic flags (`ACTIVE`, `INPUT_CAPTURED`) ensure zero overhead on vanilla runs when no
//!   `--plugin-plan` is active.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_void};
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Context, bail};

use crate::abi::*;
use crate::lockfile::{
    LoadStage, LockedPackage, Permissions, PluginLockfile, PluginState, SaveProfileMode,
    decode_hex, ep_effective_fs_path, parse_xmp_keybind,
};
use crate::overlay::{OverlayPanel, OverlayState, collect_frame_batches};
use crate::patch::{DetourManager, PeImageInfo, PristineImage, QueuedPatch, TwoPhasePatcher};

static ACTIVE: AtomicBool = AtomicBool::new(false);
static INPUT_CAPTURED: AtomicBool = AtomicBool::new(false);
static RUNTIME: OnceLock<XmpRuntime> = OnceLock::new();

#[derive(Clone, Copy)]
struct TickEntry {
    handle: u64,
    owner_pkg: usize,
    priority: i32,
    callback: XmpTickCb,
    user_data: usize,
}

#[derive(Clone, Copy)]
struct PadFilterEntry {
    handle: u64,
    owner_pkg: usize,
    priority: i32,
    callback: XmpPadFilterCb,
    user_data: usize,
}

#[derive(Clone, Copy)]
struct LifecycleEntry {
    _handle: u64,
    owner_pkg: usize,
    event: XmpLifecycleEvent,
    callback: XmpLifecycleCb,
    user_data: usize,
}

struct LoadedModule {
    pkg_idx: usize,
    pkg_id: String,
    #[cfg(windows)]
    hmodule: usize,
    shutdown_fn: Option<XmpPluginShutdownFn>,
}

/// Heap-pinned per-package C ABI context and vtables.
///
/// Stored inside a `Box<PluginSlot>` whose address never moves for the lifetime of [`XmpRuntime`].
pub struct PluginSlot {
    pkg_idx: usize,
    pkg_id: String,
    permissions: Permissions,
    data_dir: PathBuf,
    settings: serde_json::Map<String, serde_json::Value>,
    keybinds: BTreeMap<String, XmpKeybind>,
    captured_input: AtomicBool,

    // Owned NUL-terminated C strings backing `host_vtable` `XmpStr` slices.
    _c_strings: Vec<CString>,

    host_vtable: XmpHostV1,
    loader_vtable: XmpLoaderServiceV1,
    hooks_vtable: XmpHooksServiceV1,
    config_vtable: XmpConfigServiceV1,
    tick_vtable: XmpTickServiceV1,
    input_vtable: XmpInputServiceV1,
    overlay_vtable: XmpOverlayServiceV1,
    cosave_vtable: XmpCosaveServiceV1,
}

/// Process-wide XMP v1.0 runtime state.
pub struct XmpRuntime {
    lockfile: PluginLockfile,
    slots: Vec<Box<PluginSlot>>,
    main_image_base: AtomicUsize,
    main_image_size: AtomicUsize,
    pristine: Mutex<Option<PristineImage>>,
    patcher: Mutex<TwoPhasePatcher>,
    detours: Mutex<DetourManager>,
    ticks: Mutex<(u64, Vec<TickEntry>)>,
    pad_filters: Mutex<(u64, Vec<PadFilterEntry>)>,
    lifecycles: Mutex<(u64, Vec<LifecycleEntry>)>,
    overlay: Mutex<OverlayState>,
    loaded_modules: Mutex<Vec<LoadedModule>>,
    frame_index: AtomicU64,
    last_present: Mutex<Option<Instant>>,
}

impl XmpRuntime {
    /// Installs `lockfile` as the process-wide XMP runtime plan and queues any static
    /// `resolved_patches` for two-phase pre-entry verification.
    pub fn install(lockfile: PluginLockfile) -> anyhow::Result<&'static Self> {
        if RUNTIME.get().is_some() {
            bail!("XMP runtime is already installed in this process");
        }
        let runtime = Self::build(lockfile)?;
        let _ = RUNTIME.set(runtime);
        let rt = RUNTIME.get().expect("just initialized");
        if rt.lockfile.plugin_state == PluginState::Modded {
            ACTIVE.store(true, Ordering::Release);
        }
        tracing::info!(
            plugin_state = rt.lockfile.plugin_state.as_str(),
            state_sha256 = %rt.lockfile.state_sha256,
            packages = rt.lockfile.packages.len(),
            patches = rt.lockfile.resolved_patches.len(),
            "XMP plugin plan initialized"
        );
        println!(
            "xmp plan       {} (sha256 {}, {} package(s))",
            rt.lockfile.plugin_state.as_str(),
            &rt.lockfile.state_sha256[..16],
            rt.lockfile.packages.len()
        );
        Ok(rt)
    }

    /// Constructs a standalone [`XmpRuntime`] instance (also used directly in unit tests).
    pub fn build(lockfile: PluginLockfile) -> anyhow::Result<Self> {
        let mut patcher = TwoPhasePatcher::new();
        for lp in &lockfile.resolved_patches {
            let expected = decode_hex(&lp.expect_hex)
                .with_context(|| format!("invalid expect_hex on {}:{}", lp.package_id, lp.name))?;
            let write = decode_hex(&lp.write_hex)
                .with_context(|| format!("invalid write_hex on {}:{}", lp.package_id, lp.name))?;
            if patcher.enqueue(QueuedPatch {
                package_id: lp.package_id.clone(),
                name: lp.name.clone(),
                rva: lp.rva,
                expected,
                write,
            }) != XMP_OK
            {
                bail!("invalid patch length on {}:{}", lp.package_id, lp.name);
            }
        }

        let mut slots = Vec::with_capacity(lockfile.packages.len());
        for (idx, pkg) in lockfile.packages.iter().enumerate() {
            slots.push(build_plugin_slot(idx, pkg, &lockfile)?);
        }

        Ok(Self {
            lockfile,
            slots,
            main_image_base: AtomicUsize::new(0),
            main_image_size: AtomicUsize::new(0),
            pristine: Mutex::new(None),
            patcher: Mutex::new(patcher),
            detours: Mutex::new(DetourManager::default()),
            ticks: Mutex::new((1, Vec::new())),
            pad_filters: Mutex::new((1, Vec::new())),
            lifecycles: Mutex::new((1, Vec::new())),
            overlay: Mutex::new(OverlayState::new()),
            loaded_modules: Mutex::new(Vec::new()),
            frame_index: AtomicU64::new(0),
            last_present: Mutex::new(None),
        })
    }

    pub fn lockfile(&self) -> &PluginLockfile {
        &self.lockfile
    }

    pub fn save_profile_mode(&self) -> SaveProfileMode {
        self.lockfile.title.save_profile_mode
    }

    /// Captures the immutable pre-loader PE section snapshot (XMP Invariant 2).
    pub fn set_pristine_image(&self, original_bytes: &[u8], info: &PeImageInfo) {
        let img = PristineImage::from_pe(original_bytes, info);
        self.main_image_size.store(img.image_size(), Ordering::Release);
        *lock(&self.pristine) = Some(img);
    }

    /// Sets a synthetic pristine image and mapped bounds for unit tests.
    pub fn set_test_image(&self, pristine: PristineImage, base: usize, size: usize) {
        self.main_image_base.store(base, Ordering::Release);
        self.main_image_size.store(size, Ordering::Release);
        lock(&self.detours).set_image_bounds(base, size);
        *lock(&self.pristine) = Some(pristine);
    }

    /// Records the mapped guest image `[base .. base + size)` for bounds-checked patching and hooks.
    pub fn set_mapped_image(&self, base: usize, size: usize) {
        self.main_image_base.store(base, Ordering::Release);
        self.main_image_size.store(size, Ordering::Release);
        lock(&self.detours).set_image_bounds(base, size);
    }

    /// Loads and initializes all packages scheduled for `stage`, fires matching lifecycle events,
    /// and commits any queued two-phase patches if `commit_patches` is `true`.
    pub fn run_stage(&self, stage: LoadStage, commit_patches: bool) -> anyhow::Result<()> {
        for (idx, pkg) in self.lockfile.packages.iter().enumerate() {
            if pkg.stage != stage {
                continue;
            }
            self.activate_package(idx, pkg)?;
        }

        let lc_event = match stage {
            LoadStage::PreLoader => Some(XMP_LIFECYCLE_PRE_LOADER),
            LoadStage::PostLoader => Some(XMP_LIFECYCLE_POST_LOADER),
            LoadStage::PostInit => Some(XMP_LIFECYCLE_POST_INIT),
            LoadStage::Runtime => None,
        };
        if let Some(ev) = lc_event {
            self.fire_lifecycle(ev);
        }

        if commit_patches {
            self.commit_queued_patches()?;
        }
        Ok(())
    }

    /// Invokes an in-process `XmpPluginInitFn` against slot `pkg_idx` (used by unit tests and
    /// dynamically loaded modules alike).
    pub fn invoke_init_for_slot(
        &self,
        pkg_idx: usize,
        init_fn: XmpPluginInitFn,
        shutdown_fn: Option<XmpPluginShutdownFn>,
    ) -> Result<(), XmpStatus> {
        let slot = &self.slots[pkg_idx];
        let host_ptr: *const XmpHostV1 = &raw const slot.host_vtable;
        // SAFETY: `host_ptr` points to the pinned `XmpHostV1` table of `slot`.
        let rc = unsafe { init_fn(host_ptr) };
        if rc != XMP_OK {
            self.cleanup_failed_package(pkg_idx);
            return Err(rc);
        }
        lock(&self.loaded_modules).push(LoadedModule {
            pkg_idx,
            pkg_id: slot.pkg_id.clone(),
            #[cfg(windows)]
            hmodule: 0,
            shutdown_fn,
        });
        Ok(())
    }

    /// Commits all queued declarative and `xmp.loader.v1::queue_code_patch` mutations atomically.
    pub fn commit_queued_patches(&self) -> anyhow::Result<usize> {
        let base = self.main_image_base.load(Ordering::Acquire);
        let size = self.main_image_size.load(Ordering::Acquire);
        let mut patcher = lock(&self.patcher);
        if patcher.is_empty() {
            return Ok(0);
        }
        if base == 0 || size == 0 {
            bail!("cannot commit XMP code patches before main image is mapped");
        }
        let pristine_guard = lock(&self.pristine);
        let Some(ref pristine) = *pristine_guard else {
            bail!("cannot commit XMP code patches without pristine PE snapshot");
        };
        // SAFETY: `base .. base + size` is the mapped main image prior to guest thread execution.
        match unsafe { patcher.commit_all(pristine, base, size) } {
            Ok(n) => {
                if n > 0 {
                    println!("xmp patches    {n} verified patch(es) committed atomically");
                }
                Ok(n)
            }
            Err((code, msg)) => bail!("XMP two-phase patch transaction failed ({code}): {msg}"),
        }
    }

    /// Runs registered `"xmp.input.v1"` pad filters in ascending `(priority, handle)` order.
    pub fn filter_pad(&self, controller_index: u32, state: &mut XmpPadState) {
        let cbs: Vec<(XmpPadFilterCb, usize)> = {
            let guard = lock(&self.pad_filters);
            if guard.1.is_empty() {
                return;
            }
            guard.1.iter().map(|e| (e.callback, e.user_data)).collect()
        };
        for (cb, user) in cbs {
            // SAFETY: Invoking registered C pad filter outside all host locks.
            unsafe { cb(controller_index, &raw mut *state, user as *mut c_void) };
        }
    }

    /// Advances one presentation frame: dispatches `"xmp.tick.v1"` callbacks and rasterizes any
    /// `"xmp.overlay.v1"` 2D draw lists into disjoint premultiplied RGBA8 panels.
    pub fn on_present_frame(&self, display_w: u32, display_h: u32) -> Vec<OverlayPanel> {
        let now = Instant::now();
        let dt = {
            let mut last = lock(&self.last_present);
            let dt = last
                .replace(now)
                .map_or(1.0 / 60.0, |prev| now.duration_since(prev).as_secs_f64().clamp(0.0001, 0.25));
            dt
        };
        let frame_idx = self.frame_index.fetch_add(1, Ordering::Relaxed);

        let tick_cbs: Vec<(XmpTickCb, usize)> = {
            let guard = lock(&self.ticks);
            guard.1.iter().map(|e| (e.callback, e.user_data)).collect()
        };
        for (cb, user) in tick_cbs {
            // SAFETY: Invoked on the title's presenting thread (initialized guest TLS — Invariant 5).
            unsafe { cb(dt, frame_idx, user as *mut c_void) };
        }

        if display_w == 0 || display_h == 0 {
            return Vec::new();
        }
        let draw_cbs = {
            let guard = lock(&self.overlay);
            if !guard.has_callbacks() {
                return Vec::new();
            }
            guard.snapshot_callbacks()
        };
        let batches = collect_frame_batches(&draw_cbs, display_w, display_h, dt);
        if batches.is_empty() {
            return Vec::new();
        }
        lock(&self.overlay).rasterize_batches(display_w, display_h, &batches)
    }

    /// Tears down all initialized plugins in strict reverse load order (XMP §7.2).
    pub fn shutdown(&self) {
        self.fire_lifecycle(XMP_LIFECYCLE_PRE_SHUTDOWN);
        let modules: Vec<LoadedModule> = {
            let mut guard = lock(&self.loaded_modules);
            std::mem::take(&mut *guard)
        };
        for m in modules.into_iter().rev() {
            if let Some(shutdown_fn) = m.shutdown_fn {
                // SAFETY: `xmp_plugin_init` succeeded earlier for `m`, and we unwind in reverse order.
                unsafe { shutdown_fn() };
            }
            self.cleanup_failed_package(m.pkg_idx);
            let _ = &m.pkg_id;
            #[cfg(windows)]
            if m.hmodule != 0 {
                use windows_sys::Win32::Foundation::FreeLibrary;
                // SAFETY: Unloading module after `xmp_plugin_shutdown` and hook removal completed.
                unsafe {
                    FreeLibrary(m.hmodule as *mut c_void);
                }
            }
        }
        lock(&self.detours).shutdown_all();
        INPUT_CAPTURED.store(false, Ordering::Release);
    }

    fn fire_lifecycle(&self, event: XmpLifecycleEvent) {
        let cbs: Vec<(XmpLifecycleCb, usize)> = {
            let guard = lock(&self.lifecycles);
            guard
                .1
                .iter()
                .filter(|e| e.event == event)
                .map(|e| (e.callback, e.user_data))
                .collect()
        };
        for (cb, user) in cbs {
            // SAFETY: Registered lifecycle callback invoked outside host locks.
            unsafe { cb(event, user as *mut c_void) };
        }
    }

    fn cleanup_failed_package(&self, pkg_idx: usize) {
        self.slots[pkg_idx]
            .captured_input
            .store(false, Ordering::Release);
        self.recompute_input_captured();
        lock(&self.ticks).1.retain(|e| e.owner_pkg != pkg_idx);
        lock(&self.pad_filters).1.retain(|e| e.owner_pkg != pkg_idx);
        lock(&self.lifecycles).1.retain(|e| e.owner_pkg != pkg_idx);
        lock(&self.overlay).remove_package_callbacks(pkg_idx);
        lock(&self.detours).remove_package_detours(pkg_idx);
    }

    fn recompute_input_captured(&self) {
        let any = self
            .slots
            .iter()
            .any(|s| s.captured_input.load(Ordering::Acquire));
        INPUT_CAPTURED.store(any, Ordering::Release);
    }

    fn activate_package(&self, pkg_idx: usize, pkg: &LockedPackage) -> anyhow::Result<()> {
        let _ = std::fs::create_dir_all(&self.slots[pkg_idx].data_dir);
        for ep in &pkg.selected_entrypoints {
            match ep.kind.as_str() {
                "patch_toml" | "vfs_overlay" => continue,
                "native_guest" | "raw_pe_dll" | "vise_asi" => {
                    let fs_path = ep_effective_fs_path(ep);
                    self.load_native_entrypoint(pkg_idx, pkg, &ep.abi, &fs_path)?;
                }
                other => {
                    tracing::warn!(
                        package = %pkg.id,
                        slot = %ep.slot,
                        kind = other,
                        "skipping unsupported entrypoint kind"
                    );
                }
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn load_native_entrypoint(
        &self,
        pkg_idx: usize,
        pkg: &LockedPackage,
        abi: &str,
        fs_path: &str,
    ) -> anyhow::Result<()> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{
            AddDllDirectory, GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LoadLibraryExW,
        };

        let path = Path::new(fs_path);
        if let Some(parent) = path.parent() {
            let wide_dir = to_wide_nul(&parent.to_string_lossy());
            // INVARIANT (XMP Invariant 9): Register isolated plugin directory rather than mutating title folder.
            // SAFETY: `wide_dir` is a valid NUL-terminated UTF-16 path.
            unsafe {
                let _ = AddDllDirectory(wide_dir.as_ptr());
            }
        }

        let wide_file = to_wide_nul(fs_path);
        // SAFETY: Loads the verified PE64 module with isolated search flags.
        let hmod = unsafe {
            LoadLibraryExW(
                wide_file.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            )
        };
        if hmod.is_null() {
            bail!(
                "LoadLibraryExW failed for XMP package '{}' entrypoint {}",
                pkg.id,
                fs_path
            );
        }

        match abi {
            "xmp-c11-v1" => {
                // SAFETY: `hmod` is a valid loaded module and symbol literal is NUL-terminated.
                let init_sym = unsafe { GetProcAddress(hmod, c"xmp_plugin_init".as_ptr().cast()) };
                let Some(init_raw) = init_sym else {
                    // SAFETY: Module failed ABI check before initialization.
                    unsafe {
                        FreeLibrary(hmod);
                    }
                    bail!(
                        "XMP package '{}' ({}) missing required export 'xmp_plugin_init'",
                        pkg.id,
                        fs_path
                    );
                };
                // SAFETY: Symbol matches `xmp_plugin_init_fn` C ABI signature.
                let init_fn: XmpPluginInitFn = unsafe { std::mem::transmute(init_raw) };
                // SAFETY: Optional `xmp_plugin_shutdown` export lookup.
                let shutdown_fn: Option<XmpPluginShutdownFn> = unsafe {
                    GetProcAddress(hmod, c"xmp_plugin_shutdown".as_ptr().cast())
                        .map(|f| std::mem::transmute(f))
                };

                let host_ptr: *const XmpHostV1 = &raw const self.slots[pkg_idx].host_vtable;
                // SAFETY: Passing pinned `XmpHostV1` table to plugin entrypoint.
                let rc = unsafe { init_fn(host_ptr) };
                if rc != XMP_OK {
                    self.cleanup_failed_package(pkg_idx);
                    // SAFETY: `xmp_plugin_init` returned non-OK; XMP §7.2 forbids calling shutdown.
                    unsafe {
                        FreeLibrary(hmod);
                    }
                    bail!(
                        "xmp_plugin_init failed for '{}' with status {}",
                        pkg.id,
                        rc
                    );
                }
                println!("xmp loaded     {} v{} (xmp-c11-v1)", pkg.id, pkg.version);
                lock(&self.loaded_modules).push(LoadedModule {
                    pkg_idx,
                    pkg_id: pkg.id.clone(),
                    hmodule: hmod as usize,
                    shutdown_fn,
                });
            }
            "raw-pe-dll" => {
                println!("xmp loaded     {} v{} (raw-pe-dll)", pkg.id, pkg.version);
                lock(&self.loaded_modules).push(LoadedModule {
                    pkg_idx,
                    pkg_id: pkg.id.clone(),
                    hmodule: hmod as usize,
                    shutdown_fn: None,
                });
            }
            other => {
                // SAFETY: Unsupported ABI; unload immediately.
                unsafe {
                    FreeLibrary(hmod);
                }
                bail!(
                    "unsupported guest ABI '{}' for package '{}' in Boxon runner",
                    other,
                    pkg.id
                );
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    fn load_native_entrypoint(
        &self,
        _pkg_idx: usize,
        pkg: &LockedPackage,
        abi: &str,
        fs_path: &str,
    ) -> anyhow::Result<()> {
        bail!(
            "loading Win64 PE plugin '{}' ({}, abi={}) requires Windows/Wine runtime",
            pkg.id,
            fs_path,
            abi
        )
    }
}

/// Fast atomic check returning `true` when an active `"MODDED"` XMP plan is installed.
#[inline]
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Fast atomic check returning `true` when any active XMP plugin requested UI/camera input capture.
#[inline]
pub fn is_input_captured() -> bool {
    INPUT_CAPTURED.load(Ordering::Relaxed)
}

/// Returns the process-wide [`XmpRuntime`] if `--plugin-plan` was supplied.
#[inline]
pub fn global() -> Option<&'static XmpRuntime> {
    RUNTIME.get()
}

fn runtime_for_slot(_slot: &PluginSlot) -> Option<&'static XmpRuntime> {
    // Under normal execution `RUNTIME` holds the singleton; unit tests using standalone
    // `XmpRuntime` set `TEST_RUNTIME_TLS` during test scope.
    if let Some(rt) = TEST_RUNTIME_PTR.with(|cell| {
        let p = cell.get();
        // SAFETY: Scoped test guard sets `p` only while `&XmpRuntime` is live on stack.
        (!p.is_null()).then(|| unsafe { &*p })
    }) {
        return Some(rt);
    }
    RUNTIME.get()
}

thread_local! {
    static TEST_RUNTIME_PTR: std::cell::Cell<*const XmpRuntime> = const { std::cell::Cell::new(std::ptr::null()) };
}

/// Binds `rt` to the current thread for standalone unit tests without mutating the global `OnceLock`.
pub fn with_test_runtime<R>(rt: &XmpRuntime, f: impl FnOnce() -> R) -> R {
    struct Reset(*const XmpRuntime);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_RUNTIME_PTR.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_RUNTIME_PTR.with(|c| {
        let old = c.get();
        c.set(&raw const *rt);
        old
    });
    let _guard = Reset(prev);
    f()
}

fn build_plugin_slot(
    pkg_idx: usize,
    pkg: &LockedPackage,
    lock: &PluginLockfile,
) -> anyhow::Result<Box<PluginSlot>> {
    let root_str = if cfg!(windows) {
        pkg.plugin_root_dir_guest
            .as_deref()
            .unwrap_or(&pkg.plugin_root_dir_host)
    } else {
        &pkg.plugin_root_dir_host
    };
    let data_str = if cfg!(windows) {
        pkg.plugin_data_dir_guest
            .as_deref()
            .unwrap_or(&pkg.plugin_data_dir_host)
    } else {
        &pkg.plugin_data_dir_host
    };

    let mut c_strings = Vec::with_capacity(9);
    let mut push_xmp_str = |s: &str| -> XmpStr {
        let sanitized = s.replace('\0', "");
        let len = sanitized.len();
        let cs = CString::new(sanitized).expect("sanitized NUL bytes");
        let ptr = cs.as_ptr();
        c_strings.push(cs);
        XmpStr { data: ptr, len }
    };

    let runner_name = push_xmp_str(&lock.runner.name);
    let runner_version = push_xmp_str(&lock.runner.version);
    let plane = push_xmp_str("guest");
    let target_abi = push_xmp_str(&lock.runner.guest_target);
    let graphics_api = push_xmp_str(&lock.runner.graphics_api);
    let title_id = push_xmp_str(&lock.title.title_id);
    let title_version = push_xmp_str(&lock.title.game_version);
    let plugin_root_dir = push_xmp_str(root_str);
    let plugin_data_dir = push_xmp_str(data_str);

    let keybinds = pkg
        .keybinds
        .iter()
        .map(|(k, v)| (k.clone(), parse_xmp_keybind(v)))
        .collect();

    let mut slot = Box::new(PluginSlot {
        pkg_idx,
        pkg_id: pkg.id.clone(),
        permissions: pkg.permissions.clone(),
        data_dir: PathBuf::from(data_str),
        settings: pkg.resolved_settings.clone(),
        keybinds,
        captured_input: AtomicBool::new(false),
        _c_strings: c_strings,
        host_vtable: XmpHostV1 {
            size: std::mem::size_of::<XmpHostV1>() as u32,
            abi_major: XMP_ABI_MAJOR,
            abi_minor: XMP_ABI_MINOR,
            ctx: std::ptr::null_mut(),
            runner_name,
            runner_version,
            plane,
            target_abi,
            graphics_api,
            title_id,
            title_version,
            plugin_root_dir,
            plugin_data_dir,
            log: host_log_c,
            query_service: host_query_service_c,
        },
        loader_vtable: XmpLoaderServiceV1 {
            size: std::mem::size_of::<XmpLoaderServiceV1>() as u32,
            version_major: 1,
            version_minor: 0,
            ctx: std::ptr::null_mut(),
            main_image_base: loader_main_image_base_c,
            main_image_size: loader_main_image_size_c,
            find_pattern_pristine: loader_find_pattern_pristine_c,
            queue_code_patch: loader_queue_code_patch_c,
        },
        hooks_vtable: XmpHooksServiceV1 {
            size: std::mem::size_of::<XmpHooksServiceV1>() as u32,
            version_major: 1,
            version_minor: 0,
            ctx: std::ptr::null_mut(),
            chain_detour: hooks_chain_detour_c,
            remove_detour: hooks_remove_detour_c,
            register_lifecycle: hooks_register_lifecycle_c,
        },
        config_vtable: XmpConfigServiceV1 {
            size: std::mem::size_of::<XmpConfigServiceV1>() as u32,
            version_major: 1,
            version_minor: 0,
            ctx: std::ptr::null_mut(),
            get_bool: config_get_bool_c,
            get_i64: config_get_i64_c,
            get_f64: config_get_f64_c,
            get_string: config_get_string_c,
            get_keybind: config_get_keybind_c,
        },
        tick_vtable: XmpTickServiceV1 {
            size: std::mem::size_of::<XmpTickServiceV1>() as u32,
            version_major: 1,
            version_minor: 0,
            ctx: std::ptr::null_mut(),
            register_tick: tick_register_c,
            unregister_tick: tick_unregister_c,
        },
        input_vtable: XmpInputServiceV1 {
            size: std::mem::size_of::<XmpInputServiceV1>() as u32,
            version_major: 1,
            version_minor: 0,
            ctx: std::ptr::null_mut(),
            register_pad_filter: input_register_pad_filter_c,
            unregister_pad_filter: input_unregister_pad_filter_c,
            set_input_captured: input_set_captured_c,
        },
        overlay_vtable: XmpOverlayServiceV1 {
            size: std::mem::size_of::<XmpOverlayServiceV1>() as u32,
            version_major: 1,
            version_minor: 0,
            ctx: std::ptr::null_mut(),
            create_texture_rgba8: overlay_create_tex_c,
            update_texture_rgba8: overlay_update_tex_c,
            destroy_texture: overlay_destroy_tex_c,
            register_draw_callback: overlay_register_draw_c,
            unregister_draw_callback: overlay_unregister_draw_c,
        },
        cosave_vtable: XmpCosaveServiceV1 {
            size: std::mem::size_of::<XmpCosaveServiceV1>() as u32,
            version_major: 1,
            version_minor: 0,
            ctx: std::ptr::null_mut(),
            read_blob: cosave_read_blob_c,
            write_blob: cosave_write_blob_c,
        },
    });

    let self_ptr: *mut c_void = (&raw mut *slot).cast::<c_void>();
    slot.host_vtable.ctx = self_ptr;
    slot.loader_vtable.ctx = self_ptr;
    slot.hooks_vtable.ctx = self_ptr;
    slot.config_vtable.ctx = self_ptr;
    slot.tick_vtable.ctx = self_ptr;
    slot.input_vtable.ctx = self_ptr;
    slot.overlay_vtable.ctx = self_ptr;
    slot.cosave_vtable.ctx = self_ptr;
    Ok(slot)
}

// ============================================================================
// C11 ABI Callbacks
// ============================================================================

unsafe extern "C" fn host_log_c(ctx: *mut c_void, level: XmpLogLevel, message: XmpStr) {
    if ctx.is_null() || message.data.is_null() {
        return;
    }
    // SAFETY: `ctx` is a pinned `*mut PluginSlot`, and `message` is bounded by `message.len`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let bytes = unsafe { std::slice::from_raw_parts(message.data.cast::<u8>(), message.len.min(4096)) };
    let msg = String::from_utf8_lossy(bytes);
    match level {
        XMP_LOG_TRACE | XMP_LOG_DEBUG => tracing::debug!(plugin = %slot.pkg_id, "{msg}"),
        XMP_LOG_INFO => tracing::info!(plugin = %slot.pkg_id, "{msg}"),
        XMP_LOG_WARN => tracing::warn!(plugin = %slot.pkg_id, "{msg}"),
        _ => tracing::error!(plugin = %slot.pkg_id, "{msg}"),
    }
}

unsafe extern "C" fn host_query_service_c(
    ctx: *mut c_void,
    service_id: *const c_char,
    min_major: u16,
    min_minor: u16,
    out_vtable: *mut *const c_void,
) -> XmpStatus {
    if ctx.is_null() || service_id.is_null() || out_vtable.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: Zeroing caller's output pointer before checking version/permissions.
    unsafe {
        *out_vtable = std::ptr::null();
    }
    if min_major != 1 || min_minor > 0 {
        return XMP_ERR_ABI_MISMATCH;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `service_id` is a NUL-terminated C string.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Ok(id) = unsafe { CStr::from_ptr(service_id) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };

    // INVARIANT (XMP §3.5): Enforce declared manifest permissions on every `query_service` call.
    let ptr: *const c_void = match id {
        XMP_SERVICE_CONFIG_V1 => (&raw const slot.config_vtable).cast(),
        XMP_SERVICE_TICK_V1 => (&raw const slot.tick_vtable).cast(),
        XMP_SERVICE_LOADER_V1 => {
            if !slot.permissions.memory_patch && !slot.permissions.native_invoker {
                return XMP_ERR_PERMISSION_DENIED;
            }
            (&raw const slot.loader_vtable).cast()
        }
        XMP_SERVICE_HOOKS_V1 => {
            if !slot.permissions.memory_patch {
                return XMP_ERR_PERMISSION_DENIED;
            }
            (&raw const slot.hooks_vtable).cast()
        }
        XMP_SERVICE_INPUT_V1 => {
            if !slot.permissions.input_capture {
                return XMP_ERR_PERMISSION_DENIED;
            }
            (&raw const slot.input_vtable).cast()
        }
        XMP_SERVICE_OVERLAY_V1 => {
            if !slot.permissions.overlay_ui {
                return XMP_ERR_PERMISSION_DENIED;
            }
            (&raw const slot.overlay_vtable).cast()
        }
        XMP_SERVICE_COSAVE_V1 => (&raw const slot.cosave_vtable).cast(),
        XMP_SERVICE_DISPLAY_V1 | XMP_SERVICE_VFS_LOOSE_FILE_V1 | XMP_SERVICE_VFS_PACK_ENTRY_V1 => {
            return XMP_ERR_NOT_SUPPORTED;
        }
        _ => return XMP_ERR_NOT_FOUND,
    };

    // SAFETY: `out_vtable` was checked non-null above.
    unsafe {
        *out_vtable = ptr;
    }
    XMP_OK
}

unsafe extern "C" fn loader_main_image_base_c(ctx: *mut c_void) -> usize {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    runtime_for_slot(slot).map_or(0, |rt| rt.main_image_base.load(Ordering::Acquire))
}

unsafe extern "C" fn loader_main_image_size_c(ctx: *mut c_void) -> usize {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    runtime_for_slot(slot).map_or(0, |rt| rt.main_image_size.load(Ordering::Acquire))
}

unsafe extern "C" fn loader_find_pattern_pristine_c(
    ctx: *mut c_void,
    pattern_aob: *const c_char,
    out_rva: *mut usize,
) -> XmpStatus {
    if ctx.is_null() || pattern_aob.is_null() || out_rva.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `pattern_aob` is NUL-terminated.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.native_invoker && !slot.permissions.memory_patch {
        return XMP_ERR_PERMISSION_DENIED;
    }
    let Ok(pat) = unsafe { CStr::from_ptr(pattern_aob) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let guard = lock(&rt.pristine);
    let Some(ref pristine) = *guard else {
        return XMP_ERR_NOT_FOUND;
    };
    match pristine.find_pattern_unique(pat) {
        Ok(rva) => {
            // SAFETY: `out_rva` is non-null.
            unsafe {
                *out_rva = rva;
            }
            XMP_OK
        }
        Err(status) => status,
    }
}

unsafe extern "C" fn loader_queue_code_patch_c(
    ctx: *mut c_void,
    rva: usize,
    expected_bytes: *const u8,
    expected_len: usize,
    write_bytes: *const u8,
    write_len: usize,
) -> XmpStatus {
    if ctx.is_null()
        || expected_bytes.is_null()
        || write_bytes.is_null()
        || expected_len == 0
        || expected_len != write_len
    {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.memory_patch {
        return XMP_ERR_PERMISSION_DENIED;
    }
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    // SAFETY: Non-null pointers with caller-provided lengths.
    let expected = unsafe { std::slice::from_raw_parts(expected_bytes, expected_len) }.to_vec();
    // SAFETY: Non-null pointers with caller-provided lengths.
    let write = unsafe { std::slice::from_raw_parts(write_bytes, write_len) }.to_vec();
    let res = lock(&rt.patcher).enqueue(QueuedPatch {
        package_id: slot.pkg_id.clone(),
        name: format!("runtime_rva_{rva:#x}"),
        rva,
        expected,
        write,
    });
    res
}

unsafe extern "C" fn hooks_chain_detour_c(
    ctx: *mut c_void,
    target_fn: *mut c_void,
    detour_fn: *mut c_void,
    out_trampoline: *mut *mut c_void,
    out_hook: *mut XmpHandle,
) -> XmpStatus {
    if ctx.is_null()
        || target_fn.is_null()
        || detour_fn.is_null()
        || out_trampoline.is_null()
        || out_hook.is_null()
    {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.memory_patch {
        return XMP_ERR_PERMISSION_DENIED;
    }
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    // SAFETY: `DetourManager::chain_detour` bounds-checks `target_fn` inside `[image_base .. image_end)`.
    let res = unsafe {
        lock(&rt.detours).chain_detour(slot.pkg_idx, target_fn as usize, detour_fn as usize)
    };
    match res {
        Ok((handle, tramp)) => {
            // SAFETY: Output pointers verified non-null above.
            unsafe {
                *out_trampoline = tramp as *mut c_void;
                *out_hook = handle;
            }
            XMP_OK
        }
        Err(status) => status,
    }
}

unsafe extern "C" fn hooks_remove_detour_c(ctx: *mut c_void, hook: XmpHandle) -> XmpStatus {
    if ctx.is_null() || hook.id == 0 {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let rc = lock(&rt.detours).remove_detour(hook);
    rc
}

unsafe extern "C" fn hooks_register_lifecycle_c(
    ctx: *mut c_void,
    event: XmpLifecycleEvent,
    callback: Option<XmpLifecycleCb>,
    user_data: *mut c_void,
    out_handle: *mut XmpHandle,
) -> XmpStatus {
    let Some(callback) = callback else {
        return XMP_ERR_INVALID_ARG;
    };
    if ctx.is_null() || out_handle.is_null() || !(0..=3).contains(&event) {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let id = {
        let mut guard = lock(&rt.lifecycles);
        let id = guard.0;
        guard.0 += 1;
        guard.1.push(LifecycleEntry {
            _handle: id,
            owner_pkg: slot.pkg_idx,
            event,
            callback,
            user_data: user_data as usize,
        });
        id
    };
    // SAFETY: `out_handle` verified non-null above.
    unsafe {
        *out_handle = XmpHandle { id };
    }
    XMP_OK
}

unsafe extern "C" fn config_get_bool_c(
    ctx: *mut c_void,
    key: *const c_char,
    out_value: *mut bool,
) -> XmpStatus {
    if ctx.is_null() || key.is_null() || out_value.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `key` is NUL-terminated.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(val) = slot.settings.get(k).and_then(serde_json::Value::as_bool) else {
        return XMP_ERR_NOT_FOUND;
    };
    // SAFETY: `out_value` is non-null.
    unsafe {
        *out_value = val;
    }
    XMP_OK
}

unsafe extern "C" fn config_get_i64(
    slot: &PluginSlot,
    key: *const c_char,
    out_value: *mut i64,
) -> XmpStatus {
    // SAFETY: Caller verified `key` and `out_value` non-null.
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(val) = slot.settings.get(k).and_then(serde_json::Value::as_i64) else {
        return XMP_ERR_NOT_FOUND;
    };
    // SAFETY: `out_value` is non-null.
    unsafe {
        *out_value = val;
    }
    XMP_OK
}

unsafe extern "C" fn config_get_i64_c(
    ctx: *mut c_void,
    key: *const c_char,
    out_value: *mut i64,
) -> XmpStatus {
    if ctx.is_null() || key.is_null() || out_value.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    // SAFETY: Verified non-null pointers above.
    unsafe { config_get_i64(slot, key, out_value) }
}

unsafe extern "C" fn config_get_f64_c(
    ctx: *mut c_void,
    key: *const c_char,
    out_value: *mut f64,
) -> XmpStatus {
    if ctx.is_null() || key.is_null() || out_value.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `key` is NUL-terminated.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(val) = slot.settings.get(k).and_then(serde_json::Value::as_f64) else {
        return XMP_ERR_NOT_FOUND;
    };
    // SAFETY: `out_value` is non-null.
    unsafe {
        *out_value = val;
    }
    XMP_OK
}

unsafe extern "C" fn config_get_string_c(
    ctx: *mut c_void,
    key: *const c_char,
    out_buf: *mut c_char,
    buf_cap: usize,
    out_len: *mut usize,
) -> XmpStatus {
    if ctx.is_null() || key.is_null() || out_len.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `key` is NUL-terminated.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(s) = slot.settings.get(k).and_then(serde_json::Value::as_str) else {
        return XMP_ERR_NOT_FOUND;
    };
    // SAFETY: `out_len` is non-null.
    unsafe {
        *out_len = s.len();
    }
    if out_buf.is_null() || buf_cap <= s.len() {
        return XMP_ERR_BUFFER_TOO_SMALL;
    }
    // SAFETY: `out_buf` has capacity `buf_cap >= s.len() + 1`.
    unsafe {
        std::ptr::copy_nonoverlapping(s.as_ptr(), out_buf.cast::<u8>(), s.len());
        *out_buf.add(s.len()) = 0;
    }
    XMP_OK
}

unsafe extern "C" fn config_get_keybind_c(
    ctx: *mut c_void,
    keybind_id: *const c_char,
    out_binding: *mut XmpKeybind,
) -> XmpStatus {
    if ctx.is_null() || keybind_id.is_null() || out_binding.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `keybind_id` is NUL-terminated.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Ok(id) = unsafe { CStr::from_ptr(keybind_id) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(kb) = slot.keybinds.get(id) else {
        return XMP_ERR_NOT_FOUND;
    };
    // SAFETY: `out_binding` is non-null.
    unsafe {
        *out_binding = *kb;
    }
    XMP_OK
}

unsafe extern "C" fn tick_register_c(
    ctx: *mut c_void,
    priority: i32,
    callback: Option<XmpTickCb>,
    user_data: *mut c_void,
    out_handle: *mut XmpHandle,
) -> XmpStatus {
    let Some(callback) = callback else {
        return XMP_ERR_INVALID_ARG;
    };
    if ctx.is_null() || out_handle.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let id = {
        let mut guard = lock(&rt.ticks);
        let id = guard.0;
        guard.0 += 1;
        guard.1.push(TickEntry {
            handle: id,
            owner_pkg: slot.pkg_idx,
            priority,
            callback,
            user_data: user_data as usize,
        });
        guard.1.sort_by_key(|e| (e.priority, e.handle));
        id
    };
    // SAFETY: `out_handle` verified non-null above.
    unsafe {
        *out_handle = XmpHandle { id };
    }
    XMP_OK
}

unsafe extern "C" fn tick_unregister_c(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus {
    if ctx.is_null() || handle.id == 0 {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let mut guard = lock(&rt.ticks);
    if let Some(pos) = guard.1.iter().position(|e| e.handle == handle.id) {
        guard.1.remove(pos);
        XMP_OK
    } else {
        XMP_ERR_NOT_FOUND
    }
}

unsafe extern "C" fn input_register_pad_filter_c(
    ctx: *mut c_void,
    priority: i32,
    callback: Option<XmpPadFilterCb>,
    user_data: *mut c_void,
    out_handle: *mut XmpHandle,
) -> XmpStatus {
    let Some(callback) = callback else {
        return XMP_ERR_INVALID_ARG;
    };
    if ctx.is_null() || out_handle.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.input_capture {
        return XMP_ERR_PERMISSION_DENIED;
    }
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let id = {
        let mut guard = lock(&rt.pad_filters);
        let id = guard.0;
        guard.0 += 1;
        guard.1.push(PadFilterEntry {
            handle: id,
            owner_pkg: slot.pkg_idx,
            priority,
            callback,
            user_data: user_data as usize,
        });
        guard.1.sort_by_key(|e| (e.priority, e.handle));
        id
    };
    // SAFETY: `out_handle` verified non-null above.
    unsafe {
        *out_handle = XmpHandle { id };
    }
    XMP_OK
}

unsafe extern "C" fn input_unregister_pad_filter_c(
    ctx: *mut c_void,
    handle: XmpHandle,
) -> XmpStatus {
    if ctx.is_null() || handle.id == 0 {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let mut guard = lock(&rt.pad_filters);
    if let Some(pos) = guard.1.iter().position(|e| e.handle == handle.id) {
        guard.1.remove(pos);
        XMP_OK
    } else {
        XMP_ERR_NOT_FOUND
    }
}

unsafe extern "C" fn input_set_captured_c(ctx: *mut c_void, captured: bool) -> XmpStatus {
    if ctx.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.input_capture {
        return XMP_ERR_PERMISSION_DENIED;
    }
    slot.captured_input.store(captured, Ordering::Release);
    if let Some(rt) = runtime_for_slot(slot) {
        rt.recompute_input_captured();
    }
    XMP_OK
}

unsafe extern "C" fn overlay_create_tex_c(
    ctx: *mut c_void,
    width: u32,
    height: u32,
    rgba8_pixels: *const u8,
    out_texture_id: *mut u64,
) -> XmpStatus {
    if ctx.is_null() || rgba8_pixels.is_null() || out_texture_id.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.overlay_ui {
        return XMP_ERR_PERMISSION_DENIED;
    }
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let Some(byte_len) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
    else {
        return XMP_ERR_INVALID_ARG;
    };
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: Bounded by `width * height * 4` checked above.
    let pixels = unsafe { std::slice::from_raw_parts(rgba8_pixels, byte_len) };
    let res = lock(&rt.overlay).create_texture(width, height, pixels);
    match res {
        Ok(id) => {
            // SAFETY: `out_texture_id` verified non-null above.
            unsafe {
                *out_texture_id = id;
            }
            XMP_OK
        }
        Err(status) => status,
    }
}

unsafe extern "C" fn overlay_update_tex_c(
    ctx: *mut c_void,
    texture_id: u64,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    rgba8_pixels: *const u8,
) -> XmpStatus {
    if ctx.is_null() || rgba8_pixels.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let Some(byte_len) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
    else {
        return XMP_ERR_INVALID_ARG;
    };
    // SAFETY: Bounded by `width * height * 4`.
    let pixels = unsafe { std::slice::from_raw_parts(rgba8_pixels, byte_len) };
    let rc = lock(&rt.overlay).update_texture(texture_id, x, y, width, height, pixels);
    rc
}

unsafe extern "C" fn overlay_destroy_tex_c(ctx: *mut c_void, texture_id: u64) -> XmpStatus {
    if ctx.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let rc = lock(&rt.overlay).destroy_texture(texture_id);
    rc
}

unsafe extern "C" fn overlay_register_draw_c(
    ctx: *mut c_void,
    z_order: i32,
    callback: Option<XmpOverlayDrawCb>,
    user_data: *mut c_void,
    out_handle: *mut XmpHandle,
) -> XmpStatus {
    let Some(callback) = callback else {
        return XMP_ERR_INVALID_ARG;
    };
    if ctx.is_null() || out_handle.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.overlay_ui {
        return XMP_ERR_PERMISSION_DENIED;
    }
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let handle = lock(&rt.overlay).register_callback(slot.pkg_idx, z_order, callback, user_data);
    // SAFETY: `out_handle` verified non-null above.
    unsafe {
        *out_handle = handle;
    }
    XMP_OK
}

unsafe extern "C" fn overlay_unregister_draw_c(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus {
    if ctx.is_null() || handle.id == 0 {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Some(rt) = runtime_for_slot(slot) else {
        return XMP_ERR_INTERNAL;
    };
    let rc = lock(&rt.overlay).unregister_callback(handle);
    rc
}

unsafe extern "C" fn cosave_read_blob_c(
    ctx: *mut c_void,
    key: *const c_char,
    out_buf: *mut u8,
    buf_cap: usize,
    out_len: *mut usize,
) -> XmpStatus {
    if ctx.is_null() || key.is_null() || out_len.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `key` is NUL-terminated.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(safe_key) = sanitize_cosave_key(k) else {
        return XMP_ERR_INVALID_ARG;
    };
    let path = slot.data_dir.join(format!("{safe_key}.xmpcosave"));
    let Ok(bytes) = std::fs::read(&path) else {
        return XMP_ERR_NOT_FOUND;
    };
    // SAFETY: `out_len` is non-null.
    unsafe {
        *out_len = bytes.len();
    }
    if out_buf.is_null() || buf_cap < bytes.len() {
        return XMP_ERR_BUFFER_TOO_SMALL;
    }
    // SAFETY: `out_buf` has capacity `buf_cap >= bytes.len()`.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
    }
    XMP_OK
}

unsafe extern "C" fn cosave_write_blob_c(
    ctx: *mut c_void,
    key: *const c_char,
    data: *const u8,
    data_len: usize,
) -> XmpStatus {
    if ctx.is_null() || key.is_null() || (data_len > 0 && data.is_null()) {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: `ctx` is a pinned `*const PluginSlot`; `key` is NUL-terminated.
    let slot = unsafe { &*(ctx as *const PluginSlot) };
    if !slot.permissions.save_mutation && slot.permissions.host_fs == "none" {
        return XMP_ERR_PERMISSION_DENIED;
    }
    let Ok(k) = unsafe { CStr::from_ptr(key) }.to_str() else {
        return XMP_ERR_INVALID_ARG;
    };
    let Some(safe_key) = sanitize_cosave_key(k) else {
        return XMP_ERR_INVALID_ARG;
    };
    if std::fs::create_dir_all(&slot.data_dir).is_err() {
        return XMP_ERR_INTERNAL;
    }
    let bytes = if data_len == 0 {
        &[][..]
    } else {
        // SAFETY: `data` verified non-null when `data_len > 0`.
        unsafe { std::slice::from_raw_parts(data, data_len) }
    };
    let tmp = slot.data_dir.join(format!(".{safe_key}.xmpcosave.tmp"));
    let dst = slot.data_dir.join(format!("{safe_key}.xmpcosave"));
    if std::fs::write(&tmp, bytes).is_err() || std::fs::rename(&tmp, &dst).is_err() {
        return XMP_ERR_INTERNAL;
    }
    XMP_OK
}

fn sanitize_cosave_key(k: &str) -> Option<String> {
    if k.is_empty() || k.len() > 64 {
        return None;
    }
    if k.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !k.contains("..")
    {
        Some(k.to_owned())
    } else {
        None
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lockfile::{LockedRunner, LockedTitle, ResolvedKeybind};

    static TEST_TICKS: AtomicU64 = AtomicU64::new(0);
    static TEST_SHUTDOWN: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn mock_tick(_dt: f64, _frame: u64, _user: *mut c_void) {
        TEST_TICKS.fetch_add(1, Ordering::Relaxed);
    }

    unsafe extern "C" fn mock_pad_filter(_idx: u32, state: *mut XmpPadState, _user: *mut c_void) {
        unsafe {
            (*state).buttons &= !XMP_PAD_Y;
        }
    }

    unsafe extern "C" fn mock_draw(frame: *const XmpOverlayFrameV1, _user: *mut c_void) {
        let f = unsafe { &*frame };
        let v = [
            XmpVertex2d { pos: [10.0, 10.0], uv: [0.0, 0.0], rgba_u32: 0xFF00_CCFF },
            XmpVertex2d { pos: [90.0, 10.0], uv: [1.0, 0.0], rgba_u32: 0xFF00_CCFF },
            XmpVertex2d { pos: [90.0, 40.0], uv: [1.0, 1.0], rgba_u32: 0xFF00_CCFF },
            XmpVertex2d { pos: [10.0, 40.0], uv: [0.0, 1.0], rgba_u32: 0xFF00_CCFF },
        ];
        let idx = [0u32, 1, 2, 0, 2, 3];
        let cmd = [XmpDrawCmd {
            elem_count: 6,
            idx_offset: 0,
            vtx_offset: 0,
            clip_rect: [0.0, 0.0, f.display_width, f.display_height],
            texture_id: XMP_OVERLAY_TEX_WHITE,
        }];
        unsafe {
            assert_eq!(
                (f.submit_draw_list)(f.submit_ctx, v.as_ptr(), 4, idx.as_ptr(), 6, cmd.as_ptr(), 1),
                XMP_OK
            );
        }
    }

    unsafe extern "C" fn mock_plugin_init(host: *const XmpHostV1) -> XmpStatus {
        let h = unsafe { &*host };
        // Permission-denied check (`memory_patch` is false in this test manifest).
        let mut raw: *const c_void = std::ptr::null();
        assert_eq!(
            unsafe { (h.query_service)(h.ctx, c"xmp.hooks.v1".as_ptr(), 1, 0, &raw mut raw) },
            XMP_ERR_PERMISSION_DENIED
        );

        // Config + keybind check.
        assert_eq!(
            unsafe { (h.query_service)(h.ctx, c"xmp.config.v1".as_ptr(), 1, 0, &raw mut raw) },
            XMP_OK
        );
        let cfg = unsafe { &*(raw as *const XmpConfigServiceV1) };
        let mut speed = 0.0f64;
        assert_eq!(
            unsafe { (cfg.get_f64)(cfg.ctx, c"base_speed".as_ptr(), &raw mut speed) },
            XMP_OK
        );
        assert!((speed - 18.0).abs() < 1e-6);

        let mut kb = XmpKeybind::default();
        assert_eq!(
            unsafe { (cfg.get_keybind)(cfg.ctx, c"toggle_freecam".as_ptr(), &raw mut kb) },
            XMP_OK
        );
        assert_eq!(kb.key_code, 0x71); // F2
        assert_eq!(kb.pad_chord_mask, XMP_PAD_LB | XMP_PAD_RB | XMP_PAD_Y);

        // Tick registration.
        assert_eq!(
            unsafe { (h.query_service)(h.ctx, c"xmp.tick.v1".as_ptr(), 1, 0, &raw mut raw) },
            XMP_OK
        );
        let tick = unsafe { &*(raw as *const XmpTickServiceV1) };
        let mut th = XmpHandle::default();
        assert_eq!(
            unsafe { (tick.register_tick)(tick.ctx, 0, Some(mock_tick), std::ptr::null_mut(), &raw mut th) },
            XMP_OK
        );

        // Input capture + pad filter.
        assert_eq!(
            unsafe { (h.query_service)(h.ctx, c"xmp.input.v1".as_ptr(), 1, 0, &raw mut raw) },
            XMP_OK
        );
        let inp = unsafe { &*(raw as *const XmpInputServiceV1) };
        let mut ih = XmpHandle::default();
        assert_eq!(
            unsafe {
                (inp.register_pad_filter)(inp.ctx, 0, Some(mock_pad_filter), std::ptr::null_mut(), &raw mut ih)
            },
            XMP_OK
        );
        assert_eq!(unsafe { (inp.set_input_captured)(inp.ctx, true) }, XMP_OK);

        // Overlay registration.
        assert_eq!(
            unsafe { (h.query_service)(h.ctx, c"xmp.overlay.v1".as_ptr(), 1, 0, &raw mut raw) },
            XMP_OK
        );
        let ov = unsafe { &*(raw as *const XmpOverlayServiceV1) };
        let mut oh = XmpHandle::default();
        assert_eq!(
            unsafe {
                (ov.register_draw_callback)(ov.ctx, 10, Some(mock_draw), std::ptr::null_mut(), &raw mut oh)
            },
            XMP_OK
        );
        XMP_OK
    }

    unsafe extern "C" fn mock_plugin_shutdown() {
        TEST_SHUTDOWN.store(true, Ordering::Release);
    }

    #[test]
    fn full_c_abi_round_trip_enforces_permissions_and_drives_services() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = serde_json::Map::new();
        settings.insert("base_speed".into(), serde_json::json!(18.0));
        let mut keybinds = BTreeMap::new();
        keybinds.insert(
            "toggle_freecam".into(),
            ResolvedKeybind {
                binding: "F2".into(),
                chord_gamepad: Some("LB+RB+Y".into()),
            },
        );
        let lockfile = PluginLockfile {
            schema_version: "1.0".into(),
            plugin_state: PluginState::Modded,
            state_sha256: "a".repeat(64),
            runner: LockedRunner {
                name: "boxon".into(),
                version: "0.1.0".into(),
                host_platform: "linux".into(),
                guest_target: "pe-x86_64".into(),
                host_renderer_target: "elf-x86_64".into(),
                graphics_api: "vulkan".into(),
                wine_guest_pe: true,
            },
            title: LockedTitle {
                title_id: "00000001".into(),
                game_version: "1.0.0".into(),
                image_sha256: "0".repeat(64),
                save_profile_mode: SaveProfileMode::Vanilla,
                save_profile_dir_host: dir.path().to_string_lossy().into_owned(),
                save_profile_dir_guest: None,
            },
            packages: vec![LockedPackage {
                id: "test.cam".into(),
                version: "0.2.0".into(),
                archive_sha256: "b".repeat(64),
                stage: LoadStage::PostInit,
                permissions: Permissions {
                    memory_patch: false,
                    native_invoker: false,
                    input_capture: true,
                    overlay_ui: true,
                    host_fs: "plugin_data_only".into(),
                    ..Permissions::default()
                },
                plugin_root_dir_host: dir.path().to_string_lossy().into_owned(),
                plugin_root_dir_guest: None,
                plugin_data_dir_host: dir.path().join("data").to_string_lossy().into_owned(),
                plugin_data_dir_guest: None,
                resolved_settings: settings,
                keybinds,
                selected_entrypoints: Vec::new(),
            }],
            resolved_patches: Vec::new(),
            vfs_mounts: Vec::new(),
        };

        let rt = XmpRuntime::build(lockfile).unwrap();
        with_test_runtime(&rt, || {
            TEST_TICKS.store(0, Ordering::Relaxed);
            TEST_SHUTDOWN.store(false, Ordering::Relaxed);

            rt.invoke_init_for_slot(0, mock_plugin_init, Some(mock_plugin_shutdown))
                .unwrap();
            assert!(is_input_captured());

            let mut pad = XmpPadState {
                buttons: XMP_PAD_Y | XMP_PAD_A,
                ..XmpPadState::default()
            };
            rt.filter_pad(0, &mut pad);
            assert_eq!(pad.buttons, XMP_PAD_A);

            let panels = rt.on_present_frame(1920, 1080);
            assert_eq!(TEST_TICKS.load(Ordering::Relaxed), 1);
            assert_eq!(panels.len(), 1);
            assert_eq!((panels[0].x, panels[0].y, panels[0].width, panels[0].height), (10, 10, 80, 30));

            rt.shutdown();
            assert!(TEST_SHUTDOWN.load(Ordering::Acquire));
            assert!(!is_input_captured());
        });
    }
}
