# XMP v1.0 Runner & Launcher Integration Guide

This guide provides a complete, single-pass blueprint for wiring `.xmp` (**Cross-Runner Mod Package**) support into native Windows D3D12 Rust launchers and runners — specifically **`MiniXS` / `MiniXS-Launcher`** and **`Larp` / `Darner`** forks — as well as C++20 desktop launchers (**`Ignition`**, **`AmericasLauncher`**) and Vulkan `pe-x86_64` harnesses.

---

## Architecture Overview

XMP splits mod management cleanly across the **Launcher** (control plane) and **Runner** (execution plane) via a single immutable `plugins.lock.json` file:

```text
  .xmp archives ──► [ Launcher (xmp-core) ]
                       │  1. Extract to isolated %LOCALAPPDATA%\<Runner>\xmp\packages\<id>\<ver>
                       │  2. 3-state compatibility (Compatible / Untested / Incompatible)
                       │  3. Keybind & declarative patch-interval conflict arbitration
                       │  4. Seal tamper-evident plugins.lock.json (VANILLA / MODDED + state_sha256)
                       ▼
              runner.exe --plugin-plan C:\...\plugins.lock.json
                       │
                       ├─► Hook 1 (Startup): Verify state_sha256 & log provenance; select save dir
                       ├─► Hook 2 (pre_loader): Mount vfs_mounts before G: volume opens
                       ├─► Hook 3 (post_loader): Pristine PE AOB/RVA patches + isolated LoadLibraryExW(&XmpHostV1)
                       └─► Hook 4 (Runtime): IDXGISwapChain::Present, GameInput/XInput, XDisplayTryEnableHdrMode
```

**Key properties of `xmp-core`:**
- **MIT-licensed** and **100% safe Rust** (`#![forbid(unsafe_code)]`).
- **Compiles natively on `x86_64-pc-windows-msvc`**, `x86_64-pc-windows-gnu`, and `x86_64-unknown-linux-gnu` with zero C/C++ build scripts or external system libraries.
- **Native Win32 verbatim & UNC path aware:** `std::fs::canonicalize` paths (`\\?\C:\Users\...` and `\\?\UNC\server\share\...`) are automatically normalized to clean Win32 paths (`C:\Users\...`, `\\server\share\...`) ready for `AddDllDirectory` and `LoadLibraryExW`.
- **Zero-`unsafe` `#[repr(C)]` FFI types:** `xmp_core::abi` mirrors every struct, constant, and service vtable in [`include/xmp_abi.h`](include/xmp_abi.h) and [`include/xmp_services.h`](include/xmp_services.h).

---

## Step 0: Add `xmp-core` to `Cargo.toml`

Add `xmp-core` (and `semver` for runner version construction) to both your **Launcher** and **Runner** `Cargo.toml`:

```toml
[dependencies]
xmp-core = { git = "https://github.com/CaullenOmdahl/xmp" }
semver = "1"
```

---

## Part 1: Launcher Integration (5 Calls — e.g. `MiniXS-Launcher`)

Launchers never copy `.dll` or `.asi` files next to `target.exe`. All packages unpack into an isolated store directory (such as `%LOCALAPPDATA%\MiniXS\xmp`).

```rust
use std::path::{Path, PathBuf};
use std::process::Command;

use semver::Version;
use xmp_core::{
    load_packages_from_store, resolve_packages, CompatVerdict, PackageSource, PluginLockfile,
    RunnerContext, XmpArchive,
};

/// 1. Install/unpack a downloaded `.xmp` archive into `<store_root>\packages\<id>\<version>`.
pub fn install_xmp_package(xmp_file: &Path, store_root: &Path) -> xmp_core::Result<PathBuf> {
    let archive = XmpArchive::open(xmp_file)?; // Verifies ZIP safety, manifest.toml, and entrypoint SHA-256s
    let pkg_meta = &archive.manifest().package;
    let install_dir = store_root
        .join("packages")
        .join(&pkg_meta.id)
        .join(pkg_meta.version.to_string());
    archive.extract_to(&install_dir)?;
    Ok(install_dir)
}

/// 2–5. Evaluate compatibility, arbitrate keybinds, emit `plugins.lock.json`, and launch runner.
pub fn prepare_and_launch_minixs(
    runner_exe: &Path,
    target_exe: &Path,
    store_root: &Path,
    enabled_package_dirs: &[PathBuf],
    pristine_exe_sha256: &str,
) -> anyhow::Result<()> {
    // Call 2: Build the native Windows D3D12 preset context & evaluate 3-state compatibility.
    // (`plane = Guest`, `target = "pe-x86_64"`, `platform = "windows"`, `graphics_api = "d3d12_swapchain"`)
    let ctx = RunnerContext::windows_d3d12_guest(
        "minixs",
        Version::new(0, 4, 0),
        "00000001",
        "1.0.0",
    )
    .with_image_sha256(pristine_exe_sha256);

    let mut active_packages: Vec<PackageSource> = Vec::new();
    for dir in enabled_package_dirs {
        let pkg = PackageSource::open(dir)?;
        let report = pkg.manifest().evaluate_compatibility(&ctx);
        match report.verdict {
            CompatVerdict::Compatible => active_packages.push(pkg),
            CompatVerdict::Untested => {
                // Show amber badge in UI with `report.reasons`, allow when user permits untested mods:
                eprintln!("WARN [{}]: untested ({})", pkg.manifest().package.id, report.reasons.join("; "));
                active_packages.push(pkg);
            }
            CompatVerdict::Incompatible => {
                anyhow::bail!(
                    "Package '{}' is incompatible: {}",
                    pkg.manifest().package.id,
                    report.reasons.join("; ")
                );
            }
        }
    }

    // Call 3: Convert context to ResolveOptions, reserve runner hotkeys, and resolve graph.
    let mut opts = ctx.to_resolve_options(store_root);
    opts.reserved_runner_keys
        .insert("toggle_runner_overlay".to_string(), "F12".to_string());
    // Optional: supply user keybind overrides (`plugin_id -> { keybind_id -> Some("F8") }`)
    // Optional: supply `opts.target_image = Some(std::fs::read(target_exe)?)` to pre-resolve AOB patches.

    let lockfile: PluginLockfile = resolve_packages(&active_packages, &opts)?;

    if !lockfile.keybind_conflicts.is_empty() {
        // Surface colliding keyboard/gamepad chords in the launcher keybind UI:
        for conflict in &lockfile.keybind_conflicts {
            eprintln!(
                "Keybind collision on '{}': {:?}",
                conflict.display_chord, conflict.owners
            );
        }
    }

    // Call 4: Write deterministic, tamper-evident `plugins.lock.json` (works even when 0 mods -> VANILLA).
    let lock_path = store_root.join("profiles").join("00000001").join("plugins.lock.json");
    lockfile.write_to_path(&lock_path)?;

    // Call 5: Pass `--plugin-plan <C:\...\plugins.lock.json>` to the runner `.exe`.
    Command::new(runner_exe)
        .arg(target_exe)
        .arg("--plugin-plan")
        .arg(&lock_path)
        .spawn()?;

    Ok(())
}
```

> **Note for Vulkan PE Runners:** Replace `RunnerContext::windows_d3d12_guest(...)` with `RunnerContext::vulkan_pe_guest("runner-name", Version::new(1, 0, 0), "windows", "00000001", "1.0.0")` (or `"linux"` when targeting Wine `pe-x86_64`, which automatically enables `Z:\` guest path projection).
>
> **Note for C++20 Launchers (`Ignition`, `AmericasLauncher`):** C++ launchers can invoke the standalone `xmp` CLI (`xmp inspect <mod.xmp> --json` and `xmp resolve --store <dir> --runner minixs --runner-version 0.4.0 --plane guest --target pe-x86_64 --platform windows --graphics-api d3d12_swapchain --title-id 00000001 -o plugins.lock.json`) and validate output against [`schema/plugins-lock.v1.schema.json`](schema/plugins-lock.v1.schema.json) without linking Rust FFI.

---

## Part 2: Runner Integration (4 Lifecycle Hooks — e.g. `MiniXS` / `Larp`)

Runners never embed a SAT solver or ZIP extractor; they simply execute the pre-resolved `plugins.lock.json` passed via `--plugin-plan <path>`.

### Hook 1: Startup Provenance & Save-Profile Routing

Read and verify `plugins.lock.json` before initializing the virtual title drives or telemetry logger:

```rust
use std::path::Path;
use xmp_core::{PluginLockfile, PluginState, SaveProfileMode};

pub fn load_verified_plan(plan_path: &Path) -> anyhow::Result<PluginLockfile> {
    let lockfile = PluginLockfile::from_path(plan_path)?;
    if !lockfile.verify_integrity()? {
        anyhow::bail!("Tampered or corrupted plugins.lock.json at {}", plan_path.display());
    }

    match lockfile.plugin_state {
        PluginState::Vanilla => {
            println!("[XMP] Session state: VANILLA (sha256={})", lockfile.state_sha256);
        }
        PluginState::Modded => {
            println!(
                "[XMP] Session state: MODDED ({} package(s), sha256={})",
                lockfile.packages.len(),
                lockfile.state_sha256
            );
        }
    }

    // Route persistent connected-storage / save containers if any active mod set `save_mutation = true`:
    if lockfile.title.save_profile_mode == SaveProfileMode::IsolatedModdedProfile {
        let save_dir = lockfile
            .title
            .save_profile_dir_guest
            .as_deref()
            .unwrap_or(&lockfile.title.save_profile_dir_host);
        println!("[XMP] Redirecting title save container to isolated profile: {save_dir}");
    }

    Ok(lockfile)
}
```

### Hook 2: `pre_loader` — Mount `vfs_overlay` Directories Before `G:` Opens

Before mapping `target.exe` or opening the title's `G:` content mount, layer `lockfile.vfs_mounts` into your virtual filesystem in priority order (higher `priority` wins on path collision):

```rust
use xmp_core::PluginLockfile;

pub fn apply_preloader_vfs_mounts(lockfile: &PluginLockfile) {
    let mut mounts = lockfile.vfs_mounts.clone();
    mounts.sort_by_key(|m| m.priority); // Apply low-to-high, or query high-to-low in your VFS lookup

    for mount in &mounts {
        // On native Windows, `guest_path` is a clean `C:\...` or `\\server\share\...` path.
        let overlay_dir = mount.guest_path.as_deref().unwrap_or(&mount.host_path);
        // Example: g_drive_vfs.mount_loose_overlay(&mount.virtual_prefix, Path::new(overlay_dir), mount.priority);
        println!(
            "[XMP] Mounted VFS overlay '{}' -> {} (priority {})",
            mount.virtual_prefix, overlay_dir, mount.priority
        );
    }
}
```

### Hook 3: `post_loader` — Pristine PE Patching + Isolated `LoadLibraryExW`

**Critical Ordering Invariant:** Xbox-to-PC runners rewrite TLS directories, import thunks, or exception tables when mapping `target.exe`. Always keep an immutable copy of the **pristine on-disk PE bytes** (`pristine_pe_bytes: &[u8]`) so `patch_toml` AOB signatures and `xmp.loader.v1::find_pattern_pristine` scan unmutated bytes!

#### 3a. Two-Phase Conflict-Checked Patch Commit

```rust
use std::path::Path;
use xmp_core::{
    detect_interval_conflicts, parse_hex_bytes, EntrypointKind, PatchFile, PatchInterval,
    PluginLockfile,
};

pub fn stage_and_verify_patches(
    lockfile: &PluginLockfile,
    pristine_pe_bytes: &[u8],
) -> anyhow::Result<Vec<PatchInterval>> {
    let mut intervals: Vec<PatchInterval> = Vec::new();

    // Resolve all active `patch_toml` entrypoints against the pristine on-disk PE snapshot:
    for pkg in &lockfile.packages {
        for ep in &pkg.selected_entrypoints {
            if ep.kind == EntrypointKind::PatchToml {
                let path = ep.guest_path.as_deref().unwrap_or(&ep.host_path);
                let patch_file = PatchFile::from_path(Path::new(path))?;
                intervals.extend(patch_file.resolve_intervals(&pkg.id, Some(pristine_pe_bytes))?);
            }
        }
    }

    // Reject overlapping non-identical writes across plugins before touching mapped memory:
    let conflicts = detect_interval_conflicts(&intervals);
    for c in &conflicts {
        if !c.identical_bytes {
            anyhow::bail!(
                "Conflicting patch overlap [0x{:x}..0x{:x}) between {}:{} and {}:{}",
                c.overlap_start,
                c.overlap_end,
                c.first_plugin_id,
                c.first_patch_name,
                c.second_plugin_id,
                c.second_patch_name
            );
        }
    }

    // All `expect` bytes and `[0..pristine_pe_bytes.len())` bounds are now verified.
    // Apply `iv.write_bytes` at `mapped_image_base + iv.start` under temporary RW protection,
    // restore RX protection, and call `FlushInstructionCache`.
    let _ = parse_hex_bytes; // Also available if reading pre-resolved `lockfile.resolved_patches`
    Ok(intervals)
}
```

#### 3b. Isolated Win32 DLL Loading & Passing `&xmp_core::abi::XmpHostV1`

Load each `pe-x86_64` DLL from its isolated package folder using `AddDllDirectory` + `LoadLibraryExW` so companion DLLs inside the package resolve cleanly without polluting `target.exe`'s folder:

```rust
#[cfg(windows)]
pub mod win_loader {
    use std::ffi::{c_char, c_void, CStr, CString};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::System::LibraryLoader::{
        AddDllDirectory, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_USER_DIRS,
    };
    use xmp_core::abi::{
        XmpHostV1, XmpLogLevel, XmpPluginInitFn, XmpStatus, XmpStr, XMP_ABI_MAJOR, XMP_ABI_MINOR,
        XMP_ERR_NOT_SUPPORTED, XMP_ERR_PERMISSION_DENIED, XMP_SERVICE_OVERLAY_V1_CSTR,
    };
    use xmp_core::{EntrypointAbi, LockedPackage, SelectedEntrypoint};

    fn to_wide_nul(s: &str) -> Vec<u16> {
        Path::new(s).as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    extern "C" fn host_log(_ctx: *mut c_void, level: XmpLogLevel, msg: XmpStr) {
        if !msg.data.is_null() {
            let bytes = unsafe { std::slice::from_raw_parts(msg.data.cast::<u8>(), msg.len) };
            println!("[XMP][level={}] {}", level.0, String::from_utf8_lossy(bytes));
        }
    }

    extern "C" fn host_query_service(
        ctx: *mut c_void,
        service_id: *const c_char,
        min_major: u16,
        min_minor: u16,
        out_vtable: *mut *const c_void,
    ) -> XmpStatus {
        if service_id.is_null() || out_vtable.is_null() {
            return XmpStatus::ERR_INVALID_ARG;
        }
        if min_major != XMP_ABI_MAJOR || min_minor > XMP_ABI_MINOR {
            return XmpStatus::ERR_ABI_MISMATCH;
        }
        let requested = unsafe { CStr::from_ptr(service_id) };
        let pkg = unsafe { &*(ctx as *const LockedPackage) };

        // Enforce manifest `[permissions]` before handing out capability vtables!
        if requested == XMP_SERVICE_OVERLAY_V1_CSTR {
            if !pkg.permissions.overlay_ui {
                return XMP_ERR_PERMISSION_DENIED;
            }
            // unsafe { *out_vtable = (&GLOBAL_OVERLAY_VTABLE as *const XmpOverlayServiceV1).cast(); }
            // return XmpStatus::OK;
        }
        XMP_ERR_NOT_SUPPORTED
    }

    pub fn load_guest_pe_entrypoint(
        pkg: &LockedPackage,
        ep: &SelectedEntrypoint,
    ) -> anyhow::Result<()> {
        let dll_path = ep.guest_path.as_deref().unwrap_or(&ep.host_path);
        let root_dir = pkg
            .plugin_root_dir_guest
            .as_deref()
            .unwrap_or(&pkg.plugin_root_dir_host);
        let data_dir = pkg
            .plugin_data_dir_guest
            .as_deref()
            .unwrap_or(&pkg.plugin_data_dir_host);
        std::fs::create_dir_all(data_dir)?;

        let root_wide = to_wide_nul(root_dir);
        let dll_wide = to_wide_nul(dll_path);

        unsafe {
            AddDllDirectory(root_wide.as_ptr());
            let module = LoadLibraryExW(
                dll_wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
                    | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
                    | LOAD_LIBRARY_SEARCH_USER_DIRS,
            );
            if module.is_null() {
                anyhow::bail!("LoadLibraryExW failed for {dll_path}");
            }

            if ep.abi == EntrypointAbi::XmpC11V1 {
                let sym = GetProcAddress(module, c"xmp_plugin_init".as_ptr().cast());
                let Some(raw_fn) = sym else {
                    anyhow::bail!("Missing xmp_plugin_init export in {dll_path}");
                };
                let init_fn: XmpPluginInitFn = std::mem::transmute(Some(raw_fn));

                // Keep CStrings alive in your runner's LoadedPlugin struct until xmp_plugin_shutdown!
                let c_root = CString::new(root_dir)?;
                let c_data = CString::new(data_dir)?;
                let host = XmpHostV1 {
                    size: XmpHostV1::SIZE,
                    abi_major: XMP_ABI_MAJOR,
                    abi_minor: XMP_ABI_MINOR,
                    ctx: (pkg as *const LockedPackage).cast_mut().cast(),
                    runner_name: XmpStr::from_cstr(c"minixs"),
                    runner_version: XmpStr::from_cstr(c"0.4.0"),
                    plane: XmpStr::from_cstr(c"guest"),
                    target_abi: XmpStr::from_cstr(c"pe-x86_64"),
                    graphics_api: XmpStr::from_cstr(c"d3d12_swapchain"),
                    title_id: XmpStr::from_cstr(c"00000001"),
                    title_version: XmpStr::from_cstr(c"1.0.0"),
                    plugin_root_dir: XmpStr::from_cstr(&c_root),
                    plugin_data_dir: XmpStr::from_cstr(&c_data),
                    log: Some(host_log),
                    query_service: Some(host_query_service),
                };

                if let Some(f) = init_fn {
                    let status = f(&host);
                    if !status.is_ok() {
                        anyhow::bail!("xmp_plugin_init failed with status {}", status.0);
                    }
                }
            }
        }
        Ok(())
    }
}
```

> **Lifetime Note:** Store `XmpHostV1` and its backing `CString` buffers (`plugin_root_dir`, `plugin_data_dir`, `title_id`, `title_version`) inside your runner's `LoadedPlugin` struct so all pointers remain valid until `xmp_plugin_shutdown()` returns during runner teardown.

### Hook 4: D3D12 `Present`, `GameInput`/`XInput`, and `XDisplayTryEnableHdrMode`

Wire the three core runtime capability services in `xmp_core::abi` directly into your D3D12 / GDK translation hooks:

1. **`xmp.overlay.v1` (`XmpOverlayServiceV1`) in `IDXGISwapChain::Present`:**
   - Guard access in `query_service` with `pkg.permissions.overlay_ui`.
   - Maintain a z-ordered list of `(z_order, XmpOverlayDrawCb, *mut c_void)` callbacks registered via `register_draw_callback` and an SRV descriptor table of RGBA8 textures uploaded via `create_texture_rgba8` (with texture ID `0` = `XMP_OVERLAY_TEX_WHITE` bound to a 1x1 `0xFFFFFFFF` white SRV).
   - Right before executing `IDXGISwapChain::Present`, build an `XmpOverlayFrameV1` (`size: XmpOverlayFrameV1::SIZE`, swapchain width/height, DPI scale, frame `delta_seconds`, and `submit_draw_list` callback) and invoke each registered draw callback to record 2D indexed triangle draw commands (`XmpVertex2d`, `XmpDrawCmd`) onto the current backbuffer RTV.

2. **`xmp.input.v1` (`XmpInputServiceV1`) & `xmp.tick.v1` (`XmpTickServiceV1`) in `GameInput` / `XInput`:**
   - Guard `xmp.input.v1` with `pkg.permissions.input_capture`.
   - **Thread-Affinity Invariant:** Always invoke `XmpTickCb` and `XmpPadFilterCb` on a thread whose guest TLS (`TEB.ThreadLocalStoragePointer`) is initialized for `target.exe`.
   - In your `IGameInputReading::GetGamepadState` / `XInputGetState` wrapper, convert the raw reading into an `XmpPadState`, invoke all registered `XmpPadFilterCb` callbacks in ascending `priority` order so plugins can mask or synthesize buttons/axes in place, zero out the title-facing state when `set_input_captured(true)` is active (e.g. while a mod overlay menu is open), and write the filtered state back to the caller.

3. **`xmp.display.v1` (`XmpDisplayServiceV1`) in `XDisplayTryEnableHdrMode` & DXGI Swapchain Setup:**
   - Guard `xmp.display.v1` with `pkg.permissions.display_hdr`.
   - Expose current output resolution, refresh rate, HDR capability, and native peak luminance via `get_display_info` (`XmpDisplayInfo`).
   - When a plugin calls `set_hdr_override` (`XmpHdrConfig`), apply its `enabled`, `min_luminance`, `max_luminance`, and `max_full_frame_luminance` values to your `XDisplayTryEnableHdrMode` return metadata and `IDXGISwapChain4::SetHDRMetaData` / color-space negotiation.

---

## Verification Checklist for Integrators

- [ ] **Zero title-folder writes:** `target.exe`'s directory remains 100% untouched across modded and vanilla runs.
- [ ] **Provenance header logged:** Every run logs `VANILLA` or `MODDED` alongside the 64-hex `state_sha256` from `plugins.lock.json`.
- [ ] **Pristine PE scanning:** `patch_toml` and `xmp.loader.v1::find_pattern_pristine` scan pre-relocation/pre-TLS-rewrite PE bytes, and conflicting overlapping patch intervals abort cleanly before code mutation.
- [ ] **Permission gating:** `query_service` checks `LockedPackage.permissions` (`memory_patch`, `input_capture`, `overlay_ui`, `display_hdr`, `vfs_loose_file`, `vfs_pack_entry`) and returns `XMP_ERR_PERMISSION_DENIED` (`-8`) when undeclared.
- [ ] **Save isolation:** Sessions with `save_profile_mode == IsolatedModdedProfile` route saves to `save_profile_dir_guest`, while `xmp.cosave.v1` stores sidecar blobs without mutating vanilla save files.
