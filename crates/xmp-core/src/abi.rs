//! Zero-`unsafe` `#[repr(C)]` Rust host and capability service ABI v1.0 bindings.
//!
//! # Ownership, Threading, and Dataflow
//! Mirrors `include/xmp_abi.h` and `include/xmp_services.h` bit-for-bit across Win64 PE
//! (`x86_64-pc-windows-msvc` / `pe-x86_64`) and Linux System V (`elf-x86_64`). All structs
//! are plain-old-data `#[repr(C)]` or `#[repr(transparent)]` descriptors containing non-owning
//! raw pointers and nullable `Option<extern "C" fn(...)>` function pointers (`None` represents
//! C `NULL` via niche optimization without requiring `unsafe`).
//!
//! Host runners own the backing context state and string storage referenced by [`XmpHostV1`]
//! and each `Xmp*ServiceV1` vtable; pointers passed to `xmp_plugin_init` remain valid until
//! `xmp_plugin_shutdown` returns. Callbacks in [`XmpTickServiceV1`] and [`XmpInputServiceV1`]
//! must execute exclusively on guest-TLS-initialized threads.

mod services;

use core::ffi::{c_char, c_void, CStr};

pub use services::*;

/// Normative XMP binary ABI major version (`1`).
pub const XMP_ABI_MAJOR: u16 = 1;

/// Normative XMP binary ABI minor version (`0`).
pub const XMP_ABI_MINOR: u16 = 0;

/// Sentinel invalid/null identifier (`0`) for [`XmpHandle`].
pub const XMP_HANDLE_NULL_ID: u64 = 0;

/// Canonical service identifier for [`XmpLoaderServiceV1`] (`"xmp.loader.v1"`).
pub const XMP_SERVICE_LOADER_V1: &str = "xmp.loader.v1";
/// NUL-terminated C string identifier for [`XmpLoaderServiceV1`].
pub const XMP_SERVICE_LOADER_V1_CSTR: &CStr = c"xmp.loader.v1";

/// Canonical service identifier for [`XmpHooksServiceV1`] (`"xmp.hooks.v1"`).
pub const XMP_SERVICE_HOOKS_V1: &str = "xmp.hooks.v1";
/// NUL-terminated C string identifier for [`XmpHooksServiceV1`].
pub const XMP_SERVICE_HOOKS_V1_CSTR: &CStr = c"xmp.hooks.v1";

/// Canonical service identifier for [`XmpConfigServiceV1`] (`"xmp.config.v1"`).
pub const XMP_SERVICE_CONFIG_V1: &str = "xmp.config.v1";
/// NUL-terminated C string identifier for [`XmpConfigServiceV1`].
pub const XMP_SERVICE_CONFIG_V1_CSTR: &CStr = c"xmp.config.v1";

/// Canonical service identifier for [`XmpTickServiceV1`] (`"xmp.tick.v1"`).
pub const XMP_SERVICE_TICK_V1: &str = "xmp.tick.v1";
/// NUL-terminated C string identifier for [`XmpTickServiceV1`].
pub const XMP_SERVICE_TICK_V1_CSTR: &CStr = c"xmp.tick.v1";

/// Canonical service identifier for [`XmpInputServiceV1`] (`"xmp.input.v1"`).
pub const XMP_SERVICE_INPUT_V1: &str = "xmp.input.v1";
/// NUL-terminated C string identifier for [`XmpInputServiceV1`].
pub const XMP_SERVICE_INPUT_V1_CSTR: &CStr = c"xmp.input.v1";

/// Canonical service identifier for [`XmpOverlayServiceV1`] (`"xmp.overlay.v1"`).
pub const XMP_SERVICE_OVERLAY_V1: &str = "xmp.overlay.v1";
/// NUL-terminated C string identifier for [`XmpOverlayServiceV1`].
pub const XMP_SERVICE_OVERLAY_V1_CSTR: &CStr = c"xmp.overlay.v1";

/// Canonical service identifier for [`XmpDisplayServiceV1`] (`"xmp.display.v1"`).
pub const XMP_SERVICE_DISPLAY_V1: &str = "xmp.display.v1";
/// NUL-terminated C string identifier for [`XmpDisplayServiceV1`].
pub const XMP_SERVICE_DISPLAY_V1_CSTR: &CStr = c"xmp.display.v1";

/// Canonical service identifier for [`XmpVfsLooseFileServiceV1`] (`"xmp.vfs.loose_file.v1"`).
pub const XMP_SERVICE_VFS_LOOSE_FILE_V1: &str = "xmp.vfs.loose_file.v1";
/// NUL-terminated C string identifier for [`XmpVfsLooseFileServiceV1`].
pub const XMP_SERVICE_VFS_LOOSE_FILE_V1_CSTR: &CStr = c"xmp.vfs.loose_file.v1";

/// Canonical service identifier for [`XmpVfsPackEntryServiceV1`] (`"xmp.vfs.pack_entry.v1"`).
pub const XMP_SERVICE_VFS_PACK_ENTRY_V1: &str = "xmp.vfs.pack_entry.v1";
/// NUL-terminated C string identifier for [`XmpVfsPackEntryServiceV1`].
pub const XMP_SERVICE_VFS_PACK_ENTRY_V1_CSTR: &CStr = c"xmp.vfs.pack_entry.v1";

/// Canonical service identifier for [`XmpCosaveServiceV1`] (`"xmp.cosave.v1"`).
pub const XMP_SERVICE_COSAVE_V1: &str = "xmp.cosave.v1";
/// NUL-terminated C string identifier for [`XmpCosaveServiceV1`].
pub const XMP_SERVICE_COSAVE_V1_CSTR: &CStr = c"xmp.cosave.v1";

/// Common 16-byte prefix (`xmp_service_header_v1_t`) shared by every XMP v1 service vtable.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpServiceHeaderV1 {
    /// Total byte size of the concrete service vtable struct.
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque service context pointer passed as the first argument to every vtable method.
    pub ctx: *mut c_void,
}

impl XmpServiceHeaderV1 {
    /// Canonical byte size of [`XmpServiceHeaderV1`] (`16` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;

    /// Constructs a v1.0 service header for a vtable of `vtable_size` bytes.
    pub const fn new(vtable_size: u32, ctx: *mut c_void) -> Self {
        Self {
            size: vtable_size,
            version_major: XMP_ABI_MAJOR,
            version_minor: XMP_ABI_MINOR,
            ctx,
        }
    }

    /// Returns `true` if this header satisfies `expected_min_size` and `(req_major, req_minor)`.
    pub const fn is_compatible(
        &self,
        expected_min_size: usize,
        req_major: u16,
        req_minor: u16,
    ) -> bool {
        (self.size as usize) >= expected_min_size
            && self.version_major == req_major
            && self.version_minor >= req_minor
    }
}

/// Fixed-width 32-bit status code (`xmp_status_t`) returned across all XMP ABI boundaries.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct XmpStatus(pub i32);

impl XmpStatus {
    /// Operation succeeded (`0`).
    pub const OK: Self = Self(0);
    /// Null pointer or invalid argument (`-1`).
    pub const ERR_INVALID_ARG: Self = Self(-1);
    /// Incompatible host or service ABI version (`-2`).
    pub const ERR_ABI_MISMATCH: Self = Self(-2);
    /// Requested service or feature is unsupported (`-3`).
    pub const ERR_NOT_SUPPORTED: Self = Self(-3);
    /// Conflicting patch interval, detour, or registration (`-4`).
    pub const ERR_CONFLICT: Self = Self(-4);
    /// Called from a non-guest-TLS or disallowed thread (`-5`).
    pub const ERR_WRONG_THREAD: Self = Self(-5);
    /// Address, offset, or index exceeds valid bounds (`-6`).
    pub const ERR_OUT_OF_BOUNDS: Self = Self(-6);
    /// Unspecified internal host or plugin failure (`-7`).
    pub const ERR_INTERNAL: Self = Self(-7);
    /// Capability was not granted in `[permissions]` (`-8`).
    pub const ERR_PERMISSION_DENIED: Self = Self(-8);
    /// Requested pattern, key, service, or record was not found (`-9`).
    pub const ERR_NOT_FOUND: Self = Self(-9);
    /// Caller-supplied output buffer capacity is too small (`-10`).
    pub const ERR_BUFFER_TOO_SMALL: Self = Self(-10);

    /// Returns `true` when this status equals [`XMP_OK`] (`0`).
    pub const fn is_ok(self) -> bool {
        self.0 == 0
    }
}

/// Operation succeeded (`0`).
pub const XMP_OK: XmpStatus = XmpStatus::OK;
/// Null pointer or invalid argument (`-1`).
pub const XMP_ERR_INVALID_ARG: XmpStatus = XmpStatus::ERR_INVALID_ARG;
/// Incompatible host or service ABI version (`-2`).
pub const XMP_ERR_ABI_MISMATCH: XmpStatus = XmpStatus::ERR_ABI_MISMATCH;
/// Requested service or feature is unsupported (`-3`).
pub const XMP_ERR_NOT_SUPPORTED: XmpStatus = XmpStatus::ERR_NOT_SUPPORTED;
/// Conflicting patch interval, detour, or registration (`-4`).
pub const XMP_ERR_CONFLICT: XmpStatus = XmpStatus::ERR_CONFLICT;
/// Called from a non-guest-TLS or disallowed thread (`-5`).
pub const XMP_ERR_WRONG_THREAD: XmpStatus = XmpStatus::ERR_WRONG_THREAD;
/// Address, offset, or index exceeds valid bounds (`-6`).
pub const XMP_ERR_OUT_OF_BOUNDS: XmpStatus = XmpStatus::ERR_OUT_OF_BOUNDS;
/// Unspecified internal host or plugin failure (`-7`).
pub const XMP_ERR_INTERNAL: XmpStatus = XmpStatus::ERR_INTERNAL;
/// Capability was not granted in `[permissions]` (`-8`).
pub const XMP_ERR_PERMISSION_DENIED: XmpStatus = XmpStatus::ERR_PERMISSION_DENIED;
/// Requested pattern, key, service, or record was not found (`-9`).
pub const XMP_ERR_NOT_FOUND: XmpStatus = XmpStatus::ERR_NOT_FOUND;
/// Caller-supplied output buffer capacity is too small (`-10`).
pub const XMP_ERR_BUFFER_TOO_SMALL: XmpStatus = XmpStatus::ERR_BUFFER_TOO_SMALL;

/// Fixed-width 32-bit severity level (`xmp_log_level_t`) for structured host logging.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct XmpLogLevel(pub i32);

impl XmpLogLevel {
    /// Verbose trace severity (`0`).
    pub const TRACE: Self = Self(0);
    /// Developer diagnostic severity (`1`).
    pub const DEBUG: Self = Self(1);
    /// Informational lifecycle message (`2`).
    pub const INFO: Self = Self(2);
    /// Recoverable warning condition (`3`).
    pub const WARN: Self = Self(3);
    /// Error condition (`4`).
    pub const ERROR: Self = Self(4);
}

/// Verbose trace severity (`0`).
pub const XMP_LOG_TRACE: XmpLogLevel = XmpLogLevel::TRACE;
/// Developer diagnostic severity (`1`).
pub const XMP_LOG_DEBUG: XmpLogLevel = XmpLogLevel::DEBUG;
/// Informational lifecycle message (`2`).
pub const XMP_LOG_INFO: XmpLogLevel = XmpLogLevel::INFO;
/// Recoverable warning condition (`3`).
pub const XMP_LOG_WARN: XmpLogLevel = XmpLogLevel::WARN;
/// Error condition (`4`).
pub const XMP_LOG_ERROR: XmpLogLevel = XmpLogLevel::ERROR;

/// Non-owning UTF-8 byte slice (`xmp_str_t`).
///
/// Host-supplied strings guarantee `data[len] == '\0'` whenever `data` is non-null.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmpStr {
    /// Pointer to UTF-8 byte data (or null when `len == 0`).
    pub data: *const c_char,
    /// Byte length excluding any trailing NUL terminator.
    pub len: usize,
}

impl Default for XmpStr {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl XmpStr {
    /// Empty null string slice (`data = null`, `len = 0`).
    pub const EMPTY: Self = Self {
        data: core::ptr::null(),
        len: 0,
    };

    /// Returns an empty null [`XmpStr`].
    pub const fn empty() -> Self {
        Self::EMPTY
    }

    /// Borrows a NUL-terminated [`CStr`] as an [`XmpStr`] satisfying the host trailing-NUL guarantee.
    pub const fn from_cstr(cstr: &CStr) -> Self {
        Self {
            data: cstr.as_ptr(),
            len: cstr.to_bytes().len(),
        }
    }
}

/// Opaque 64-bit resource or registration handle (`xmp_handle_t`; `id == 0` is invalid/null).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct XmpHandle {
    /// Non-zero opaque identifier assigned by the host runner (`0` = null).
    pub id: u64,
}

impl XmpHandle {
    /// Null/invalid handle constant (`id = 0`).
    pub const NULL: Self = Self {
        id: XMP_HANDLE_NULL_ID,
    };

    /// Wraps a raw 64-bit handle identifier.
    pub const fn new(id: u64) -> Self {
        Self { id }
    }

    /// Returns `true` when `self.id != 0`.
    pub const fn is_valid(self) -> bool {
        self.id != XMP_HANDLE_NULL_ID
    }
}

/// Static metadata descriptor (`xmp_plugin_meta_v1_t`) optionally filled by `xmp_plugin_query_meta`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpPluginMetaV1 {
    /// Byte size of this struct (`size_of::<XmpPluginMetaV1>() as u32`).
    pub size: u32,
    /// Plugin ABI major version (`1`).
    pub abi_major: u16,
    /// Plugin ABI minor version (`0`).
    pub abi_minor: u16,
    /// NUL-terminated package identifier string.
    pub id: *const c_char,
    /// NUL-terminated human-readable display name.
    pub name: *const c_char,
    /// NUL-terminated SemVer string.
    pub version: *const c_char,
    /// NUL-terminated author string.
    pub author: *const c_char,
    /// NUL-terminated one-line summary string.
    pub summary: *const c_char,
}

impl XmpPluginMetaV1 {
    /// Canonical byte size of [`XmpPluginMetaV1`] on the active target.
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
}

/// Callback signature for [`XmpHostV1::log`].
pub type XmpHostLogFn = Option<extern "C" fn(ctx: *mut c_void, level: XmpLogLevel, message: XmpStr)>;

/// Callback signature for [`XmpHostV1::query_service`].
pub type XmpHostQueryServiceFn = Option<
    extern "C" fn(
        ctx: *mut c_void,
        service_id: *const c_char,
        min_major: u16,
        min_minor: u16,
        out_vtable: *mut *const c_void,
    ) -> XmpStatus,
>;

/// Dynamic symbol signature for optional `xmp_plugin_query_meta`.
pub type XmpPluginQueryMetaFn =
    Option<extern "C" fn(out_meta: *mut XmpPluginMetaV1) -> XmpStatus>;

/// Dynamic symbol signature for required `xmp_plugin_init`.
pub type XmpPluginInitFn = Option<extern "C" fn(host: *const XmpHostV1) -> XmpStatus>;

/// Dynamic symbol signature for optional `xmp_plugin_shutdown`.
pub type XmpPluginShutdownFn = Option<extern "C" fn()>;

/// Host context table (`xmp_host_v1_t`) passed to `xmp_plugin_init`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpHostV1 {
    /// Byte size of this struct (`XmpHostV1::SIZE`).
    pub size: u32,
    /// Host XMP ABI major version (`XMP_ABI_MAJOR`).
    pub abi_major: u16,
    /// Host XMP ABI minor version (`XMP_ABI_MINOR`).
    pub abi_minor: u16,
    /// Opaque runner-owned per-plugin context pointer passed back into `log` and `query_service`.
    pub ctx: *mut c_void,
    /// Runner identifier (for example `"minixs"`).
    pub runner_name: XmpStr,
    /// Runner SemVer string (for example `"0.4.0"`).
    pub runner_version: XmpStr,
    /// Active execution plane (`"guest"` or `"host_renderer"`).
    pub plane: XmpStr,
    /// Active target binary ABI (`"pe-x86_64"` or `"elf-x86_64"`).
    pub target_abi: XmpStr,
    /// Active presentation graphics API (`"d3d12_swapchain"` or `"vulkan"`).
    pub graphics_api: XmpStr,
    /// Active 8-hex-digit title identifier (for example `"00000001"`).
    pub title_id: XmpStr,
    /// Active title version string.
    pub title_version: XmpStr,
    /// Read-only path to the unpacked package root directory.
    pub plugin_root_dir: XmpStr,
    /// Writable path to the isolated per-plugin data directory.
    pub plugin_data_dir: XmpStr,
    /// Structured host logging entrypoint.
    pub log: XmpHostLogFn,
    /// Capability-gated service discovery entrypoint.
    pub query_service: XmpHostQueryServiceFn,
}

impl XmpHostV1 {
    /// Canonical byte size of [`XmpHostV1`] on the active target (`176` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;

    /// Returns `true` if this host table satisfies `(req_major, req_minor)` and carries non-null callbacks.
    pub fn is_compatible(&self, req_major: u16, req_minor: u16) -> bool {
        self.size >= Self::SIZE
            && self.abi_major == req_major
            && self.abi_minor >= req_minor
            && self.log.is_some()
            && self.query_service.is_some()
    }
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    extern "C" fn stub_log(_ctx: *mut c_void, _level: XmpLogLevel, _msg: XmpStr) {}

    extern "C" fn stub_query_service(
        _ctx: *mut c_void,
        _service_id: *const c_char,
        _min_major: u16,
        _min_minor: u16,
        _out_vtable: *mut *const c_void,
    ) -> XmpStatus {
        XMP_ERR_NOT_SUPPORTED
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn abi_v1_struct_and_vtable_sizes_match_c11_headers() {
        assert_eq!(size_of::<XmpStatus>(), 4);
        assert_eq!(align_of::<XmpStatus>(), 4);
        assert_eq!(size_of::<XmpLogLevel>(), 4);
        assert_eq!(size_of::<XmpLifecycleEvent>(), 4);

        assert_eq!(size_of::<XmpStr>(), 16);
        assert_eq!(align_of::<XmpStr>(), 8);
        assert_eq!(size_of::<XmpHandle>(), 8);
        assert_eq!(align_of::<XmpHandle>(), 8);

        assert_eq!(size_of::<XmpPluginMetaV1>(), 48);
        assert_eq!(size_of::<XmpHostV1>(), 176);
        assert_eq!(offset_of!(XmpHostV1, ctx), 8);
        assert_eq!(offset_of!(XmpHostV1, runner_name), 16);
        assert_eq!(offset_of!(XmpHostV1, plugin_data_dir), 144);
        assert_eq!(offset_of!(XmpHostV1, log), 160);
        assert_eq!(offset_of!(XmpHostV1, query_service), 168);

        assert_eq!(size_of::<XmpServiceHeaderV1>(), 16);
        assert_eq!(size_of::<XmpLoaderServiceV1>(), 48);
        assert_eq!(size_of::<XmpHooksServiceV1>(), 40);
        assert_eq!(size_of::<XmpKeybind>(), 16);
        assert_eq!(size_of::<XmpConfigServiceV1>(), 56);
        assert_eq!(size_of::<XmpTickServiceV1>(), 32);
        assert_eq!(size_of::<XmpPadState>(), 32);
        assert_eq!(size_of::<XmpInputServiceV1>(), 40);
        assert_eq!(size_of::<XmpVertex2d>(), 20);
        assert_eq!(size_of::<XmpDrawCmd>(), 40);
        assert_eq!(offset_of!(XmpDrawCmd, clip_rect), 12);
        assert_eq!(offset_of!(XmpDrawCmd, texture_id), 32);
        assert_eq!(size_of::<XmpOverlayFrameV1>(), 40);
        assert_eq!(offset_of!(XmpOverlayFrameV1, delta_seconds), 16);
        assert_eq!(offset_of!(XmpOverlayFrameV1, submit_draw_list), 32);
        assert_eq!(size_of::<XmpOverlayServiceV1>(), 56);
        assert_eq!(size_of::<XmpHdrConfig>(), 16);
        assert_eq!(size_of::<XmpDisplayInfo>(), 20);
        assert_eq!(size_of::<XmpDisplayServiceV1>(), 32);
        assert_eq!(size_of::<XmpVfsLooseFileServiceV1>(), 40);
        assert_eq!(size_of::<XmpVfsPackEntryServiceV1>(), 40);
        assert_eq!(size_of::<XmpCosaveServiceV1>(), 32);
    }

    #[test]
    fn host_table_and_helpers_work_without_unsafe() {
        let host = XmpHostV1 {
            size: XmpHostV1::SIZE,
            abi_major: XMP_ABI_MAJOR,
            abi_minor: XMP_ABI_MINOR,
            ctx: core::ptr::null_mut(),
            runner_name: XmpStr::from_cstr(c"minixs"),
            runner_version: XmpStr::from_cstr(c"0.4.0"),
            plane: XmpStr::from_cstr(c"guest"),
            target_abi: XmpStr::from_cstr(c"pe-x86_64"),
            graphics_api: XmpStr::from_cstr(c"d3d12_swapchain"),
            title_id: XmpStr::from_cstr(c"00000001"),
            title_version: XmpStr::from_cstr(c"1.0.0"),
            plugin_root_dir: XmpStr::from_cstr(c"C:\\Mods\\acme.sample\\1.0.0"),
            plugin_data_dir: XmpStr::from_cstr(c"C:\\Mods\\plugin_data\\acme.sample"),
            log: Some(stub_log),
            query_service: Some(stub_query_service),
        };
        assert!(host.is_compatible(1, 0));
        assert!(!host.is_compatible(1, 1));
        assert!(!host.is_compatible(2, 0));
        assert_eq!(host.runner_name.len, 6);
        assert!(!XmpHandle::NULL.is_valid());
        assert!(XmpHandle::new(1).is_valid());
        assert!(XMP_OK.is_ok());
        assert!(!XMP_ERR_NOT_SUPPORTED.is_ok());

        let hdr = XmpServiceHeaderV1::new(XmpOverlayServiceV1::SIZE, core::ptr::null_mut());
        assert!(hdr.is_compatible(size_of::<XmpOverlayServiceV1>(), 1, 0));
        assert_eq!(
            XmpOverlayServiceV1::SERVICE_ID_CSTR.to_str().unwrap(),
            XMP_SERVICE_OVERLAY_V1
        );
    }
}
