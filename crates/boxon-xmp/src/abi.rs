//! C11 / C++20 binary interface definitions matching XMP v1.0 (`xmp_abi.h` and `xmp_services.h`).
//!
//! # Ownership, Threading, and Dataflow
//! Every `#[repr(C)]` vtable and payload structure in this module mirrors the normative XMP v1.0
//! C ABI layout across Win64 PE (`pe-x86_64`) and Linux SysV AMD64 (`elf-x86_64`). Host-owned
//! strings (`XmpStr`) and service vtables remain immutable and pinned for the entire lifetime of
//! an active plugin session until `xmp_plugin_shutdown` returns.

use std::ffi::{c_char, c_void};

pub const XMP_ABI_MAJOR: u16 = 1;
pub const XMP_ABI_MINOR: u16 = 0;

pub type XmpStatus = i32;

pub const XMP_OK: XmpStatus = 0;
pub const XMP_ERR_INVALID_ARG: XmpStatus = -1;
pub const XMP_ERR_ABI_MISMATCH: XmpStatus = -2;
pub const XMP_ERR_NOT_SUPPORTED: XmpStatus = -3;
pub const XMP_ERR_CONFLICT: XmpStatus = -4;
pub const XMP_ERR_WRONG_THREAD: XmpStatus = -5;
pub const XMP_ERR_OUT_OF_BOUNDS: XmpStatus = -6;
pub const XMP_ERR_INTERNAL: XmpStatus = -7;
pub const XMP_ERR_PERMISSION_DENIED: XmpStatus = -8;
pub const XMP_ERR_NOT_FOUND: XmpStatus = -9;
pub const XMP_ERR_BUFFER_TOO_SMALL: XmpStatus = -10;

pub type XmpLogLevel = i32;
pub const XMP_LOG_TRACE: XmpLogLevel = 0;
pub const XMP_LOG_DEBUG: XmpLogLevel = 1;
pub const XMP_LOG_INFO: XmpLogLevel = 2;
pub const XMP_LOG_WARN: XmpLogLevel = 3;
pub const XMP_LOG_ERROR: XmpLogLevel = 4;

pub const XMP_SERVICE_LOADER_V1: &str = "xmp.loader.v1";
pub const XMP_SERVICE_HOOKS_V1: &str = "xmp.hooks.v1";
pub const XMP_SERVICE_CONFIG_V1: &str = "xmp.config.v1";
pub const XMP_SERVICE_TICK_V1: &str = "xmp.tick.v1";
pub const XMP_SERVICE_INPUT_V1: &str = "xmp.input.v1";
pub const XMP_SERVICE_OVERLAY_V1: &str = "xmp.overlay.v1";
pub const XMP_SERVICE_DISPLAY_V1: &str = "xmp.display.v1";
pub const XMP_SERVICE_VFS_LOOSE_FILE_V1: &str = "xmp.vfs.loose_file.v1";
pub const XMP_SERVICE_VFS_PACK_ENTRY_V1: &str = "xmp.vfs.pack_entry.v1";
pub const XMP_SERVICE_COSAVE_V1: &str = "xmp.cosave.v1";

pub const XMP_KEYMOD_NONE: u32 = 0;
pub const XMP_KEYMOD_SHIFT: u32 = 1 << 0;
pub const XMP_KEYMOD_CTRL: u32 = 1 << 1;
pub const XMP_KEYMOD_ALT: u32 = 1 << 2;
pub const XMP_KEYMOD_SUPER: u32 = 1 << 3;

pub const XMP_PAD_DPAD_UP: u32 = 1 << 0;
pub const XMP_PAD_DPAD_DOWN: u32 = 1 << 1;
pub const XMP_PAD_DPAD_LEFT: u32 = 1 << 2;
pub const XMP_PAD_DPAD_RIGHT: u32 = 1 << 3;
pub const XMP_PAD_START: u32 = 1 << 4;
pub const XMP_PAD_BACK: u32 = 1 << 5;
pub const XMP_PAD_LTHUMB: u32 = 1 << 6;
pub const XMP_PAD_RTHUMB: u32 = 1 << 7;
pub const XMP_PAD_LB: u32 = 1 << 8;
pub const XMP_PAD_RB: u32 = 1 << 9;
pub const XMP_PAD_GUIDE: u32 = 1 << 10;
pub const XMP_PAD_A: u32 = 1 << 12;
pub const XMP_PAD_B: u32 = 1 << 13;
pub const XMP_PAD_X: u32 = 1 << 14;
pub const XMP_PAD_Y: u32 = 1 << 15;

pub const XMP_OVERLAY_TEX_WHITE: u64 = 0;

/// Non-owning NUL-terminated UTF-8 slice passed across the XMP C ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct XmpStr {
    pub data: *const c_char,
    pub len: usize,
}

// SAFETY: `XmpStr` points into immutable NUL-terminated `CString` allocations pinned inside
// `PluginContext` for the lifetime of the loaded plugin.
unsafe impl Send for XmpStr {}
// SAFETY: Pointed bytes are never mutated once constructed.
unsafe impl Sync for XmpStr {}

/// Opaque 64-bit resource/registration handle (`0` = invalid/null).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct XmpHandle {
    pub id: u64,
}

/// Core host context table passed to `xmp_plugin_init`.
#[repr(C)]
pub struct XmpHostV1 {
    pub size: u32,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub ctx: *mut c_void,
    pub runner_name: XmpStr,
    pub runner_version: XmpStr,
    pub plane: XmpStr,
    pub target_abi: XmpStr,
    pub graphics_api: XmpStr,
    pub title_id: XmpStr,
    pub title_version: XmpStr,
    pub plugin_root_dir: XmpStr,
    pub plugin_data_dir: XmpStr,
    pub log: unsafe extern "C" fn(ctx: *mut c_void, level: XmpLogLevel, message: XmpStr),
    pub query_service: unsafe extern "C" fn(
        ctx: *mut c_void,
        service_id: *const c_char,
        min_major: u16,
        min_minor: u16,
        out_vtable: *mut *const c_void,
    ) -> XmpStatus,
}

// SAFETY: `ctx` and all `XmpStr` slices belong to pinned host allocations synchronized internally.
unsafe impl Send for XmpHostV1 {}
// SAFETY: `XmpHostV1` fields are immutable after initialization; callbacks synchronize via locks/atomics.
unsafe impl Sync for XmpHostV1 {}

pub type XmpPluginInitFn = unsafe extern "C" fn(host: *const XmpHostV1) -> XmpStatus;
pub type XmpPluginShutdownFn = unsafe extern "C" fn();

/// `"xmp.loader.v1"` service vtable.
#[repr(C)]
pub struct XmpLoaderServiceV1 {
    pub size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub ctx: *mut c_void,
    pub main_image_base: unsafe extern "C" fn(ctx: *mut c_void) -> usize,
    pub main_image_size: unsafe extern "C" fn(ctx: *mut c_void) -> usize,
    pub find_pattern_pristine: unsafe extern "C" fn(
        ctx: *mut c_void,
        pattern_aob: *const c_char,
        out_rva: *mut usize,
    ) -> XmpStatus,
    pub queue_code_patch: unsafe extern "C" fn(
        ctx: *mut c_void,
        rva: usize,
        expected_bytes: *const u8,
        expected_len: usize,
        write_bytes: *const u8,
        write_len: usize,
    ) -> XmpStatus,
}

pub type XmpLifecycleEvent = i32;
pub const XMP_LIFECYCLE_PRE_LOADER: XmpLifecycleEvent = 0;
pub const XMP_LIFECYCLE_POST_LOADER: XmpLifecycleEvent = 1;
pub const XMP_LIFECYCLE_POST_INIT: XmpLifecycleEvent = 2;
pub const XMP_LIFECYCLE_PRE_SHUTDOWN: XmpLifecycleEvent = 3;

pub type XmpLifecycleCb = unsafe extern "C" fn(event: XmpLifecycleEvent, user_data: *mut c_void);

/// `"xmp.hooks.v1"` service vtable.
#[repr(C)]
pub struct XmpHooksServiceV1 {
    pub size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub ctx: *mut c_void,
    pub chain_detour: unsafe extern "C" fn(
        ctx: *mut c_void,
        target_fn: *mut c_void,
        detour_fn: *mut c_void,
        out_trampoline: *mut *mut c_void,
        out_hook: *mut XmpHandle,
    ) -> XmpStatus,
    pub remove_detour: unsafe extern "C" fn(ctx: *mut c_void, hook: XmpHandle) -> XmpStatus,
    pub register_lifecycle: unsafe extern "C" fn(
        ctx: *mut c_void,
        event: XmpLifecycleEvent,
        callback: Option<XmpLifecycleCb>,
        user_data: *mut c_void,
        out_handle: *mut XmpHandle,
    ) -> XmpStatus,
}

/// Resolved keybind descriptor returned by `"xmp.config.v1"`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XmpKeybind {
    pub key_code: u32,
    pub modifiers: u32,
    pub pad_chord_mask: u32,
    pub reserved: u32,
}

/// `"xmp.config.v1"` service vtable.
#[repr(C)]
pub struct XmpConfigServiceV1 {
    pub size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub ctx: *mut c_void,
    pub get_bool:
        unsafe extern "C" fn(ctx: *mut c_void, key: *const c_char, out_value: *mut bool) -> XmpStatus,
    pub get_i64:
        unsafe extern "C" fn(ctx: *mut c_void, key: *const c_char, out_value: *mut i64) -> XmpStatus,
    pub get_f64:
        unsafe extern "C" fn(ctx: *mut c_void, key: *const c_char, out_value: *mut f64) -> XmpStatus,
    pub get_string: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        out_buf: *mut c_char,
        buf_cap: usize,
        out_len: *mut usize,
    ) -> XmpStatus,
    pub get_keybind: unsafe extern "C" fn(
        ctx: *mut c_void,
        keybind_id: *const c_char,
        out_binding: *mut XmpKeybind,
    ) -> XmpStatus,
}

pub type XmpTickCb =
    unsafe extern "C" fn(dt_seconds: f64, frame_index: u64, user_data: *mut c_void);

/// `"xmp.tick.v1"` service vtable.
#[repr(C)]
pub struct XmpTickServiceV1 {
    pub size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub ctx: *mut c_void,
    pub register_tick: unsafe extern "C" fn(
        ctx: *mut c_void,
        priority: i32,
        callback: Option<XmpTickCb>,
        user_data: *mut c_void,
        out_handle: *mut XmpHandle,
    ) -> XmpStatus,
    pub unregister_tick: unsafe extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus,
}

/// Normalized gamepad state passed to `"xmp.input.v1"` pad filters.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct XmpPadState {
    pub packet_number: u32,
    pub buttons: u32,
    pub left_trigger: f32,
    pub right_trigger: f32,
    pub thumb_lx: f32,
    pub thumb_ly: f32,
    pub thumb_rx: f32,
    pub thumb_ry: f32,
}

pub type XmpPadFilterCb = unsafe extern "C" fn(
    controller_index: u32,
    inout_state: *mut XmpPadState,
    user_data: *mut c_void,
);

/// `"xmp.input.v1"` service vtable.
#[repr(C)]
pub struct XmpInputServiceV1 {
    pub size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub ctx: *mut c_void,
    pub register_pad_filter: unsafe extern "C" fn(
        ctx: *mut c_void,
        priority: i32,
        callback: Option<XmpPadFilterCb>,
        user_data: *mut c_void,
        out_handle: *mut XmpHandle,
    ) -> XmpStatus,
    pub unregister_pad_filter:
        unsafe extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus,
    pub set_input_captured: unsafe extern "C" fn(ctx: *mut c_void, captured: bool) -> XmpStatus,
}

/// 2D textured vertex submitted to `"xmp.overlay.v1"`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct XmpVertex2d {
    pub pos: [f32; 2],
    pub uv: [f32; 2],
    pub rgba_u32: u32,
}

/// Draw command batch inside an `"xmp.overlay.v1"` draw list.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct XmpDrawCmd {
    pub elem_count: u32,
    pub idx_offset: u32,
    pub vtx_offset: u32,
    pub clip_rect: [f32; 4],
    pub texture_id: u64,
}

/// Per-frame draw-submission context passed to `XmpOverlayDrawCb`.
#[repr(C)]
pub struct XmpOverlayFrameV1 {
    pub size: u32,
    pub display_width: f32,
    pub display_height: f32,
    pub dpi_scale: f32,
    pub delta_seconds: f64,
    pub submit_ctx: *mut c_void,
    pub submit_draw_list: unsafe extern "C" fn(
        submit_ctx: *mut c_void,
        vertices: *const XmpVertex2d,
        vertex_count: u32,
        indices: *const u32,
        index_count: u32,
        cmds: *const XmpDrawCmd,
        cmd_count: u32,
    ) -> XmpStatus,
}

pub type XmpOverlayDrawCb =
    unsafe extern "C" fn(frame: *const XmpOverlayFrameV1, user_data: *mut c_void);

/// `"xmp.overlay.v1"` service vtable.
#[repr(C)]
pub struct XmpOverlayServiceV1 {
    pub size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub ctx: *mut c_void,
    pub create_texture_rgba8: unsafe extern "C" fn(
        ctx: *mut c_void,
        width: u32,
        height: u32,
        rgba8_pixels: *const u8,
        out_texture_id: *mut u64,
    ) -> XmpStatus,
    pub update_texture_rgba8: unsafe extern "C" fn(
        ctx: *mut c_void,
        texture_id: u64,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        rgba8_pixels: *const u8,
    ) -> XmpStatus,
    pub destroy_texture: unsafe extern "C" fn(ctx: *mut c_void, texture_id: u64) -> XmpStatus,
    pub register_draw_callback: unsafe extern "C" fn(
        ctx: *mut c_void,
        z_order: i32,
        callback: Option<XmpOverlayDrawCb>,
        user_data: *mut c_void,
        out_handle: *mut XmpHandle,
    ) -> XmpStatus,
    pub unregister_draw_callback:
        unsafe extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus,
}

/// `"xmp.cosave.v1"` service vtable.
#[repr(C)]
pub struct XmpCosaveServiceV1 {
    pub size: u32,
    pub version_major: u16,
    pub version_minor: u16,
    pub ctx: *mut c_void,
    pub read_blob: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        out_buf: *mut u8,
        buf_cap: usize,
        out_len: *mut usize,
    ) -> XmpStatus,
    pub write_blob: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        data: *const u8,
        data_len: usize,
    ) -> XmpStatus,
}

// SAFETY: Service vtables hold immutable function pointers and a synchronized `ctx` pointer.
unsafe impl Send for XmpLoaderServiceV1 {}
// SAFETY: See above.
unsafe impl Sync for XmpLoaderServiceV1 {}
// SAFETY: See above.
unsafe impl Send for XmpHooksServiceV1 {}
// SAFETY: See above.
unsafe impl Sync for XmpHooksServiceV1 {}
// SAFETY: See above.
unsafe impl Send for XmpConfigServiceV1 {}
// SAFETY: See above.
unsafe impl Sync for XmpConfigServiceV1 {}
// SAFETY: See above.
unsafe impl Send for XmpTickServiceV1 {}
// SAFETY: See above.
unsafe impl Sync for XmpTickServiceV1 {}
// SAFETY: See above.
unsafe impl Send for XmpInputServiceV1 {}
// SAFETY: See above.
unsafe impl Sync for XmpInputServiceV1 {}
// SAFETY: See above.
unsafe impl Send for XmpOverlayServiceV1 {}
// SAFETY: See above.
unsafe impl Sync for XmpOverlayServiceV1 {}
// SAFETY: See above.
unsafe impl Send for XmpCosaveServiceV1 {}
// SAFETY: See above.
unsafe impl Sync for XmpCosaveServiceV1 {}

const _: () = assert!(std::mem::size_of::<XmpKeybind>() == 16);
const _: () = assert!(std::mem::size_of::<XmpPadState>() == 32);
const _: () = assert!(std::mem::size_of::<XmpVertex2d>() == 20);
const _: () = assert!(std::mem::size_of::<XmpDrawCmd>() == 40);
