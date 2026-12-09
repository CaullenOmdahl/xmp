//! Zero-`unsafe` `#[repr(C)]` Rust capability service vtable mirrors (`include/xmp_services.h`).
//!
//! # Ownership, Threading, and Dataflow
//! Each `Xmp*ServiceV1` struct begins with the 16-byte [`super::XmpServiceHeaderV1`] prefix and holds
//! nullable `Option<extern "C" fn(...)>` method slots implemented by the host runner. Runners
//! return static or context-owned vtable pointers from [`super::XmpHostV1::query_service`] after
//! verifying the calling package's manifest permissions. Callbacks in [`XmpTickServiceV1`] and
//! [`XmpInputServiceV1`] must run exclusively on guest-TLS-initialized threads.

use core::ffi::{c_char, c_void, CStr};

use super::{
    XmpHandle, XmpStatus, XMP_SERVICE_CONFIG_V1, XMP_SERVICE_CONFIG_V1_CSTR, XMP_SERVICE_COSAVE_V1,
    XMP_SERVICE_COSAVE_V1_CSTR, XMP_SERVICE_DISPLAY_V1, XMP_SERVICE_DISPLAY_V1_CSTR,
    XMP_SERVICE_HOOKS_V1, XMP_SERVICE_HOOKS_V1_CSTR, XMP_SERVICE_INPUT_V1,
    XMP_SERVICE_INPUT_V1_CSTR, XMP_SERVICE_LOADER_V1, XMP_SERVICE_LOADER_V1_CSTR,
    XMP_SERVICE_OVERLAY_V1, XMP_SERVICE_OVERLAY_V1_CSTR, XMP_SERVICE_TICK_V1,
    XMP_SERVICE_TICK_V1_CSTR, XMP_SERVICE_VFS_LOOSE_FILE_V1, XMP_SERVICE_VFS_LOOSE_FILE_V1_CSTR,
    XMP_SERVICE_VFS_PACK_ENTRY_V1, XMP_SERVICE_VFS_PACK_ENTRY_V1_CSTR,
};

/// Built-in 1x1 opaque white RGBA texture handle (`0`) for [`XmpOverlayServiceV1`].
pub const XMP_OVERLAY_TEX_WHITE: u64 = 0;

/// Vtable for `"xmp.loader.v1"` (`xmp_loader_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpLoaderServiceV1 {
    /// Byte size of this vtable (`XmpLoaderServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque loader context pointer.
    pub ctx: *mut c_void,
    /// Returns the base virtual address of the mapped main executable image.
    pub main_image_base: Option<extern "C" fn(ctx: *mut c_void) -> usize>,
    /// Returns the mapped byte size of the main executable image.
    pub main_image_size: Option<extern "C" fn(ctx: *mut c_void) -> usize>,
    /// Scans pristine on-disk / pre-relocation PE bytes for an AOB signature with `??` wildcards.
    pub find_pattern_pristine: Option<
        extern "C" fn(
            ctx: *mut c_void,
            pattern_aob: *const c_char,
            out_rva: *mut usize,
        ) -> XmpStatus,
    >,
    /// Queues a bounds- and interval-checked code mutation inside `[image_base .. image_end)`.
    pub queue_code_patch: Option<
        extern "C" fn(
            ctx: *mut c_void,
            rva: usize,
            expected_bytes: *const u8,
            expected_len: usize,
            write_bytes: *const u8,
            write_len: usize,
        ) -> XmpStatus,
    >,
}

impl XmpLoaderServiceV1 {
    /// Canonical byte size of [`XmpLoaderServiceV1`] (`48` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.loader.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_LOADER_V1;
    /// NUL-terminated service identifier (`c"xmp.loader.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_LOADER_V1_CSTR;
}

/// Fixed-width 32-bit runner lifecycle event identifier (`xmp_lifecycle_event_t`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct XmpLifecycleEvent(pub i32);

impl XmpLifecycleEvent {
    /// Fired before the guest executable image is mapped (`0`).
    pub const PRE_LOADER: Self = Self(0);
    /// Fired after image mapping and patching, before guest entry (`1`).
    pub const POST_LOADER: Self = Self(1);
    /// Fired after primary runtime/engine initialization (`2`).
    pub const POST_INIT: Self = Self(2);
    /// Fired immediately prior to runner teardown (`3`).
    pub const PRE_SHUTDOWN: Self = Self(3);
}

/// Fired before the guest executable image is mapped (`0`).
pub const XMP_LIFECYCLE_PRE_LOADER: XmpLifecycleEvent = XmpLifecycleEvent::PRE_LOADER;
/// Fired after image mapping and patching, before guest entry (`1`).
pub const XMP_LIFECYCLE_POST_LOADER: XmpLifecycleEvent = XmpLifecycleEvent::POST_LOADER;
/// Fired after primary runtime/engine initialization (`2`).
pub const XMP_LIFECYCLE_POST_INIT: XmpLifecycleEvent = XmpLifecycleEvent::POST_INIT;
/// Fired immediately prior to runner teardown (`3`).
pub const XMP_LIFECYCLE_PRE_SHUTDOWN: XmpLifecycleEvent = XmpLifecycleEvent::PRE_SHUTDOWN;

/// Callback signature (`xmp_lifecycle_cb_t`) registered via [`XmpHooksServiceV1::register_lifecycle`].
pub type XmpLifecycleCb =
    Option<extern "C" fn(event: XmpLifecycleEvent, user_data: *mut c_void)>;

/// Vtable for `"xmp.hooks.v1"` (`xmp_hooks_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpHooksServiceV1 {
    /// Byte size of this vtable (`XmpHooksServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque hooks service context pointer.
    pub ctx: *mut c_void,
    /// Installs a chained inline function detour and returns the previous trampoline target.
    pub chain_detour: Option<
        extern "C" fn(
            ctx: *mut c_void,
            target_fn: *mut c_void,
            detour_fn: *mut c_void,
            out_trampoline: *mut *mut c_void,
            out_hook: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Removes a previously installed detour handle.
    pub remove_detour: Option<extern "C" fn(ctx: *mut c_void, hook: XmpHandle) -> XmpStatus>,
    /// Subscribes a callback to a runner lifecycle phase.
    pub register_lifecycle: Option<
        extern "C" fn(
            ctx: *mut c_void,
            event: XmpLifecycleEvent,
            callback: XmpLifecycleCb,
            user_data: *mut c_void,
            out_handle: *mut XmpHandle,
        ) -> XmpStatus,
    >,
}

impl XmpHooksServiceV1 {
    /// Canonical byte size of [`XmpHooksServiceV1`] (`40` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.hooks.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_HOOKS_V1;
    /// NUL-terminated service identifier (`c"xmp.hooks.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_HOOKS_V1_CSTR;
}

/// No keyboard modifier bit set (`0`).
pub const XMP_KEYMOD_NONE: u32 = 0;
/// Shift modifier bit (`1 << 0`).
pub const XMP_KEYMOD_SHIFT: u32 = 1 << 0;
/// Control modifier bit (`1 << 1`).
pub const XMP_KEYMOD_CTRL: u32 = 1 << 1;
/// Alt modifier bit (`1 << 2`).
pub const XMP_KEYMOD_ALT: u32 = 1 << 2;
/// Super / Windows key modifier bit (`1 << 3`).
pub const XMP_KEYMOD_SUPER: u32 = 1 << 3;

/// Resolved keyboard and gamepad chord descriptor (`xmp_keybind_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct XmpKeybind {
    /// Platform virtual-key or HID key code (`0` when unbound).
    pub key_code: u32,
    /// Bitmask of `XMP_KEYMOD_*` flags.
    pub modifiers: u32,
    /// Bitmask of `XMP_PAD_*` buttons forming an optional controller chord.
    pub pad_chord_mask: u32,
    /// Reserved for future expansion; must be `0`.
    pub reserved: u32,
}

/// Vtable for `"xmp.config.v1"` (`xmp_config_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpConfigServiceV1 {
    /// Byte size of this vtable (`XmpConfigServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque config service context pointer.
    pub ctx: *mut c_void,
    /// Reads a boolean setting from `resolved_settings`.
    pub get_bool: Option<
        extern "C" fn(ctx: *mut c_void, key: *const c_char, out_value: *mut bool) -> XmpStatus,
    >,
    /// Reads a 64-bit signed integer setting from `resolved_settings`.
    pub get_i64: Option<
        extern "C" fn(ctx: *mut c_void, key: *const c_char, out_value: *mut i64) -> XmpStatus,
    >,
    /// Reads a 64-bit floating-point setting from `resolved_settings`.
    pub get_f64: Option<
        extern "C" fn(ctx: *mut c_void, key: *const c_char, out_value: *mut f64) -> XmpStatus,
    >,
    /// Copies a UTF-8 string setting into `out_buf` and writes its byte length to `out_len`.
    pub get_string: Option<
        extern "C" fn(
            ctx: *mut c_void,
            key: *const c_char,
            out_buf: *mut c_char,
            buf_cap: usize,
            out_len: *mut usize,
        ) -> XmpStatus,
    >,
    /// Queries the user-arbitrated binding for `keybind_id`.
    pub get_keybind: Option<
        extern "C" fn(
            ctx: *mut c_void,
            keybind_id: *const c_char,
            out_binding: *mut XmpKeybind,
        ) -> XmpStatus,
    >,
}

impl XmpConfigServiceV1 {
    /// Canonical byte size of [`XmpConfigServiceV1`] (`56` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.config.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_CONFIG_V1;
    /// NUL-terminated service identifier (`c"xmp.config.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_CONFIG_V1_CSTR;
}

/// Callback signature (`xmp_tick_cb_t`) invoked on a guest-TLS-initialized simulation thread.
pub type XmpTickCb =
    Option<extern "C" fn(dt_seconds: f64, frame_index: u64, user_data: *mut c_void)>;

/// Vtable for `"xmp.tick.v1"` (`xmp_tick_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpTickServiceV1 {
    /// Byte size of this vtable (`XmpTickServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque tick service context pointer.
    pub ctx: *mut c_void,
    /// Registers a periodic tick callback sorted by `priority`.
    pub register_tick: Option<
        extern "C" fn(
            ctx: *mut c_void,
            priority: i32,
            callback: XmpTickCb,
            user_data: *mut c_void,
            out_handle: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Unregisters a previously registered tick callback handle.
    pub unregister_tick: Option<extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus>,
}

impl XmpTickServiceV1 {
    /// Canonical byte size of [`XmpTickServiceV1`] (`32` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.tick.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_TICK_V1;
    /// NUL-terminated service identifier (`c"xmp.tick.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_TICK_V1_CSTR;
}

/// D-pad Up button bit (`1 << 0`).
pub const XMP_PAD_DPAD_UP: u32 = 1 << 0;
/// D-pad Down button bit (`1 << 1`).
pub const XMP_PAD_DPAD_DOWN: u32 = 1 << 1;
/// D-pad Left button bit (`1 << 2`).
pub const XMP_PAD_DPAD_LEFT: u32 = 1 << 2;
/// D-pad Right button bit (`1 << 3`).
pub const XMP_PAD_DPAD_RIGHT: u32 = 1 << 3;
/// Start / Menu button bit (`1 << 4`).
pub const XMP_PAD_START: u32 = 1 << 4;
/// Back / View button bit (`1 << 5`).
pub const XMP_PAD_BACK: u32 = 1 << 5;
/// Left thumbstick click bit (`1 << 6`).
pub const XMP_PAD_LTHUMB: u32 = 1 << 6;
/// Right thumbstick click bit (`1 << 7`).
pub const XMP_PAD_RTHUMB: u32 = 1 << 7;
/// Left bumper / shoulder button bit (`1 << 8`).
pub const XMP_PAD_LB: u32 = 1 << 8;
/// Right bumper / shoulder button bit (`1 << 9`).
pub const XMP_PAD_RB: u32 = 1 << 9;
/// Guide / Xbox button bit (`1 << 10`).
pub const XMP_PAD_GUIDE: u32 = 1 << 10;
/// Face button A bit (`1 << 12`).
pub const XMP_PAD_A: u32 = 1 << 12;
/// Face button B bit (`1 << 13`).
pub const XMP_PAD_B: u32 = 1 << 13;
/// Face button X bit (`1 << 14`).
pub const XMP_PAD_X: u32 = 1 << 14;
/// Face button Y bit (`1 << 15`).
pub const XMP_PAD_Y: u32 = 1 << 15;

/// Normalized controller snapshot (`xmp_pad_state_t`) passed through [`XmpInputServiceV1`] filters.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct XmpPadState {
    /// Monotonic input state packet counter.
    pub packet_number: u32,
    /// Bitmask of pressed `XMP_PAD_*` buttons.
    pub buttons: u32,
    /// Left analog trigger in `[0.0, 1.0]`.
    pub left_trigger: f32,
    /// Right analog trigger in `[0.0, 1.0]`.
    pub right_trigger: f32,
    /// Left thumbstick horizontal axis in `[-1.0, 1.0]`.
    pub thumb_lx: f32,
    /// Left thumbstick vertical axis in `[-1.0, 1.0]`.
    pub thumb_ly: f32,
    /// Right thumbstick horizontal axis in `[-1.0, 1.0]`.
    pub thumb_rx: f32,
    /// Right thumbstick vertical axis in `[-1.0, 1.0]`.
    pub thumb_ry: f32,
}

/// Synchronous gamepad filter callback (`xmp_pad_filter_cb_t`) invoked in priority order.
pub type XmpPadFilterCb = Option<
    extern "C" fn(controller_index: u32, inout_state: *mut XmpPadState, user_data: *mut c_void),
>;

/// Vtable for `"xmp.input.v1"` (`xmp_input_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpInputServiceV1 {
    /// Byte size of this vtable (`XmpInputServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque input service context pointer.
    pub ctx: *mut c_void,
    /// Registers an in-place gamepad state filter ordered by `priority`.
    pub register_pad_filter: Option<
        extern "C" fn(
            ctx: *mut c_void,
            priority: i32,
            callback: XmpPadFilterCb,
            user_data: *mut c_void,
            out_handle: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Unregisters a gamepad filter handle.
    pub unregister_pad_filter:
        Option<extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus>,
    /// Masks or unmasks title input delivery while an overlay menu is active.
    pub set_input_captured: Option<extern "C" fn(ctx: *mut c_void, captured: bool) -> XmpStatus>,
}

impl XmpInputServiceV1 {
    /// Canonical byte size of [`XmpInputServiceV1`] (`40` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.input.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_INPUT_V1;
    /// NUL-terminated service identifier (`c"xmp.input.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_INPUT_V1_CSTR;
}

/// 2D screen-space textured vertex (`xmp_vertex_2d_t`, 20 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct XmpVertex2d {
    /// Screen-space `[x, y]` coordinates in pixels.
    pub pos: [f32; 2],
    /// Normalized `[u, v]` texture coordinates.
    pub uv: [f32; 2],
    /// Packed `0xAABBGGRR` (ABGR little-endian / RGBA byte-order) vertex color.
    pub rgba_u32: u32,
}

/// Indexed 2D draw command with scissor rectangle (`xmp_draw_cmd_t`, 40 bytes on 64-bit).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct XmpDrawCmd {
    /// Number of indices to draw (`multiple of 3` for triangle lists).
    pub elem_count: u32,
    /// Starting index offset inside the submitted index buffer.
    pub idx_offset: u32,
    /// Base vertex offset added to each index.
    pub vtx_offset: u32,
    /// Scissor clip rectangle `[min_x, min_y, max_x, max_y]` in pixels.
    pub clip_rect: [f32; 4],
    /// Texture handle returned by `create_texture_rgba8` (or [`XMP_OVERLAY_TEX_WHITE`]).
    pub texture_id: u64,
}

/// Callback signature for [`XmpOverlayFrameV1::submit_draw_list`].
pub type XmpSubmitDrawListFn = Option<
    extern "C" fn(
        submit_ctx: *mut c_void,
        vertices: *const XmpVertex2d,
        vertex_count: u32,
        indices: *const u32,
        index_count: u32,
        cmds: *const XmpDrawCmd,
        cmd_count: u32,
    ) -> XmpStatus,
>;

/// Per-frame overlay dimensions and draw-list submission descriptor (`xmp_overlay_frame_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpOverlayFrameV1 {
    /// Byte size of this struct (`XmpOverlayFrameV1::SIZE`).
    pub size: u32,
    /// Swapchain render target width in pixels.
    pub display_width: f32,
    /// Swapchain render target height in pixels.
    pub display_height: f32,
    /// Host DPI scale factor (`1.0` = 96 DPI).
    pub dpi_scale: f32,
    /// Frame delta time in seconds.
    pub delta_seconds: f64,
    /// Opaque per-frame compositor submission context pointer.
    pub submit_ctx: *mut c_void,
    /// Submits an indexed triangle draw list to the host D3D12 or Vulkan compositor.
    pub submit_draw_list: XmpSubmitDrawListFn,
}

impl XmpOverlayFrameV1 {
    /// Canonical byte size of [`XmpOverlayFrameV1`] (`40` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
}

/// Per-present overlay draw callback (`xmp_overlay_draw_cb_t`).
pub type XmpOverlayDrawCb =
    Option<extern "C" fn(frame: *const XmpOverlayFrameV1, user_data: *mut c_void)>;

/// Vtable for `"xmp.overlay.v1"` (`xmp_overlay_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpOverlayServiceV1 {
    /// Byte size of this vtable (`XmpOverlayServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque overlay compositor context pointer.
    pub ctx: *mut c_void,
    /// Uploads an RGBA8 texture and writes its non-zero handle to `out_texture_id`.
    pub create_texture_rgba8: Option<
        extern "C" fn(
            ctx: *mut c_void,
            width: u32,
            height: u32,
            rgba8_pixels: *const u8,
            out_texture_id: *mut u64,
        ) -> XmpStatus,
    >,
    /// Updates a sub-rectangle of an existing RGBA8 overlay texture.
    pub update_texture_rgba8: Option<
        extern "C" fn(
            ctx: *mut c_void,
            texture_id: u64,
            x: u32,
            y: u32,
            width: u32,
            height: u32,
            rgba8_pixels: *const u8,
        ) -> XmpStatus,
    >,
    /// Releases an overlay texture created via `create_texture_rgba8`.
    pub destroy_texture: Option<extern "C" fn(ctx: *mut c_void, texture_id: u64) -> XmpStatus>,
    /// Registers a per-Present draw callback ordered by `z_order`.
    pub register_draw_callback: Option<
        extern "C" fn(
            ctx: *mut c_void,
            z_order: i32,
            callback: XmpOverlayDrawCb,
            user_data: *mut c_void,
            out_handle: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Unregisters a previously registered overlay draw callback.
    pub unregister_draw_callback:
        Option<extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus>,
}

impl XmpOverlayServiceV1 {
    /// Canonical byte size of [`XmpOverlayServiceV1`] (`56` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.overlay.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_OVERLAY_V1;
    /// NUL-terminated service identifier (`c"xmp.overlay.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_OVERLAY_V1_CSTR;
}

/// HDR swapchain luminance configuration (`xmp_hdr_config_t`, 16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct XmpHdrConfig {
    /// Enables or disables HDR10 / scRGB presentation override.
    pub enabled: bool,
    /// Explicit zero padding matching C11 `uint8_t reserved[3]`.
    pub reserved: [u8; 3],
    /// Peak display luminance in nits (cd/m^2).
    pub max_luminance: f32,
    /// Minimum black-level luminance in nits.
    pub min_luminance: f32,
    /// Maximum full-frame average luminance in nits.
    pub max_full_frame_luminance: f32,
}

/// Active output display characteristics (`xmp_display_info_t`, 20 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct XmpDisplayInfo {
    /// Output width in pixels.
    pub width: u32,
    /// Output height in pixels.
    pub height: u32,
    /// Display refresh rate in Hz.
    pub refresh_hz: f32,
    /// `true` if the connected output supports HDR presentation.
    pub hdr_supported: bool,
    /// `true` if HDR mode is currently active on the swapchain.
    pub hdr_active: bool,
    /// Explicit zero padding matching C11 `uint8_t reserved[2]`.
    pub reserved: [u8; 2],
    /// Native peak luminance reported by DXGI / Vulkan output metadata in nits.
    pub native_max_luminance: f32,
}

/// Vtable for `"xmp.display.v1"` (`xmp_display_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpDisplayServiceV1 {
    /// Byte size of this vtable (`XmpDisplayServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque display service context pointer.
    pub ctx: *mut c_void,
    /// Applies or clears an HDR luminance override (e.g. feeding `XDisplayTryEnableHdrMode`).
    pub set_hdr_override:
        Option<extern "C" fn(ctx: *mut c_void, config: *const XmpHdrConfig) -> XmpStatus>,
    /// Queries current swapchain dimensions, refresh rate, and HDR state.
    pub get_display_info:
        Option<extern "C" fn(ctx: *mut c_void, out_info: *mut XmpDisplayInfo) -> XmpStatus>,
}

impl XmpDisplayServiceV1 {
    /// Canonical byte size of [`XmpDisplayServiceV1`] (`32` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.display.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_DISPLAY_V1;
    /// NUL-terminated service identifier (`c"xmp.display.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_DISPLAY_V1_CSTR;
}

/// Vtable for `"xmp.vfs.loose_file.v1"` (`xmp_vfs_loose_file_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpVfsLooseFileServiceV1 {
    /// Byte size of this vtable (`XmpVfsLooseFileServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque loose-file VFS context pointer.
    pub ctx: *mut c_void,
    /// Mounts a host directory tree onto `virtual_prefix` at `priority`.
    pub mount_overlay_dir: Option<
        extern "C" fn(
            ctx: *mut c_void,
            virtual_prefix: *const c_char,
            host_dir_path: *const c_char,
            priority: i32,
            out_mount: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Redirects a single virtual title file path to `replacement_host_path`.
    pub redirect_file: Option<
        extern "C" fn(
            ctx: *mut c_void,
            virtual_path: *const c_char,
            replacement_host_path: *const c_char,
            priority: i32,
            out_rule: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Removes a dynamic loose-file mount or redirection rule.
    pub unmount: Option<extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus>,
}

impl XmpVfsLooseFileServiceV1 {
    /// Canonical byte size of [`XmpVfsLooseFileServiceV1`] (`40` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.vfs.loose_file.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_VFS_LOOSE_FILE_V1;
    /// NUL-terminated service identifier (`c"xmp.vfs.loose_file.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_VFS_LOOSE_FILE_V1_CSTR;
}

/// Streaming read callback (`xmp_pack_stream_cb_t`) for [`XmpVfsPackEntryServiceV1`].
pub type XmpPackStreamCb = Option<
    extern "C" fn(
        entry_hash: u64,
        offset: u64,
        dst_buf: *mut c_void,
        byte_len: usize,
        out_read: *mut usize,
        user_data: *mut c_void,
    ) -> XmpStatus,
>;

/// Vtable for `"xmp.vfs.pack_entry.v1"` (`xmp_vfs_pack_entry_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpVfsPackEntryServiceV1 {
    /// Byte size of this vtable (`XmpVfsPackEntryServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque pack-entry VFS context pointer.
    pub ctx: *mut c_void,
    /// Overrides a hashed entry inside `archive_id` with a loose file on disk.
    pub override_entry_file: Option<
        extern "C" fn(
            ctx: *mut c_void,
            archive_id: *const c_char,
            entry_hash: u64,
            replacement_host_path: *const c_char,
            priority: i32,
            out_handle: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Overrides a hashed entry inside `archive_id` with an on-demand stream callback.
    pub override_entry_stream: Option<
        extern "C" fn(
            ctx: *mut c_void,
            archive_id: *const c_char,
            entry_hash: u64,
            uncompressed_size: u64,
            stream_cb: XmpPackStreamCb,
            user_data: *mut c_void,
            priority: i32,
            out_handle: *mut XmpHandle,
        ) -> XmpStatus,
    >,
    /// Removes a previously registered pack entry override.
    pub remove_override: Option<extern "C" fn(ctx: *mut c_void, handle: XmpHandle) -> XmpStatus>,
}

impl XmpVfsPackEntryServiceV1 {
    /// Canonical byte size of [`XmpVfsPackEntryServiceV1`] (`40` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.vfs.pack_entry.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_VFS_PACK_ENTRY_V1;
    /// NUL-terminated service identifier (`c"xmp.vfs.pack_entry.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_VFS_PACK_ENTRY_V1_CSTR;
}

/// Vtable for `"xmp.cosave.v1"` (`xmp_cosave_service_v1_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XmpCosaveServiceV1 {
    /// Byte size of this vtable (`XmpCosaveServiceV1::SIZE`).
    pub size: u32,
    /// Service major version (`1`).
    pub version_major: u16,
    /// Service minor version (`0`).
    pub version_minor: u16,
    /// Opaque co-save persistence context pointer.
    pub ctx: *mut c_void,
    /// Reads a plugin-scoped sidecar co-save record associated with `slot_id`.
    pub read_blob: Option<
        extern "C" fn(
            ctx: *mut c_void,
            slot_id: *const c_char,
            record_key: *const c_char,
            out_buf: *mut u8,
            buf_cap: usize,
            out_len: *mut usize,
        ) -> XmpStatus,
    >,
    /// Atomically persists a plugin-scoped sidecar co-save record associated with `slot_id`.
    pub write_blob: Option<
        extern "C" fn(
            ctx: *mut c_void,
            slot_id: *const c_char,
            record_key: *const c_char,
            data: *const u8,
            data_len: usize,
        ) -> XmpStatus,
    >,
}

impl XmpCosaveServiceV1 {
    /// Canonical byte size of [`XmpCosaveServiceV1`] (`32` on 64-bit).
    pub const SIZE: u32 = core::mem::size_of::<Self>() as u32;
    /// Service identifier string (`"xmp.cosave.v1"`).
    pub const SERVICE_ID: &'static str = XMP_SERVICE_COSAVE_V1;
    /// NUL-terminated service identifier (`c"xmp.cosave.v1"`).
    pub const SERVICE_ID_CSTR: &'static CStr = XMP_SERVICE_COSAVE_V1_CSTR;
}
