//! Generic XMP v1.0 (`plugins.lock.json`) runtime host for Boxon.
//!
//! # Ownership, Threading, and Dataflow
//! - [`install_plan`] loads and verifies an XMP v1.0 lockfile once at CLI startup (`--plugin-plan`
//!   or `BOXON_PLUGIN_PLAN`) and installs the process-wide [`host::XmpRuntime`] singleton.
//! - When no plan is provided (or `plugin_state == "VANILLA"`), [`is_active`] and
//!   [`is_input_captured`] remain `false` (`Relaxed` atomic load), keeping vanilla execution free
//!   of locks or allocations on hot input and presentation paths.
//! - Contains zero title-specific identifiers, hashes, or binary offsets.

pub mod abi;
pub mod host;
pub mod lockfile;
pub mod overlay;
pub mod patch;

use std::path::Path;

pub use abi::XmpPadState;
pub use host::{XmpRuntime, global, is_active, is_input_captured};
pub use lockfile::{LoadStage, PluginLockfile, PluginState, SaveProfileMode};
pub use overlay::{MAX_PANELS, OverlayPanel};
pub use patch::{PeImageInfo, PeSectionInfo};

/// Loads, validates, and installs `plan_path` as the active XMP v1.0 plugin execution plan.
pub fn install_plan(plan_path: &Path) -> anyhow::Result<&'static XmpRuntime> {
    let lock = PluginLockfile::load_and_verify(plan_path)?;
    XmpRuntime::install(lock)
}

/// Runs registered `"xmp.input.v1"` gamepad filters when an XMP plan is active.
#[inline]
pub fn filter_pad(controller_index: u32, state: &mut XmpPadState) {
    if is_active()
        && let Some(rt) = global()
    {
        rt.filter_pad(controller_index, state);
    }
}

/// Dispatches `"xmp.tick.v1"` and rasterizes `"xmp.overlay.v1"` panels on title `Present`.
#[inline]
pub fn on_present_frame(display_width: u32, display_height: u32) -> Vec<OverlayPanel> {
    if is_active()
        && let Some(rt) = global()
    {
        rt.on_present_frame(display_width, display_height)
    } else {
        Vec::new()
    }
}
