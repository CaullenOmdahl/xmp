//! `plugins.lock.json` v1.0 parser, payload digest verifier, and keybind chord translator.
//!
//! # Ownership, Threading, and Dataflow
//! [`PluginLockfile::load_and_verify`] reads a static JSON execution plan once at process startup,
//! validates schema version, provenance state (`VANILLA` vs `MODDED`), and SHA-256 digests of every
//! selected entrypoint payload on disk, returning an owned [`PluginLockfile`].

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::abi::{
    XMP_KEYMOD_ALT, XMP_KEYMOD_CTRL, XMP_KEYMOD_SHIFT, XMP_KEYMOD_SUPER, XMP_PAD_A, XMP_PAD_B,
    XMP_PAD_BACK, XMP_PAD_DPAD_DOWN, XMP_PAD_DPAD_LEFT, XMP_PAD_DPAD_RIGHT, XMP_PAD_DPAD_UP,
    XMP_PAD_GUIDE, XMP_PAD_LB, XMP_PAD_LTHUMB, XMP_PAD_RB, XMP_PAD_RTHUMB, XMP_PAD_START,
    XMP_PAD_X, XMP_PAD_Y, XmpKeybind,
};

/// Provenance tag stamped into logs and telemetry (`VANILLA` vs `MODDED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PluginState {
    Vanilla,
    Modded,
}

impl PluginState {
    /// Canonical uppercase label for telemetry and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vanilla => "VANILLA",
            Self::Modded => "MODDED",
        }
    }
}

/// Save-profile isolation rule derived from plugin `save_mutation` permissions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveProfileMode {
    #[default]
    Vanilla,
    SidecarCosave,
    IsolatedModdedProfile,
}

/// Lifecycle execution stage for a locked package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadStage {
    PreLoader,
    PostLoader,
    PostInit,
    Runtime,
}

/// Capability permission flags granted to a package in `plugins.lock.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    #[serde(default)]
    pub memory_patch: bool,
    #[serde(default)]
    pub native_invoker: bool,
    #[serde(default)]
    pub input_capture: bool,
    #[serde(default)]
    pub overlay_ui: bool,
    #[serde(default)]
    pub display_hdr: bool,
    #[serde(default)]
    pub vfs_loose_file: bool,
    #[serde(default)]
    pub vfs_pack_entry: bool,
    #[serde(default)]
    pub save_mutation: bool,
    #[serde(default)]
    pub network: bool,
    #[serde(default = "default_host_fs")]
    pub host_fs: String,
}

fn default_host_fs() -> String {
    "none".to_owned()
}

/// Top-level XMP v1.0 `plugins.lock.json` execution plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginLockfile {
    pub schema_version: String,
    pub plugin_state: PluginState,
    pub state_sha256: String,
    pub runner: LockedRunner,
    pub title: LockedTitle,
    #[serde(default)]
    pub packages: Vec<LockedPackage>,
    #[serde(default)]
    pub resolved_patches: Vec<LockedPatch>,
    #[serde(default)]
    pub vfs_mounts: Vec<LockedVfsMount>,
}

/// Runner descriptor inside [`PluginLockfile`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedRunner {
    pub name: String,
    pub version: String,
    pub host_platform: String,
    pub guest_target: String,
    pub host_renderer_target: String,
    pub graphics_api: String,
    #[serde(default)]
    pub wine_guest_pe: bool,
}

/// Target title and save-isolation descriptor inside [`PluginLockfile`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedTitle {
    pub title_id: String,
    pub game_version: String,
    pub image_sha256: String,
    #[serde(default)]
    pub save_profile_mode: SaveProfileMode,
    #[serde(default)]
    pub save_profile_dir_host: String,
    #[serde(default)]
    pub save_profile_dir_guest: Option<String>,
}

/// Resolved package entry in deterministic topological execution order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPackage {
    pub id: String,
    pub version: String,
    pub archive_sha256: String,
    pub stage: LoadStage,
    #[serde(default)]
    pub permissions: Permissions,
    pub plugin_root_dir_host: String,
    #[serde(default)]
    pub plugin_root_dir_guest: Option<String>,
    pub plugin_data_dir_host: String,
    #[serde(default)]
    pub plugin_data_dir_guest: Option<String>,
    #[serde(default)]
    pub resolved_settings: serde_json::Map<String, serde_json::Value>,
    #[serde(default, rename = "resolved_keybinds", alias = "keybinds")]
    pub keybinds: BTreeMap<String, ResolvedKeybind>,
    #[serde(default)]
    pub selected_entrypoints: Vec<SelectedEntrypoint>,
}

/// Effective keyboard + gamepad chord bound to a plugin keybind ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedKeybind {
    pub binding: String,
    #[serde(default)]
    pub chord_gamepad: Option<String>,
}

/// Selected binary/script/patch entrypoint for a package slot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectedEntrypoint {
    pub slot: String,
    pub kind: String,
    pub abi: String,
    pub plane: String,
    pub target: String,
    pub host_path: String,
    #[serde(default)]
    pub guest_path: Option<String>,
    pub sha256: String,
    #[serde(default)]
    pub priority: i32,
}

/// Static RVA byte patch resolved in `plugins.lock.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPatch {
    pub package_id: String,
    pub name: String,
    pub rva: usize,
    pub expect_hex: String,
    pub write_hex: String,
}

/// VFS loose-file overlay mount resolved in `plugins.lock.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedVfsMount {
    pub package_id: String,
    pub virtual_prefix: String,
    pub host_path: String,
    #[serde(default)]
    pub guest_path: Option<String>,
    #[serde(default)]
    pub priority: i32,
}

impl PluginLockfile {
    /// Parses `path`, enforces XMP v1.0 schema and `VANILLA`/`MODDED` provenance invariants
    /// (Invariant 7), and verifies the SHA-256 digest of every referenced binary/script entrypoint.
    pub fn load_and_verify(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading XMP plugin plan {}", path.display()))?;
        let lock: Self = serde_json::from_str(&text)
            .with_context(|| format!("parsing XMP plugin plan {}", path.display()))?;
        ensure!(
            lock.schema_version == "1.0",
            "unsupported plugins.lock.json schema_version {:?} (expected \"1.0\")",
            lock.schema_version
        );
        ensure!(
            lock.state_sha256.len() == 64
                && lock.state_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid state_sha256 {:?} in {}",
            lock.state_sha256,
            path.display()
        );

        // INVARIANT (XMP Invariant 7): `plugin_state` is VANILLA iff zero packages, patches, and VFS mounts exist.
        let expected_state = if lock.packages.is_empty()
            && lock.resolved_patches.is_empty()
            && lock.vfs_mounts.is_empty()
        {
            PluginState::Vanilla
        } else {
            PluginState::Modded
        };
        ensure!(
            lock.plugin_state == expected_state,
            "tampered plugin_state {:?} in {} (expected {:?})",
            lock.plugin_state,
            path.display(),
            expected_state
        );

        for pkg in &lock.packages {
            for ep in &pkg.selected_entrypoints {
                if matches!(ep.kind.as_str(), "vfs_overlay" | "patch_toml") {
                    continue;
                }
                let load_path = ep_effective_fs_path(ep);
                let bytes = std::fs::read(&load_path).with_context(|| {
                    format!(
                        "reading entrypoint '{}' (package '{}') at {}",
                        ep.slot, pkg.id, load_path
                    )
                })?;
                let actual = sha256_hex(&bytes);
                if !actual.eq_ignore_ascii_case(&ep.sha256) {
                    bail!(
                        "SHA-256 mismatch for package '{}' slot '{}' ({}): expected {}, got {}",
                        pkg.id,
                        ep.slot,
                        load_path,
                        ep.sha256,
                        actual
                    );
                }
            }
        }
        Ok(lock)
    }
}

/// Chooses the path accessible from the current OS environment (`guest_path` on Windows/Wine when
/// present, falling back to `host_path`).
pub fn ep_effective_fs_path(ep: &SelectedEntrypoint) -> String {
    if cfg!(windows)
        && let Some(ref gp) = ep.guest_path
        && !gp.is_empty()
    {
        return gp.clone();
    }
    ep.host_path.clone()
}

/// Computes lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decodes an even-length hexadecimal byte string (`"9090"` -> `[0x90, 0x90]`).
pub fn decode_hex(hex: &str) -> anyhow::Result<Vec<u8>> {
    let s = hex.trim();
    ensure!(s.len() % 2 == 0, "hex string must have even length: {s:?}");
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(chunk)?;
        let byte = u8::from_str_radix(pair, 16)
            .with_context(|| format!("invalid hex byte {pair:?} in {s:?}"))?;
        out.push(byte);
    }
    Ok(out)
}

/// Parses a resolved XMP keyboard chord (`"Ctrl+F6"`, `"F2"`, `"Insert"`) and optional gamepad
/// chord (`"LB+RB+Y"`) into an [`XmpKeybind`] with Win32 `VK_*` codes and `XMP_PAD_*` bitmasks.
pub fn parse_xmp_keybind(kb: &ResolvedKeybind) -> XmpKeybind {
    let mut modifiers = 0u32;
    let mut key_code = 0u32;
    for part in kb.binding.split('+').map(str::trim).filter(|p| !p.is_empty()) {
        match part.to_ascii_lowercase().as_str() {
            "shift" | "lshift" | "rshift" => modifiers |= XMP_KEYMOD_SHIFT,
            "ctrl" | "control" | "lctrl" | "rctrl" => modifiers |= XMP_KEYMOD_CTRL,
            "alt" | "lalt" | "ralt" => modifiers |= XMP_KEYMOD_ALT,
            "super" | "win" | "meta" => modifiers |= XMP_KEYMOD_SUPER,
            other => key_code = parse_vk_token(other),
        }
    }
    let pad_chord_mask = kb
        .chord_gamepad
        .as_deref()
        .map(parse_gamepad_chord)
        .unwrap_or(0);
    XmpKeybind {
        key_code,
        modifiers,
        pad_chord_mask,
        reserved: 0,
    }
}

fn parse_vk_token(lower: &str) -> u32 {
    if lower.len() == 1 {
        let b = lower.as_bytes()[0];
        if b.is_ascii_alphabetic() {
            return u32::from(b.to_ascii_uppercase());
        }
        if b.is_ascii_digit() {
            return u32::from(b);
        }
    }
    if let Some(rest) = lower.strip_prefix('f')
        && let Ok(n) = rest.parse::<u32>()
        && (1..=24).contains(&n)
    {
        return 0x6F + n; // VK_F1 = 0x70 .. VK_F24 = 0x87
    }
    match lower {
        "space" => 0x20,
        "enter" | "return" => 0x0D,
        "esc" | "escape" => 0x1B,
        "tab" => 0x09,
        "backspace" | "back" => 0x08,
        "insert" | "ins" => 0x2D,
        "delete" | "del" => 0x2E,
        "home" => 0x24,
        "end" => 0x23,
        "pageup" | "pgup" => 0x21,
        "pagedown" | "pgdn" => 0x22,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "plus" | "equals" | "=" => 0xBB,
        "minus" | "-" => 0xBD,
        "lbracket" | "[" => 0xDB,
        "rbracket" | "]" => 0xDD,
        _ => lower
            .strip_prefix("0x")
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .unwrap_or(0),
    }
}

fn parse_gamepad_chord(chord: &str) -> u32 {
    let mut mask = 0u32;
    for tok in chord.split('+').map(str::trim).filter(|t| !t.is_empty()) {
        mask |= match tok.to_ascii_lowercase().as_str() {
            "dpadup" | "up" => XMP_PAD_DPAD_UP,
            "dpaddown" | "down" => XMP_PAD_DPAD_DOWN,
            "dpadleft" | "left" => XMP_PAD_DPAD_LEFT,
            "dpadright" | "right" => XMP_PAD_DPAD_RIGHT,
            "start" | "menu" => XMP_PAD_START,
            "back" | "view" | "select" => XMP_PAD_BACK,
            "lthumb" | "l3" | "ls" => XMP_PAD_LTHUMB,
            "rthumb" | "r3" | "rs" => XMP_PAD_RTHUMB,
            "lb" | "lshoulder" | "l1" => XMP_PAD_LB,
            "rb" | "rshoulder" | "r1" => XMP_PAD_RB,
            "guide" | "home" => XMP_PAD_GUIDE,
            "a" | "cross" => XMP_PAD_A,
            "b" | "circle" => XMP_PAD_B,
            "x" | "square" => XMP_PAD_X,
            "y" | "triangle" => XMP_PAD_Y,
            _ => 0,
        };
    }
    mask
}
