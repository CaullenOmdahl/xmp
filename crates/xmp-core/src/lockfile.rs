//! Deterministic `plugins.lock.json` data model and tamper-evident `state_sha256` hashing.
//!
//! # Ownership, Threading, and Dataflow
//! [`PluginLockfile`] is a self-contained, deeply owned value (`Clone + Send + Sync + 'static`)
//! produced by [`crate::resolver::resolve_packages`]. Every map inside the lockfile uses
//! `BTreeMap` or `serde_json::Map` in deterministic key order so canonical JSON serialization
//! and [`PluginLockfile::compute_state_sha256`] are reproducible across hosts and runs.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::archive::sha256_hex;
use crate::error::{Result, XmpError};
use crate::manifest::{
    CompatVerdict, EntrypointAbi, EntrypointKind, ExecutionPlane, LoadStage, Permissions,
};
use crate::patch::PatchConflict;

/// Supported `plugins.lock.json` schema version.
pub const LOCKFILE_SCHEMA_VERSION: &str = "1.0";

/// Provenance state of a resolved session (`"VANILLA"` vs `"MODDED"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PluginState {
    /// Zero active packages resolved for the target session.
    Vanilla,
    /// One or more active packages resolved for the target session.
    Modded,
}

/// Save-data isolation mode selected for the resolved title session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveProfileMode {
    /// Unmodified vanilla save profile directory.
    #[default]
    Vanilla,
    /// Vanilla saves preserved with plugin co-save sidecar data.
    SidecarCosave,
    /// Fully isolated modded save profile directory (selected when `save_mutation = true`).
    IsolatedModdedProfile,
}

/// Top-level `plugins.lock.json` document emitted by the XMP resolver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginLockfile {
    /// Lockfile format version (`"1.0"`).
    pub schema_version: String,
    /// `"VANILLA"` when `packages` is empty, `"MODDED"` otherwise.
    pub plugin_state: PluginState,
    /// Lowercase 64-character hex SHA-256 provenance digest of the canonical lockfile state.
    pub state_sha256: String,
    /// Target runner configuration snapshot.
    pub runner: LockedRunner,
    /// Target title and save-profile snapshot.
    pub title: LockedTitle,
    /// Topologically sorted active packages across `(stage, after/before, id)`.
    pub packages: Vec<LockedPackage>,
    /// Static RVA patches collected from active `patch_toml` entrypoints.
    #[serde(default)]
    pub resolved_patches: Vec<LockedPatch>,
    /// Ordered VFS overlay mounts collected from active `vfs_overlay` entrypoints.
    #[serde(default)]
    pub vfs_mounts: Vec<LockedVfsMount>,
    /// Detected keyboard or gamepad chord collisions across plugins and reserved runner keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keybind_conflicts: Vec<KeybindConflict>,
    /// Detected RVA write-interval overlaps across declarative patches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patch_conflicts: Vec<PatchConflict>,
}

/// Runner metadata recorded in [`PluginLockfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedRunner {
    /// Runner identifier.
    pub name: String,
    /// Runner SemVer string.
    pub version: String,
    /// Host operating system (`"linux"` or `"windows"`).
    pub host_platform: String,
    /// Guest execution binary target (for example `"pe-x86_64"` or `"elf-x86_64"`).
    pub guest_target: String,
    /// Host renderer binary target (for example `"elf-x86_64"` or `"pe-x86_64"`).
    pub host_renderer_target: String,
    /// Active presentation graphics API (`"vulkan"`, `"d3d12_swapchain"`, or `"none"`).
    pub graphics_api: String,
    /// True when `host_platform == "linux"` and `guest_target == "pe-x86_64"`, enabling
    /// POSIX `'/' -> 'Z:\'` guest path projection.
    pub wine_guest_pe: bool,
}

/// Target title metadata recorded in [`PluginLockfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedTitle {
    /// 8-hex-digit title identifier (defaults to `"00000000"` when unspecified).
    pub title_id: String,
    /// Title version string (defaults to `"0.0.0"` when unspecified).
    pub game_version: String,
    /// 64-character hex SHA-256 digest of the target executable (all zeros when unspecified).
    pub image_sha256: String,
    /// Save isolation policy derived from active plugin permissions.
    pub save_profile_mode: SaveProfileMode,
    /// Host path to the active save profile directory.
    pub save_profile_dir_host: String,
    /// Optional projected guest path to the active save profile directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_profile_dir_guest: Option<String>,
}

/// Single resolved package entry inside [`PluginLockfile::packages`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockedPackage {
    /// Package identifier (`[package].id`).
    pub id: String,
    /// Package SemVer string (`[package].version`).
    pub version: String,
    /// 64-character hex SHA-256 digest of the `.xmp` archive or unpacked directory tree.
    pub archive_sha256: String,
    /// Compatibility evaluation verdict (`Compatible` or `Untested`).
    pub compatibility_verdict: CompatVerdict,
    /// Lifecycle stage (`pre_loader`, `post_loader`, `post_init`, `runtime`).
    pub stage: LoadStage,
    /// Granted sandbox and capability permissions.
    pub permissions: Permissions,
    /// Host path to the package root directory.
    pub plugin_root_dir_host: String,
    /// Optional projected guest path to the package root directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_root_dir_guest: Option<String>,
    /// Host path to the isolated per-plugin writable data directory.
    pub plugin_data_dir_host: String,
    /// Optional projected guest path to the per-plugin writable data directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_data_dir_guest: Option<String>,
    /// Merged default and user-overridden plugin settings.
    #[serde(default)]
    pub resolved_settings: serde_json::Map<String, serde_json::Value>,
    /// Effective bound keybinds keyed by `keybind.id` after applying user overrides.
    #[serde(default, rename = "resolved_keybinds", alias = "keybinds")]
    pub keybinds: BTreeMap<String, ResolvedKeybind>,
    /// Winning entrypoints selected per active slot in deterministic slot order.
    pub selected_entrypoints: Vec<SelectedEntrypoint>,
}

/// Effective keybind chord assigned to a plugin action in [`LockedPackage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedKeybind {
    /// Active keyboard chord (for example `"F6"` or `"Ctrl+F6"`).
    pub binding: String,
    /// Optional active gamepad chord (for example `"LB+RThumb"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chord_gamepad: Option<String>,
}

/// Winning entrypoint chosen for a logical slot of a [`LockedPackage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedEntrypoint {
    /// Logical slot name (`"default"` when omitted in `manifest.toml`).
    pub slot: String,
    /// Entrypoint implementation kind.
    pub kind: EntrypointKind,
    /// Entrypoint ABI contract.
    pub abi: EntrypointAbi,
    /// Entrypoint execution plane.
    pub plane: ExecutionPlane,
    /// Matched binary target (`"pe-x86_64"`, `"elf-x86_64"`, or `"*"`).
    pub target: String,
    /// Host path to the entrypoint payload.
    pub host_path: String,
    /// Optional Wine/guest projected path for guest-plane PE payloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_path: Option<String>,
    /// Verified 64-character lowercase hex SHA-256 digest of the payload.
    pub sha256: String,
    /// Declared priority value.
    pub priority: i32,
}

/// Resolved static RVA patch recorded in [`PluginLockfile::resolved_patches`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedPatch {
    /// Owning package identifier.
    pub package_id: String,
    /// Patch rule name.
    pub name: String,
    /// Effective RVA (`base_rva + offset`).
    pub rva: usize,
    /// Expected original bytes encoded as uppercase hex.
    pub expect_hex: String,
    /// Replacement bytes encoded as uppercase hex.
    pub write_hex: String,
}

/// Resolved VFS overlay mount recorded in [`PluginLockfile::vfs_mounts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedVfsMount {
    /// Owning package identifier.
    pub package_id: String,
    /// Virtual mount root prefix (`"/"`).
    pub virtual_prefix: String,
    /// Host path to the overlay directory or manifest.
    pub host_path: String,
    /// Optional projected guest path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_path: Option<String>,
    /// Mount priority.
    pub priority: i32,
}

/// Owner of a bound keyboard or gamepad chord participating in a [`KeybindConflict`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "owner_kind", rename_all = "snake_case")]
pub enum KeybindOwner {
    /// Reserved runner hotkey (for example overlay toggle or frame capture).
    Runner {
        /// Runner action identifier.
        action: String,
    },
    /// Plugin-declared keybind action.
    Plugin {
        /// Package identifier.
        plugin_id: String,
        /// Keybind action identifier.
        keybind_id: String,
    },
}

/// Collision between two or more actions bound to the same normalized input chord.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeybindConflict {
    /// Normalized lowercase input chord (for example `"f12"` or `"gamepad:lb+start"`).
    pub normalized_chord: String,
    /// Display form of the first bound chord.
    pub display_chord: String,
    /// Deterministic list of all runner/plugin actions sharing this chord (`len >= 2`).
    pub owners: Vec<KeybindOwner>,
}

impl PluginLockfile {
    /// Computes the canonical `state_sha256` digest without mutating `self`.
    pub fn compute_state_sha256(&self) -> Result<String> {
        let mut canonical = self.clone();
        canonical.state_sha256.clear();
        let bytes = serde_json::to_vec(&canonical)?;
        Ok(sha256_hex(&bytes))
    }

    /// Recomputes and updates `self.plugin_state` and `self.state_sha256` in place.
    pub fn seal(&mut self) -> Result<()> {
        self.plugin_state = if self.packages.is_empty() {
            PluginState::Vanilla
        } else {
            PluginState::Modded
        };
        self.state_sha256 = self.compute_state_sha256()?;
        Ok(())
    }

    /// Verifies that `self.state_sha256` and `self.plugin_state` match the lockfile payload.
    pub fn verify_integrity(&self) -> Result<bool> {
        let expected_state = if self.packages.is_empty() {
            PluginState::Vanilla
        } else {
            PluginState::Modded
        };
        if self.plugin_state != expected_state {
            return Ok(false);
        }
        let computed = self.compute_state_sha256()?;
        Ok(self.state_sha256.eq_ignore_ascii_case(&computed))
    }

    /// Serializes this lockfile as deterministic pretty-printed JSON with trailing newline.
    pub fn to_json_pretty(&self) -> Result<String> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }

    /// Writes this lockfile to `path` on disk.
    pub fn write_to_path(&self, path: &Path) -> Result<()> {
        let json = self.to_json_pretty()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| XmpError::io(parent, err))?;
            }
        }
        fs::write(path, json).map_err(|err| XmpError::io(path, err))
    }

    /// Reads and parses a `plugins.lock.json` file from disk.
    pub fn from_path(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|err| XmpError::io(path, err))?;
        let lockfile: Self = serde_json::from_str(&content)?;
        Ok(lockfile)
    }
}

/// Strips Win32 extended-length verbatim prefixes (`\\?\C:\...`, `//?/C:/...`,
/// `\\?\UNC\server\share\...`, and `//?/UNC/server/share/...`) while leaving ordinary
/// Windows drive, UNC, and POSIX paths unchanged.
pub fn strip_windows_verbatim_prefix(path_str: &str) -> String {
    let bytes = path_str.as_bytes();
    let is_sep = |b: u8| b == b'\\' || b == b'/';
    if bytes.len() >= 4
        && is_sep(bytes[0])
        && is_sep(bytes[1])
        && bytes[2] == b'?'
        && is_sep(bytes[3])
    {
        let rest = &path_str[4..];
        let rest_bytes = rest.as_bytes();
        if rest_bytes.len() >= 4
            && rest_bytes[0..3].eq_ignore_ascii_case(b"UNC")
            && is_sep(rest_bytes[3])
        {
            let tail = rest[4..].trim_start_matches(['\\', '/']);
            return format!("\\\\{}", tail.replace('/', "\\"));
        }
        if rest_bytes.len() >= 2 && rest_bytes[0].is_ascii_alphabetic() && rest_bytes[1] == b':' {
            return rest.to_string();
        }
    }
    path_str.to_string()
}

/// Resolves a host path string into a clean Win64 PE (`pe-x86_64`) guest path:
/// - Strips Win32 extended-length verbatim prefixes (`\\?\` and `\\?\UNC\`).
/// - Preserves Windows drive-letter paths (`C:\...` or `C:/...`) and UNC network paths
///   (`\\server\share\...` or `//server/share/...`) as native backslash Win32 paths
///   without ever prepending `Z:\`.
/// - Maps genuine POSIX absolute paths (`/home/...`, single leading `/` not followed by `/`)
///   to Wine `Z:\home\...` guest paths.
pub fn resolve_native_or_wine_guest_path(path_str: &str) -> String {
    let stripped = strip_windows_verbatim_prefix(path_str);
    let bytes = stripped.as_bytes();
    let is_sep = |b: u8| b == b'\\' || b == b'/';

    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let win = stripped.replace('/', "\\");
        if win.len() == 2 {
            return format!("{win}\\");
        }
        return win;
    }

    if bytes.len() >= 2
        && is_sep(bytes[0])
        && is_sep(bytes[1])
        && bytes.get(2).is_none_or(|&b| !is_sep(b))
    {
        let tail = stripped.trim_start_matches(['\\', '/']);
        return format!("\\\\{}", tail.replace('/', "\\"));
    }

    if bytes.first() == Some(&b'/') {
        let rel = stripped.trim_start_matches('/');
        if rel.is_empty() {
            return "Z:\\".to_string();
        }
        return format!("Z:\\{}", rel.replace('/', "\\"));
    }

    stripped.replace('/', "\\")
}

/// Projects a POSIX host path (`/foo/bar`) to a Wine `Z:\foo\bar` guest path while
/// preserving native Windows drive, verbatim, and UNC paths cleanly without `Z:\`.
pub fn project_wine_guest_path(posix_path: &str) -> String {
    resolve_native_or_wine_guest_path(posix_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_verbatim_drive_unc_and_wine_posix_paths_resolve_cleanly() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\Modder\AppData\Local\MiniXS"),
            r"C:\Users\Modder\AppData\Local\MiniXS"
        );
        assert_eq!(
            strip_windows_verbatim_prefix("//?/C:/Users/Modder/AppData/Local/MiniXS"),
            "C:/Users/Modder/AppData/Local/MiniXS"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\nas\mods\acme.sample"),
            r"\\nas\mods\acme.sample"
        );
        assert_eq!(
            strip_windows_verbatim_prefix("//?/UNC/nas/mods/acme.sample"),
            r"\\nas\mods\acme.sample"
        );

        assert_eq!(
            resolve_native_or_wine_guest_path(r"C:\Users\Modder\mods\plugin.dll"),
            r"C:\Users\Modder\mods\plugin.dll"
        );
        assert_eq!(
            resolve_native_or_wine_guest_path("C:/Users/Modder/mods/plugin.dll"),
            r"C:\Users\Modder\mods\plugin.dll"
        );
        assert_eq!(
            project_wine_guest_path(r"\\?\C:\Users\Modder\mods\plugin.dll"),
            r"C:\Users\Modder\mods\plugin.dll"
        );
        assert_eq!(
            project_wine_guest_path("//?/C:/Users/Modder/mods/plugin.dll"),
            r"C:\Users\Modder\mods\plugin.dll"
        );
        assert_eq!(
            project_wine_guest_path(r"\\?\UNC\nas\mods\acme.sample\bin\plugin.dll"),
            r"\\nas\mods\acme.sample\bin\plugin.dll"
        );
        assert_eq!(
            resolve_native_or_wine_guest_path("//?/UNC/nas/mods/acme.sample/bin/plugin.dll"),
            r"\\nas\mods\acme.sample\bin\plugin.dll"
        );
        assert_eq!(
            resolve_native_or_wine_guest_path("//nas/mods/acme.sample/bin/plugin.dll"),
            r"\\nas\mods\acme.sample\bin\plugin.dll"
        );

        assert_eq!(
            project_wine_guest_path("/home/modder/.local/share/xmp/bin/plugin.dll"),
            r"Z:\home\modder\.local\share\xmp\bin\plugin.dll"
        );
        assert_eq!(project_wine_guest_path("/"), r"Z:\");
    }
}
