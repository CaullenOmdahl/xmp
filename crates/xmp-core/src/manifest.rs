//! XMP v1.0 `manifest.toml` data model and TOML serde serialization.
//!
//! # Ownership, Threading, and Dataflow
//! [`Manifest`] and all nested configuration structs own their parsed strings, version
//! objects, and sorted `BTreeMap` tables (`Clone + Send + Sync + 'static`). Validation
//! and compatibility evaluation run eagerly via [`Manifest::validate`] inside
//! [`Manifest::from_toml_str`] and [`Manifest::from_path`].

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use semver::Version;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

pub use crate::compat::{
    is_valid_sha256_hex, validate_safe_relative_path, CompatReport, CompatVerdict, RunnerContext,
};
use crate::error::{Result, XmpError};

/// Supported XMP manifest schema version string.
pub const MANIFEST_SCHEMA_VERSION: &str = "1.0";

/// Default host XMP ABI version (`1.0.0`) assumed by [`RunnerContext`].
pub const DEFAULT_HOST_PLUGIN_ABI: Version = Version::new(1, 0, 0);

fn default_plugin_abi() -> String {
    "^1.0".to_string()
}

fn default_wildcard_vec() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_entrypoint_priority() -> i32 {
    10
}

/// Deserializes either a single string or a sequence of strings into a `Vec<String>`.
fn deserialize_string_or_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrVecVisitor;

    impl<'de> Visitor<'de> for StringOrVecVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string or an array of strings")
        }

        fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(vec![value.to_string()])
        }

        fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(vec![value])
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                items.push(item);
            }
            Ok(items)
        }
    }

    deserializer.deserialize_any(StringOrVecVisitor)
}

/// Top-level XMP v1.0 package manifest (`manifest.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format version; must equal `"1.0"`.
    pub schema_version: String,
    /// Core package identity and descriptive metadata.
    pub package: PackageMetadata,
    /// ABI, graphics backend, runner version, and title compatibility matrix.
    #[serde(default)]
    pub compatibility: Compatibility,
    /// Required packages mapped to SemVer version constraints.
    #[serde(default)]
    pub dependencies: BTreeMap<String, String>,
    /// Optional integration packages mapped to SemVer version constraints.
    #[serde(default)]
    pub optional_dependencies: BTreeMap<String, String>,
    /// Incompatible packages mapped to SemVer version constraints (`"*"` for all versions).
    #[serde(default)]
    pub conflicts: BTreeMap<String, String>,
    /// Lifecycle stage and relative topological load-order constraints.
    #[serde(default)]
    pub load_order: LoadOrder,
    /// Declared capability and host-filesystem sandbox permissions.
    #[serde(default)]
    pub permissions: Permissions,
    /// Declarative user-rebindable keyboard and gamepad actions.
    #[serde(default)]
    pub keybinds: Vec<KeybindDecl>,
    /// Multi-target, multi-plane payload entrypoints grouped by logical slot.
    pub entrypoints: Vec<Entrypoint>,
    /// Optional user-configurable settings schema and default values.
    #[serde(default)]
    pub settings: Option<SettingsConfig>,
}

/// `[package]` table identifying an XMP package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageMetadata {
    /// Dot-namespaced package identifier (for example `"acme.sample-plugin"`).
    pub id: String,
    /// Human-readable display title.
    pub name: String,
    /// Validated Semantic Version 2.0.0 release identifier.
    pub version: Version,
    /// SPDX license expression (for example `"MIT"`).
    #[serde(default)]
    pub license: Option<String>,
    /// Package authors or maintaining organizations.
    #[serde(default)]
    pub authors: Vec<String>,
    /// Short one-line summary of package functionality.
    #[serde(default)]
    pub summary: Option<String>,
    /// Source code repository URL.
    #[serde(default)]
    pub repository: Option<String>,
    /// Project documentation or homepage URL.
    #[serde(default)]
    pub homepage: Option<String>,
    /// Discovery tags (for example `["gameplay", "utility"]`).
    #[serde(default)]
    pub categories: Vec<String>,
    /// Update metadata feed URL.
    #[serde(default)]
    pub update_url: Option<String>,
}

/// `[compatibility]` table constraining runners, graphics APIs, and titles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    /// SemVer requirement against the host runner's XMP plugin ABI (defaults to `"^1.0"`).
    #[serde(default = "default_plugin_abi")]
    pub plugin_abi: String,
    /// Graphics backend requirement: `"any"`, `"vulkan"`, or `"d3d12_swapchain"`.
    #[serde(default)]
    pub requires_graphics_api: Option<String>,
    /// Tested runner identifiers mapped to SemVer version requirements.
    #[serde(default)]
    pub runners: BTreeMap<String, String>,
    /// Tested target titles, versions, and executable digests.
    #[serde(default)]
    pub titles: Vec<TitleCompat>,
}

impl Default for Compatibility {
    fn default() -> Self {
        Self {
            plugin_abi: default_plugin_abi(),
            requires_graphics_api: None,
            runners: BTreeMap::new(),
            titles: Vec::new(),
        }
    }
}

/// Single `[[compatibility.titles]]` entry for a target title.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TitleCompat {
    /// Hex title identifier (for example `"00000001"`) or `"*"`.
    pub title_id: String,
    /// Tested title versions, SemVer ranges, or `"*"`.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub game_versions: Vec<String>,
    /// Tested 64-character hex SHA-256 digests of the target executable image.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub image_sha256: Vec<String>,
}

/// `[load_order]` lifecycle stage and relative ordering hints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadOrder {
    /// Execution lifecycle phase during which the package initializes.
    #[serde(default)]
    pub stage: LoadStage,
    /// Package IDs that must initialize *after* this package when in the same stage.
    #[serde(default)]
    pub before: Vec<String>,
    /// Package IDs that must initialize *before* this package when in the same stage.
    #[serde(default)]
    pub after: Vec<String>,
}

/// Ordered initialization stages across runner startup.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LoadStage {
    /// Runs before the guest executable image is mapped or patched.
    PreLoader,
    /// Runs immediately after image mapping before guest entry execution.
    PostLoader,
    /// Runs after engine/runtime subsystems complete primary initialization.
    #[default]
    PostInit,
    /// Runs dynamically during steady-state frame execution.
    Runtime,
}

impl LoadStage {
    /// Canonical snake_case identifier for display and lockfile output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreLoader => "pre_loader",
            Self::PostLoader => "post_loader",
            Self::PostInit => "post_init",
            Self::Runtime => "runtime",
        }
    }
}

impl fmt::Display for LoadStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[permissions]` sandbox and runtime capability flags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    /// Allows modifying guest code or data pages in memory.
    #[serde(default)]
    pub memory_patch: bool,
    /// Allows invoking guest engine functions directly.
    #[serde(default)]
    pub native_invoker: bool,
    /// Allows reading or masking keyboard/mouse/gamepad input states.
    #[serde(default)]
    pub input_capture: bool,
    /// Allows submitting 2D overlay draw lists to the presentation backend.
    #[serde(default)]
    pub overlay_ui: bool,
    /// Allows inspecting or negotiating HDR swapchain metadata.
    #[serde(default)]
    pub display_hdr: bool,
    /// Allows mounting loose replacement files into the virtual filesystem.
    #[serde(default)]
    pub vfs_loose_file: bool,
    /// Allows overriding entries inside packed title archives.
    #[serde(default)]
    pub vfs_pack_entry: bool,
    /// Allows mutating persistent save data (triggers save-profile isolation).
    #[serde(default)]
    pub save_mutation: bool,
    /// Allows outbound or inbound network socket access.
    #[serde(default)]
    pub network: bool,
    /// Host filesystem sandbox scope.
    #[serde(default)]
    pub host_fs: HostFsPermission,
}

/// Host filesystem sandbox level in `[permissions]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostFsPermission {
    /// No direct host filesystem writes permitted.
    #[default]
    None,
    /// Read/write restricted to the isolated per-plugin data directory.
    PluginDataOnly,
    /// Full host user filesystem access permitted (requires explicit user warning).
    Unrestricted,
}

/// `[[keybinds]]` action declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeybindDecl {
    /// Stable snake_case action identifier unique within the package.
    pub id: String,
    /// Human-readable label shown in keybind configuration UIs.
    pub label: String,
    /// Default keyboard chord (for example `"F6"` or `"Ctrl+F6"`).
    #[serde(default)]
    pub default: Option<String>,
    /// Optional default gamepad button chord (for example `"LB+RThumb"`).
    #[serde(default)]
    pub chord_gamepad: Option<String>,
    /// Optional longer help text describing the action.
    #[serde(default)]
    pub description: Option<String>,
}

/// `[[entrypoints]]` binary, script, patch, or VFS payload descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entrypoint {
    /// Logical component slot; candidates sharing a slot compete by priority/specificity.
    #[serde(default)]
    pub slot: Option<String>,
    /// Payload implementation kind.
    pub kind: EntrypointKind,
    /// Binary or declarative ABI contract.
    pub abi: EntrypointAbi,
    /// Target execution plane inside the runner architecture.
    pub plane: ExecutionPlane,
    /// Supported binary targets (for example `["pe-x86_64"]`, `["elf-x86_64"]`, `["*"]`).
    #[serde(default = "default_wildcard_vec")]
    pub targets: Vec<String>,
    /// Supported host operating systems (for example `["windows", "linux"]` or `["*"]`).
    #[serde(default = "default_wildcard_vec")]
    pub platforms: Vec<String>,
    /// Supported runner names (or `["*"]`).
    #[serde(default = "default_wildcard_vec")]
    pub runners: Vec<String>,
    /// Candidate selection priority within a slot (higher wins; defaults to `10`).
    #[serde(default = "default_entrypoint_priority")]
    pub priority: i32,
    /// Safe relative forward-slash path inside the package.
    pub path: String,
    /// Lowercase 64-character hex SHA-256 digest (auto-populated during `xmp pack`).
    #[serde(default)]
    pub sha256: Option<String>,
}

impl Entrypoint {
    /// Effective slot name (`"default"` when `slot` is omitted).
    pub fn effective_slot(&self) -> &str {
        self.slot.as_deref().unwrap_or("default")
    }
}

/// Payload implementation mechanism for an [`Entrypoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntrypointKind {
    /// Native XMP C11 shared library (`.dll` or `.so`).
    NativeGuest,
    /// Legacy VISE `.asi` plugin module.
    ViseAsi,
    /// Unmodified raw PE64 hook DLL (`DllMain` attachment).
    RawPeDll,
    /// Sandboxed Luau script entrypoint.
    ScriptLuau,
    /// Declarative TOML memory patch table (`patches/*.toml`).
    PatchToml,
    /// Declarative virtual filesystem overlay root or manifest.
    VfsOverlay,
    /// ReShade addon binary targeting swapchain/effect callbacks.
    ReshadeAddon,
}

/// ABI contract declared by an [`Entrypoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntrypointAbi {
    /// Portable XMP C11 v1 ABI (`xmp_plugin_init` export).
    #[serde(rename = "xmp-c11-v1")]
    XmpC11V1,
    /// VISE v1.1 native ABI (`vise_plugin_init` export).
    #[serde(rename = "vise-v1.1")]
    ViseV1_1,
    /// Raw Win64 PE DLL without custom XMP initialization symbol.
    #[serde(rename = "raw-pe-dll")]
    RawPeDll,
    /// Sandboxed VISE Luau scripting ABI v1.
    #[serde(rename = "vise-luau-v1")]
    ViseLuauV1,
    /// Declarative TOML patch or VFS overlay ABI v1.
    #[serde(rename = "declarative-v1")]
    DeclarativeV1,
}

impl fmt::Display for EntrypointAbi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::XmpC11V1 => "xmp-c11-v1",
            Self::ViseV1_1 => "vise-v1.1",
            Self::RawPeDll => "raw-pe-dll",
            Self::ViseLuauV1 => "vise-luau-v1",
            Self::DeclarativeV1 => "declarative-v1",
        };
        f.write_str(s)
    }
}

/// Execution plane on which an [`Entrypoint`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPlane {
    /// Inside or directly coupled to the guest title address space.
    Guest,
    /// Inside the host presentation/graphics backend process.
    HostRenderer,
    /// Inside the pre-launch manager or configuration tool.
    Launcher,
    /// Plane-independent declarative or scripted payload.
    Portable,
}

impl ExecutionPlane {
    /// Parses a plane identifier from CLI or config text.
    pub fn parse_str(value: &str) -> Result<Self> {
        match value.trim() {
            "guest" => Ok(Self::Guest),
            "host_renderer" => Ok(Self::HostRenderer),
            "launcher" => Ok(Self::Launcher),
            "portable" => Ok(Self::Portable),
            other => Err(XmpError::ManifestValidation(format!(
                "unknown execution plane '{other}' (expected guest, host_renderer, launcher, or portable)"
            ))),
        }
    }
}

impl fmt::Display for ExecutionPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Guest => "guest",
            Self::HostRenderer => "host_renderer",
            Self::Launcher => "launcher",
            Self::Portable => "portable",
        };
        f.write_str(s)
    }
}

/// `[settings]` schema path and default TOML values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsConfig {
    /// Relative archive path to a JSON Schema describing plugin configuration.
    #[serde(default)]
    pub schema: Option<String>,
    /// Default key-value configuration table passed to the plugin.
    #[serde(default)]
    pub defaults: Option<toml::Table>,
}

impl Manifest {
    /// Parses and validates an XMP `manifest.toml` document from a UTF-8 string.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let manifest: Self = toml::from_str(input).map_err(|err| XmpError::TomlParse {
            context: "manifest.toml".to_string(),
            message: err.to_string(),
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Reads, parses, and validates a `manifest.toml` file from disk.
    pub fn from_path(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|err| XmpError::io(path, err))?;
        Self::from_toml_str(&content)
    }

    /// Serializes this manifest into deterministic pretty-formatted TOML.
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|err| XmpError::TomlSerialize(err.to_string()))
    }
}
