//! Core implementation of the XMP v1.0 mod package specification.
//!
//! # Ownership, Threading, and Dataflow
//! `xmp-core` parses untrusted `manifest.toml` documents, declarative `patches/*.toml` rules,
//! native PE64/ELF64 binaries, and `.xmp` ZIP archives into owned, validated Rust values
//! (`Send + Sync + 'static`). Validated [`archive::PackageSource`] objects flow into
//! [`linter::lint_package`] for static binary ABI verification or [`resolver::resolve_packages`]
//! to emit tamper-evident [`lockfile::PluginLockfile`] plans (`plugins.lock.json`).
//! Zero-`unsafe` `#[repr(C)]` host and service vtable bindings live in [`abi`].

pub mod abi;
pub mod archive;
mod compat;
pub mod error;
mod graph;
pub mod linter;
pub mod lockfile;
pub mod manifest;
pub mod patch;
pub mod resolver;
mod zip_io;

pub use archive::{
    pack_directory, pack_directory_to_bytes, sha256_hex, PackReport, PackageSource, XmpArchive,
    ZipCompression, ZipWriter,
};
pub use error::{Result, XmpError};
pub use linter::{
    inspect_binary, lint_binary_bytes, lint_package, lint_path, BinaryFormat, BinaryInspection,
    LintDiagnostic, LintReport, LintSeverity,
};
pub use lockfile::{
    project_wine_guest_path, resolve_native_or_wine_guest_path, strip_windows_verbatim_prefix,
    KeybindConflict, KeybindOwner, LockedPackage, LockedPatch, LockedRunner, LockedTitle,
    LockedVfsMount, PluginLockfile, PluginState, ResolvedKeybind, SaveProfileMode,
    SelectedEntrypoint,
};
pub use manifest::{
    CompatReport, CompatVerdict, Compatibility, Entrypoint, EntrypointAbi, EntrypointKind,
    ExecutionPlane, HostFsPermission, KeybindDecl, LoadOrder, LoadStage, Manifest, PackageMetadata,
    Permissions, RunnerContext, SettingsConfig, TitleCompat,
};
pub use patch::{
    detect_interval_conflicts, parse_aob_pattern, parse_hex_bytes, scan_aob, PatchConflict,
    PatchEntry, PatchFile, PatchInterval,
};
pub use resolver::{load_packages_from_store, resolve_packages, select_entrypoints, ResolveOptions};
