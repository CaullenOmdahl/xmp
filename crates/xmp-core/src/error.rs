//! Structured error types for XMP package parsing, archiving, linting, and resolution.
//!
//! # Ownership, Threading, and Dataflow
//! [`XmpError`] owns all diagnostic strings and file paths so errors can be freely
//! transferred across worker threads (`Send + Sync + 'static`) without borrowing from
//! transient archive buffers or TOML input slices. All fallible `xmp-core` entrypoints
//! return [`Result<T>`].

use std::path::PathBuf;
use thiserror::Error;

/// Convenience result alias used across `xmp-core`.
pub type Result<T> = std::result::Result<T, XmpError>;

/// Categorized error produced during XMP validation, packaging, linting, or resolution.
#[derive(Debug, Error)]
pub enum XmpError {
    /// Underlying filesystem I/O failure with path context.
    #[error("I/O error at '{path}': {source}")]
    Io {
        /// Filesystem path being accessed when the error occurred.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// TOML deserialization failure.
    #[error("TOML parse error in '{context}': {message}")]
    TomlParse {
        /// Logical file or buffer identifier (for example `manifest.toml`).
        context: String,
        /// Parser diagnostic message.
        message: String,
    },

    /// TOML serialization failure.
    #[error("TOML serialization error: {0}")]
    TomlSerialize(String),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Semantic validation error in `manifest.toml`.
    #[error("invalid manifest: {0}")]
    ManifestValidation(String),

    /// Archive path traversal, absolute path, or symlink violation.
    #[error("unsafe archive path '{path}': {reason}")]
    UnsafePath {
        /// Offending relative or filesystem path.
        path: String,
        /// Explanation of why the path was rejected.
        reason: String,
    },

    /// Malformed ZIP container structure, unsupported compression method, or CRC mismatch.
    #[error("invalid XMP ZIP archive: {0}")]
    InvalidArchive(String),

    /// Missing file inside a directory or `.xmp` package.
    #[error("missing package entry '{path}'")]
    MissingEntry {
        /// Relative path expected inside the package.
        path: String,
    },

    /// Cryptographic SHA-256 mismatch on an entrypoint payload.
    #[error("SHA-256 mismatch for '{path}': expected {expected}, actual {actual}")]
    HashMismatch {
        /// Relative archive path whose digest did not match.
        path: String,
        /// Expected 64-character lowercase hex SHA-256 digest.
        expected: String,
        /// Computed 64-character lowercase hex SHA-256 digest.
        actual: String,
    },

    /// Declarative patch parsing, AOB scan, or expectation failure.
    #[error("invalid declarative patch '{context}': {reason}")]
    InvalidPatch {
        /// Patch name or file context.
        context: String,
        /// Detailed failure message.
        reason: String,
    },

    /// Native binary parse failure in the linter.
    #[error("binary parse error for '{path}': {reason}")]
    BinaryParse {
        /// Relative path to the offending binary entrypoint.
        path: String,
        /// Parser failure description.
        reason: String,
    },

    /// Duplicate package identifier encountered during resolution.
    #[error("duplicate plugin package id '{0}' in active set")]
    DuplicatePluginId(String),

    /// Plugin failed runner/title compatibility checks.
    #[error("plugin '{plugin_id}' is incompatible with target runner context: {reasons}")]
    IncompatiblePlugin {
        /// Identifier of the incompatible plugin.
        plugin_id: String,
        /// Joined human-readable incompatibility reasons.
        reasons: String,
    },

    /// No entrypoint matched the requested execution plane, target, platform, runner, and ABI.
    #[error("plugin '{plugin_id}' has no matching entrypoint for slot '{slot}'")]
    NoMatchingEntrypoint {
        /// Identifier of the plugin being resolved.
        plugin_id: String,
        /// Slot identifier that had zero matching candidates.
        slot: String,
    },

    /// Required dependency is absent from the active package set.
    #[error("plugin '{plugin_id}' requires missing dependency '{dependency_id}' ({requirement})")]
    MissingDependency {
        /// Dependent plugin identifier.
        plugin_id: String,
        /// Missing target dependency identifier.
        dependency_id: String,
        /// SemVer version requirement string.
        requirement: String,
    },

    /// Present required or optional dependency failed its SemVer constraint.
    #[error(
        "plugin '{plugin_id}' requires '{dependency_id}' matching '{requirement}', found {found_version}"
    )]
    DependencyVersionMismatch {
        /// Dependent plugin identifier.
        plugin_id: String,
        /// Dependency plugin identifier.
        dependency_id: String,
        /// SemVer version requirement string.
        requirement: String,
        /// Actual installed version string.
        found_version: String,
    },

    /// Mutual exclusion conflict between two active plugins.
    #[error(
        "plugin conflict: '{plugin_id}' declares conflict with '{conflicting_id}' ({requirement}, found {found_version})"
    )]
    PluginConflict {
        /// Plugin declaring the conflict rule.
        plugin_id: String,
        /// Active plugin triggering the conflict rule.
        conflicting_id: String,
        /// Conflict version range requirement.
        requirement: String,
        /// Version of the conflicting plugin.
        found_version: String,
    },

    /// Load-order stage inversion or dependency cycle during topological sort.
    #[error("load-order resolution failed: {0}")]
    LoadOrderConflict(String),
}

impl XmpError {
    /// Wraps an [`std::io::Error`] with explicit path provenance.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
