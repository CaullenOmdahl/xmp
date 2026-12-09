//! Semantic validator and runner/title compatibility evaluator for [`Manifest`].
//!
//! # Ownership, Threading, and Dataflow
//! [`Manifest::validate`] and [`Manifest::evaluate_compatibility`] inspect borrowed
//! [`Manifest`] and [`RunnerContext`] values without mutating them, returning owned
//! [`CompatReport`] diagnostics (`Clone + Send + Sync + 'static`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::error::{Result, XmpError};
use crate::manifest::{
    Entrypoint, EntrypointAbi, EntrypointKind, ExecutionPlane, Manifest, TitleCompat,
    DEFAULT_HOST_PLUGIN_ABI, MANIFEST_SCHEMA_VERSION,
};
use crate::resolver::ResolveOptions;

/// Host runner and target title properties used to evaluate `[compatibility]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerContext {
    /// Runner identifier (for example `"minixs"` or `"sample-native-harness"`).
    pub runner_name: String,
    /// Runner Semantic Version.
    pub runner_version: Version,
    /// Host XMP plugin ABI version supported by the runner (defaults to `1.0.0`).
    pub host_plugin_abi: Version,
    /// Execution plane constraint (`ExecutionPlane::Portable` matches any plane).
    pub plane: ExecutionPlane,
    /// Binary target constraint (for example `"pe-x86_64"`, `"elf-x86_64"`, or `"*"`).
    pub target: String,
    /// Host operating system constraint (for example `"windows"`, `"linux"`, or `"*"`).
    pub platform: String,
    /// Active presentation graphics API (`"vulkan"`, `"d3d12_swapchain"`, or `"any"`).
    pub graphics_api: String,
    /// Active target title identifier (for example `"00000001"`).
    pub title_id: Option<String>,
    /// Active target title version string.
    pub game_version: Option<String>,
    /// SHA-256 hex digest of the target title executable image.
    pub image_sha256: Option<String>,
}

fn non_empty_opt(value: impl Into<String>) -> Option<String> {
    let s = value.into();
    (!s.trim().is_empty()).then_some(s)
}

impl RunnerContext {
    /// Constructs a [`RunnerContext`] with [`DEFAULT_HOST_PLUGIN_ABI`] (`1.0.0`) and
    /// unconstrained plane/target/platform wildcards.
    pub fn new(
        runner_name: impl Into<String>,
        runner_version: Version,
        graphics_api: impl Into<String>,
    ) -> Self {
        Self {
            runner_name: runner_name.into(),
            runner_version,
            host_plugin_abi: DEFAULT_HOST_PLUGIN_ABI,
            plane: ExecutionPlane::Portable,
            target: "*".to_string(),
            platform: "*".to_string(),
            graphics_api: graphics_api.into(),
            title_id: None,
            game_version: None,
            image_sha256: None,
        }
    }

    /// Preset [`RunnerContext`] for native Windows D3D12 `pe-x86_64` guest runners and launchers
    /// (such as `MiniXS` / `MiniXS-Launcher` and `Larp`-family forks).
    ///
    /// Configures `plane = ExecutionPlane::Guest`, `target = "pe-x86_64"`,
    /// `platform = "windows"`, and `graphics_api = "d3d12_swapchain"`.
    pub fn windows_d3d12_guest(
        runner_name: impl Into<String>,
        runner_version: Version,
        title_id: impl Into<String>,
        game_version: impl Into<String>,
    ) -> Self {
        Self {
            runner_name: runner_name.into(),
            runner_version,
            host_plugin_abi: DEFAULT_HOST_PLUGIN_ABI,
            plane: ExecutionPlane::Guest,
            target: "pe-x86_64".to_string(),
            platform: "windows".to_string(),
            graphics_api: "d3d12_swapchain".to_string(),
            title_id: non_empty_opt(title_id),
            game_version: non_empty_opt(game_version),
            image_sha256: None,
        }
    }

    /// Preset [`RunnerContext`] for Vulkan `pe-x86_64` guest runners across Windows or Linux/Wine.
    ///
    /// Configures `plane = ExecutionPlane::Guest`, `target = "pe-x86_64"`,
    /// `platform = host_platform`, and `graphics_api = "vulkan"`.
    pub fn vulkan_pe_guest(
        runner_name: impl Into<String>,
        runner_version: Version,
        host_platform: impl Into<String>,
        title_id: impl Into<String>,
        game_version: impl Into<String>,
    ) -> Self {
        Self {
            runner_name: runner_name.into(),
            runner_version,
            host_plugin_abi: DEFAULT_HOST_PLUGIN_ABI,
            plane: ExecutionPlane::Guest,
            target: "pe-x86_64".to_string(),
            platform: host_platform.into(),
            graphics_api: "vulkan".to_string(),
            title_id: non_empty_opt(title_id),
            game_version: non_empty_opt(game_version),
            image_sha256: None,
        }
    }

    /// Overrides the host XMP plugin ABI version.
    pub fn with_plugin_abi(mut self, abi: Version) -> Self {
        self.host_plugin_abi = abi;
        self
    }

    /// Sets the execution plane constraint.
    pub fn with_plane(mut self, plane: ExecutionPlane) -> Self {
        self.plane = plane;
        self
    }

    /// Sets the binary target constraint (for example `"pe-x86_64"` or `"elf-x86_64"`).
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }

    /// Sets the host operating system constraint (`"windows"` or `"linux"`).
    pub fn with_platform(mut self, platform: impl Into<String>) -> Self {
        self.platform = platform.into();
        self
    }

    /// Sets the target title identifier.
    pub fn with_title_id(mut self, title_id: impl Into<String>) -> Self {
        self.title_id = non_empty_opt(title_id);
        self
    }

    /// Sets the target title version string.
    pub fn with_game_version(mut self, game_version: impl Into<String>) -> Self {
        self.game_version = non_empty_opt(game_version);
        self
    }

    /// Sets the target executable SHA-256 hex digest.
    pub fn with_image_sha256(mut self, image_sha256: impl Into<String>) -> Self {
        self.image_sha256 = non_empty_opt(image_sha256);
        self
    }

    /// Converts this [`RunnerContext`] into [`ResolveOptions`] rooted at `store_root`.
    pub fn to_resolve_options(&self, store_root: impl Into<PathBuf>) -> ResolveOptions {
        let plane = if self.plane == ExecutionPlane::Portable {
            ExecutionPlane::Guest
        } else {
            self.plane
        };
        let target = if self.target == "*" {
            if self.platform.eq_ignore_ascii_case("windows") || cfg!(target_os = "windows") {
                "pe-x86_64".to_string()
            } else {
                "elf-x86_64".to_string()
            }
        } else {
            self.target.clone()
        };
        let mut opts = ResolveOptions::new(
            self.runner_name.clone(),
            self.runner_version.clone(),
            plane,
            target,
            self.graphics_api.clone(),
        );
        opts.host_plugin_abi = self.host_plugin_abi.clone();
        if self.platform != "*" && !self.platform.trim().is_empty() {
            opts.host_platform = self.platform.clone();
        }
        opts.title_id = self.title_id.clone();
        opts.game_version = self.game_version.clone();
        opts.image_sha256 = self.image_sha256.clone();
        opts.store_root = store_root.into();
        opts
    }
}

/// Three-state outcome of [`Manifest::evaluate_compatibility`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompatVerdict {
    /// All ABI, graphics, runner, and title checks explicitly matched.
    Compatible,
    /// Hard ABI/API/title checks passed, but runner or build version/hash is unverified.
    Untested,
    /// One or more explicit compatibility constraints failed.
    Incompatible,
}

/// Compatibility verdict paired with human-readable diagnostic reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatReport {
    /// Aggregate compatibility verdict.
    pub verdict: CompatVerdict,
    /// Human-readable explanations for any `Untested` or `Incompatible` findings.
    pub reasons: Vec<String>,
}

/// Validates that `path` is a safe, normalized relative forward-slash package path.
pub fn validate_safe_relative_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(XmpError::UnsafePath {
            path: path.to_string(),
            reason: "path must not be empty".to_string(),
        });
    }
    if path.contains('\0') {
        return Err(XmpError::UnsafePath {
            path: path.to_string(),
            reason: "path must not contain NUL bytes".to_string(),
        });
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(XmpError::UnsafePath {
            path: path.to_string(),
            reason: "absolute paths are forbidden".to_string(),
        });
    }
    if path.contains('\\') {
        return Err(XmpError::UnsafePath {
            path: path.to_string(),
            reason: "backslashes are forbidden; use forward slashes '/'".to_string(),
        });
    }
    if path.as_bytes().get(1) == Some(&b':') {
        return Err(XmpError::UnsafePath {
            path: path.to_string(),
            reason: "drive-letter prefixes are forbidden".to_string(),
        });
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(XmpError::UnsafePath {
                path: path.to_string(),
                reason: format!("disallowed path segment '{segment}'"),
            });
        }
    }
    Ok(())
}

/// Validates a 64-character hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_package_id(id: &str) -> bool {
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.into_iter().all(|seg| {
        !seg.is_empty()
            && !seg.starts_with(['-', '_'])
            && !seg.ends_with(['-', '_'])
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    })
}

fn validate_version_req_map(
    table_name: &str,
    self_id: &str,
    map: &BTreeMap<String, String>,
) -> Result<()> {
    for (pkg_id, req_str) in map {
        if !is_valid_package_id(pkg_id) {
            return Err(XmpError::ManifestValidation(format!(
                "[{table_name}] package id '{pkg_id}' is not a valid dot-namespaced identifier"
            )));
        }
        if pkg_id == self_id {
            return Err(XmpError::ManifestValidation(format!(
                "[{table_name}] package '{self_id}' cannot reference itself"
            )));
        }
        VersionReq::parse(req_str).map_err(|err| {
            XmpError::ManifestValidation(format!(
                "[{table_name}] invalid SemVer requirement '{req_str}' for '{pkg_id}': {err}"
            ))
        })?;
    }
    Ok(())
}

fn version_pattern_matches(pattern: &str, candidate: &str) -> bool {
    let pat = pattern.trim();
    let cand = candidate.trim();
    if pat == "*" || pat.eq_ignore_ascii_case(cand) {
        return true;
    }
    if let (Ok(req), Ok(ver)) = (VersionReq::parse(pat), Version::parse(cand)) {
        return req.matches(&ver);
    }
    false
}

impl Manifest {
    /// Performs semantic validation across all sections of the manifest.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(XmpError::ManifestValidation(format!(
                "unsupported schema_version '{}' (expected '{MANIFEST_SCHEMA_VERSION}')",
                self.schema_version
            )));
        }
        if !is_valid_package_id(&self.package.id) {
            return Err(XmpError::ManifestValidation(format!(
                "package.id '{}' must be a lowercase dot-namespaced identifier (e.g. 'acme.sample-plugin')",
                self.package.id
            )));
        }
        if self.package.name.trim().is_empty() {
            return Err(XmpError::ManifestValidation(
                "package.name must not be empty".to_string(),
            ));
        }
        if let Some(ref license) = self.package.license {
            if license.trim().is_empty() {
                return Err(XmpError::ManifestValidation(
                    "package.license must not be empty when specified".to_string(),
                ));
            }
        }

        VersionReq::parse(&self.compatibility.plugin_abi).map_err(|err| {
            XmpError::ManifestValidation(format!(
                "compatibility.plugin_abi '{}' is not a valid SemVer requirement: {err}",
                self.compatibility.plugin_abi
            ))
        })?;

        if let Some(ref api) = self.compatibility.requires_graphics_api {
            if !matches!(api.as_str(), "any" | "vulkan" | "d3d12_swapchain") {
                return Err(XmpError::ManifestValidation(format!(
                    "compatibility.requires_graphics_api '{api}' must be 'any', 'vulkan', or 'd3d12_swapchain'"
                )));
            }
        }

        for (runner, req_str) in &self.compatibility.runners {
            if runner.trim().is_empty() {
                return Err(XmpError::ManifestValidation(
                    "compatibility.runners key must not be empty".to_string(),
                ));
            }
            VersionReq::parse(req_str).map_err(|err| {
                XmpError::ManifestValidation(format!(
                    "compatibility.runners['{runner}'] requirement '{req_str}' is invalid: {err}"
                ))
            })?;
        }

        for title in &self.compatibility.titles {
            if title.title_id.trim().is_empty() {
                return Err(XmpError::ManifestValidation(
                    "compatibility.titles[].title_id must not be empty".to_string(),
                ));
            }
            for ver in &title.game_versions {
                if ver.trim().is_empty() {
                    return Err(XmpError::ManifestValidation(format!(
                        "compatibility.titles['{}'].game_versions contains empty entry",
                        title.title_id
                    )));
                }
            }
            for digest in &title.image_sha256 {
                if !is_valid_sha256_hex(digest) {
                    return Err(XmpError::ManifestValidation(format!(
                        "compatibility.titles['{}'] invalid 64-hex SHA-256 '{digest}'",
                        title.title_id
                    )));
                }
            }
        }

        validate_version_req_map("dependencies", &self.package.id, &self.dependencies)?;
        validate_version_req_map(
            "optional_dependencies",
            &self.package.id,
            &self.optional_dependencies,
        )?;
        validate_version_req_map("conflicts", &self.package.id, &self.conflicts)?;

        let mut seen_keybinds = BTreeSet::new();
        for kb in &self.keybinds {
            if kb.id.trim().is_empty()
                || !kb
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(XmpError::ManifestValidation(format!(
                    "keybind id '{}' must be non-empty lowercase snake_case",
                    kb.id
                )));
            }
            if !seen_keybinds.insert(kb.id.as_str()) {
                return Err(XmpError::ManifestValidation(format!(
                    "duplicate keybind id '{}'",
                    kb.id
                )));
            }
            if kb.label.trim().is_empty() {
                return Err(XmpError::ManifestValidation(format!(
                    "keybind '{}' label must not be empty",
                    kb.id
                )));
            }
        }

        if self.entrypoints.is_empty() {
            return Err(XmpError::ManifestValidation(
                "manifest must declare at least one [[entrypoints]] entry".to_string(),
            ));
        }

        for ep in &self.entrypoints {
            if let Some(ref slot) = ep.slot {
                if slot.trim().is_empty() {
                    return Err(XmpError::ManifestValidation(
                        "entrypoint slot must not be empty when specified".to_string(),
                    ));
                }
            }
            validate_safe_relative_path(&ep.path)?;
            if ep.targets.is_empty() || ep.targets.iter().any(|t| t.trim().is_empty()) {
                return Err(XmpError::ManifestValidation(format!(
                    "entrypoint '{}' targets must not be empty",
                    ep.path
                )));
            }
            if ep.platforms.is_empty() || ep.platforms.iter().any(|p| p.trim().is_empty()) {
                return Err(XmpError::ManifestValidation(format!(
                    "entrypoint '{}' platforms must not be empty",
                    ep.path
                )));
            }
            if ep.runners.is_empty() || ep.runners.iter().any(|r| r.trim().is_empty()) {
                return Err(XmpError::ManifestValidation(format!(
                    "entrypoint '{}' runners must not be empty",
                    ep.path
                )));
            }
            if let Some(ref digest) = ep.sha256 {
                if !is_valid_sha256_hex(digest) {
                    return Err(XmpError::ManifestValidation(format!(
                        "entrypoint '{}' has invalid 64-hex SHA-256 '{digest}'",
                        ep.path
                    )));
                }
            }
            validate_kind_abi_pairing(ep)?;
        }

        if let Some(ref settings) = self.settings {
            if let Some(ref schema_path) = settings.schema {
                validate_safe_relative_path(schema_path)?;
            }
        }

        Ok(())
    }

    /// Evaluates `[compatibility]` against a concrete [`RunnerContext`].
    pub fn evaluate_compatibility(&self, ctx: &RunnerContext) -> CompatReport {
        let mut incompatible_reasons = Vec::new();
        let mut untested_reasons = Vec::new();

        match VersionReq::parse(&self.compatibility.plugin_abi) {
            Ok(req) => {
                if !req.matches(&ctx.host_plugin_abi) {
                    incompatible_reasons.push(format!(
                        "plugin_abi '{}' is incompatible with host ABI {}",
                        self.compatibility.plugin_abi, ctx.host_plugin_abi
                    ));
                }
            }
            Err(err) => {
                incompatible_reasons.push(format!(
                    "invalid plugin_abi requirement '{}': {err}",
                    self.compatibility.plugin_abi
                ));
            }
        }

        if let Some(ref req_api) = self.compatibility.requires_graphics_api {
            if !req_api.eq_ignore_ascii_case("any")
                && !req_api.eq_ignore_ascii_case(&ctx.graphics_api)
            {
                incompatible_reasons.push(format!(
                    "requires graphics API '{req_api}', but runner uses '{}'",
                    ctx.graphics_api
                ));
            }
        }

        if !self.compatibility.runners.is_empty() {
            let matched_runner = self
                .compatibility
                .runners
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&ctx.runner_name))
                .or_else(|| self.compatibility.runners.get_key_value("*"));

            match matched_runner {
                Some((declared_name, req_str)) => match VersionReq::parse(req_str) {
                    Ok(req) => {
                        if !req.matches(&ctx.runner_version) {
                            incompatible_reasons.push(format!(
                                "runner '{}' version {} does not satisfy '{req_str}'",
                                declared_name, ctx.runner_version
                            ));
                        }
                    }
                    Err(err) => {
                        incompatible_reasons.push(format!(
                            "invalid version requirement '{req_str}' for runner '{declared_name}': {err}"
                        ));
                    }
                },
                None => {
                    untested_reasons.push(format!(
                        "runner '{}' is not listed in tested compatibility.runners",
                        ctx.runner_name
                    ));
                }
            }
        }

        if !self.compatibility.titles.is_empty() {
            match ctx.title_id.as_deref() {
                None => {
                    untested_reasons.push(
                        "runner context did not supply title_id to verify compatibility.titles"
                            .to_string(),
                    );
                }
                Some(active_tid) => {
                    let matching_titles: Vec<&TitleCompat> = self
                        .compatibility
                        .titles
                        .iter()
                        .filter(|t| {
                            t.title_id == "*" || t.title_id.eq_ignore_ascii_case(active_tid)
                        })
                        .collect();

                    if matching_titles.is_empty() {
                        incompatible_reasons.push(format!(
                            "title_id '{active_tid}' is not supported by compatibility.titles"
                        ));
                    } else {
                        let (verdict, mut reasons) =
                            evaluate_title_entries(&matching_titles, active_tid, ctx);
                        match verdict {
                            CompatVerdict::Compatible => {}
                            CompatVerdict::Untested => untested_reasons.append(&mut reasons),
                            CompatVerdict::Incompatible => {
                                incompatible_reasons.append(&mut reasons)
                            }
                        }
                    }
                }
            }
        }

        if !self.entrypoints.is_empty()
            && !self
                .entrypoints
                .iter()
                .any(|ep| entrypoint_matches_ctx(ep, ctx))
        {
            incompatible_reasons.push(format!(
                "no entrypoint matches plane '{}', target '{}', platform '{}', runner '{}'",
                ctx.plane, ctx.target, ctx.platform, ctx.runner_name
            ));
        }

        if !incompatible_reasons.is_empty() {
            incompatible_reasons.extend(untested_reasons);
            CompatReport {
                verdict: CompatVerdict::Incompatible,
                reasons: incompatible_reasons,
            }
        } else if !untested_reasons.is_empty() {
            CompatReport {
                verdict: CompatVerdict::Untested,
                reasons: untested_reasons,
            }
        } else {
            CompatReport {
                verdict: CompatVerdict::Compatible,
                reasons: Vec::new(),
            }
        }
    }
}

fn evaluate_title_entries(
    entries: &[&TitleCompat],
    active_tid: &str,
    ctx: &RunnerContext,
) -> (CompatVerdict, Vec<String>) {
    let mut best_untested: Option<Vec<String>> = None;
    let mut all_incompatible_reasons = Vec::new();

    for entry in entries {
        let mut entry_incompatible = Vec::new();
        let mut entry_untested = Vec::new();

        if !entry.game_versions.is_empty() {
            match ctx.game_version.as_deref() {
                None => entry_untested.push(format!(
                    "game_version not provided to verify title '{active_tid}'"
                )),
                Some(gv) => {
                    if !entry
                        .game_versions
                        .iter()
                        .any(|pat| version_pattern_matches(pat, gv))
                    {
                        entry_incompatible.push(format!(
                            "game_version '{gv}' for title '{active_tid}' does not match tested versions {:?}",
                            entry.game_versions
                        ));
                    }
                }
            }
        }

        if !entry.image_sha256.is_empty() {
            match ctx.image_sha256.as_deref() {
                None => entry_untested.push(format!(
                    "image_sha256 not provided to verify title '{active_tid}' executable"
                )),
                Some(sha) => {
                    if !entry
                        .image_sha256
                        .iter()
                        .any(|expected| expected.eq_ignore_ascii_case(sha))
                    {
                        entry_incompatible.push(format!(
                            "image_sha256 '{sha}' for title '{active_tid}' does not match tested executable digests"
                        ));
                    }
                }
            }
        }

        if entry_incompatible.is_empty() && entry_untested.is_empty() {
            return (CompatVerdict::Compatible, Vec::new());
        }
        if entry_incompatible.is_empty() && best_untested.is_none() {
            best_untested = Some(entry_untested);
        } else {
            all_incompatible_reasons.extend(entry_incompatible);
        }
    }

    if let Some(reasons) = best_untested {
        (CompatVerdict::Untested, reasons)
    } else {
        (CompatVerdict::Incompatible, all_incompatible_reasons)
    }
}

fn validate_kind_abi_pairing(ep: &Entrypoint) -> Result<()> {
    let valid = match ep.kind {
        EntrypointKind::NativeGuest => matches!(
            ep.abi,
            EntrypointAbi::XmpC11V1 | EntrypointAbi::ViseV1_1 | EntrypointAbi::RawPeDll
        ),
        EntrypointKind::ViseAsi => {
            matches!(ep.abi, EntrypointAbi::ViseV1_1 | EntrypointAbi::XmpC11V1)
        }
        EntrypointKind::RawPeDll => matches!(ep.abi, EntrypointAbi::RawPeDll),
        EntrypointKind::ScriptLuau => matches!(ep.abi, EntrypointAbi::ViseLuauV1),
        EntrypointKind::PatchToml | EntrypointKind::VfsOverlay => {
            matches!(ep.abi, EntrypointAbi::DeclarativeV1)
        }
        EntrypointKind::ReshadeAddon => {
            matches!(ep.abi, EntrypointAbi::RawPeDll | EntrypointAbi::XmpC11V1)
        }
    };
    if !valid {
        return Err(XmpError::ManifestValidation(format!(
            "entrypoint '{}' has incompatible kind '{:?}' and abi '{}'",
            ep.path, ep.kind, ep.abi
        )));
    }
    Ok(())
}

fn entrypoint_matches_ctx(ep: &Entrypoint, ctx: &RunnerContext) -> bool {
    let plane_ok = ep.plane == ExecutionPlane::Portable
        || ctx.plane == ExecutionPlane::Portable
        || ep.plane == ctx.plane;
    plane_ok
        && pattern_list_matches(&ep.runners, &ctx.runner_name)
        && pattern_list_matches(&ep.targets, &ctx.target)
        && pattern_list_matches(&ep.platforms, &ctx.platform)
}

fn pattern_list_matches(patterns: &[String], value: &str) -> bool {
    value == "*"
        || patterns.iter().any(|pat| {
            pat == "*"
                || pat.eq_ignore_ascii_case(value)
                || pat
                    .strip_suffix('*')
                    .is_some_and(|p| value.to_ascii_lowercase().starts_with(&p.to_ascii_lowercase()))
        })
}
