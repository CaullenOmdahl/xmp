//! Multi-platform slot selector, keybind collision detector, and deterministic
//! [`PluginLockfile`] generator.
//!
//! # Ownership, Threading, and Dataflow
//! [`resolve_packages`] consumes borrowed [`PackageSource`] and [`ResolveOptions`] inputs
//! without mutating package files on disk, performs deterministic dependency and stage
//! topological ordering, and returns an owned, sealed [`PluginLockfile`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;

use crate::archive::PackageSource;
use crate::error::{Result, XmpError};
use crate::graph::{topological_sort_packages, validate_relationships};
use crate::lockfile::{
    resolve_native_or_wine_guest_path, strip_windows_verbatim_prefix, KeybindConflict,
    KeybindOwner, LockedPackage, LockedPatch, LockedRunner, LockedTitle, LockedVfsMount,
    PluginLockfile, PluginState, ResolvedKeybind, SaveProfileMode, SelectedEntrypoint,
    LOCKFILE_SCHEMA_VERSION,
};
use crate::manifest::{
    CompatVerdict, Entrypoint, EntrypointAbi, EntrypointKind, ExecutionPlane, Manifest,
    RunnerContext, DEFAULT_HOST_PLUGIN_ABI,
};
use crate::patch::{detect_interval_conflicts, encode_hex_upper, PatchFile, PatchInterval};

const ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Parameters describing the target runner, execution plane, title, and user overrides.
#[derive(Debug, Clone)]
pub struct ResolveOptions {
    /// Runner identifier (for example `"sample-native-harness"`).
    pub runner_name: String,
    /// Runner Semantic Version.
    pub runner_version: Version,
    /// Host XMP plugin ABI version supported by the runner (defaults to `1.0.0`).
    pub host_plugin_abi: Version,
    /// Active execution plane for entrypoint selection.
    pub plane: ExecutionPlane,
    /// Target binary format/ABI identifier (for example `"pe-x86_64"` or `"elf-x86_64"`).
    pub target: String,
    /// Host operating system (`"linux"` or `"windows"`).
    pub host_platform: String,
    /// Host presentation renderer target (defaults to `"elf-x86_64"` on Linux, `"pe-x86_64"` on Windows).
    pub host_renderer_target: Option<String>,
    /// Active presentation graphics API (`"vulkan"`, `"d3d12_swapchain"`, or `"any"`).
    pub graphics_api: String,
    /// Optional explicit allow-list of entrypoint ABIs (empty allows all valid ABIs).
    pub supported_abis: Vec<EntrypointAbi>,
    /// Target title identifier (for example `"00000001"`).
    pub title_id: Option<String>,
    /// Target title version string.
    pub game_version: Option<String>,
    /// Target executable SHA-256 hex digest.
    pub image_sha256: Option<String>,
    /// Optional target executable image bytes used to resolve AOB `pattern` patches.
    pub target_image: Option<Vec<u8>>,
    /// When `true` (default), `Untested` packages are permitted while `Incompatible` fail.
    pub allow_untested: bool,
    /// Reserved runner hotkeys (`action_id -> keyboard_chord`).
    pub reserved_runner_keys: BTreeMap<String, String>,
    /// Per-plugin user keybind overrides (`plugin_id -> { keybind_id -> Some(chord) | None }`).
    pub keybind_overrides: BTreeMap<String, BTreeMap<String, Option<String>>>,
    /// Base store directory used to derive host/guest plugin and save directories.
    pub store_root: PathBuf,
}

impl ResolveOptions {
    /// Constructs [`ResolveOptions`] with sensible defaults inferred from `target` and host OS.
    pub fn new(
        runner_name: impl Into<String>,
        runner_version: Version,
        plane: ExecutionPlane,
        target: impl Into<String>,
        graphics_api: impl Into<String>,
    ) -> Self {
        let target_str = target.into();
        let host_platform = infer_default_platform(&target_str);
        let store_root = if host_platform == "windows" {
            PathBuf::from(r"C:\ProgramData\xmp")
        } else {
            PathBuf::from("/var/lib/xmp")
        };
        Self {
            runner_name: runner_name.into(),
            runner_version,
            host_plugin_abi: DEFAULT_HOST_PLUGIN_ABI,
            plane,
            target: target_str,
            host_platform,
            host_renderer_target: None,
            graphics_api: graphics_api.into(),
            supported_abis: Vec::new(),
            title_id: None,
            game_version: None,
            image_sha256: None,
            target_image: None,
            allow_untested: true,
            reserved_runner_keys: BTreeMap::new(),
            keybind_overrides: BTreeMap::new(),
            store_root,
        }
    }

    /// Converts these options into a [`RunnerContext`] for compatibility evaluation.
    pub fn to_runner_context(&self) -> RunnerContext {
        RunnerContext {
            runner_name: self.runner_name.clone(),
            runner_version: self.runner_version.clone(),
            host_plugin_abi: self.host_plugin_abi.clone(),
            plane: self.plane,
            target: self.target.clone(),
            platform: self.host_platform.clone(),
            graphics_api: self.graphics_api.clone(),
            title_id: self.title_id.clone(),
            game_version: self.game_version.clone(),
            image_sha256: self.image_sha256.clone(),
        }
    }
}

fn infer_default_platform(target: &str) -> String {
    let lower = target.to_ascii_lowercase();
    if lower.contains("elf") || lower.contains("linux") {
        "linux".to_string()
    } else if lower.contains("windows") || lower.contains("msvc") || cfg!(target_os = "windows") {
        "windows".to_string()
    } else {
        "linux".to_string()
    }
}

/// Discovers and opens all `.xmp` archives and unpacked plugin directories inside `store_dir`
/// in deterministic filename order.
pub fn load_packages_from_store(store_dir: &Path) -> Result<Vec<PackageSource>> {
    let entries = fs::read_dir(store_dir).map_err(|err| XmpError::io(store_dir, err))?;
    let mut paths = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| XmpError::io(store_dir, err))?;
        let path = entry.path();
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|err| XmpError::io(&path, err))?;
        if meta.file_type().is_symlink() {
            return Err(XmpError::UnsafePath {
                path: path.display().to_string(),
                reason: "symlinks are forbidden inside XMP package stores".to_string(),
            });
        }
        let is_xmp_file = meta.is_file() && name_str.ends_with(".xmp");
        let is_pkg_dir = meta.is_dir() && path.join("manifest.toml").is_file();
        if is_xmp_file || is_pkg_dir {
            paths.push(path);
        }
    }
    paths.sort();

    let mut packages = Vec::with_capacity(paths.len());
    for path in paths {
        packages.push(PackageSource::open(&path)?);
    }
    Ok(packages)
}

/// Selects the highest-priority matching entrypoint per active slot of `manifest`.
///
/// Ties in `priority` break by higher specificity score across `(plane, runner, target, platform)`,
/// then by earlier declaration order in `manifest.entrypoints`.
pub fn select_entrypoints<'a>(
    manifest: &'a Manifest,
    opts: &ResolveOptions,
) -> Result<BTreeMap<String, &'a Entrypoint>> {
    let mut slots: BTreeMap<String, Vec<(usize, &'a Entrypoint)>> = BTreeMap::new();
    for (idx, ep) in manifest.entrypoints.iter().enumerate() {
        slots
            .entry(ep.effective_slot().to_string())
            .or_default()
            .push((idx, ep));
    }

    let mut selected = BTreeMap::new();
    for (slot_name, candidates) in &slots {
        let slot_relevant_to_plane = candidates
            .iter()
            .any(|(_, ep)| plane_matches(ep.plane, opts.plane));

        let mut best: Option<(&'a Entrypoint, i32, u32, usize)> = None;
        for &(decl_idx, ep) in candidates {
            let Some(specificity) = match_and_score_entrypoint(ep, opts) else {
                continue;
            };
            let replace = match best {
                None => true,
                Some((_, best_prio, best_spec, best_idx)) => {
                    (ep.priority, specificity, std::cmp::Reverse(decl_idx))
                        > (best_prio, best_spec, std::cmp::Reverse(best_idx))
                }
            };
            if replace {
                best = Some((ep, ep.priority, specificity, decl_idx));
            }
        }

        match best {
            Some((winner, _, _, _)) => {
                selected.insert(slot_name.clone(), winner);
            }
            None if slot_relevant_to_plane => {
                return Err(XmpError::NoMatchingEntrypoint {
                    plugin_id: manifest.package.id.clone(),
                    slot: slot_name.clone(),
                });
            }
            None => {}
        }
    }

    if selected.is_empty() {
        let first_slot = slots
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| "default".to_string());
        return Err(XmpError::NoMatchingEntrypoint {
            plugin_id: manifest.package.id.clone(),
            slot: first_slot,
        });
    }

    Ok(selected)
}

fn plane_matches(ep_plane: ExecutionPlane, requested: ExecutionPlane) -> bool {
    ep_plane == ExecutionPlane::Portable
        || requested == ExecutionPlane::Portable
        || ep_plane == requested
}

fn match_and_score_entrypoint(ep: &Entrypoint, opts: &ResolveOptions) -> Option<u32> {
    if !plane_matches(ep.plane, opts.plane) {
        return None;
    }
    if !opts.supported_abis.is_empty() && !opts.supported_abis.contains(&ep.abi) {
        return None;
    }

    let plane_score = u32::from(ep.plane == opts.plane && ep.plane != ExecutionPlane::Portable);
    let runner_score = match_list_score(&ep.runners, &opts.runner_name)?;
    let target_score = match_list_score(&ep.targets, &opts.target)?;
    let platform_score = match_list_score(&ep.platforms, &opts.host_platform)?;

    Some(plane_score + runner_score + target_score + platform_score)
}

fn match_list_score(patterns: &[String], value: &str) -> Option<u32> {
    let mut best: Option<u32> = None;
    for pat in patterns {
        let score = if pat.eq_ignore_ascii_case(value) && pat != "*" {
            2
        } else if pat == "*" || value == "*" {
            0
        } else if let Some(prefix) = pat.strip_suffix('*') {
            if value
                .to_ascii_lowercase()
                .starts_with(&prefix.to_ascii_lowercase())
            {
                1
            } else {
                continue;
            }
        } else {
            continue;
        };
        best = Some(best.map_or(score, |cur| cur.max(score)));
    }
    best
}

/// Resolves a slice of [`PackageSource`]s into a sealed, deterministic [`PluginLockfile`].
pub fn resolve_packages(
    packages: &[PackageSource],
    opts: &ResolveOptions,
) -> Result<PluginLockfile> {
    let mut by_id: BTreeMap<String, &PackageSource> = BTreeMap::new();
    for pkg in packages {
        let id = pkg.manifest().package.id.clone();
        if by_id.insert(id.clone(), pkg).is_some() {
            return Err(XmpError::DuplicatePluginId(id));
        }
    }

    let runner_ctx = opts.to_runner_context();
    let mut verdicts: BTreeMap<String, CompatVerdict> = BTreeMap::new();
    let mut chosen_eps: BTreeMap<String, BTreeMap<String, &Entrypoint>> = BTreeMap::new();

    for (id, pkg) in &by_id {
        let report = pkg.manifest().evaluate_compatibility(&runner_ctx);
        match report.verdict {
            CompatVerdict::Incompatible => {
                return Err(XmpError::IncompatiblePlugin {
                    plugin_id: id.clone(),
                    reasons: report.reasons.join("; "),
                });
            }
            CompatVerdict::Untested if !opts.allow_untested => {
                return Err(XmpError::IncompatiblePlugin {
                    plugin_id: id.clone(),
                    reasons: report.reasons.join("; "),
                });
            }
            verdict => {
                verdicts.insert(id.clone(), verdict);
            }
        }
        chosen_eps.insert(id.clone(), select_entrypoints(pkg.manifest(), opts)?);
    }

    validate_relationships(&by_id)?;
    let ordered_ids = topological_sort_packages(&by_id)?;

    let host_platform = normalize_host_platform(&opts.host_platform);
    let guest_target = normalize_target_for_lock(&opts.target, &host_platform);
    let host_renderer_target = opts.host_renderer_target.clone().unwrap_or_else(|| {
        if host_platform == "windows" {
            "pe-x86_64".to_string()
        } else {
            "elf-x86_64".to_string()
        }
    });
    let wine_guest_pe = host_platform == "linux" && guest_target == "pe-x86_64";
    let emit_pe_guest = guest_target == "pe-x86_64";
    let store_base = normalize_host_dir(&opts.store_root);

    let mut chord_owners: BTreeMap<String, (String, Vec<KeybindOwner>)> = BTreeMap::new();
    for (action, chord) in &opts.reserved_runner_keys {
        let trimmed = chord.trim();
        if !trimmed.is_empty() {
            let norm = normalize_chord("key", trimmed);
            chord_owners
                .entry(norm)
                .or_insert_with(|| (trimmed.to_string(), Vec::new()))
                .1
                .push(KeybindOwner::Runner {
                    action: action.clone(),
                });
        }
    }

    let mut locked_packages = Vec::with_capacity(ordered_ids.len());
    let mut all_patch_intervals: Vec<PatchInterval> = Vec::new();
    let mut resolved_patches: Vec<LockedPatch> = Vec::new();
    let mut vfs_mounts: Vec<LockedVfsMount> = Vec::new();
    let mut any_save_mutation = false;

    for id in &ordered_ids {
        let pkg = by_id[id];
        let manifest = pkg.manifest();
        any_save_mutation |= manifest.permissions.save_mutation;

        let root_host = match pkg.origin_path() {
            Some(p) if matches!(pkg, PackageSource::Directory { .. }) => normalize_host_dir(p),
            _ => join_host_path(
                &store_base,
                &format!("packages/{id}/{}", manifest.package.version),
            ),
        };
        let data_host = join_host_path(&store_base, &format!("plugin_data/{id}"));
        let root_guest = emit_pe_guest.then(|| project_guest_pe_path(&root_host, wine_guest_pe));
        let data_guest = emit_pe_guest.then(|| project_guest_pe_path(&data_host, wine_guest_pe));

        let resolved_settings = match manifest
            .settings
            .as_ref()
            .and_then(|s| s.defaults.as_ref())
        {
            Some(table) => match serde_json::to_value(table)? {
                serde_json::Value::Object(map) => map,
                _ => serde_json::Map::new(),
            },
            None => serde_json::Map::new(),
        };

        let plugin_overrides = opts.keybind_overrides.get(id);
        let mut resolved_keybinds = BTreeMap::new();
        for kb in &manifest.keybinds {
            let effective_binding: Option<String> = match plugin_overrides.and_then(|m| m.get(&kb.id))
            {
                Some(Some(custom)) if !custom.trim().is_empty() => Some(custom.trim().to_string()),
                Some(_) => None,
                None => kb
                    .default
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            };

            if let Some(binding) = effective_binding {
                let norm_key = normalize_chord("key", &binding);
                chord_owners
                    .entry(norm_key)
                    .or_insert_with(|| (binding.clone(), Vec::new()))
                    .1
                    .push(KeybindOwner::Plugin {
                        plugin_id: id.clone(),
                        keybind_id: kb.id.clone(),
                    });

                let gamepad = kb
                    .chord_gamepad
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);

                if let Some(ref gp_chord) = gamepad {
                    let norm_gp = normalize_chord("gamepad", gp_chord);
                    chord_owners
                        .entry(norm_gp)
                        .or_insert_with(|| (gp_chord.clone(), Vec::new()))
                        .1
                        .push(KeybindOwner::Plugin {
                            plugin_id: id.clone(),
                            keybind_id: kb.id.clone(),
                        });
                }

                resolved_keybinds.insert(
                    kb.id.clone(),
                    ResolvedKeybind {
                        binding,
                        chord_gamepad: gamepad,
                    },
                );
            }
        }

        let mut selected_entrypoints = Vec::new();
        for (slot, ep) in &chosen_eps[id] {
            let sha256 = match ep.sha256.as_ref() {
                Some(d) => d.to_ascii_lowercase(),
                None => pkg.entrypoint_sha256(ep.kind, &ep.path)?,
            };
            let ep_host_path = join_host_path(&root_host, &ep.path);
            let ep_guest_path = (emit_pe_guest
                && matches!(ep.plane, ExecutionPlane::Guest | ExecutionPlane::Portable))
            .then(|| project_guest_pe_path(&ep_host_path, wine_guest_pe));
            let matched_target = resolve_matched_target(&ep.targets, &guest_target);

            if ep.kind == EntrypointKind::PatchToml {
                let raw = pkg.read_file(&ep.path)?;
                let text = std::str::from_utf8(&raw).map_err(|_| XmpError::InvalidPatch {
                    context: ep.path.clone(),
                    reason: "patch TOML is not valid UTF-8".to_string(),
                })?;
                let patch_file = PatchFile::from_toml_str(text)?;
                let intervals =
                    patch_file.resolve_intervals(id, opts.target_image.as_deref())?;
                for iv in &intervals {
                    if let Some(ref exp) = iv.expect_bytes {
                        resolved_patches.push(LockedPatch {
                            package_id: id.clone(),
                            name: iv.patch_name.clone(),
                            rva: iv.start,
                            expect_hex: encode_hex_upper(exp),
                            write_hex: encode_hex_upper(&iv.write_bytes),
                        });
                    }
                }
                all_patch_intervals.extend(intervals);
            } else if ep.kind == EntrypointKind::VfsOverlay {
                vfs_mounts.push(LockedVfsMount {
                    package_id: id.clone(),
                    virtual_prefix: "/".to_string(),
                    host_path: ep_host_path.clone(),
                    guest_path: ep_guest_path.clone(),
                    priority: ep.priority,
                });
            }

            selected_entrypoints.push(SelectedEntrypoint {
                slot: slot.clone(),
                kind: ep.kind,
                abi: ep.abi,
                plane: ep.plane,
                target: matched_target,
                host_path: ep_host_path,
                guest_path: ep_guest_path,
                sha256,
                priority: ep.priority,
            });
        }

        locked_packages.push(LockedPackage {
            id: id.clone(),
            version: manifest.package.version.to_string(),
            archive_sha256: pkg.package_sha256().to_string(),
            compatibility_verdict: verdicts[id],
            stage: manifest.load_order.stage,
            permissions: manifest.permissions.clone(),
            plugin_root_dir_host: root_host,
            plugin_root_dir_guest: root_guest,
            plugin_data_dir_host: data_host,
            plugin_data_dir_guest: data_guest,
            resolved_settings,
            keybinds: resolved_keybinds,
            selected_entrypoints,
        });
    }

    let mut keybind_conflicts = Vec::new();
    for (norm, (display_chord, mut owners)) in chord_owners {
        if owners.len() >= 2 {
            owners.sort();
            owners.dedup();
            if owners.len() >= 2 {
                keybind_conflicts.push(KeybindConflict {
                    normalized_chord: norm,
                    display_chord,
                    owners,
                });
            }
        }
    }

    let patch_conflicts = detect_interval_conflicts(&all_patch_intervals);

    let title_id = opts
        .title_id
        .clone()
        .unwrap_or_else(|| "00000000".to_string());
    let save_mode = if !locked_packages.is_empty() && any_save_mutation {
        SaveProfileMode::IsolatedModdedProfile
    } else {
        SaveProfileMode::Vanilla
    };
    let save_dir_sub = match save_mode {
        SaveProfileMode::Vanilla | SaveProfileMode::SidecarCosave => "vanilla",
        SaveProfileMode::IsolatedModdedProfile => "modded",
    };
    let save_host = join_host_path(&store_base, &format!("saves/{title_id}/{save_dir_sub}"));
    let save_guest = emit_pe_guest.then(|| project_guest_pe_path(&save_host, wine_guest_pe));

    let graphics_api = if opts.graphics_api.eq_ignore_ascii_case("any") {
        "vulkan".to_string()
    } else {
        opts.graphics_api.clone()
    };

    let mut lockfile = PluginLockfile {
        schema_version: LOCKFILE_SCHEMA_VERSION.to_string(),
        plugin_state: if locked_packages.is_empty() {
            PluginState::Vanilla
        } else {
            PluginState::Modded
        },
        state_sha256: String::new(),
        runner: LockedRunner {
            name: opts.runner_name.clone(),
            version: opts.runner_version.to_string(),
            host_platform,
            guest_target,
            host_renderer_target,
            graphics_api,
            wine_guest_pe,
        },
        title: LockedTitle {
            title_id,
            game_version: opts
                .game_version
                .clone()
                .unwrap_or_else(|| "0.0.0".to_string()),
            image_sha256: opts
                .image_sha256
                .as_deref()
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| ZERO_SHA256.to_string()),
            save_profile_mode: save_mode,
            save_profile_dir_host: save_host,
            save_profile_dir_guest: save_guest,
        },
        packages: locked_packages,
        resolved_patches,
        vfs_mounts,
        keybind_conflicts,
        patch_conflicts,
    };

    lockfile.seal()?;
    Ok(lockfile)
}

fn normalize_chord(namespace: &str, chord: &str) -> String {
    let parts: Vec<String> = chord
        .split('+')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .collect();
    if namespace == "key" {
        parts.join("+")
    } else {
        format!("{namespace}:{}", parts.join("+"))
    }
}

fn normalize_host_platform(platform: &str) -> String {
    if platform.eq_ignore_ascii_case("windows") {
        "windows".to_string()
    } else {
        "linux".to_string()
    }
}

fn normalize_target_for_lock(target: &str, host_platform: &str) -> String {
    let lower = target.to_ascii_lowercase();
    if lower == "pe-x86_64" || lower.contains("windows") || lower.contains("pe") {
        "pe-x86_64".to_string()
    } else if lower == "elf-x86_64" || lower.contains("linux") || lower.contains("elf") {
        "elf-x86_64".to_string()
    } else if host_platform == "windows" {
        "pe-x86_64".to_string()
    } else {
        "elf-x86_64".to_string()
    }
}

fn resolve_matched_target(declared_targets: &[String], active_guest_target: &str) -> String {
    if declared_targets
        .iter()
        .any(|t| t.eq_ignore_ascii_case(active_guest_target))
    {
        active_guest_target.to_string()
    } else if declared_targets.iter().any(|t| t == "*") {
        "*".to_string()
    } else {
        declared_targets
            .first()
            .cloned()
            .unwrap_or_else(|| "*".to_string())
    }
}

fn normalize_host_dir(path: &Path) -> String {
    let stripped = strip_windows_verbatim_prefix(&path.to_string_lossy());
    let raw = stripped.replace('\\', "/");
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1] == b'/' && bytes.get(2) != Some(&b'/') {
        let tail = raw.trim_start_matches('/').trim_end_matches('/');
        return format!("//{tail}");
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn join_host_path(base: &str, child: &str) -> String {
    if base == "/" {
        format!("/{}", child.trim_start_matches('/'))
    } else {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            child.trim_start_matches('/')
        )
    }
}

fn project_guest_pe_path(host_path: &str, wine_guest_pe: bool) -> String {
    if wine_guest_pe {
        resolve_native_or_wine_guest_path(host_path)
    } else {
        let stripped = strip_windows_verbatim_prefix(host_path);
        let bytes = stripped.as_bytes();
        let is_sep = |b: u8| b == b'\\' || b == b'/';
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let win = stripped.replace('/', "\\");
            if win.len() == 2 {
                format!("{win}\\")
            } else {
                win
            }
        } else if bytes.len() >= 2
            && is_sep(bytes[0])
            && is_sep(bytes[1])
            && bytes.get(2).is_none_or(|&b| !is_sep(b))
        {
            let tail = stripped.trim_start_matches(['\\', '/']);
            format!("\\\\{}", tail.replace('/', "\\"))
        } else {
            stripped.replace('/', "\\")
        }
    }
}
