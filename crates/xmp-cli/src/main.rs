//! Command-line interface (`xmp`) for validating, linting, packing, inspecting, and
//! resolving XMP v1.0 mod packages.
//!
//! # Ownership, Threading, and Dataflow
//! `main` parses process arguments synchronously via `clap`, delegates package I/O and
//! deterministic graph resolution to `xmp-core`, writes human-readable or `--json`
//! reports to standard output, and exits with status `0` on success or `1` on failure.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use semver::Version;
use serde::Serialize;

use xmp_core::{
    lint_path, load_packages_from_store, pack_directory, resolve_packages, ExecutionPlane,
    LintSeverity, Manifest, PackageSource, ResolveOptions, XmpArchive,
};

/// XMP v1.0 mod package manager, validator, binary linter, and lockfile resolver.
#[derive(Debug, Parser)]
#[command(name = "xmp", version, about)]
struct Cli {
    /// Selected subcommand.
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate a package directory, `.xmp` archive, or standalone `manifest.toml`.
    Validate {
        /// Path to an unpacked package directory, `.xmp` archive, or `manifest.toml`.
        target: PathBuf,
    },

    /// Lint native PE64/ELF64 exports, runtime DLL imports, and permissions in a package.
    Lint {
        /// Path to an unpacked package directory or `.xmp` archive.
        target: PathBuf,
        /// Treat warnings (such as unbundled MinGW runtime DLLs) as fatal errors.
        #[arg(long)]
        strict: bool,
        /// Emit structured JSON output instead of text diagnostics.
        #[arg(long)]
        json: bool,
    },

    /// Deterministically pack a source directory into an `.xmp` archive.
    Pack {
        /// Source directory containing `manifest.toml` and payload entrypoints.
        source_dir: PathBuf,
        /// Destination `.xmp` archive file path.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },

    /// Inspect the manifest, verified entrypoints, and ZIP entries of an `.xmp` archive.
    Inspect {
        /// Path to the `.xmp` archive file.
        file: PathBuf,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Resolve a package store for a target runner and emit deterministic `plugins.lock.json`.
    Resolve(Box<ResolveArgs>),
}

#[derive(Debug, Args)]
struct ResolveArgs {
    /// Directory containing `.xmp` archives and/or unpacked package subdirectories.
    #[arg(long)]
    store: PathBuf,
    /// Target runner identifier (for example `"sample-native-harness"`).
    #[arg(long)]
    runner: String,
    /// Target runner Semantic Version (for example `"1.0.0"`).
    #[arg(long = "runner-version")]
    runner_version: String,
    /// Execution plane (`guest`, `host_renderer`, `launcher`, or `portable`).
    #[arg(long)]
    plane: String,
    /// Binary target identifier (for example `"pe-x86_64"` or `"elf-x86_64"`).
    #[arg(long)]
    target: String,
    /// Optional host OS platform override (`linux` or `windows`).
    #[arg(long)]
    platform: Option<String>,
    /// Active graphics presentation API (`vulkan`, `d3d12_swapchain`, or `any`).
    #[arg(long = "graphics-api")]
    graphics_api: String,
    /// Target title identifier (for example `"00000001"`).
    #[arg(long = "title-id")]
    title_id: String,
    /// Optional target title version string.
    #[arg(long = "game-version")]
    game_version: Option<String>,
    /// Optional 64-hex SHA-256 digest of the target title executable image.
    #[arg(long = "image-sha256")]
    image_sha256: Option<String>,
    /// Optional reserved runner keybind (`ACTION=CHORD`, repeatable).
    #[arg(long = "reserve-key")]
    reserve_keys: Vec<String>,
    /// Optional user keybind override (`PLUGIN_ID:KEYBIND_ID=CHORD`, empty CHORD unbinds).
    #[arg(long = "override-key")]
    override_keys: Vec<String>,
    /// Reject `Untested` packages in addition to `Incompatible` packages.
    #[arg(long = "strict-compat")]
    strict_compat: bool,
    /// Extract `.xmp` archives into `<store>/packages/<id>/<version>` and create `plugin_data` dirs.
    #[arg(long)]
    stage: bool,
    /// Output path for the generated `plugins.lock.json`.
    #[arg(short = 'o', long = "output")]
    output: PathBuf,
}

#[derive(Debug, Serialize)]
struct InspectJsonReport<'a> {
    archive_sha256: &'a str,
    archive_size_bytes: usize,
    manifest: &'a Manifest,
    entries: Vec<InspectEntryJson<'a>>,
}

#[derive(Debug, Serialize)]
struct InspectEntryJson<'a> {
    path: &'a str,
    compression: &'static str,
    compressed_size: usize,
    uncompressed_size: usize,
    crc32_hex: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Validate { target } => cmd_validate(&target),
        Command::Lint {
            target,
            strict,
            json,
        } => cmd_lint(&target, strict, json),
        Command::Pack { source_dir, output } => cmd_pack(&source_dir, &output),
        Command::Inspect { file, json } => cmd_inspect(&file, json),
        Command::Resolve(args) => {
            let ResolveArgs {
                store,
                runner,
                runner_version,
                plane,
                target,
                platform,
                graphics_api,
                title_id,
                game_version,
                image_sha256,
                reserve_keys,
                override_keys,
                strict_compat,
                stage,
                output,
            } = *args;
            let parsed_ver = Version::parse(&runner_version).with_context(|| {
                format!("invalid --runner-version '{runner_version}' (expected SemVer)")
            })?;
            let parsed_plane = ExecutionPlane::parse_str(&plane)?;
            let mut opts = ResolveOptions::new(
                runner,
                parsed_ver,
                parsed_plane,
                target,
                graphics_api,
            );
            if let Some(plat) = platform {
                opts.host_platform = plat;
            }
            opts.title_id = Some(title_id);
            opts.game_version = game_version;
            opts.image_sha256 = image_sha256;
            opts.allow_untested = !strict_compat;
            opts.store_root = store.clone();
            opts.reserved_runner_keys = parse_reserved_keys(&reserve_keys)?;
            opts.keybind_overrides = parse_override_keys(&override_keys)?;

            cmd_resolve(&store, &opts, stage, &output)
        }
    }
}

fn cmd_validate(target: &Path) -> Result<()> {
    if target.is_file()
        && target
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "manifest.toml")
    {
        let manifest = Manifest::from_path(target)?;
        println!(
            "OK manifest {} v{} ({} entrypoints)",
            manifest.package.id,
            manifest.package.version,
            manifest.entrypoints.len()
        );
        return Ok(());
    }

    let pkg = PackageSource::open(target)?;
    let manifest = pkg.manifest();
    println!(
        "OK package {} v{} [sha256: {}] ({} files, {} entrypoints)",
        manifest.package.id,
        manifest.package.version,
        pkg.package_sha256(),
        pkg.file_paths().len(),
        manifest.entrypoints.len()
    );
    Ok(())
}

fn cmd_lint(target: &Path, strict: bool, json: bool) -> Result<()> {
    let report = lint_path(target)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.diagnostics.is_empty() {
        println!(
            "LINT OK {} v{} (0 errors, 0 warnings)",
            report.package_id, report.package_version
        );
    } else {
        for diag in &report.diagnostics {
            let level = match diag.severity {
                LintSeverity::Error => "ERROR",
                LintSeverity::Warning => "WARN",
            };
            match diag.entrypoint_path.as_deref() {
                Some(ep) => println!("[{level}] {} ({ep}): {}", diag.code, diag.message),
                None => println!("[{level}] {}: {}", diag.code, diag.message),
            }
        }
        println!(
            "Summary for {} v{}: {} error(s), {} warning(s)",
            report.package_id,
            report.package_version,
            report.error_count(),
            report.warning_count()
        );
    }

    if report.has_errors() || (strict && report.has_warnings()) {
        bail!(
            "lint failed for {} v{} ({} error(s), {} warning(s))",
            report.package_id,
            report.package_version,
            report.error_count(),
            report.warning_count()
        );
    }
    Ok(())
}

fn cmd_pack(source_dir: &Path, output: &Path) -> Result<()> {
    let report = pack_directory(source_dir, output)?;
    println!(
        "Packed {} v{} -> {} ({} entries, {} bytes, sha256: {})",
        report.manifest.package.id,
        report.manifest.package.version,
        output.display(),
        report.entry_count,
        report.archive_size_bytes,
        report.archive_sha256
    );
    Ok(())
}

fn cmd_inspect(file: &Path, json: bool) -> Result<()> {
    let archive = XmpArchive::open(file)?;
    let manifest = archive.manifest();

    if json {
        let entries = archive
            .entries()
            .values()
            .map(|meta| InspectEntryJson {
                path: meta.path.as_str(),
                compression: compression_label(meta.compression_method),
                compressed_size: meta.compressed_size,
                uncompressed_size: meta.uncompressed_size,
                crc32_hex: format!("{:08x}", meta.crc32),
            })
            .collect();
        let report = InspectJsonReport {
            archive_sha256: archive.archive_sha256(),
            archive_size_bytes: archive.archive_size_bytes(),
            manifest,
            entries,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Package:       {} ({})", manifest.package.name, manifest.package.id);
    println!("Version:       {}", manifest.package.version);
    if let Some(ref license) = manifest.package.license {
        println!("License:       {license}");
    }
    if let Some(ref summary) = manifest.package.summary {
        println!("Summary:       {summary}");
    }
    println!(
        "Archive:       {} bytes (sha256: {})",
        archive.archive_size_bytes(),
        archive.archive_sha256()
    );
    println!("Load Stage:    {}", manifest.load_order.stage);
    println!("Plugin ABI:    {}", manifest.compatibility.plugin_abi);
    println!(
        "Graphics API:  {}",
        manifest
            .compatibility
            .requires_graphics_api
            .as_deref()
            .unwrap_or("any")
    );
    println!("Entrypoints ({}):", manifest.entrypoints.len());
    for ep in &manifest.entrypoints {
        println!(
            "  - [slot={}] {} (kind={:?}, abi={}, plane={}, prio={}, sha256={})",
            ep.effective_slot(),
            ep.path,
            ep.kind,
            ep.abi,
            ep.plane,
            ep.priority,
            ep.sha256.as_deref().unwrap_or("<missing>")
        );
    }
    println!("Archive Files ({}):", archive.entries().len());
    for meta in archive.entries().values() {
        println!(
            "  - {} ({}, {} -> {} bytes, crc32={:08x})",
            meta.path,
            compression_label(meta.compression_method),
            meta.uncompressed_size,
            meta.compressed_size,
            meta.crc32
        );
    }
    Ok(())
}

fn cmd_resolve(store: &Path, opts: &ResolveOptions, stage: bool, output: &Path) -> Result<()> {
    let packages = load_packages_from_store(store)?;
    let lockfile = resolve_packages(&packages, opts)?;
    if stage {
        for locked in &lockfile.packages {
            std::fs::create_dir_all(&locked.plugin_data_dir_host).with_context(|| {
                format!(
                    "failed creating plugin_data directory '{}'",
                    locked.plugin_data_dir_host
                )
            })?;
            if let Some(PackageSource::Archive { archive, .. }) = packages
                .iter()
                .find(|p| p.manifest().package.id == locked.id)
            {
                let dest = Path::new(&locked.plugin_root_dir_host);
                archive.extract_to(dest).with_context(|| {
                    format!(
                        "failed staging archive '{}' into '{}'",
                        locked.id,
                        dest.display()
                    )
                })?;
            }
        }
    }
    lockfile.write_to_path(output)?;
    println!(
        "Resolved {} package(s) -> {} [state={:?}, sha256={}]",
        lockfile.packages.len(),
        output.display(),
        lockfile.plugin_state,
        lockfile.state_sha256
    );
    if !lockfile.keybind_conflicts.is_empty() {
        println!(
            "Warning: {} keybind conflict(s) recorded in lockfile",
            lockfile.keybind_conflicts.len()
        );
    }
    if !lockfile.patch_conflicts.is_empty() {
        println!(
            "Warning: {} declarative patch interval conflict(s) recorded in lockfile",
            lockfile.patch_conflicts.len()
        );
    }
    Ok(())
}

fn compression_label(method: u16) -> &'static str {
    match method {
        0 => "store",
        8 => "deflate",
        _ => "unknown",
    }
}

fn parse_reserved_keys(items: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in items {
        let Some((action, chord)) = item.split_once('=') else {
            bail!("invalid --reserve-key '{item}' (expected ACTION=CHORD)");
        };
        if action.trim().is_empty() || chord.trim().is_empty() {
            bail!("invalid --reserve-key '{item}' (action and chord must be non-empty)");
        }
        map.insert(action.trim().to_string(), chord.trim().to_string());
    }
    Ok(map)
}

fn parse_override_keys(
    items: &[String],
) -> Result<BTreeMap<String, BTreeMap<String, Option<String>>>> {
    let mut out: BTreeMap<String, BTreeMap<String, Option<String>>> = BTreeMap::new();
    for item in items {
        let Some((lhs, chord)) = item.split_once('=') else {
            bail!("invalid --override-key '{item}' (expected PLUGIN_ID:KEYBIND_ID=CHORD)");
        };
        let Some((plugin_id, kb_id)) = lhs.split_once(':') else {
            bail!("invalid --override-key '{item}' (expected PLUGIN_ID:KEYBIND_ID=CHORD)");
        };
        let chord_opt = (!chord.trim().is_empty()).then(|| chord.trim().to_string());
        out.entry(plugin_id.trim().to_string())
            .or_default()
            .insert(kb_id.trim().to_string(), chord_opt);
    }
    Ok(out)
}
