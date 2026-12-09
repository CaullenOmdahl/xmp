//! Integration tests for `linter.rs`, `resolver.rs`, and `lockfile.rs`.
//!
//! # Ownership, Threading, and Dataflow
//! Uses pure-Rust PE64/ELF64 fixtures from [`common`], packs temporary packages in memory
//! and on disk, and exercises static binary linting, multi-platform slot resolution,
//! topological ordering, keybind collision detection, and `VANILLA`/`MODDED` lockfile sealing.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{build_synthetic_elf64_so, build_synthetic_pe64_dll};
use semver::Version;
use xmp_core::{
    inspect_binary, lint_binary_bytes, lint_package, pack_directory, resolve_packages, sha256_hex,
    BinaryFormat, Entrypoint, EntrypointAbi, EntrypointKind, ExecutionPlane, KeybindOwner,
    LintSeverity, PackageSource, PluginState, ResolveOptions, SaveProfileMode, XmpArchive,
    XmpError, ZipCompression, ZipWriter,
};

fn make_entrypoint(
    kind: EntrypointKind,
    abi: EntrypointAbi,
    target: &str,
    path: &str,
) -> Entrypoint {
    Entrypoint {
        slot: Some("core".to_string()),
        kind,
        abi,
        plane: ExecutionPlane::Guest,
        targets: vec![target.to_string()],
        platforms: vec!["*".to_string()],
        runners: vec!["*".to_string()],
        priority: 100,
        path: path.to_string(),
        sha256: None,
    }
}

#[test]
fn binary_linter_checks_pe64_and_elf64_exports_and_runtime_imports() {
    let valid_pe = build_synthetic_pe64_dll(&["xmp_plugin_init"], &["KERNEL32.dll"]);
    let pe_info = inspect_binary("bin/plugin.dll", &valid_pe).expect("inspect pe64");
    assert_eq!(pe_info.format, BinaryFormat::Pe64);
    assert!(pe_info.exports.contains("xmp_plugin_init"));
    assert!(pe_info.imported_libraries.contains("KERNEL32.dll"));

    let ep_xmp_pe = make_entrypoint(
        EntrypointKind::NativeGuest,
        EntrypointAbi::XmpC11V1,
        "pe-x86_64",
        "bin/plugin.dll",
    );
    assert!(lint_binary_bytes(&ep_xmp_pe, &valid_pe, &BTreeSet::new()).is_empty());

    let no_export_pe = build_synthetic_pe64_dll(&[], &["KERNEL32.dll"]);
    let diags = lint_binary_bytes(&ep_xmp_pe, &no_export_pe, &BTreeSet::new());
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].severity, LintSeverity::Error);
    assert_eq!(diags[0].code, "missing-abi-export");

    let ep_raw_pe = make_entrypoint(
        EntrypointKind::RawPeDll,
        EntrypointAbi::RawPeDll,
        "pe-x86_64",
        "bin/legacy.asi",
    );
    assert!(lint_binary_bytes(&ep_raw_pe, &no_export_pe, &BTreeSet::new()).is_empty());

    let ep_vise = make_entrypoint(
        EntrypointKind::ViseAsi,
        EntrypointAbi::ViseV1_1,
        "pe-x86_64",
        "bin/vise_mod.asi",
    );
    let vise_pe = build_synthetic_pe64_dll(&["vise_plugin_init"], &["KERNEL32.dll"]);
    assert!(lint_binary_bytes(&ep_vise, &vise_pe, &BTreeSet::new()).is_empty());
    assert_eq!(
        lint_binary_bytes(&ep_vise, &valid_pe, &BTreeSet::new())[0].code,
        "missing-abi-export"
    );

    let bad_imports_pe = build_synthetic_pe64_dll(
        &["xmp_plugin_init"],
        &[
            "KERNEL32.dll",
            "ucrtbased.dll",
            "msvcp140d.dll",
            "libstdc++-6.dll",
            "libgcc_s_seh-1.dll",
            "libwinpthread-1.dll",
        ],
    );
    let import_diags = lint_binary_bytes(&ep_xmp_pe, &bad_imports_pe, &BTreeSet::new());
    let errors: Vec<_> = import_diags
        .iter()
        .filter(|d| d.severity == LintSeverity::Error)
        .collect();
    let warnings: Vec<_> = import_diags
        .iter()
        .filter(|d| d.severity == LintSeverity::Warning)
        .collect();
    assert_eq!(errors.len(), 2);
    assert_eq!(warnings.len(), 3);

    let bundled: BTreeSet<String> = [
        "bin/libstdc++-6.dll",
        "bin/libgcc_s_seh-1.dll",
        "bin/libwinpthread-1.dll",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let bundled_diags = lint_binary_bytes(&ep_xmp_pe, &bad_imports_pe, &bundled);
    assert!(bundled_diags
        .iter()
        .all(|d| d.severity == LintSeverity::Error && d.code == "debug-runtime-import"));

    let valid_elf = build_synthetic_elf64_so(&["xmp_plugin_init"], &["libc.so.6"]);
    let elf_info = inspect_binary("bin/libplugin.so", &valid_elf).expect("inspect elf64");
    assert_eq!(elf_info.format, BinaryFormat::Elf64);
    assert!(elf_info.exports.contains("xmp_plugin_init"));
    assert!(elf_info.imported_libraries.contains("libc.so.6"));

    let ep_xmp_elf = make_entrypoint(
        EntrypointKind::NativeGuest,
        EntrypointAbi::XmpC11V1,
        "elf-x86_64",
        "bin/libplugin.so",
    );
    assert!(lint_binary_bytes(&ep_xmp_elf, &valid_elf, &BTreeSet::new()).is_empty());
}

fn build_in_memory_package(manifest_toml: &str, files: &[(&str, Vec<u8>)]) -> PackageSource {
    let mut writer = ZipWriter::new();
    writer
        .add_file(
            "manifest.toml",
            manifest_toml.as_bytes().to_vec(),
            ZipCompression::Deflate,
        )
        .expect("add manifest");
    for (path, bytes) in files {
        writer
            .add_file(*path, bytes.clone(), ZipCompression::Auto)
            .expect("add payload");
    }
    let archive_bytes = writer.finish().expect("finish zip");
    let archive = XmpArchive::from_bytes(archive_bytes).expect("open archive");
    PackageSource::from_archive(archive)
}

#[test]
fn resolver_multi_platform_slot_selection_toposort_keybinds_and_lockfile_digest() {
    let pe_bytes = build_synthetic_pe64_dll(&["xmp_plugin_init"], &["KERNEL32.dll"]);
    let pe_sha = sha256_hex(&pe_bytes);
    let elf_bytes = build_synthetic_elf64_so(&["xmp_plugin_init"], &["libc.so.6"]);
    let elf_sha = sha256_hex(&elf_bytes);
    let luau_bytes = b"return { name = 'fallback' }\n".to_vec();
    let luau_sha = sha256_hex(&luau_bytes);
    let patch_bytes = br#"
[[patches]]
name = "patch_alpha"
rva = 0x1000
expect = "90 90"
write = "EB 02"
"#
    .to_vec();
    let patch_sha = sha256_hex(&patch_bytes);

    let patch_conflict_bytes = br#"
[[patches]]
name = "patch_beta_overlap"
rva = 0x1001
expect = "90 00"
write = "CC 00"
"#
    .to_vec();
    let patch_conflict_sha = sha256_hex(&patch_conflict_bytes);

    let core_manifest = format!(
        r#"schema_version = "1.0"
[package]
id = "acme.core-base"
name = "Acme Core Base"
version = "1.1.0"
[load_order]
stage = "pre_loader"
[[keybinds]]
id = "open_console"
label = "Open Console"
default = "F12"
[[entrypoints]]
slot = "core"
kind = "native_guest"
abi = "xmp-c11-v1"
plane = "guest"
targets = ["pe-x86_64"]
platforms = ["windows", "linux"]
priority = 100
path = "bin/core.dll"
sha256 = "{pe_sha}"
[[entrypoints]]
slot = "core"
kind = "native_guest"
abi = "xmp-c11-v1"
plane = "guest"
targets = ["elf-x86_64"]
platforms = ["linux"]
priority = 100
path = "bin/libcore.so"
sha256 = "{elf_sha}"
"#
    );
    let pkg_core = build_in_memory_package(
        &core_manifest,
        &[
            ("bin/core.dll", pe_bytes.clone()),
            ("bin/libcore.so", elf_bytes.clone()),
        ],
    );
    assert!(!lint_package(&pkg_core).unwrap().has_errors());

    let cam_manifest = format!(
        r#"schema_version = "1.0"
[package]
id = "acme.zeta-camera"
name = "Acme Zeta Camera"
version = "1.0.0"
[dependencies]
"acme.core-base" = "^1.0"
[load_order]
stage = "post_init"
before = ["acme.alpha-hud"]
[permissions]
memory_patch = true
save_mutation = true
[[keybinds]]
id = "toggle_cam"
label = "Toggle Camera"
default = "F6"
chord_gamepad = "LB+Start"
[[entrypoints]]
slot = "camera"
kind = "native_guest"
abi = "xmp-c11-v1"
plane = "guest"
targets = ["elf-x86_64"]
platforms = ["*"]
runners = ["*"]
priority = 80
path = "bin/libgeneric_cam.so"
sha256 = "{elf_sha}"
[[entrypoints]]
slot = "camera"
kind = "native_guest"
abi = "xmp-c11-v1"
plane = "guest"
targets = ["elf-x86_64"]
platforms = ["linux"]
runners = ["sample-runner"]
priority = 80
path = "bin/libspecific_cam.so"
sha256 = "{elf_sha}"
[[entrypoints]]
slot = "camera"
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
targets = ["*"]
priority = 10
path = "scripts/cam.luau"
sha256 = "{luau_sha}"
[[entrypoints]]
slot = "patches"
kind = "patch_toml"
abi = "declarative-v1"
plane = "portable"
targets = ["*"]
priority = 50
path = "patches/cam.toml"
sha256 = "{patch_sha}"
"#
    );
    let pkg_cam = build_in_memory_package(
        &cam_manifest,
        &[
            ("bin/libgeneric_cam.so", elf_bytes.clone()),
            ("bin/libspecific_cam.so", elf_bytes.clone()),
            ("scripts/cam.luau", luau_bytes.clone()),
            ("patches/cam.toml", patch_bytes),
        ],
    );

    let hud_manifest = format!(
        r#"schema_version = "1.0"
[package]
id = "acme.alpha-hud"
name = "Acme Alpha HUD"
version = "2.0.0"
[load_order]
stage = "post_init"
[permissions]
memory_patch = true
[[keybinds]]
id = "toggle_hud"
label = "Toggle HUD"
default = "f6"
[[entrypoints]]
slot = "hud"
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
targets = ["*"]
path = "scripts/hud.luau"
sha256 = "{luau_sha}"
[[entrypoints]]
slot = "patches"
kind = "patch_toml"
abi = "declarative-v1"
plane = "portable"
targets = ["*"]
path = "patches/hud.toml"
sha256 = "{patch_conflict_sha}"
"#
    );
    let pkg_hud = build_in_memory_package(
        &hud_manifest,
        &[
            ("scripts/hud.luau", luau_bytes),
            ("patches/hud.toml", patch_conflict_bytes),
        ],
    );

    let mut opts = ResolveOptions::new(
        "sample-runner",
        Version::new(1, 0, 0),
        ExecutionPlane::Guest,
        "elf-x86_64",
        "vulkan",
    );
    opts.title_id = Some("00000001".to_string());
    opts.game_version = Some("1.0.0".to_string());
    opts.reserved_runner_keys
        .insert("runner_overlay".to_string(), "F12".to_string());

    let vanilla_lock = resolve_packages(&[], &opts).expect("resolve vanilla");
    assert_eq!(vanilla_lock.plugin_state, PluginState::Vanilla);
    assert!(vanilla_lock.packages.is_empty());
    assert_eq!(vanilla_lock.title.save_profile_mode, SaveProfileMode::Vanilla);
    assert!(vanilla_lock.verify_integrity().expect("verify vanilla"));

    let packages = vec![pkg_hud, pkg_cam, pkg_core];
    let modded_lock = resolve_packages(&packages, &opts).expect("resolve modded");
    assert_eq!(modded_lock.plugin_state, PluginState::Modded);
    assert!(modded_lock.verify_integrity().expect("verify modded"));
    assert_ne!(modded_lock.state_sha256, vanilla_lock.state_sha256);
    assert_eq!(
        modded_lock.title.save_profile_mode,
        SaveProfileMode::IsolatedModdedProfile
    );

    let ordered_ids: Vec<&str> = modded_lock.packages.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ordered_ids,
        vec!["acme.core-base", "acme.zeta-camera", "acme.alpha-hud"]
    );

    assert_eq!(
        modded_lock.packages[0].selected_entrypoints[0].host_path,
        "/var/lib/xmp/packages/acme.core-base/1.1.0/bin/libcore.so"
    );
    let cam_eps = &modded_lock.packages[1].selected_entrypoints;
    assert_eq!(cam_eps.len(), 2);
    assert!(cam_eps[0].host_path.ends_with("bin/libspecific_cam.so"));

    assert_eq!(modded_lock.keybind_conflicts.len(), 2);
    let f12_conflict = modded_lock
        .keybind_conflicts
        .iter()
        .find(|c| c.normalized_chord == "f12")
        .expect("f12 conflict");
    assert!(f12_conflict.owners.contains(&KeybindOwner::Runner {
        action: "runner_overlay".to_string()
    }));
    let f6_conflict = modded_lock
        .keybind_conflicts
        .iter()
        .find(|c| c.normalized_chord == "f6")
        .expect("f6 conflict");
    assert_eq!(f6_conflict.owners.len(), 2);

    assert_eq!(modded_lock.patch_conflicts.len(), 1);
    assert_eq!(modded_lock.patch_conflicts[0].overlap_start, 0x1001);

    let mut clean_opts = opts.clone();
    clean_opts.keybind_overrides.insert(
        "acme.core-base".to_string(),
        BTreeMap::from([("open_console".to_string(), Some("F10".to_string()))]),
    );
    clean_opts.keybind_overrides.insert(
        "acme.alpha-hud".to_string(),
        BTreeMap::from([("toggle_hud".to_string(), Some("F8".to_string()))]),
    );
    let rebound_lock = resolve_packages(&packages, &clean_opts).expect("resolve rebound");
    assert!(rebound_lock.keybind_conflicts.is_empty());
    assert_eq!(
        rebound_lock.packages[2].keybinds["toggle_hud"].binding,
        "F8"
    );
    assert_ne!(rebound_lock.state_sha256, modded_lock.state_sha256);

    let mut wine_opts = clean_opts;
    wine_opts.target = "pe-x86_64".to_string();
    wine_opts.host_platform = "linux".to_string();
    let wine_lock = resolve_packages(&packages, &wine_opts).expect("resolve wine pe");
    assert!(wine_lock.runner.wine_guest_pe);
    assert!(wine_lock.packages[0].selected_entrypoints[0]
        .host_path
        .ends_with("bin/core.dll"));
    assert!(wine_lock.packages[0].selected_entrypoints[0]
        .guest_path
        .as_deref()
        .unwrap()
        .starts_with("Z:\\"));
    assert!(wine_lock.packages[1].selected_entrypoints[0]
        .host_path
        .ends_with("scripts/cam.luau"));

    let mut tampered = wine_lock.clone();
    tampered.plugin_state = PluginState::Vanilla;
    assert!(!tampered.verify_integrity().unwrap());
}

#[test]
fn resolver_detects_missing_deps_conflicts_and_cycles() {
    let luau = b"return {}\n".to_vec();
    let sha = sha256_hex(&luau);

    let pkg_a = build_in_memory_package(
        &format!(
            r#"schema_version = "1.0"
[package]
id = "acme.cycle-a"
name = "Cycle A"
version = "1.0.0"
[load_order]
stage = "post_init"
after = ["acme.cycle-b"]
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "a.luau"
sha256 = "{sha}"
"#
        ),
        &[("a.luau", luau.clone())],
    );

    let pkg_b = build_in_memory_package(
        &format!(
            r#"schema_version = "1.0"
[package]
id = "acme.cycle-b"
name = "Cycle B"
version = "1.0.0"
[load_order]
stage = "post_init"
after = ["acme.cycle-a"]
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "b.luau"
sha256 = "{sha}"
"#
        ),
        &[("b.luau", luau.clone())],
    );

    let opts = ResolveOptions::new(
        "sample-runner",
        Version::new(1, 0, 0),
        ExecutionPlane::Guest,
        "elf-x86_64",
        "vulkan",
    );
    assert!(matches!(
        resolve_packages(&[pkg_a.clone(), pkg_b], &opts),
        Err(XmpError::LoadOrderConflict(_))
    ));

    // Verify missing dependency and conflict errors as well.
    let pkg_missing_dep = build_in_memory_package(
        &format!(
            r#"schema_version = "1.0"
[package]
id = "acme.needs-missing"
name = "Needs Missing"
version = "1.0.0"
[dependencies]
"acme.nonexistent" = "^1.0"
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "m.luau"
sha256 = "{sha}"
"#
        ),
        &[("m.luau", luau.clone())],
    );
    assert!(matches!(
        resolve_packages(&[pkg_missing_dep], &opts),
        Err(XmpError::MissingDependency { .. })
    ));

    let pkg_conflicting = build_in_memory_package(
        &format!(
            r#"schema_version = "1.0"
[package]
id = "acme.conflicting"
name = "Conflicting"
version = "1.0.0"
[conflicts]
"acme.cycle-a" = "*"
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "c.luau"
sha256 = "{sha}"
"#
        ),
        &[("c.luau", luau)],
    );
    let pkg_standalone = build_in_memory_package(
        &format!(
            r#"schema_version = "1.0"
[package]
id = "acme.cycle-a"
name = "Standalone A"
version = "1.0.0"
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "s.luau"
sha256 = "{sha}"
"#
        ),
        &[("s.luau", b"return {}\n".to_vec())],
    );
    assert!(matches!(
        resolve_packages(&[pkg_conflicting, pkg_standalone], &opts),
        Err(XmpError::PluginConflict { .. })
    ));

    let tmp = tempfile::TempDir::new().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("bin")).unwrap();
    let pe = build_synthetic_pe64_dll(&["xmp_plugin_init"], &["KERNEL32.dll"]);
    std::fs::write(src.join("bin/mod.dll"), &pe).unwrap();
    std::fs::write(
        src.join("manifest.toml"),
        r#"schema_version = "1.0"
[package]
id = "acme.disk-native"
name = "Disk Native"
version = "0.2.0"
[[entrypoints]]
kind = "native_guest"
abi = "xmp-c11-v1"
plane = "guest"
targets = ["pe-x86_64"]
path = "bin/mod.dll"
"#,
    )
    .unwrap();
    let packed = tmp.path().join("disk-native.xmp");
    pack_directory(&src, &packed).expect("pack native");
    let lint_rep = xmp_core::lint_path(&packed).expect("lint packed native");
    assert!(!lint_rep.has_errors());
    assert!(!lint_rep.has_warnings());
}

#[test]
fn windows_d3d12_and_vulkan_pe_guest_presets_and_verbatim_unc_path_resolution() {
    use std::path::PathBuf;
    use xmp_core::{
        project_wine_guest_path, resolve_native_or_wine_guest_path, strip_windows_verbatim_prefix,
        CompatVerdict, RunnerContext,
    };

    let pe_bytes = build_synthetic_pe64_dll(&["xmp_plugin_init"], &["KERNEL32.dll"]);
    let pe_sha = sha256_hex(&pe_bytes);
    let elf_bytes = build_synthetic_elf64_so(&["xmp_plugin_init"], &["libc.so.6"]);
    let elf_sha = sha256_hex(&elf_bytes);

    let win_pkg = build_in_memory_package(
        &format!(
            r#"schema_version = "1.0"
[package]
id = "acme.d3d12-overlay"
name = "Acme D3D12 Overlay"
version = "1.0.0"
[compatibility]
requires_graphics_api = "d3d12_swapchain"
[compatibility.runners]
"minixs" = ">=0.1.0"
[[compatibility.titles]]
title_id = "00000001"
game_versions = ["1.0.0"]
[[entrypoints]]
slot = "overlay"
kind = "native_guest"
abi = "xmp-c11-v1"
plane = "guest"
targets = ["pe-x86_64"]
platforms = ["windows"]
path = "bin/pe-x86_64/overlay.dll"
sha256 = "{pe_sha}"
"#
        ),
        &[("bin/pe-x86_64/overlay.dll", pe_bytes)],
    );

    let elf_only_pkg = build_in_memory_package(
        &format!(
            r#"schema_version = "1.0"
[package]
id = "acme.linux-only"
name = "Acme Linux Only"
version = "1.0.0"
[[entrypoints]]
kind = "native_guest"
abi = "xmp-c11-v1"
plane = "guest"
targets = ["elf-x86_64"]
platforms = ["linux"]
path = "bin/liblinux.so"
sha256 = "{elf_sha}"
"#
        ),
        &[("bin/liblinux.so", elf_bytes)],
    );

    let win_ctx =
        RunnerContext::windows_d3d12_guest("minixs", Version::new(0, 4, 0), "00000001", "1.0.0");
    assert_eq!(win_ctx.plane, ExecutionPlane::Guest);
    assert_eq!(win_ctx.target, "pe-x86_64");
    assert_eq!(win_ctx.platform, "windows");
    assert_eq!(win_ctx.graphics_api, "d3d12_swapchain");
    assert_eq!(
        win_pkg.manifest().evaluate_compatibility(&win_ctx).verdict,
        CompatVerdict::Compatible
    );
    assert_eq!(
        elf_only_pkg
            .manifest()
            .evaluate_compatibility(&win_ctx)
            .verdict,
        CompatVerdict::Incompatible
    );

    // 1. Verbatim `\\?\C:\Users\...` store_root on native Windows.
    let verbatim_opts =
        win_ctx.to_resolve_options(PathBuf::from(r"\\?\C:\Users\Modder\AppData\Local\MiniXS\xmp"));
    let win_lock =
        resolve_packages(std::slice::from_ref(&win_pkg), &verbatim_opts).expect("resolve win");
    assert!(!win_lock.runner.wine_guest_pe);
    assert_eq!(win_lock.runner.host_platform, "windows");
    assert_eq!(win_lock.runner.guest_target, "pe-x86_64");
    assert_eq!(win_lock.runner.host_renderer_target, "pe-x86_64");
    assert_eq!(
        win_lock.packages[0].plugin_root_dir_host,
        "C:/Users/Modder/AppData/Local/MiniXS/xmp/packages/acme.d3d12-overlay/1.0.0"
    );
    assert_eq!(
        win_lock.packages[0].plugin_root_dir_guest.as_deref(),
        Some(r"C:\Users\Modder\AppData\Local\MiniXS\xmp\packages\acme.d3d12-overlay\1.0.0")
    );
    assert_eq!(
        win_lock.packages[0].selected_entrypoints[0]
            .guest_path
            .as_deref(),
        Some(
            r"C:\Users\Modder\AppData\Local\MiniXS\xmp\packages\acme.d3d12-overlay\1.0.0\bin\pe-x86_64\overlay.dll"
        )
    );
    assert_eq!(
        win_lock.title.save_profile_dir_guest.as_deref(),
        Some(r"C:\Users\Modder\AppData\Local\MiniXS\xmp\saves\00000001\vanilla")
    );

    // 2. Verbatim UNC `\\?\UNC\nas\mods\...` store_root on native Windows.
    let unc_opts = win_ctx.to_resolve_options(PathBuf::from(r"\\?\UNC\nas\mods\xmp"));
    let unc_lock =
        resolve_packages(std::slice::from_ref(&win_pkg), &unc_opts).expect("resolve unc");
    assert_eq!(
        unc_lock.packages[0].selected_entrypoints[0]
            .guest_path
            .as_deref(),
        Some(r"\\nas\mods\xmp\packages\acme.d3d12-overlay\1.0.0\bin\pe-x86_64\overlay.dll")
    );

    // 3. Direct path helper assertions for drive, verbatim, forward-verbatim, UNC, and Linux->Wine.
    assert_eq!(
        strip_windows_verbatim_prefix(r"\\?\C:\Games\Mods"),
        r"C:\Games\Mods"
    );
    assert_eq!(
        resolve_native_or_wine_guest_path("//?/C:/Users/Modder/mod.dll"),
        r"C:\Users\Modder\mod.dll"
    );
    assert_eq!(
        project_wine_guest_path(r"\\?\UNC\nas\mods\mod.dll"),
        r"\\nas\mods\mod.dll"
    );
    assert_eq!(
        resolve_native_or_wine_guest_path("/home/modder/xmp/mod.dll"),
        r"Z:\home\modder\xmp\mod.dll"
    );

    // 4. Vulkan PE guest preset across Linux/Wine (`Z:\...`) and native Windows (`C:\...`).
    let vk_wine_ctx = RunnerContext::vulkan_pe_guest(
        "sample-wine-runner",
        Version::new(1, 2, 0),
        "linux",
        "00000001",
        "1.0.0",
    );
    assert_eq!(vk_wine_ctx.graphics_api, "vulkan");
    assert_eq!(vk_wine_ctx.platform, "linux");
    assert_eq!(vk_wine_ctx.target, "pe-x86_64");
    assert_eq!(
        win_pkg
            .manifest()
            .evaluate_compatibility(&vk_wine_ctx)
            .verdict,
        CompatVerdict::Incompatible
    );
}
