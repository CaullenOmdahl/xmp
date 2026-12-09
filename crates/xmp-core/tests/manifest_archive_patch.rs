//! Integration tests for `manifest.rs`, `archive.rs`, and `patch.rs`.
//!
//! # Ownership, Threading, and Dataflow
//! Each test constructs isolated `tempfile::TempDir` directories or in-memory buffers so
//! tests execute safely in parallel across `cargo test` worker threads with zero shared state.

use std::fs;
use std::path::Path;

use semver::Version;
use tempfile::TempDir;
use xmp_core::{
    detect_interval_conflicts, pack_directory, pack_directory_to_bytes, parse_aob_pattern,
    scan_aob, sha256_hex, CompatVerdict, EntrypointKind, ExecutionPlane, HostFsPermission,
    LoadStage, Manifest, PackageSource, PatchFile, RunnerContext, XmpArchive, XmpError,
    ZipCompression, ZipWriter,
};

fn sample_manifest_toml(sha_opt: Option<&str>) -> String {
    let sha_line = match sha_opt {
        Some(digest) => format!("sha256 = \"{digest}\"\n"),
        None => String::new(),
    };
    format!(
        r#"schema_version = "1.0"

[package]
id = "acme.sample-plugin"
name = "Acme Sample Plugin"
version = "1.2.3"
license = "MIT"
authors = ["Acme Systems"]
summary = "Synthetic test package."
repository = "https://example.invalid/acme/sample-plugin"
homepage = "https://example.invalid/acme/sample-plugin"
categories = ["utility", "camera"]
update_url = "https://example.invalid/acme/sample-plugin/updates.json"

[compatibility]
plugin_abi = "^1.0"
requires_graphics_api = "vulkan"

[compatibility.runners]
"sample-runner" = ">=1.0.0, <2.0.0"

[[compatibility.titles]]
title_id = "00000001"
game_versions = ["1.0.0", "1.1.0"]
image_sha256 = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]

[dependencies]
"acme.core-sdk" = "^1.0"

[optional_dependencies]
"acme.hud-helper" = ">=0.5.0"

[conflicts]
"acme.legacy-hook" = "*"

[load_order]
stage = "post_init"
before = ["acme.hud-helper"]
after = ["acme.core-sdk"]

[permissions]
memory_patch = true
native_invoker = false
input_capture = true
overlay_ui = false
display_hdr = false
vfs_loose_file = false
vfs_pack_entry = false
save_mutation = false
network = false
host_fs = "plugin_data_only"

[[keybinds]]
id = "toggle_feature"
label = "Toggle Feature"
default = "F7"
chord_gamepad = "LB+RThumb"
description = "Toggles synthetic feature."

[[entrypoints]]
slot = "main"
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
targets = ["*"]
platforms = ["linux", "windows"]
runners = ["*"]
priority = 20
path = "scripts/main.luau"
{sha_line}
[settings]
schema = "config.schema.json"

[settings.defaults]
enabled = true
intensity = 0.75
"#
    )
}

#[test]
fn manifest_parses_all_sections_and_evaluates_compatibility() {
    let toml_text = sample_manifest_toml(None);
    let manifest = Manifest::from_toml_str(&toml_text).expect("valid manifest");

    assert_eq!(manifest.package.id, "acme.sample-plugin");
    assert_eq!(manifest.package.version, Version::new(1, 2, 3));
    assert_eq!(manifest.load_order.stage, LoadStage::PostInit);
    assert_eq!(
        manifest.permissions.host_fs,
        HostFsPermission::PluginDataOnly
    );
    assert_eq!(manifest.entrypoints[0].kind, EntrypointKind::ScriptLuau);
    assert_eq!(manifest.entrypoints[0].plane, ExecutionPlane::Portable);

    // 1. Compatible: all constraints explicitly match.
    let ok_ctx = RunnerContext::new("sample-runner", Version::new(1, 4, 0), "vulkan")
        .with_title_id("00000001")
        .with_game_version("1.1.0")
        .with_image_sha256("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let ok_report = manifest.evaluate_compatibility(&ok_ctx);
    assert_eq!(ok_report.verdict, CompatVerdict::Compatible);
    assert!(ok_report.reasons.is_empty());

    // 2. Incompatible: graphics API mismatch (requires d3d12_swapchain vs vulkan).
    let mut d3d_manifest = manifest.clone();
    d3d_manifest.compatibility.requires_graphics_api = Some("d3d12_swapchain".to_string());
    let d3d_report = d3d_manifest.evaluate_compatibility(&ok_ctx);
    assert_eq!(d3d_report.verdict, CompatVerdict::Incompatible);
    assert!(d3d_report
        .reasons
        .iter()
        .any(|r| r.contains("d3d12_swapchain")));

    // 3. Incompatible: host plugin ABI 2.0.0 against ^1.0.
    let bad_abi_ctx = ok_ctx.clone().with_plugin_abi(Version::new(2, 0, 0));
    let abi_report = manifest.evaluate_compatibility(&bad_abi_ctx);
    assert_eq!(abi_report.verdict, CompatVerdict::Incompatible);

    // 4. Incompatible: wrong title_id.
    let bad_title_ctx = ok_ctx.clone().with_title_id("00000099");
    assert_eq!(
        manifest.evaluate_compatibility(&bad_title_ctx).verdict,
        CompatVerdict::Incompatible
    );

    // 5. Untested: unlisted runner and missing game_version / image_sha256.
    let untested_ctx =
        RunnerContext::new("unlisted-runner", Version::new(1, 0, 0), "vulkan")
            .with_title_id("00000001");
    let untested_report = manifest.evaluate_compatibility(&untested_ctx);
    assert_eq!(untested_report.verdict, CompatVerdict::Untested);
    assert!(untested_report.reasons.len() >= 2);
}

#[test]
fn manifest_rejects_invalid_fields_and_unsafe_paths() {
    let bad_path = r#"
schema_version = "1.0"
[package]
id = "acme.bad-path"
name = "Bad Path"
version = "0.1.0"
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "../outside.luau"
"#;
    assert!(matches!(
        Manifest::from_toml_str(bad_path),
        Err(XmpError::UnsafePath { .. })
    ));

    let bad_self_dep = r#"
schema_version = "1.0"
[package]
id = "acme.self-dep"
name = "Self Dep"
version = "0.1.0"
[dependencies]
"acme.self-dep" = "^0.1"
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "scripts/init.luau"
"#;
    assert!(matches!(
        Manifest::from_toml_str(bad_self_dep),
        Err(XmpError::ManifestValidation(_))
    ));
}

#[test]
fn existing_repo_example_manifests_parse_cleanly() {
    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    if !examples_dir.is_dir() {
        return;
    }
    for entry in fs::read_dir(&examples_dir).expect("read examples") {
        let path = entry.expect("dir entry").path().join("manifest.toml");
        if path.is_file() {
            let parsed = Manifest::from_path(&path)
                .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
            assert_eq!(parsed.schema_version, "1.0");
        }
    }
}

#[test]
fn archive_roundtrip_pack_auto_sha256_determinism_and_extract() {
    let src = TempDir::new().expect("tempdir");
    let scripts_dir = src.path().join("scripts");
    fs::create_dir_all(&scripts_dir).expect("mkdir");
    let script_payload = b"-- synthetic luau entrypoint\nreturn { init = function() end }\n";
    let expected_script_sha = sha256_hex(script_payload);
    fs::write(scripts_dir.join("main.luau"), script_payload).expect("write script");
    fs::write(
        src.path().join("config.schema.json"),
        br#"{"type":"object"}"#,
    )
    .expect("write schema");
    // Write manifest WITHOUT sha256 to verify auto-population inside packed archive.
    fs::write(src.path().join("manifest.toml"), sample_manifest_toml(None))
        .expect("write manifest");

    let out_dir = TempDir::new().expect("out tempdir");
    let xmp_a = out_dir.path().join("sample_a.xmp");
    let xmp_b = out_dir.path().join("sample_b.xmp");

    let report_a = pack_directory(src.path(), &xmp_a).expect("pack a");
    let report_b = pack_directory(src.path(), &xmp_b).expect("pack b");

    // Byte-for-byte deterministic archive output.
    assert_eq!(report_a.archive_sha256, report_b.archive_sha256);
    assert_eq!(
        fs::read(&xmp_a).expect("read a"),
        fs::read(&xmp_b).expect("read b")
    );
    assert_eq!(
        report_a.manifest.entrypoints[0].sha256.as_deref(),
        Some(expected_script_sha.as_str())
    );

    // Open, verify entrypoints, and extract to fresh folder.
    let opened = XmpArchive::open(&xmp_a).expect("open archive");
    assert_eq!(
        opened.manifest().entrypoints[0].sha256.as_deref(),
        Some(expected_script_sha.as_str())
    );
    let verified = opened.verify_entrypoints().expect("verify entrypoints");
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].sha256, expected_script_sha);

    let extracted = TempDir::new().expect("extract tempdir");
    opened.extract_to(extracted.path()).expect("extract_to");
    assert_eq!(
        fs::read(extracted.path().join("scripts/main.luau")).expect("extracted script"),
        script_payload
    );

    // Verify unpacked extracted folder also opens cleanly via PackageSource.
    let unpacked_pkg = PackageSource::open(extracted.path()).expect("open extracted dir");
    assert_eq!(unpacked_pkg.manifest().package.id, "acme.sample-plugin");
}

#[test]
fn archive_store_and_deflate_methods_and_security_guards() {
    let mut writer = ZipWriter::new();
    let tiny = b"tiny".to_vec();
    let compressible = "ABCD1234".repeat(256).into_bytes();
    let script_sha = sha256_hex(&compressible);
    let manifest_text = format!(
        r#"schema_version = "1.0"
[package]
id = "acme.zip-methods"
name = "Zip Methods"
version = "1.0.0"
[[entrypoints]]
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
path = "scripts/deflated.luau"
sha256 = "{script_sha}"
"#
    );

    writer
        .add_file(
            "manifest.toml",
            manifest_text.into_bytes(),
            ZipCompression::Store,
        )
        .expect("add manifest");
    writer
        .add_file("raw/stored.bin", tiny.clone(), ZipCompression::Store)
        .expect("add store");
    writer
        .add_file(
            "scripts/deflated.luau",
            compressible.clone(),
            ZipCompression::Deflate,
        )
        .expect("add deflate");

    let zip_bytes = writer.finish().expect("finish zip");
    let archive = XmpArchive::from_bytes(zip_bytes.clone()).expect("open zip");
    assert_eq!(archive.entries()["raw/stored.bin"].compression_method, 0);
    assert_eq!(
        archive.entries()["scripts/deflated.luau"].compression_method,
        8
    );
    assert!(archive.entries()["scripts/deflated.luau"].compressed_size < compressible.len());
    assert_eq!(archive.read_entry("raw/stored.bin").unwrap(), tiny);
    assert_eq!(
        archive.read_entry("scripts/deflated.luau").unwrap(),
        compressible
    );

    // Craft a ZIP whose central directory marks an entry as a Unix symlink (S_IFLNK = 0o120000).
    let mut symlink_zip = zip_bytes.clone();
    // Locate central directory signature 0x02014b50 and set external_attrs (offset +38) to 0o120777 << 16.
    let cd_pos = symlink_zip
        .windows(4)
        .position(|w| w == 0x0201_4b50u32.to_le_bytes())
        .expect("find CD header");
    let symlink_attr = (0o120777u32 << 16).to_le_bytes();
    symlink_zip[cd_pos + 38..cd_pos + 42].copy_from_slice(&symlink_attr);
    assert!(matches!(
        XmpArchive::from_bytes(symlink_zip),
        Err(XmpError::UnsafePath { .. })
    ));

    // Craft a ZIP whose filename contains traversal `../evil`.
    let mut traversal_zip = zip_bytes;
    // `"raw/stored"` -> `"../evil.bi"` (same 10-byte prefix length in `"raw/stored.bin"`).
    for window_idx in 0..traversal_zip.len().saturating_sub(14) {
        if &traversal_zip[window_idx..window_idx + 14] == b"raw/stored.bin" {
            traversal_zip[window_idx..window_idx + 14].copy_from_slice(b"../escaped.bin");
        }
    }
    assert!(matches!(
        XmpArchive::from_bytes(traversal_zip),
        Err(XmpError::UnsafePath { .. })
    ));
}

#[cfg(unix)]
#[test]
fn pack_directory_rejects_filesystem_symlinks() {
    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join("manifest.toml"), sample_manifest_toml(None)).expect("manifest");
    fs::create_dir_all(dir.path().join("scripts")).expect("mkdir");
    fs::write(dir.path().join("real.txt"), b"hello").expect("real");
    std::os::unix::fs::symlink(
        dir.path().join("real.txt"),
        dir.path().join("scripts/main.luau"),
    )
    .expect("create symlink");

    let err = pack_directory_to_bytes(dir.path()).expect_err("must reject symlink");
    assert!(matches!(err, XmpError::UnsafePath { .. }));
}

#[test]
fn declarative_patches_aob_scan_and_interval_conflicts() {
    let patch_a_toml = r#"
[[patches]]
name = "unlock_tick_clamp"
rva = 0x2000
offset = 4
expect = "74 08"
write = "90 90"

[[patches]]
name = "aob_camera_fov"
pattern = "F3 0F 10 ?? ?? ?? 00 00 48 8B"
offset = -2
expect = "75 04"
write = "EB 04"
"#;

    let patch_b_toml = r#"
[[patches]]
name = "conflicting_tick_override"
rva = 0x2005
offset = 0
expect = "08 00"
write = "FF 00"

[[patches]]
name = "disjoint_adjacent_patch"
rva = 0x2007
offset = 0
write = "C3"
"#;

    let file_a = PatchFile::from_toml_str(patch_a_toml).expect("parse patch a");
    let file_b = PatchFile::from_toml_str(patch_b_toml).expect("parse patch b");

    // Build synthetic 0x3000-byte target image containing expected bytes and unique AOB signature.
    let mut image = vec![0u8; 0x3000];
    image[0x2004..0x2007].copy_from_slice(&[0x74, 0x08, 0x00]);
    // Place `75 04` at 0x1500 followed at 0x1502 by `F3 0F 10 05 12 34 00 00 48 8B`.
    image[0x1500..0x1502].copy_from_slice(&[0x75, 0x04]);
    image[0x1502..0x150C]
        .copy_from_slice(&[0xF3, 0x0F, 0x10, 0x05, 0x12, 0x34, 0x00, 0x00, 0x48, 0x8B]);

    let pat = parse_aob_pattern("F3 0F 10 ?? ?? ?? 00 00 48 8B").expect("aob");
    assert_eq!(scan_aob(&image, &pat), vec![0x1502]);

    let mut intervals = file_a
        .resolve_intervals("acme.plugin-a", Some(&image))
        .expect("resolve a");
    assert_eq!(intervals.len(), 2);
    assert_eq!((intervals[0].start, intervals[0].end), (0x2004, 0x2006));
    assert_eq!((intervals[1].start, intervals[1].end), (0x1500, 0x1502));

    intervals.extend(
        file_b
            .resolve_intervals("acme.plugin-b", Some(&image))
            .expect("resolve b"),
    );

    let conflicts = detect_interval_conflicts(&intervals);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].first_plugin_id, "acme.plugin-a");
    assert_eq!(conflicts[0].second_plugin_id, "acme.plugin-b");
    assert_eq!(conflicts[0].overlap_start, 0x2005);
    assert_eq!(conflicts[0].overlap_end, 0x2006);
    assert!(!conflicts[0].identical_bytes);
}
