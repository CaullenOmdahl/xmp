//! End-to-end subprocess integration tests for the `xmp` CLI binary.
//!
//! # Ownership, Threading, and Dataflow
//! Each test spawns isolated child processes (`CARGO_BIN_EXE_xmp`) against temporary
//! package directories and `.xmp` stores to verify exit codes, stdout/JSON formatting,
//! and generated `plugins.lock.json` provenance digests.

use std::fs;
use std::process::Command;

use tempfile::TempDir;
use xmp_core::{PluginLockfile, PluginState};

fn xmp_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_xmp"))
}

#[test]
fn cli_pack_validate_inspect_lint_and_resolve_workflow() {
    let workspace = TempDir::new().expect("tempdir");
    let src_dir = workspace.path().join("pkg-src");
    let store_dir = workspace.path().join("store");
    let empty_store = workspace.path().join("empty-store");
    fs::create_dir_all(src_dir.join("scripts")).expect("mkdir scripts");
    fs::create_dir_all(&store_dir).expect("mkdir store");
    fs::create_dir_all(&empty_store).expect("mkdir empty_store");

    fs::write(
        src_dir.join("scripts/entry.luau"),
        b"return { init = function() return true end }\n",
    )
    .expect("write luau");

    // Deliberately omit `sha256` on entrypoint so `xmp pack` auto-populates it.
    fs::write(
        src_dir.join("manifest.toml"),
        r#"schema_version = "1.0"

[package]
id = "acme.cli-sample"
name = "Acme CLI Sample"
version = "1.0.0"
license = "MIT"

[compatibility]
plugin_abi = "^1.0"
requires_graphics_api = "vulkan"

[compatibility.runners]
"sample-runner" = ">=1.0.0"

[[compatibility.titles]]
title_id = "00000001"
game_versions = ["1.0.0"]

[[keybinds]]
id = "activate_tool"
label = "Activate Tool"
default = "F9"

[[entrypoints]]
slot = "tool"
kind = "script_luau"
abi = "vise-luau-v1"
plane = "portable"
targets = ["*"]
platforms = ["linux", "windows"]
runners = ["*"]
priority = 50
path = "scripts/entry.luau"
"#,
    )
    .expect("write manifest");

    // 1. `xmp validate <dir>`
    let out_val_dir = xmp_bin()
        .args(["validate", src_dir.to_str().unwrap()])
        .output()
        .expect("run validate dir");
    assert!(
        out_val_dir.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_val_dir.stderr)
    );

    // 2. `xmp pack <source-dir> -o <out.xmp>`
    let packed_xmp = store_dir.join("acme.cli-sample.xmp");
    let out_pack = xmp_bin()
        .args([
            "pack",
            src_dir.to_str().unwrap(),
            "-o",
            packed_xmp.to_str().unwrap(),
        ])
        .output()
        .expect("run pack");
    assert!(
        out_pack.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_pack.stderr)
    );
    assert!(packed_xmp.is_file());

    // 3. `xmp validate <file.xmp>`
    let out_val_xmp = xmp_bin()
        .args(["validate", packed_xmp.to_str().unwrap()])
        .output()
        .expect("run validate xmp");
    assert!(out_val_xmp.status.success());

    // 4. `xmp lint <file.xmp>`
    let out_lint = xmp_bin()
        .args(["lint", packed_xmp.to_str().unwrap()])
        .output()
        .expect("run lint");
    assert!(out_lint.status.success());

    // 5. `xmp inspect <file.xmp> --json`
    let out_inspect = xmp_bin()
        .args(["inspect", packed_xmp.to_str().unwrap(), "--json"])
        .output()
        .expect("run inspect --json");
    assert!(out_inspect.status.success());
    let inspect_json: serde_json::Value =
        serde_json::from_slice(&out_inspect.stdout).expect("parse inspect json");
    assert_eq!(inspect_json["manifest"]["package"]["id"], "acme.cli-sample");
    let auto_sha = inspect_json["manifest"]["entrypoints"][0]["sha256"]
        .as_str()
        .expect("auto-populated sha256");
    assert_eq!(auto_sha.len(), 64);

    // 6. `xmp resolve` on empty store -> VANILLA lockfile
    let vanilla_lock_path = workspace.path().join("vanilla.lock.json");
    let out_res_vanilla = xmp_bin()
        .args([
            "resolve",
            "--store",
            empty_store.to_str().unwrap(),
            "--runner",
            "sample-runner",
            "--runner-version",
            "1.2.0",
            "--plane",
            "guest",
            "--target",
            "elf-x86_64",
            "--graphics-api",
            "vulkan",
            "--title-id",
            "00000001",
            "--game-version",
            "1.0.0",
            "-o",
            vanilla_lock_path.to_str().unwrap(),
        ])
        .output()
        .expect("run resolve vanilla");
    assert!(
        out_res_vanilla.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_res_vanilla.stderr)
    );
    let vanilla_lock = PluginLockfile::from_path(&vanilla_lock_path).expect("read vanilla lock");
    assert_eq!(vanilla_lock.plugin_state, PluginState::Vanilla);
    assert!(vanilla_lock.verify_integrity().unwrap());

    // 7. `xmp resolve` on populated store -> MODDED lockfile
    let modded_lock_path = workspace.path().join("plugins.lock.json");
    let out_res_modded = xmp_bin()
        .args([
            "resolve",
            "--store",
            store_dir.to_str().unwrap(),
            "--runner",
            "sample-runner",
            "--runner-version",
            "1.2.0",
            "--plane",
            "guest",
            "--target",
            "elf-x86_64",
            "--graphics-api",
            "vulkan",
            "--title-id",
            "00000001",
            "--game-version",
            "1.0.0",
            "-o",
            modded_lock_path.to_str().unwrap(),
        ])
        .output()
        .expect("run resolve modded");
    assert!(
        out_res_modded.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_res_modded.stderr)
    );
    let modded_lock = PluginLockfile::from_path(&modded_lock_path).expect("read modded lock");
    assert_eq!(modded_lock.plugin_state, PluginState::Modded);
    assert_eq!(modded_lock.packages.len(), 1);
    assert_eq!(modded_lock.packages[0].id, "acme.cli-sample");
    assert!(modded_lock.verify_integrity().unwrap());
    assert_ne!(modded_lock.state_sha256, vanilla_lock.state_sha256);
}
