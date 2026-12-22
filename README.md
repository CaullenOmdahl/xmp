# XMP — Cross-Runner Mod Package Standard (`.xmp`)

<p align="center">
  <img src="assets/standards.png" alt="How Standards Proliferate (xkcd #927)" width="620">
</p>

**XMP (`application/vnd.xmp+zip`)** is an open, runner-neutral packaging, dependency-resolution, lockfile, and binary capability specification for mods targeting Xbox-to-PC runtime harnesses, translation layers, and desktop mod launchers on Windows and Linux.

- **Formal Specification (v1.0):** [`SPEC.md`](SPEC.md)
- **Runner & Launcher Integration Guide (Rust / Win64 D3D12 / Vulkan / C++20):** [`INTEGRATION.md`](INTEGRATION.md)
- **Mod Authoring, Security & Ecosystem Best Practices:** [`BEST_PRACTICES.md`](BEST_PRACTICES.md)
- **Zero-Dependency C11 / C++20 ABI Headers:** [`include/xmp_abi.h`](include/xmp_abi.h), [`include/xmp_services.h`](include/xmp_services.h)
- **Safe Rust SDK & `#[repr(C)]` Host Bindings:** [`crates/xmp-core/`](crates/xmp-core/) (`xmp_core::abi`)
- **JSON Schemas (Draft 2020-12):** [`schema/manifest.v1.schema.json`](schema/manifest.v1.schema.json), [`schema/plugins-lock.v1.schema.json`](schema/plugins-lock.v1.schema.json)
- **Reference Examples:** [`examples/`](examples/)

---

## Why XMP?

| Traditional Loose `.asi` / `.dll` Mods | XMP v1.0 (`.xmp` + `plugins.lock.json`) |
| :--- | :--- |
| Mutates the pristine title directory directly | **Zero title-folder mutation** — isolated staging & declarative `--plugin-plan` |
| Coupled to a single OS, loader, or graphics API | **Multi-target slots** (`pe-x86_64`, `elf-x86_64`, Luau `*`, declarative patches) |
| Silent hotkey & inline code-patch collisions | **Launcher keybind arbitration** & **two-phase interval-checked atomic patching** |
| Breaks across Wine `pe-x86_64` + Linux `elf-x86_64` | **Explicit plane/target split** (`guest` vs `host_renderer`) + `Z:\` path projection |
| Ambient full-process privileges & save corruption | **Capability-gated service vtables** + sidecar co-saves (`xmp.cosave.v1`) |
| Pollutes baseline performance benchmarks | **Tamper-evident `VANILLA` / `MODDED` + `state_sha256` provenance stamp** |

XMP provides first-class interoperability across:
1. **Native XMP C11 / C++20 plugins** (`abi = "xmp-c11-v1"`)
2. **VISE ABI 1.1 plugins** (`abi = "vise-v1.1"`)
3. **Portable Luau scripts** (`abi = "vise-luau-v1"`)
4. **Legacy ViceHook / raw `.asi` Win64 DLLs** (`abi = "raw-pe-dll"`, zero recompilation required)
5. **Declarative AOB/RVA patches & VFS loose-file overlays** (`abi = "declarative-v1"`)
6. **ReShade add-ons** (`kind = "reshade_addon"`)

---

## Repository Layout

```text
xmp/
├── SPEC.md                                    # Normative XMP v1.0 specification
├── INTEGRATION.md                             # Step-by-step Runner & Launcher integration guide
├── LICENSE                                    # MIT License
├── crates/
│   ├── xmp-core/                              # Zero-unsafe Rust archive, resolver, linter & #[repr(C)] ABI
│   └── xmp-cli/                               # Reference `xmp` validate/lint/pack/inspect/resolve CLI
├── include/
│   ├── xmp_abi.h                              # Core C11/C++20 host table & plugin lifecycle exports
│   └── xmp_services.h                         # 10 capability-gated runtime service vtables
├── schema/
│   ├── manifest.v1.schema.json                # JSON Schema Draft 2020-12 for manifest.toml
│   └── plugins-lock.v1.schema.json            # JSON Schema Draft 2020-12 for plugins.lock.json
├── examples/
│   ├── multi-platform-camera/manifest.toml    # PE64 + ELF64 + Luau fallback on a single slot
│   ├── input-filter-gearbox/                  # C11 xmp.input.v1 pad button filter (B/X/LB masking)
│   ├── cross-api-overlay/                     # C++20 xmp.overlay.v1 2D HUD across Vulkan & D3D12
│   └── legacy-raw-dll/manifest.toml           # Wrapping an existing raw .asi DLL without recompiling
└── c_tests/
    └── verify_headers.sh                      # Strict C11, C++20 ELF64, and Win64 PE64 ABI check
```

---

## Quickstart for Mod Authors

### 1. Authoring a Native C11 / C++20 Plugin

Include [`include/xmp_abi.h`](include/xmp_abi.h) and [`include/xmp_services.h`](include/xmp_services.h) — no external SDK libraries or link-time stubs are required:

```c
#include "xmp_abi.h"
#include "xmp_services.h"

XMP_PLUGIN_EXPORT xmp_status_t XMP_CALL xmp_plugin_init(const xmp_host_v1_t *host) {
    if (!xmp_host_compatible(host, XMP_ABI_MAJOR, XMP_ABI_MINOR)) {
        return XMP_ERR_ABI_MISMATCH;
    }

    const void *raw_input = NULL;
    xmp_status_t rc = host->query_service(host->ctx, XMP_SERVICE_INPUT_V1, 1, 0, &raw_input);
    if (rc != XMP_OK) {
        return rc;
    }

    host->log(host->ctx, XMP_LOG_INFO, xmp_str_from_cstr("Plugin initialized!"));
    return XMP_OK;
}

XMP_PLUGIN_EXPORT void XMP_CALL xmp_plugin_shutdown(void) {
    /* Unregister hooks, filters, ticks, and overlay callbacks in reverse order. */
}
```

Compile for Linux (`elf-x86_64`) and Windows/Wine (`pe-x86_64`):

```bash
# Linux ELF64 shared object
gcc -std=c11 -O2 -Wall -Wextra -Werror -Iinclude -shared -fPIC \
    plugin.c -o build/bin/elf-x86_64/libsample.so

# Win64 PE64 DLL (MinGW-w64 cross-compile or MSVC)
x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror -Iinclude -shared \
    plugin.c -o build/bin/pe-x86_64/sample.dll
```

See complete working examples in:
- [`examples/input-filter-gearbox/plugin_sample.c`](examples/input-filter-gearbox/plugin_sample.c) — masks `B`, `X`, and `LB` controller buttons in-place via `xmp.input.v1`.
- [`examples/cross-api-overlay/overlay_sample.cpp`](examples/cross-api-overlay/overlay_sample.cpp) — renders backend-agnostic 2D textured geometry across Vulkan and D3D12 `Present` via `xmp.overlay.v1`.
- [`examples/multi-platform-camera/manifest.toml`](examples/multi-platform-camera/manifest.toml) — ships `pe-x86_64`, `elf-x86_64`, and a portable `script_luau` fallback under `slot = "camera"`.
- [`examples/legacy-raw-dll/manifest.toml`](examples/legacy-raw-dll/manifest.toml) — packages an unmodified pre-existing `.asi` DLL using `abi = "raw-pe-dll"`.

---

## Quickstart for Launcher Authors

> **Full copy-paste Rust & C++20 walkthrough:** See [**`INTEGRATION.md` — Part 1: Launcher Integration**](INTEGRATION.md#part-1-launcher-integration-5-calls--eg-minixs-launcher).

Launchers own package discovery, configuration UI generation, keybind collision arbitration, and dependency resolution:

1. **Validate & Inspect Archives:** Verify ZIP path safety (§2.3), parse `manifest.toml` against [`schema/manifest.v1.schema.json`](schema/manifest.v1.schema.json), and verify entrypoint `sha256` digests.
2. **Compute 3-State Compatibility Verdicts:** Classify every package against `(runner, graphics_api, title_id, game_version, image_sha256)` as `Compatible`, `Untested`, or `Incompatible` (see [`SPEC.md` §3.2](SPEC.md#32-compatibility--3-state-verdict-algorithm)).
3. **Render Settings & Arbitrate Keybinds:** Auto-generate per-mod settings panels from `config.schema.json` and detect hotkey/chord collisions across `[[keybinds]]` and runner-reserved shortcuts.
4. **Emit `plugins.lock.json`:** Extract enabled packages into isolated staging caches, project POSIX `/` paths to Wine `Z:\` paths for Win64 guest entrypoints on Linux (`wine_guest_pe = true`), compute `plugin_state` (`"VANILLA"` vs `"MODDED"`) and `state_sha256`, and launch the runner with `--plugin-plan /path/to/plugins.lock.json`.

---

## Quickstart for Runner Authors

> **Full Win64 D3D12 / Vulkan lifecycle & `LoadLibraryExW` walkthrough:** See [**`INTEGRATION.md` — Part 2: Runner Integration**](INTEGRATION.md#part-2-runner-integration-4-lifecycle-hooks--eg-minixs--larp).

Runners execute a pre-resolved `plugins.lock.json` ([`schema/plugins-lock.v1.schema.json`](schema/plugins-lock.v1.schema.json)) without needing an embedded package manager or SAT solver:

1. **Ingest `--plugin-plan <path>`:** Stamp `plugin_state` and `state_sha256` immediately into log headers, crash reports, and benchmark telemetry (**Invariant 7**).
2. **Snapshot Pristine PE Bytes:** Before performing custom loader TLS, thunk, or import rewrites on `target.exe`, retain a read-only view of the pristine on-disk PE sections (**Invariant 2**).
3. **Commit Two-Phase Patches:** Verify all `resolved_patches` and `xmp.loader.v1::queue_code_patch` intervals `[rva, rva + len)` against pristine `expect` bytes within `[image_base .. image_end)`, reject overlapping conflicting writes, and commit atomically (**Invariants 3 & 4**).
4. **Load Entrypoints by Plane:**
   - `plane = "host_renderer"` (`elf-x86_64` on Linux): load `host_path` via `dlopen(..., RTLD_NOW | RTLD_LOCAL)`.
   - `plane = "guest"` (`pe-x86_64` on Windows/Wine): isolate search paths via `AddDllDirectory` + `LoadLibraryExW(guest_path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` (**Invariants 1 & 9**).
5. **Gate Services & Thread Affinity:** Enforce `[permissions]` inside `host->query_service(...)`, dispatch `xmp.tick.v1` / `xmp.input.v1` exclusively on guest-TLS-initialized threads (**Invariant 5**), and route co-saves or modded saves according to `title.save_profile_mode` (**Invariant 8**).

---

## CLI Usage (`xmp`)

The reference `xmp` CLI validates manifests, lints PE/ELF binary imports, packs deterministic `.xmp` archives, inspects third-party packages, and resolves `plugins.lock.json` plans:

```bash
# 1. Validate a manifest.toml or unpacked package directory against XMP v1.0 rules
xmp validate examples/multi-platform-camera/manifest.toml

# 2. Statically lint manifest permissions, AOB patches, and PE/ELF binary CRT/import tables
xmp lint ./my-mod-staging-dir

# 3. Build a deterministic, reproducible .xmp archive (normalized timestamps & sorted entries)
xmp pack ./my-mod-staging-dir -o dist/acme.free-camera-1.2.0.xmp

# 4. Inspect metadata, entrypoints, permissions, and SHA-256 digests of a .xmp archive
xmp inspect dist/acme.free-camera-1.2.0.xmp

# 5. Resolve a set of .xmp packages for a target runner & title into plugins.lock.json
xmp resolve \
  --runner sample-wine-harness \
  --runner-version 1.2.0 \
  --host-platform linux \
  --guest-target pe-x86_64 \
  --host-renderer-target elf-x86_64 \
  --graphics-api vulkan \
  --wine-guest-pe \
  --title-id 00000001 \
  --game-version 1.0.0 \
  --image-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  --packages dist/*.xmp \
  --output /tmp/plugins.lock.json
```

---

## Verifying the C11 / C++20 / Win64 ABI Headers

Run the header verification test suite to compile the sample C11 and C++20 plugins with `-Wall -Wextra -Werror -pedantic` across Linux `gcc` (C11 ELF64), `clang++` (C++20 ELF64), and `x86_64-w64-mingw32-g++` (Win64 PE64):

```bash
./c_tests/verify_headers.sh
```

---

## License

Released under the [MIT License](LICENSE).
