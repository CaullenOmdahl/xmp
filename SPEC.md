# XMP Specification v1.0 — Cross-Runner Mod Package (`.xmp`)

- **Version:** `1.0.0`
- **Status:** Normative Specification
- **Media Type:** `application/vnd.xmp+zip`
- **File Extension:** `.xmp`
- **C/C++ ABI Version:** `1.0` ([`include/xmp_abi.h`](include/xmp_abi.h), [`include/xmp_services.h`](include/xmp_services.h))
- **Normative Schemas:** [`schema/manifest.v1.schema.json`](schema/manifest.v1.schema.json), [`schema/plugins-lock.v1.schema.json`](schema/plugins-lock.v1.schema.json)
- **License:** MIT

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, and **MAY** in this document are to be interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Overview & Design Goals

**XMP (Cross-Runner Mod Package)** is a runner-neutral packaging, dependency resolution, execution-plan, and binary capability standard for modifications targeting Xbox-to-PC runtime harnesses, translation layers, and desktop mod launchers.

Historically, binary and script mods distributed as loose `.asi`/`.dll` files mutated the target title installation directory directly, coupled themselves to a single graphics backend (such as raw D3D12 or raw Vulkan), collided silently over hotkeys or inline code patches, and broke across hybrid architectures (for example, a Win64 `pe-x86_64` guest process running inside Wine alongside a native Linux `elf-x86_64` host Vulkan backend).

XMP v1.0 establishes a single deterministic contract across **Mod Authors**, **Launchers**, and **Runners**:

1. **Runner-Neutral Portability:** A single `.xmp` archive can carry multi-target entrypoints (`pe-x86_64`, `elf-x86_64`, and portable `*` script/patch payloads) and execute unmodified across any conforming Windows or Linux runner.
2. **Zero Raw Title-Folder Mutation:** Launchers and runners **MUST NOT** copy `.dll`, `.asi`, configuration files, or replacement assets into the pristine title directory. Every package is staged in an isolated content-addressed or per-profile cache directory and wired into the runner via a declarative execution plan (`--plugin-plan plugins.lock.json`).
3. **First-Class Ecosystem Interoperability:** XMP natively unifies:
   - **Native XMP C11/C++20 Plugins** (`abi = "xmp-c11-v1"`, `kind = "native_guest"`) using capability-gated service vtables.
   - **VISE ABI 1.1 Plugins** (`abi = "vise-v1.1"`, `kind = "vise_asi"`).
   - **Portable Luau Scripts** (`abi = "vise-luau-v1"`, `kind = "script_luau"`).
   - **Legacy ViceHook / Raw `.asi` PE DLLs** (`abi = "raw-pe-dll"`, `kind = "raw_pe_dll"`), wrapped without binary recompilation.
   - **ReShade Add-ons** (`kind = "reshade_addon"`).
   - **Declarative Data-Only Patches & VFS Overlays** (`abi = "declarative-v1"`, `kind = "patch_toml"` | `"vfs_overlay"`).
4. **Capability-Gated Safety:** Plugins receive zero ambient privileges beyond their declared `[permissions]` block; `host->query_service(...)` enforces manifest permissions at runtime.
5. **Tamper-Evident Benchmark & Save Integrity:** Runners distinguish `"VANILLA"` from `"MODDED"` sessions cryptographically via `state_sha256` and isolate modded save states from vanilla progression.

---

## 2. `.xmp` Archive Container Format

### 2.1 ZIP Container Profile

An `.xmp` file **MUST** be a valid PKWARE ZIP archive (`PK\x03\x04` local file headers and central directory, ZIP64 permitted when archive or entry size exceeds 4 GiB) conforming to the following constraints:

- **File Extension:** `.xmp`
- **MIME / Media Type:** `application/vnd.xmp+zip`
- **Permitted Compression Methods:**
  - `0` (`STORE` — uncompressed, **RECOMMENDED** for pre-compressed media and small metadata files)
  - `8` (`DEFLATE` — RFC 1951)
  - Archives containing unsupported compression methods **MUST** be rejected during validation and unpacking.
- **Encryption:** Encrypted ZIP entries are **FORBIDDEN** and **MUST** be rejected.

### 2.2 Deterministic Archive Construction

To guarantee reproducible builds and stable `archive_sha256` digests across machines, `xmp pack` implementations **MUST**:

1. Normalize all archive entry paths to UTF-8 with `/` separators and no leading `./` or `/`.
2. Sort all entries in strict byte-lexicographical UTF-8 order (`manifest.toml` MAY be placed first if explicitly documented by the packer, or sorted lexicographically; canonical `xmp pack` places `manifest.toml` at index 0 followed by remaining entries in strict UTF-8 lexicographical order so streaming inspectors read `manifest.toml` in the first ZIP block).
3. Normalize MS-DOS modification timestamps to `1980-01-01 00:00:00` (`date = 0x0021`, `time = 0x0000`) and omit host-specific UID/GID extra fields.
4. Normalize external Unix file mode attributes to `0100644` for regular files and `0100755` for shared libraries (`*.dll`, `*.so`, `*.asi`).

### 2.3 Path-Traversal & Extraction Security Rules

Validators, launchers, and runners **MUST** reject the entire `.xmp` archive before extracting any bytes if any ZIP central-directory entry violates any of the following rules:

- Entry path starts with `/` or `\`, contains `\`, or includes a Windows drive/device prefix (e.g., `C:`, `\\?\`, `CON`, `NUL`).
- Entry path contains `.` or `..` as a path segment, or contains NUL (`\x00`) or ASCII control characters (`0x00..0x1F`).
- Entry is a symbolic link (`S_IFLNK`), hard link, FIFO, or device node.
- Two entries collide under ASCII case-folding (e.g., `bin/Plugin.dll` and `bin/plugin.dll`), ensuring identical extraction semantics on NTFS, ext4, and APFS.
- Any entry referenced by `[[entrypoints]]` fails its declared `sha256` digest check.

### 2.4 Standard Archive Layout

```text
sample-package-1.2.0.xmp
├── manifest.toml                 # REQUIRED: Package metadata, permissions & entrypoints
├── LICENSE                       # RECOMMENDED: Full license text matching package.license
├── README.md                     # OPTIONAL: User-facing documentation (Markdown)
├── icon.png                      # OPTIONAL: Square PNG package icon (recommended 256x256)
├── config.schema.json            # OPTIONAL: JSON Schema for user-configurable settings
├── signature.minisig             # OPTIONAL: Detached Minisign signature over manifest.toml
├── bin/                          # Compiled native / legacy binary payloads
│   ├── pe-x86_64/                #   Win64 PE64 DLLs (.dll, .asi, .addon64)
│   └── elf-x86_64/               #   Linux x86_64 SysV ELF shared objects (.so)
├── scripts/                      # Portable Luau scripts (*.luau)
├── patches/                      # Declarative AOB/RVA byte-patch definitions (*.toml)
├── overlay/                      # Virtual filesystem loose-file overrides
└── assets/                       # Private plugin-owned textures, fonts, shaders, data
```

---

## 3. `manifest.toml` Specification (`schema_version = "1.0"`)

`manifest.toml` **MUST** be UTF-8 encoded TOML v1.0 at the root of the archive and **MUST** set `schema_version = "1.0"` as a top-level string field. Its normative JSON Schema equivalent is [`schema/manifest.v1.schema.json`](schema/manifest.v1.schema.json).

### 3.1 `[package]` — Identity & Provenance

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `id` | `String` | **Yes** | Globally unique reverse-namespace identifier matching `^[a-z0-9]+([_-][a-z0-9]+)*(\.[a-z0-9]+([_-][a-z0-9]+)*)+$` (e.g., `"acme.free-camera"`). |
| `name` | `String` | **Yes** | Human-readable display title (`1..=128` characters). |
| `version` | `String` | **Yes** | Semantic Version 2.0.0 string (e.g., `"1.2.0"`). |
| `license` | `String` | **Yes** | SPDX license identifier or expression (e.g., `"MIT"`, `"Apache-2.0 OR MIT"`). |
| `authors` | `Array<String>` | No | List of author names or handles. |
| `summary` | `String` | No | Concise single-line description (`<= 280` characters). |
| `repository` | `String` (URI) | No | Source control URL. |
| `homepage` | `String` (URI) | No | Project documentation or landing page URL. |
| `categories` | `Array<String>` | No | Discovery tags (e.g., `["gameplay", "camera", "ui"]`). |
| `update_url` | `String` (URI) | No | Static JSON release feed URL for launcher update checks. |

### 3.2 `[compatibility]` & 3-State Verdict Algorithm

```toml
[compatibility]
plugin_abi = "^1.0"
requires_graphics_api = "any" # "any" | "vulkan" | "d3d12_swapchain"

[compatibility.runners]
"sample-wine-harness" = ">=1.0.0"
"sample-native-harness" = ">=1.0.0"

[[compatibility.titles]]
title_id = "00000001"
game_versions = ["1.0.0", "1.1.0"]
image_sha256 = [
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
]
```

#### Fields

- `plugin_abi` (**REQUIRED**, `String`): SemVer requirement evaluated against the host runner's supported XMP ABI (`"1.0.0"` for v1.0 hosts; typically `"^1.0"`).
- `requires_graphics_api` (`String`, default `"any"`): `"any"` | `"vulkan"` | `"d3d12_swapchain"`. Plugins using `xmp.overlay.v1` SHOULD declare `"any"`, whereas raw backend hooks (e.g., a D3D12-only ReShade add-on) MUST declare their specific backend.
- `runners` (`Table<String, String>`, default `{}`): Map of runner name to SemVer version constraint. If empty, the package places no explicit runner-version restriction.
- `[[compatibility.titles]]` (`Array<Table>`, default `[]`):
  - `title_id` (**REQUIRED**, `String`): 8-character hexadecimal title identifier (case-insensitive, e.g. `"00000001"`) or `"*"` for title-agnostic utilities (such as telemetry HUDs).
  - `game_versions` (`Array<String>`, default `[]`): Tested title build strings (`"*"` matches any version).
  - `image_sha256` (`Array<String>`, default `[]`): Lowercase 64-hex-character SHA-256 digests of the pristine target executable (`target.exe`).

#### Normative 3-State Compatibility Verdict Algorithm

Given a target environment `(runner_name, runner_ver, host_abi_ver, active_gfx_api, title_id, game_ver, image_sha256)`, resolvers **MUST** compute one of three verdicts (`Incompatible`, `Compatible`, `Untested`) in exact precedence order:

1. **Hard Gate Checks (`Incompatible`):**
   - If `host_abi_ver` does not satisfy `compatibility.plugin_abi` -> **`Incompatible`**.
   - If `requires_graphics_api != "any"` and `requires_graphics_api != active_gfx_api` -> **`Incompatible`**.
   - If `compatibility.runners` contains `runner_name` and `runner_ver` fails that SemVer requirement -> **`Incompatible`**.
   - If `compatibility.titles` is non-empty and **no** entry has `entry.title_id == "*"` or `ascii_upper(entry.title_id) == ascii_upper(title_id)` -> **`Incompatible`**.
   - If at least one `[[entrypoints]]` slot fails to select a viable entrypoint for the runner's `(host_platform, runner_name, plane_targets)` (see §3.7) -> **`Incompatible`**.
2. **Exact Verification Checks (`Compatible`):**
   - Let `M` be the subset of `compatibility.titles` matching `title_id` (or `"*"`).
   - Runner match: `compatibility.runners` is empty **OR** `compatibility.runners[runner_name]` exists and matches `runner_ver`.
   - Title build match: `M` contains an entry where:
     - `entry.title_id == "*"` (universal tool), **OR**
     - `entry.image_sha256` contains `image_sha256`, **OR**
     - `entry.image_sha256` is empty AND `entry.game_versions` contains `game_ver` or `"*"`.
   - If both Runner match and Title build match hold -> **`Compatible`**.
3. **Fallback (`Untested`):**
   - Otherwise (for example: `runner_name` is a new conforming runner not listed in `compatibility.runners`, or the user installed a newer title patch whose `image_sha256` / `game_version` is not yet listed in `M`) -> **`Untested`**.
   - Launchers **MUST** block `Incompatible` packages, allow `Compatible` packages without warning, and allow `Untested` packages only when explicitly opted-in by user policy (`--allow-untested`).

### 3.3 `[dependencies]`, `[optional_dependencies]`, `[conflicts]`

Each table maps another package `id` to a SemVer version requirement string:

- `[dependencies]`: Every listed package **MUST** be enabled in the active profile and satisfy the SemVer range; missing or unsatisfied dependencies abort resolution.
- `[optional_dependencies]`: Not required to be installed; however, if an optional dependency **is** enabled in the active profile, its version **MUST** satisfy the constraint and an implicit load-after edge (`dependency -> dependent`) is added unless overridden by explicit `before`.
- `[conflicts]`: If any active package matches a listed package `id` and falls within its SemVer range, resolution **MUST** fail with a conflict diagnostic naming both packages.

### 3.4 `[load_order]` — Stages & Deterministic Topological Sort

```toml
[load_order]
stage = "post_init" # "pre_loader" | "post_loader" | "post_init" | "runtime"
before = ["acme.telemetry-hud"]
after = ["acme.core-library"]
```

Packages execute across four strictly ordered lifecycle stages:

1. `pre_loader`: Before guest PE relocations, TLS setup, or import descriptor binding; declarative `patch_toml` mutations and `xmp.loader.v1` pristine scans execute here.
2. `post_loader`: After guest image mapping and import binding, prior to guest CRT / `DllMain` / title entry execution.
3. `post_init`: After guest runtime and core subsystems initialize, before interactive world/frame loop begins (default stage).
4. `runtime`: Asynchronous or hot-reloadable runtime overlays and scripts attached during steady-state execution.

**Ordering Algorithm:** Within each `stage`, the resolver constructs a directed graph from `[dependencies]`, active `[optional_dependencies]`, `after` (`target -> self`), and `before` (`self -> target`) edges restricted to packages in the same `stage`. Cycles **MUST** be rejected as a hard resolution error. Tie-breaking among zero-in-degree nodes **MUST** use Kahn's algorithm with a min-heap ordered by ASCII `package.id`, producing 100% deterministic load sequences.

### 3.5 `[permissions]` — Capability Model

| Permission Key | Type | Default | Ungated Host Capabilities / Services |
| :--- | :--- | :---: | :--- |
| `memory_patch` | `bool` | `false` | Declarative `patch_toml`, `xmp.loader.v1::queue_code_patch`, `xmp.hooks.v1::chain_detour` |
| `native_invoker` | `bool` | `false` | `xmp.loader.v1::find_pattern_pristine`, guest symbol/native function invocation |
| `input_capture` | `bool` | `false` | `xmp.input.v1` (`register_pad_filter`, `set_input_captured`) |
| `overlay_ui` | `bool` | `false` | `xmp.overlay.v1` (textures & `Present` draw-list submission) |
| `display_hdr` | `bool` | `false` | `xmp.display.v1` (`set_hdr_override`) |
| `vfs_loose_file` | `bool` | `false` | `vfs_overlay` mounts & `xmp.vfs.loose_file.v1` |
| `vfs_pack_entry` | `bool` | `false` | `xmp.vfs.pack_entry.v1` (virtualized archive entry overrides) |
| `save_mutation` | `bool` | `false` | `xmp.cosave.v1::write_blob` and isolated modded save profile routing |
| `network` | `bool` | `false` | Outbound socket access (enforced by launcher warnings and sandboxed runners) |
| `host_fs` | `String` | `"none"` | `"none"` \| `"plugin_data_only"` \| `"unrestricted"` |

If a plugin calls `host->query_service(...)` for a service whose corresponding permission is `false` in `manifest.toml`, the runner **MUST** deny the request with `XMP_ERR_PERMISSION_DENIED` (`-8`) (or `XMP_ERR_NOT_SUPPORTED` if the runner lacks the subsystem). `xmp.config.v1` and `xmp.tick.v1` are baseline safe services available to all initialized plugins.

### 3.6 `[[keybinds]]` & Launcher Keybind Collision Arbitration

```toml
[[keybinds]]
id = "toggle_freecam"
label = "Toggle Free Camera"
default = "F6"
chord_gamepad = "LB+RThumb"
description = "Detaches or restores the active gameplay camera rig."
```

- `id` (**REQUIRED**): Lowercase snake_case identifier (`^[a-z0-9_]+$`) queried via `xmp.config.v1::get_keybind`.
- `label` (**REQUIRED**): Human-readable action name shown in the launcher's unified Controls UI.
- `default` (**REQUIRED**): Canonical keyboard chord (`[Ctrl+][Alt+][Shift+][Super+]<Key>`).
- `chord_gamepad` (Optional): Canonical gamepad chord (`+`-joined button tokens matching `xmp.input.v1` names: `LB`, `RB`, `LThumb`, `RThumb`, `Start`, `Back`, `DPadUp`, `DPadDown`, `DPadLeft`, `DPadRight`, `A`, `B`, `X`, `Y`).
- `description` (Optional): Tooltip explanation.

**Collision Arbitration Rules:**
1. Launchers **MUST** collect all `[[keybinds]]` across enabled packages alongside runner-reserved hotkeys (e.g., screenshot, frame Hud, pause).
2. If two bindings normalize to the same `(modifiers, key_code)` or identical `chord_gamepad`, the launcher **MUST** surface a non-destructive collision badge in the UI and allow per-profile user remapping stored outside the `.xmp` archive.
3. In unattended CLI resolution (`xmp resolve`), runner-reserved hotkeys take highest priority, followed by packages earlier in resolved load order; colliding lower-priority bindings either receive user overrides from `profile_overrides.toml` or emit a structured warning.
4. Plugins **MUST** read their active keybind through `xmp.config.v1::get_keybind` rather than hardcoding scan codes so user remaps take effect without recompiling the plugin.

### 3.7 `[[entrypoints]]` & Deterministic Per-`slot` Selection Rules

An `.xmp` package declares one or more `[[entrypoints]]` entries grouped by logical **`slot`**. Each unique `slot` represents one functional component of the mod (for example, `slot = "camera"` or `slot = "hud_overlay"` plus `slot = "camera_patches"`).

| Field | Type | Allowed Values / Format |
| :--- | :--- | :--- |
| `slot` | `String` | `^[a-z0-9][a-z0-9_-]*$` — Logical component group identifier. |
| `kind` | `String` | `"native_guest"` \| `"vise_asi"` \| `"raw_pe_dll"` \| `"script_luau"` \| `"patch_toml"` \| `"vfs_overlay"` \| `"reshade_addon"` |
| `abi` | `String` | `"xmp-c11-v1"` \| `"vise-v1.1"` \| `"raw-pe-dll"` \| `"vise-luau-v1"` \| `"declarative-v1"` |
| `plane` | `String` | `"guest"` \| `"host_renderer"` \| `"launcher"` \| `"portable"` |
| `targets` | `Array<String>` | Non-empty subset of `["pe-x86_64", "elf-x86_64", "*"]` |
| `platforms` | `Array<String>` | Subset of `["windows", "linux", "*"]` (default `["*"]`) |
| `runners` | `Array<String>` | Runner IDs or `["*"]` (default `["*"]`) |
| `priority` | `Integer` | Signed integer preference weight (default `0`; higher wins) |
| `path` | `String` | Safe relative archive path (e.g. `"bin/pe-x86_64/mod.dll"`) |
| `sha256` | `String` | 64-character lowercase hex SHA-256 of the file at `path` (for `vfs_overlay` directories, SHA-256 over canonical sorted `"relpath\0sha256\n"` manifest of directory contents) |

#### Deterministic Per-`slot` Multi-Platform Selection Algorithm

For **every** distinct `slot` declared in `[[entrypoints]]`, the resolver **MUST** select **exactly one** winning entrypoint for the target execution environment `(host_platform, runner_name, guest_target, host_renderer_target)`:

1. **Determine Effective Binary Target per Candidate Entrypoint:**
   - If `candidate.plane == "guest"`, required binary target is `T = guest_target` (e.g., `"pe-x86_64"` under both Windows and Linux+Wine harnesses, or `"elf-x86_64"` on native Linux recompiled/translated guest harnesses).
   - If `candidate.plane == "host_renderer"`, required binary target is `T = host_renderer_target` (e.g., `"elf-x86_64"` for a Linux host Vulkan backend even when `guest_target == "pe-x86_64"`!).
   - If `candidate.plane == "launcher"`, required binary target is the launcher's native target.
   - If `candidate.plane == "portable"`, required binary target is `"*"`.
2. **Filter Viable Candidates:** Retain candidates where:
   - `candidate.platforms` contains `host_platform` or `"*"`, **AND**
   - `candidate.runners` contains `runner_name` or `"*"`, **AND**
   - `candidate.targets` contains `T` or `"*"`, **AND**
   - The runner supports `(candidate.kind, candidate.abi)` on `candidate.plane`.
3. **Zero Viable Candidates:** If any `slot` yields zero viable candidates, the package is **`Incompatible`** with the target environment (all declared slots are mandatory components of the package).
4. **Rank Viable Candidates (Highest Tuple Wins):**
   Rank remaining candidates in descending order by the tuple:
   1. `priority` (higher integer wins, e.g., `100 > 10`).
   2. `runner_specificity`: `1` if `candidate.runners` explicitly names `runner_name`, else `0` (`"*"`).
   3. `target_specificity`: `1` if `candidate.targets` explicitly names `T` (`"pe-x86_64"` or `"elf-x86_64"`), else `0` (`"*"`).
   4. `platform_specificity`: `1` if `candidate.platforms` explicitly names `host_platform`, else `0` (`"*"`).
   5. Negative manifest declaration index `-index` (first declared in `manifest.toml` wins any remaining exact tie).

This enables a single `.xmp` package (such as [`examples/multi-platform-camera/manifest.toml`](examples/multi-platform-camera/manifest.toml)) to ship a `priority = 100` `pe-x86_64` DLL for Windows/Wine guests, a `priority = 100` `elf-x86_64` `.so` for native Linux guests, and a `priority = 10` `script_luau` `targets = ["*"]` universal fallback.

### 3.8 `[settings]` — Schema-Driven Configuration

```toml
[settings]
schema = "config.schema.json"

[settings.defaults]
move_speed = 12.5
invert_pitch = false
```

- `schema`: Relative archive path to a JSON Schema Draft 2020-12 document describing types, ranges, titles, and UI widgets for user settings. Launchers auto-generate per-mod settings panels directly from `config.schema.json`.
- `defaults`: Key-value table of baseline values. Launchers merge `settings.defaults` with user profile overrides, validate the merged object against `config.schema.json`, write the frozen result into `plugins.lock.json` (`resolved_settings`), and expose values to the plugin via `xmp.config.v1`.

---

## 4. Declarative `patches/*.toml` Format & Two-Phase Atomic Application

Data-only frame-rate unlockers, aspect-ratio tweaks, and constant overrides SHOULD use declarative `patch_toml` entrypoints (`abi = "declarative-v1"`) instead of shipping arbitrary native executable code. Declarative patch entrypoints require `permissions.memory_patch = true`.

### 4.1 Syntax & Fields

```toml
schema_version = "1.0"

[[patches]]
name = "unlock_simulation_tick_clamp"
pattern = "F3 0F 10 05 ?? ?? ?? ?? 0F 2F C1 76 08"
offset = 11
expect = "7608"
write  = "9090"

[[patches]]
name = "override_default_fov_scalar"
rva = 0x014A2B10
offset = 0
expect = "0000B442"
write  = "0000D242"
```

Each `[[patches]]` record defines:

| Field | Type | Required | Semantics |
| :--- | :--- | :---: | :--- |
| `name` | `String` | **Yes** | Unique identifier within the patch file for diagnostics and provenance hashing. |
| `pattern` | `String` | XOR `rva` | Space-separated uppercase/lowercase hex byte pattern with `??` full-byte wildcards. Matched against **pristine** pre-loader PE bytes. Must match **uniquely** (0 matches or `>= 2` matches **MUST** fail validation). |
| `rva` | `Integer` | XOR `pattern` | Non-negative Relative Virtual Address from `main_image_base`. **MUST NOT** be combined with `pattern`. |
| `offset` | `Integer` | No (`0`) | Signed byte offset added to the matched `pattern` RVA (or `rva`) to compute `target_rva = base_rva + offset`. |
| `expect` | `String` | **Yes** | Even-length hexadecimal byte string expected at `[target_rva .. target_rva + len)` in the pristine PE image. |
| `write` | `String` | **Yes** | Even-length hexadecimal replacement bytes. `len(write)` **MUST** equal `len(expect)` and be `>= 1`. |

### 4.2 Two-Phase Atomic Interval-Checked Application

Runners **MUST** apply all declarative `patches/*.toml` entries and `xmp.loader.v1::queue_code_patch` requests using a strict two-phase transaction against the **pristine on-disk PE byte snapshot**:

1. **Phase 1 — Pristine Resolution, Verification & Interval Conflict Check (No Memory Mutated):**
   - For each patch $p_i$, resolve `target_rva` against the immutable pristine PE buffer captured prior to any loader TLS, import table, or descriptor rewrites.
   - Verify bounds: $0 \le \text{target\_rva}$ and $\text{target\_rva} + \text{len}_i \le \text{main\_image\_size}$, and confirm the target range resides inside a mapped PE section within `[image_base .. image_end)`. Out-of-range patches fail with `XMP_ERR_OUT_OF_BOUNDS`.
   - Compare pristine bytes `[target_rva .. target_rva + len_i)` against `expect`. Any mismatch fails with `XMP_ERR_CONFLICT` (indicating an incompatible binary revision).
   - Construct half-open intervals $I_i = [\text{target\_rva}_i, \text{target\_rva}_i + \text{len}_i)$ across all active packages. Sort intervals by start RVA and check adjacent pairs: if $I_a \cap I_b \ne \emptyset$ and the overlapping byte slice of `write_a` differs from `write_b`, abort the entire transaction with `XMP_ERR_CONFLICT` naming both `package_id` and `patch.name`. (Identical idempotent writes on overlapping bytes MAY be coalesced with a debug log).
2. **Phase 2 — Atomic Memory Commit:**
   - Only if **every** patch passes Phase 1, temporarily adjust page protections on affected guest pages, copy all `write` payloads into `[image_base + target_rva]`, flush instruction caches (`FlushInstructionCache` / `__builtin___clear_cache`), and restore original executable/read-only section protections before guest entry begins.
   - If Phase 1 fails for any patch in a hard-enabled package, **zero** bytes of guest memory are mutated.

---

## 5. Standardized Launcher-to-Runner Lockfile `plugins.lock.json`

Launchers decouple package management, dependency SAT/DAG solving, keybind arbitration, and settings validation from runtime execution by emitting a self-contained JSON document (`plugins.lock.json`, schema [`schema/plugins-lock.v1.schema.json`](schema/plugins-lock.v1.schema.json)) and invoking the runner with:

```bash
<runner-binary> --plugin-plan /abs/path/to/plugins.lock.json [runner-args...]
```

Runners **MUST NOT** need to parse `.xmp` ZIP files or solve SemVer dependency graphs at startup when `--plugin-plan` is supplied; they simply verify payload `sha256` digests (or trust verified staging), enforce runtime permission gates, and load `packages[]` in exact array order.

### 5.1 Wine `/` -> `Z:\` Cross-Plane Path Projection Rules

On Linux hosts executing a Win64 `pe-x86_64` guest inside Wine (`runner.host_platform == "linux"` and `runner.wine_guest_pe == true`):

1. Every directory and selected entrypoint in `plugins.lock.json` carries **both** a native host POSIX path (`*_host` / `host_path`) and, whenever `plane == "guest"` or `plane == "portable"`, a guest Win32 path (`*_guest` / `guest_path`).
2. Canonical POSIX-to-Wine Z-drive projection:
   - Resolve the POSIX path to a canonical absolute path `/a/b/c.dll` (no relative segments, no unresolved symlinks escaping staging).
   - Replace leading `/` with `Z:\` and replace every subsequent `/` with `\`, yielding `Z:\a\b\c.dll`.
3. **Plane Routing:**
   - Entrypoints with `plane == "host_renderer"` and `target == "elf-x86_64"` are loaded by the Linux host renderer process via `dlopen(host_path, RTLD_NOW | RTLD_LOCAL)` and receive POSIX `plugin_root_dir_host` / `plugin_data_dir_host` in `xmp_host_v1_t`.
   - Entrypoints with `plane == "guest"` and `target == "pe-x86_64"` are loaded inside the Wine guest process via isolated `LoadLibraryExW(guest_path, ...)` and receive Win32 `plugin_root_dir_guest` / `plugin_data_dir_guest` in `xmp_host_v1_t`.

### 5.2 Tamper-Evident `plugin_state` & `state_sha256` Provenance Stamp

To protect automated regression suites, leaderboards, and performance benchmark databases from accidental mod contamination:

- `plugin_state` **MUST** equal `"VANILLA"` if and only if `packages`, `resolved_patches`, and `vfs_mounts` are all empty (`len == 0`).
- If **any** package, code patch, hook, script, or VFS mount is active, `plugin_state` **MUST** equal `"MODDED"`.
- `state_sha256` **MUST** be computed as the lowercase hexadecimal SHA-256 digest over the canonical UTF-8 byte stream:
  ```text
  xmp-lock-state-v1\n
  plugin_state=<VANILLA|MODDED>\n
  title_id=<UPPER_8_HEX>\n
  image_sha256=<64_LOWER_HEX>\n
  pkg:<id>@<version>:<archive_sha256>:ep=<slot>:<sha256>,...\n
  patch:<package_id>:<name>:<rva>:<write_hex>\n
  vfs:<package_id>:<virtual_prefix>:<priority>\n
  ```
  (with `pkg:`, `patch:`, and `vfs:` lines emitted in deterministic execution order).

---

## 6. The 9 Normative Harness Safety Invariants

Every conforming XMP v1.0 runner and launcher **MUST** uphold all nine engineering safety invariants below.

### Invariant 1 — Execution Plane vs Binary Target Distinction (`Wine pe-x86_64` vs `Linux elf-x86_64`)

Host operating system (`platforms = ["linux"]`) **MUST NEVER** be conflated with binary ABI target (`targets = ["pe-x86_64"]` vs `["elf-x86_64"]`). In hybrid Xbox-to-PC harnesses running a Win64 PE guest under Wine on Linux while delegating GPU translation/presentation to a native Linux ELF Vulkan library (`lib*.so`), the guest plane has target `pe-x86_64` while the `host_renderer` plane has target `elf-x86_64`. Entrypoint resolution (§3.7) and path projection (§5.1) **MUST** evaluate `(plane, target)` independently per slot.

### Invariant 2 — Pristine-Image AOB Scanning Before Loader Rewrites

Runners frequently patch PE TLS directories, thunk tables, exception tables, or import descriptors during custom image loading. If plugins scan in-memory sections after loader mutation, legitimate AOB signatures spanning TLS or import displacements fail unpredictably across runner versions. Runners **MUST** retain an immutable copy (or read-only file mapping) of the pristine on-disk PE sections and route `patch_toml` pattern matching and `xmp.loader.v1::find_pattern_pristine` exclusively against those pristine bytes.

### Invariant 3 — Two-Phase Interval-Checked Patching & Managed Hook Chaining

Direct unlocked `VirtualProtect` + `memcpy` races across multiple `.asi` mods cause instruction tearing and crash-on-boot bugs. All declarative patches and `xmp.loader.v1::queue_code_patch` calls **MUST** execute through the two-phase interval-checked transaction (§4.2), and runtime function hooks **MUST** chain cooperatively via `xmp.hooks.v1::chain_detour` in deterministic topological load order (unwinding in reverse load order on shutdown).

### Invariant 4 — VEH GPU Write-Watch Priority Protection & `[image_base .. image_end)` Bounds

Xbox-to-PC harnesses commonly install Vectored Exception Handlers (VEH) or `UFFDIO_WRITEPROTECT` / `PAGE_GUARD` write-watches over guest unified-memory arenas to track CPU-to-GPU buffer uploads and coherent texture mutations.
1. Runners **MUST** register their internal memory/GPU write-watch handlers at highest priority (`AddVectoredExceptionHandler(1, ...)` / early signal chain) and guard against plugins usurping first-chance page-fault handling on GPU-tracked arenas.
2. Code patches and detours queued via `xmp.loader.v1` or `xmp.hooks.v1` **MUST** be strictly bounds-checked to `[main_image_base .. main_image_base + main_image_size)` (rejecting any mutation targeting unified GPU heaps or unmapped regions with `XMP_ERR_OUT_OF_BOUNDS`).

### Invariant 5 — Guest TLS & Fiber Affinity for Guest Callbacks

Title engine code relies heavily on guest Win64 TEB (`gs:[0x58]` `ThreadLocalStoragePointer`) slots and custom fiber schedulers. Invoking guest engine functions from an arbitrary Linux host pthread or uninitialized background thread causes immediate TLS null-dereference faults. Runners **MUST** dispatch `xmp.tick.v1` and `xmp.input.v1` callbacks exclusively on threads whose guest TEB and static TLS slots are validly initialized for the target title image, and calls violating thread affinity **MUST** return `XMP_ERR_WRONG_THREAD`.

### Invariant 6 — Split VFS Capability Model (`vfs_loose_file` vs `vfs_pack_entry`)

Redirecting loose OS file opens (`CreateFileW` / `NtOpenFile`) has fundamentally different performance, caching, and streaming invariants than splicing compressed entries inside multi-gigabyte title pack archives or direct-storage chunk streams. XMP splits VFS capabilities into two distinct permissions and services:
- `permissions.vfs_loose_file` -> `"xmp.vfs.loose_file.v1"` (zero-copy host path redirection and `overlay/` directory mounts).
- `permissions.vfs_pack_entry` -> `"xmp.vfs.pack_entry.v1"` (hash-indexed pack entry file/stream overrides).
Runners supporting only loose-file redirection **MUST** report `XMP_ERR_NOT_SUPPORTED` for `xmp.vfs.pack_entry.v1` rather than silently dropping pack overrides.

### Invariant 7 — Tamper-Evident `VANILLA` / `MODDED` Telemetry Stamping

Runners **MUST** record `plugin_state` (`"VANILLA"` or `"MODDED"`) and `state_sha256` from `plugins.lock.json` (plus mark `plugin_state = "MODDED"` if any legacy ad-hoc DLL/script flag was passed outside `plugins.lock.json`) into every log header, crash dump, frame-time telemetry report, and benchmark summary artifact. Benchmark submission gates **MUST** reject `"MODDED"` runs from baseline `"VANILLA"` performance comparisons unless explicitly tagged as a mod benchmark.

### Invariant 8 — Sidecar Co-Saves & Isolated Modded Save Profiles

Mods that persist custom state or alter progression/inventory tables can permanently corrupt vanilla cloud or local save files when the mod is later uninstalled.
1. Auxiliary plugin data **MUST** be persisted via `"xmp.cosave.v1"` (`read_blob` / `write_blob`), which writes atomic `<slot_id>.<package_id>.xmpcosave` sidecar blobs alongside the active save slot without altering the title's binary save container.
2. Any package declaring `permissions.save_mutation = true` **MUST** cause the launcher/runner to set `title.save_profile_mode = "isolated_modded_profile"` (redirecting title save writes to a separate modded profile directory) unless the user explicitly overrides profile isolation.

### Invariant 9 — Isolated `AddDllDirectory` + `LoadLibraryExW` Loading & CRT Import Linting

Dropping dependency DLLs next to `target.exe` causes DLL search-order hijacking and Visual C++ / MinGW CRT symbol collisions across mods.
1. For each Win64 PE plugin, the runner **MUST** register the plugin's isolated `bin/pe-x86_64` directory via `AddDllDirectory` and load the entrypoint using `LoadLibraryExW(guest_path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` (and `RTLD_LOCAL` on ELF `dlopen`).
2. `xmp lint` **MUST** inspect PE/ELF import tables using static object analysis to warn on debug CRTs (`vcruntime140d.dll`, `ucrtbased.dll`), hardcoded absolute paths, unpermitted network imports (`ws2_32.dll`, `winhttp.dll` without `permissions.network = true`), or dangerous raw process-injection APIs (`WriteProcessMemory`, `CreateRemoteThread`).

---

## 7. Normative C11 / C++20 ABI & Service Vtables (`v1.0`)

The complete normative C11 and C++20 declarations live in [`include/xmp_abi.h`](include/xmp_abi.h) and [`include/xmp_services.h`](include/xmp_services.h).

### 7.1 Binary Layout & Calling Convention

- **C11 & C++20 Compatibility:** Headers depend strictly on `<stdint.h>`, `<stddef.h>`, and `<stdbool.h>`. All enum-backed ABI parameters (`xmp_status_t`, `xmp_log_level_t`, `xmp_lifecycle_event_t`) use fixed-width `int32_t` typedefs to eliminate C/C++ `enum` size ambiguity.
- **Calling Convention:** `XMP_CALL` expands to `__cdecl` on `_WIN32` / `__CYGWIN__` (standard Microsoft x64 ABI on `pe-x86_64`) and default System V AMD64 ABI on `elf-x86_64`.
- **Struct Extensibility:** `xmp_host_v1_t` and every service vtable begin with:
  ```c
  uint32_t size;
  uint16_t version_major; /* abi_major on xmp_host_v1_t */
  uint16_t version_minor; /* abi_minor on xmp_host_v1_t */
  void    *ctx;
  ```
  Minor ABI revisions (`1.1`, `1.2`, ...) **MUST** only append fields to the end of v1 structs and increment `size` and `minor`. Plugins **MUST** validate `xmp_host_compatible(host, 1, 0)` in `xmp_plugin_init` and `xmp_service_compatible(vtable, sizeof(...), 1, 0)` after `query_service`.

### 7.2 Plugin Lifecycle Exports

Every `abi = "xmp-c11-v1"` shared library exports two C symbols:

- `xmp_status_t XMP_CALL xmp_plugin_init(const xmp_host_v1_t *host)`:
  Invoked once when the package's `[load_order].stage` is reached. Returning `XMP_OK` (`0`) marks the plugin active; returning any negative `xmp_status_t` aborts initialization for that plugin (and Runner MUST NOT invoke `xmp_plugin_shutdown` for a plugin whose `xmp_plugin_init` returned non-`XMP_OK`).
- `void XMP_CALL xmp_plugin_shutdown(void)`:
  Invoked in strict reverse initialization order prior to runner teardown or hot-unload. The plugin **MUST** unregister all active hooks, tick callbacks, pad filters, and overlay textures/callbacks before returning.

*(Note: Win64 PE plugins targeting `xmp-c11-v1` **MUST NOT** perform heavy hooking, thread creation, or `LoadLibrary` work inside `DllMain`; all initialization belongs in `xmp_plugin_init`.)*

### 7.3 Summary of v1.0 Capability Service Vtables

| Service Identifier | C Vtable Type | Required Permission | Primary Operations |
| :--- | :--- | :--- | :--- |
| `"xmp.loader.v1"` | `xmp_loader_service_v1_t` | `native_invoker` / `memory_patch` | `main_image_base`, `main_image_size`, `find_pattern_pristine`, `queue_code_patch` |
| `"xmp.hooks.v1"` | `xmp_hooks_service_v1_t` | `memory_patch` | `chain_detour`, `remove_detour`, `register_lifecycle` |
| `"xmp.config.v1"` | `xmp_config_service_v1_t` | *(baseline)* | `get_bool`, `get_i64`, `get_f64`, `get_string`, `get_keybind` |
| `"xmp.tick.v1"` | `xmp_tick_service_v1_t` | *(baseline)* | `register_tick`, `unregister_tick` (guest-TLS-safe thread) |
| `"xmp.input.v1"` | `xmp_input_service_v1_t` | `input_capture` | `register_pad_filter` (in-place `xmp_pad_state_t` mutation/masking), `unregister_pad_filter`, `set_input_captured` |
| `"xmp.overlay.v1"` | `xmp_overlay_service_v1_t` | `overlay_ui` | `create_texture_rgba8`, `update_texture_rgba8`, `destroy_texture`, `register_draw_callback` (`xmp_vertex_2d_t` / `xmp_draw_cmd_t` composited in Vulkan or D3D12 `Present`) |
| `"xmp.display.v1"` | `xmp_display_service_v1_t` | `display_hdr` | `set_hdr_override` (`xmp_hdr_config_t`), `get_display_info` |
| `"xmp.vfs.loose_file.v1"` | `xmp_vfs_loose_file_service_v1_t` | `vfs_loose_file` | `mount_overlay_dir`, `redirect_file`, `unmount` |
| `"xmp.vfs.pack_entry.v1"` | `xmp_vfs_pack_entry_service_v1_t` | `vfs_pack_entry` | `override_entry_file`, `override_entry_stream`, `remove_override` |
| `"xmp.cosave.v1"` | `xmp_cosave_service_v1_t` | `save_mutation` (for `write_blob`) | `read_blob`, `write_blob` |
