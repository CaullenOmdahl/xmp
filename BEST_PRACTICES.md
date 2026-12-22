# XMP Mod Authoring & Security Best Practices

This guide summarizes how community mods commonly interact with console-to-PC compatibility runners today, maps those patterns onto the least-privileged **XMP v1.0** mechanisms, and documents concrete security, sandboxing, build-provenance, and legal (DMCA/license) best practices.

---

## 1. How Current Mods Interact with the Game

Across a survey of ~300+ open-source community mods targeting desktop compatibility runners, implementations fall into **four distinct interaction tiers**:

| Interaction Pattern | Typical Share | Primary Languages | Common Use Cases | Main Risks Without XMP |
| :--- | :---: | :--- | :--- | :--- |
| **1. Native In-Process Hooks (`.asi` / `cdylib` DLL)** | ~60% | C++ (~33%), Rust (~28%) | Mod menus, freecams, trainers, DX12/Vulkan overlays, input remappers, gameplay fixes | Unsandboxed full OS user privileges; raw `VirtualAlloc` inline-hook collisions; silent hotkey/Present conflicts; OS/API lock-in; unverified prebuilt binaries |
| **2. Out-of-Process Launchers & Bridges** | ~21% | C++, Rust, C#, Python, TS | Desktop launchers, mod managers, companion/mobile bridges, multiplayer relays, radio/audio streams | Direct mutation of title directories; unverified installer scripts; bundled prebuilt binaries; ad-hoc config formats |
| **3. Sandboxed Scripts (`Luau` / Script Hosts)** | ~10% | Luau, Lua | Gameplay tweaks, HUD/subtitle helpers, radio integrations, lightweight trainers | Fragmented script-host ABIs across runners; missing dependency/conflict resolution |
| **4. Declarative Patches & Data/Asset Overlays** | ~9% | TOML, JSON, HLSL, loose files | Byte/AOB fixes, localization, clothing/outfit tweaks, shader/ReShade presets | Overlapping byte patches corrupting code; accidental redistribution of extracted game assets (DMCA risk) |

> **Key takeaway:** Over **60% of current mods** ship as native C++/Rust DLLs solely because runners lacked a narrow, cross-runner plugin ABI. Many of those mods (freecams, HUD overlays, input filters, small gameplay tweaks) do **not** inherently need arbitrary OS, filesystem, or network access — they only reach for inline memory hooks and Win32 APIs because no host service vtable existed.

---

## 2. Choose the Least-Privileged XMP Tier

Always pick the **lowest-privilege** entrypoint ABI in `manifest.toml` that can accomplish your mod's goal:

```text
Least Privileged (Preferred)
  1. declarative-v1   — AOB/RVA byte patches + VFS loose-file overlays (no executable code)
  2. vise-luau-v1     — Portable sandboxed Luau scripts (cross-OS, zero raw memory/OS access)
  3. xmp-c11-v1       — Native C11/C++20/Rust plugin using capability-gated XMP service vtables
  4. raw-pe-dll       — Legacy unmodified .asi/.dll wrapper (migration bridge only; avoid for new mods)
Most Privileged (Last Resort)
```

### Mapping Common Mod Types to XMP Services
- **2D HUDs, menus, subtitles, debug overlays:** Use `xmp.overlay.v1` instead of hooking `IDXGISwapChain::Present` or Vulkan `vkQueuePresentKHR` directly. One implementation works on both D3D12 and Vulkan without hook-chain collisions.
- **Controller/keyboard remapping & hotkeys:** Declare user-rebindable chords in `[[keybinds]]` and filter inputs via `xmp.input.v1` instead of installing global `SetWindowsHookEx` or polling `GetAsyncKeyState` from background threads.
- **Byte fixes & small code patches:** Use declarative `patches/*.toml` (or `xmp.loader.v1::queue_code_patch`) with `expect` byte guards so the runner verifies pristine bytes and rejects overlapping patches atomically — never call `VirtualProtect` + `memcpy` blindly at runtime.
- **Multi-platform camera / gameplay mods:** Provide a `vise-luau-v1` fallback alongside native `pe-x86_64` / `elf-x86_64` targets under a single `slot` (see [`examples/multi-platform-camera/manifest.toml`](examples/multi-platform-camera/manifest.toml)).
- **Persistent mod state:** Store mod data in sidecar co-saves (`xmp.cosave.v1`) or isolated modded save profiles rather than mutating vanilla save slots in place.

---

## 3. Security & Trust-Surface Best Practices

Native `.asi` / `.dll` / `.so` plugins execute **unsandboxed** inside the host process with the user's full OS privileges (filesystem, network, credentials, browser profiles, SSH keys). Minimizing a mod's capability surface is the #1 way to earn user trust and pass automated security audits.

### Do
- **Keep gameplay/UI mods strictly offline:** Do not link `WinHttp`, `WinInet`, `reqwest`, `curl`, or raw sockets into an in-process mod DLL unless networking is the mod's core feature (e.g., multiplayer or an explicit audio stream).
- **Avoid built-in update checkers and `ShellExecuteW` inside native DLLs:** Users already discover updates via GitHub, launchers, and mod catalogs. Removing `WinHttp` + `ShellExecuteW` eliminates both outbound network and shell-execution capabilities from the binary — and removes a high-value supply-chain/account-takeover vector.
- **Request minimal `[permissions]`:** Only declare the exact XMP capabilities your plugin calls (`overlay`, `input`, `tick`, `cosave`, etc.). Runners enforce `[permissions]` inside `host->query_service(...)`.
- **Keep hooks in-process and bounded:** If a native mod must use inline hooks, keep trampoline allocations strictly in-process (`VirtualAlloc` within `[image_base .. image_end)` or via `xmp.loader.v1`). Never use cross-process injection primitives (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `LD_PRELOAD`) or obfuscated/piped script execution (`eval(base64...)`, `Invoke-Expression`, `curl | sh`).
- **Design for OS sandboxing:** Avoid reading or writing paths outside your mod's XMP config/co-save directories so the runner can jail the entire process cleanly:
  - **Linux:** `bwrap` (Bubblewrap) / Landlock / Flatpak with `--unshare-net`, read-only title directory, and an isolated `$HOME`.
  - **Windows:** AppContainer, low-privilege dedicated user account + Windows Firewall outbound block, or Sandboxie-Plus compartment box.

---

## 4. Source-Only Repos & Verifiable Releases

Even if your public source code is 100% clean, users downloading a prebuilt `.asi`/`.dll`/`.xmp` binary face a **source-to-binary trust gap**: a `SHA256SUMS.txt` uploaded manually only proves download integrity, not that the binary was compiled from the audited source commit without modifications.

### Best Practices
1. **Keep Git repositories source-only:** Never commit compiled `.asi`, `.dll`, `.exe`, `.so`, `.dylib`, or `.zip` binaries into your Git tree. Commit only source code, build scripts, manifests, and schemas.
2. **Build deterministically with `xmp pack`:** `xmp pack` normalizes timestamps, permissions, and entry order so identical source inputs produce byte-identical `.xmp` archives.
3. **Publish release artifacts from CI with build-provenance attestations:** Build and pack releases in automated CI (e.g., GitHub Actions with `actions/attest-build-provenance`) so users and launchers can cryptographically verify that a `.xmp` release artifact was built from a specific public commit.
4. **Always include a standard SPDX `LICENSE` file:** Place a recognized license (`MIT`, `Apache-2.0`, `GPL-3.0-or-later`, etc.) at the repository root and ensure manifest dependencies do not conflict with your declared license.

---

## 5. DMCA & Asset-Policy Hygiene

A frequent cause of repository takedowns and validator failures is accidentally tracking copyrighted title assets inside a public mod repository.

- **Never commit extracted or captured game assets:** Do not track `.rpf`, `.pak`, `.xvd`, `.dds`, `.bnk`, `.wem`, `.bik`, `.bk2`, or bulk collections of extracted/captured vehicle thumbnails, weapon art, audio clips, or proprietary SDK headers (`d3d12_xs.h`, `xg_xs.h`, etc.) in Git.
- **Generate or cache previews locally at runtime:** If a mod menu displays vehicle/weapon thumbnails or icons, render/cache them on the user's machine from their own local installation (or ship original clean-room vector/text icons) rather than bundling publisher artwork in the repo.
- **Keep binary tables transparent:** Avoid opaque `.bin` data blobs with unverified provenance; prefer human-readable source/TOML/JSON or document how a lookup table is deterministically generated.

---

## 6. Quick Migration Checklist (Loose `.asi` → Clean XMP Package)

1. **Remove committed binaries & game assets** from Git (`.asi`, `.dll`, `.pak`, captured thumbnails) and add a root `LICENSE`.
2. **Strip unnecessary OS capabilities** (built-in HTTP update checkers, `ShellExecuteW`, hardcoded host paths).
3. **Wrap or port to XMP:**
   - Fast path: package the existing plugin with `abi = "raw-pe-dll"` (see [`examples/legacy-raw-dll/manifest.toml`](examples/legacy-raw-dll/manifest.toml)) to gain zero-mutation staging, keybind arbitration, and `VANILLA`/`MODDED` stamping immediately.
   - Recommended path: port overlays/inputs/patches to `xmp-c11-v1` (or `vise-luau-v1` for pure gameplay/UI scripts) so the mod runs across Linux, Windows, D3D12, and Vulkan with minimal privileges.
4. **Validate and lint locally before release:**
   ```bash
   xmp validate manifest.toml
   xmp lint ./staging-dir
   xmp pack ./staging-dir -o dist/your.mod-1.0.0.xmp
   ```
5. **Ship via attested CI releases** so users can verify the `.xmp` archive matches your public source commit.
