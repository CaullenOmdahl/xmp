//! Pristine PE AOB scanner, two-phase interval-checked patcher, and cooperative detour chainer.
//!
//! # Ownership, Threading, and Dataflow
//! - [`PristineImage`] captures immutable executable/readable section slices from the on-disk PE
//!   image prior to any loader TLS, import, or descriptor mutations (XMP Invariant 2).
//! - [`TwoPhasePatcher`] validates bounds, expected pristine bytes, and pairwise RVA interval
//!   non-conflict across all packages before mutating a single byte of mapped guest memory
//!   (XMP Invariant 3).
//! - [`DetourManager`] bounds-checks every hook target to `[main_image_base .. main_image_end)`
//!   (XMP Invariant 4), decodes clean x86-64 prologue instruction boundaries into W^X trampolines,
//!   chains cooperatively onto existing `FF 25` / `E9` detours, and unwinds in reverse order.

use crate::abi::{
    XMP_ERR_CONFLICT, XMP_ERR_INTERNAL, XMP_ERR_INVALID_ARG, XMP_ERR_NOT_FOUND,
    XMP_ERR_NOT_SUPPORTED, XMP_ERR_OUT_OF_BOUNDS, XMP_OK, XmpHandle, XmpStatus,
};

/// Minimal PE section descriptor needed to capture a [`PristineImage`].
#[derive(Clone, Copy, Debug)]
pub struct PeSectionInfo {
    pub rva: u32,
    pub virtual_size: u32,
    pub file_offset: u32,
    pub file_size: u32,
    pub characteristics: u32,
}

/// Minimal PE image header + section table needed to capture a [`PristineImage`].
#[derive(Clone, Debug)]
pub struct PeImageInfo {
    pub size_of_image: u32,
    pub sections: Vec<PeSectionInfo>,
}

const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const ABS_JMP64_LEN: usize = 14;

struct PristineSection {
    rva: usize,
    executable: bool,
    bytes: Vec<u8>,
}

/// Pre-loader immutable snapshot of mapped PE sections (XMP Invariant 2).
pub struct PristineImage {
    image_size: usize,
    sections: Vec<PristineSection>,
}

impl PristineImage {
    /// Captures readable, non-discardable sections from `original_file_bytes` using `info`.
    pub fn from_pe(original_file_bytes: &[u8], info: &PeImageInfo) -> Self {
        let image_size = info.size_of_image as usize;
        let mut sections = Vec::new();
        for s in &info.sections {
            if s.characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0
                || s.characteristics & IMAGE_SCN_MEM_READ == 0
            {
                continue;
            }
            let rva = s.rva as usize;
            let vsize = s.virtual_size as usize;
            let raw_off = s.file_offset as usize;
            let raw_len = (s.file_size as usize).min(vsize);
            if raw_len == 0 || rva.checked_add(vsize).is_none_or(|end| end > image_size) {
                continue;
            }
            if let Some(slice) = original_file_bytes.get(raw_off..raw_off + raw_len) {
                sections.push(PristineSection {
                    rva,
                    executable: (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0,
                    bytes: slice.to_vec(),
                });
            }
        }
        Self {
            image_size,
            sections,
        }
    }

    /// Constructs a synthetic single-section pristine image for unit tests.
    pub fn from_raw_for_test(rva: usize, image_size: usize, bytes: Vec<u8>) -> Self {
        Self {
            image_size,
            sections: vec![PristineSection {
                rva,
                executable: true,
                bytes,
            }],
        }
    }

    pub fn image_size(&self) -> usize {
        self.image_size
    }

    /// Reads `[rva .. rva + len)` from the pristine section snapshot.
    pub fn slice_at(&self, rva: usize, len: usize) -> Option<&[u8]> {
        let end = rva.checked_add(len)?;
        if end > self.image_size {
            return None;
        }
        for s in &self.sections {
            if rva >= s.rva
                && let rel = rva - s.rva
                && rel.checked_add(len).is_some_and(|se| se <= s.bytes.len())
            {
                return Some(&s.bytes[rel..rel + len]);
            }
        }
        None
    }

    /// Scans executable pristine sections for a unique match of `pattern_aob`.
    /// Returns `Ok(rva)` on a unique match, `Err(XMP_ERR_NOT_FOUND)` on zero matches,
    /// `Err(XMP_ERR_CONFLICT)` on multiple matches, or `Err(XMP_ERR_INVALID_ARG)` on bad syntax.
    pub fn find_pattern_unique(&self, pattern_aob: &str) -> Result<usize, XmpStatus> {
        let pat = parse_pattern(pattern_aob).ok_or(XMP_ERR_INVALID_ARG)?;
        let mut hits = Vec::new();
        for s in self.sections.iter().filter(|s| s.executable) {
            for off in matches(&s.bytes, &pat) {
                hits.push(s.rva + off);
                if hits.len() > 1 {
                    return Err(XMP_ERR_CONFLICT);
                }
            }
        }
        match hits.as_slice() {
            [only] => Ok(*only),
            [] => Err(XMP_ERR_NOT_FOUND),
            _ => Err(XMP_ERR_CONFLICT),
        }
    }
}

fn parse_pattern(pattern: &str) -> Option<Vec<Option<u8>>> {
    let mut out = Vec::new();
    for tok in pattern.split_whitespace() {
        if matches!(tok, "?" | "??") {
            out.push(None);
        } else if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.push(Some(u8::from_str_radix(tok, 16).ok()?));
        } else {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn matches(code: &[u8], pattern: &[Option<u8>]) -> Vec<usize> {
    if pattern.is_empty() || code.len() < pattern.len() {
        return Vec::new();
    }
    let Some((anchor_at, anchor)) = pattern
        .iter()
        .enumerate()
        .find_map(|(i, p)| p.map(|b| (i, b)))
    else {
        return (0..=code.len() - pattern.len()).collect();
    };
    let mut out = Vec::new();
    let max_start = code.len() - pattern.len();
    let mut pos = anchor_at;
    while let Some(rel) = code[pos..=max_start + anchor_at]
        .iter()
        .position(|&b| b == anchor)
    {
        let hit = pos + rel;
        let start = hit - anchor_at;
        let window = &code[start..start + pattern.len()];
        if window
            .iter()
            .zip(pattern)
            .all(|(b, p)| p.is_none_or(|p| p == *b))
        {
            out.push(start);
        }
        pos = hit + 1;
        if pos > max_start + anchor_at {
            break;
        }
    }
    out
}

/// Single queued byte patch entry for [`TwoPhasePatcher`].
#[derive(Clone, Debug)]
pub struct QueuedPatch {
    pub package_id: String,
    pub name: String,
    pub rva: usize,
    pub expected: Vec<u8>,
    pub write: Vec<u8>,
}

/// Two-phase atomic code patch queue (XMP §4.2 & Invariants 3–4).
#[derive(Default)]
pub struct TwoPhasePatcher {
    queued: Vec<QueuedPatch>,
}

impl TwoPhasePatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(&mut self, patch: QueuedPatch) -> XmpStatus {
        if patch.write.is_empty() || patch.write.len() != patch.expected.len() {
            return XMP_ERR_INVALID_ARG;
        }
        self.queued.push(patch);
        XMP_OK
    }

    pub fn is_empty(&self) -> bool {
        self.queued.is_empty()
    }

    /// Validates all queued patches against `pristine` (Phase 1) and atomically commits them into
    /// `[mapped_base .. mapped_base + mapped_size)` (Phase 2). On any Phase 1 error, zero bytes of
    /// `mapped_base` are modified.
    ///
    /// # Safety
    /// `mapped_base` must point to a valid mapped image of at least `mapped_size` bytes with no
    /// concurrent guest execution of the patched ranges.
    pub unsafe fn commit_all(
        &mut self,
        pristine: &PristineImage,
        mapped_base: usize,
        mapped_size: usize,
    ) -> Result<usize, (XmpStatus, String)> {
        if self.queued.is_empty() {
            return Ok(0);
        }
        // Phase 1A: Bounds & pristine byte verification.
        for p in &self.queued {
            let len = p.write.len();
            if p.rva.checked_add(len).is_none_or(|end| end > mapped_size) {
                return Err((
                    XMP_ERR_OUT_OF_BOUNDS,
                    format!(
                        "patch {}:{} RVA {:#x}+{} exceeds image size {:#x}",
                        p.package_id, p.name, p.rva, len, mapped_size
                    ),
                ));
            }
            let Some(orig) = pristine.slice_at(p.rva, len) else {
                return Err((
                    XMP_ERR_OUT_OF_BOUNDS,
                    format!(
                        "patch {}:{} RVA {:#x}+{} outside mapped PE sections",
                        p.package_id, p.name, p.rva, len
                    ),
                ));
            };
            if orig != p.expected.as_slice() {
                return Err((
                    XMP_ERR_CONFLICT,
                    format!(
                        "patch {}:{} at RVA {:#x} pristine bytes mismatch",
                        p.package_id, p.name, p.rva
                    ),
                ));
            }
        }

        // Phase 1B: Pairwise interval overlap conflict check.
        let mut order: Vec<usize> = (0..self.queued.len()).collect();
        order.sort_by_key(|&i| (self.queued[i].rva, self.queued[i].write.len()));
        for i in 0..order.len() {
            let a = &self.queued[order[i]];
            let a_end = a.rva + a.write.len();
            for &j_idx in &order[i + 1..] {
                let b = &self.queued[j_idx];
                if b.rva >= a_end {
                    break;
                }
                let ov_start = b.rva;
                let ov_end = a_end.min(b.rva + b.write.len());
                let a_slice = &a.write[ov_start - a.rva..ov_end - a.rva];
                let b_slice = &b.write[ov_start - b.rva..ov_end - b.rva];
                if a_slice != b_slice {
                    return Err((
                        XMP_ERR_CONFLICT,
                        format!(
                            "conflicting overlapping patches {}:{} and {}:{} at RVA {:#x}..{:#x}",
                            a.package_id, a.name, b.package_id, b.name, ov_start, ov_end
                        ),
                    ));
                }
            }
        }

        // Phase 2: Atomic commit.
        let count = self.queued.len();
        for p in self.queued.drain(..) {
            let dst = (mapped_base + p.rva) as *mut u8;
            // SAFETY: Bounds verified in Phase 1A (`p.rva + p.write.len() <= mapped_size`).
            let ok = unsafe { write_executable_bytes(dst, &p.write) };
            if !ok {
                return Err((
                    XMP_ERR_INTERNAL,
                    format!(
                        "failed writing committed patch {}:{} at RVA {:#x}",
                        p.package_id, p.name, p.rva
                    ),
                ));
            }
        }
        Ok(count)
    }
}

struct DetourEntry {
    handle: u64,
    owner_pkg: usize,
    patch_site: usize,
    detour_fn: usize,
    trampoline: usize,
    saved_bytes: Vec<u8>,
    owns_trampoline_alloc: bool,
}

/// Cooperative inline function detour manager (`"xmp.hooks.v1"`).
#[derive(Default)]
pub struct DetourManager {
    image_base: usize,
    image_size: usize,
    next_id: u64,
    entries: Vec<DetourEntry>,
}

impl DetourManager {
    pub fn new(image_base: usize, image_size: usize) -> Self {
        Self {
            image_base,
            image_size,
            next_id: 1,
            entries: Vec::new(),
        }
    }

    pub fn set_image_bounds(&mut self, image_base: usize, image_size: usize) {
        self.image_base = image_base;
        self.image_size = image_size;
    }

    /// Installs or cooperatively chains a 64-bit detour onto `target_addr`.
    ///
    /// # Safety
    /// `target_addr` and `detour_addr` must point to valid executable functions in the current
    /// address space.
    pub unsafe fn chain_detour(
        &mut self,
        owner_pkg: usize,
        target_addr: usize,
        detour_addr: usize,
    ) -> Result<(XmpHandle, usize), XmpStatus> {
        if target_addr == 0 || detour_addr == 0 || target_addr == detour_addr {
            return Err(XMP_ERR_INVALID_ARG);
        }
        // INVARIANT (XMP Invariant 4): Detours must stay strictly within `[image_base .. image_end)`
        // so plugins never patch GPU unified-memory write-watched arenas.
        let image_end = self
            .image_base
            .checked_add(self.image_size)
            .ok_or(XMP_ERR_OUT_OF_BOUNDS)?;
        if self.image_size == 0
            || target_addr < self.image_base
            || target_addr
                .checked_add(ABS_JMP64_LEN)
                .is_none_or(|end| end > image_end)
        {
            return Err(XMP_ERR_OUT_OF_BOUNDS);
        }

        // SAFETY: `target_addr .. target_addr + 32` (clamped to `image_end`) lies inside the mapped main image.
        let max_peek = (image_end - target_addr).min(32);
        let head = unsafe { std::slice::from_raw_parts(target_addr as *const u8, max_peek) };

        // Case 1: Target already begins with `FF 25 00 00 00 00 <u64>` (14-byte absolute jump),
        // or `E9 <rel32>` hopping to an `FF 25 00 00 00 00 <u64>` relay.
        if let Some(abs_site) = unsafe { resolve_existing_abs_jmp_site(target_addr, head) } {
            // SAFETY: `abs_site` was verified readable/executable 14-byte `FF 25 00 00 00 00 <u64>`.
            let site_bytes =
                unsafe { std::slice::from_raw_parts(abs_site as *const u8, ABS_JMP64_LEN) };
            let prev_target =
                u64::from_le_bytes(site_bytes[6..14].try_into().unwrap()) as usize;
            if prev_target == 0 || prev_target == detour_addr {
                return Err(XMP_ERR_CONFLICT);
            }
            let saved = site_bytes.to_vec();
            let mut updated = [0u8; ABS_JMP64_LEN];
            updated.copy_from_slice(site_bytes);
            updated[6..14].copy_from_slice(&(detour_addr as u64).to_le_bytes());
            // SAFETY: Updating the 8-byte jump destination of a verified `FF 25` stub.
            if !unsafe { write_executable_bytes(abs_site as *mut u8, &updated) } {
                return Err(XMP_ERR_INTERNAL);
            }
            let id = self.next_id;
            self.next_id += 1;
            self.entries.push(DetourEntry {
                handle: id,
                owner_pkg,
                patch_site: abs_site,
                detour_fn: detour_addr,
                trampoline: prev_target,
                saved_bytes: saved,
                owns_trampoline_alloc: false,
            });
            return Ok((XmpHandle { id }, prev_target));
        }

        // Case 2: Clean x86-64 prologue — decode whole instructions until `patch_len >= 14`.
        let patch_len = decode_prologue_len(head).ok_or(XMP_ERR_NOT_SUPPORTED)?;
        let saved = head[..patch_len].to_vec();
        // SAFETY: Allocates RW->RX W^X trampoline containing `saved` + 14-byte `FF 25` jump to `target_addr + patch_len`.
        let tramp = unsafe { alloc_trampoline(&saved, target_addr + patch_len) }
            .ok_or(XMP_ERR_INTERNAL)?;

        let mut patch_bytes = vec![0x90u8; patch_len];
        write_abs_jmp64(&mut patch_bytes[..ABS_JMP64_LEN], detour_addr);
        // SAFETY: `target_addr .. target_addr + patch_len` is within `[image_base .. image_end)`.
        if !unsafe { write_executable_bytes(target_addr as *mut u8, &patch_bytes) } {
            // SAFETY: `tramp` has not been published to any caller yet.
            unsafe { free_trampoline(tramp) };
            return Err(XMP_ERR_INTERNAL);
        }

        let id = self.next_id;
        self.next_id += 1;
        self.entries.push(DetourEntry {
            handle: id,
            owner_pkg,
            patch_site: target_addr,
            detour_fn: detour_addr,
            trampoline: tramp,
            saved_bytes: saved,
            owns_trampoline_alloc: true,
        });
        Ok((XmpHandle { id }, tramp))
    }

    /// Removes a specific detour if it is currently at the head of its target's chain.
    pub fn remove_detour(&mut self, handle: XmpHandle) -> XmpStatus {
        let Some(pos) = self.entries.iter().position(|e| e.handle == handle.id) else {
            return XMP_ERR_NOT_FOUND;
        };
        let entry = self.entries.remove(pos);
        // SAFETY: `entry` was installed by `chain_detour` on a valid executable site.
        unsafe { restore_entry(&entry) };
        XMP_OK
    }

    /// Unwinds all detours belonging to `owner_pkg` in reverse installation order.
    pub fn remove_package_detours(&mut self, owner_pkg: usize) {
        let mut i = self.entries.len();
        while i > 0 {
            i -= 1;
            if self.entries[i].owner_pkg == owner_pkg {
                let entry = self.entries.remove(i);
                // SAFETY: Unwinding in reverse installation order.
                unsafe { restore_entry(&entry) };
            }
        }
    }

    /// Unwinds every active detour in strict reverse installation order.
    pub fn shutdown_all(&mut self) {
        while let Some(entry) = self.entries.pop() {
            // SAFETY: Reverse LIFO teardown of all managed detours.
            unsafe { restore_entry(&entry) };
        }
    }
}

fn is_abs_jmp64(bytes: &[u8]) -> bool {
    bytes.len() >= ABS_JMP64_LEN && bytes[0..6] == [0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]
}

fn write_abs_jmp64(dst: &mut [u8], addr: usize) {
    dst[0..6].copy_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
    dst[6..14].copy_from_slice(&(addr as u64).to_le_bytes());
}

/// Checks if `head` is already an `FF 25 00 00 00 00 <u64>` jump or `E9 <rel32>` relay to one.
///
/// # Safety
/// `target_addr` must match `head.as_ptr()`.
unsafe fn resolve_existing_abs_jmp_site(target_addr: usize, head: &[u8]) -> Option<usize> {
    if is_abs_jmp64(head) {
        return Some(target_addr);
    }
    if head.len() >= 5 && head[0] == 0xE9 {
        let rel = i32::from_le_bytes(head[1..5].try_into().ok()?) as isize;
        let hop = (target_addr + 5).wrapping_add_signed(rel);
        if is_executable_addr(hop) {
            // SAFETY: `is_executable_addr` confirmed `hop` is a committed executable page.
            let hop_bytes = unsafe { std::slice::from_raw_parts(hop as *const u8, ABS_JMP64_LEN) };
            if is_abs_jmp64(hop_bytes) {
                return Some(hop);
            }
        }
    }
    None
}

/// Decodes position-independent x86-64 function prologue instructions until `>= 14` bytes.
/// Rejects RIP-relative (`mod=00, rm=101`) or branch/call instructions so relocated bytes execute
/// identically inside an arbitrary 64-bit trampoline address.
pub fn decode_prologue_len(code: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    while off < ABS_JMP64_LEN {
        let len = decode_one_pic_x64_insn(code.get(off..)?)?;
        off += len;
    }
    Some(off)
}

fn decode_one_pic_x64_insn(bytes: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], 0x66 | 0xF2 | 0xF3) {
        i += 1;
    }
    if i < bytes.len() && (0x40..=0x4F).contains(&bytes[i]) {
        i += 1; // REX prefix
    }
    let op = *bytes.get(i)?;
    i += 1;
    match op {
        // single-byte PUSH / POP / NOP
        0x50..=0x5F | 0x90 => Some(i),
        // MOV r64/r32, imm
        0xB8..=0xBF => {
            let has_rex_w = bytes[..i - 1].iter().any(|&b| (0x48..=0x4F).contains(&b));
            let imm = if has_rex_w { 8 } else { 4 };
            (i + imm <= bytes.len()).then_some(i + imm)
        }
        // Standard ModR/M ALU / MOV / LEA / TEST / XCHG without immediate
        0x01 | 0x03 | 0x09 | 0x0B | 0x21 | 0x23 | 0x29 | 0x2B | 0x31 | 0x33 | 0x39 | 0x3B
        | 0x84 | 0x85 | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D => {
            let mlen = decode_modrm_no_rip(bytes.get(i..)?)?;
            Some(i + mlen)
        }
        // Group 1 `81 /r imm32` (e.g. `sub rsp, 0x4D8`), `C7 /0 imm32`
        0x81 | 0xC7 => {
            let mlen = decode_modrm_no_rip(bytes.get(i..)?)?;
            let imm = if bytes[..i - 1].contains(&0x66) { 2 } else { 4 };
            (i + mlen + imm <= bytes.len()).then_some(i + mlen + imm)
        }
        // Group 1 `83 /r imm8` (e.g. `sub rsp, 0x30`), `80 /r imm8`, `C1 /r imm8`, `C6 /0 imm8`
        0x80 | 0x83 | 0xC0 | 0xC1 | 0xC6 => {
            let mlen = decode_modrm_no_rip(bytes.get(i..)?)?;
            (i + mlen + 1 <= bytes.len()).then_some(i + mlen + 1)
        }
        // Two-byte opcodes: multi-byte NOP (`0F 1F /0`), MOVAPS/MOVUPS (`0F 28`, `0F 29`, `0F 10`, `0F 11`), MOVZX/MOVSX (`0F B6`, `0F B7`, `0F BE`, `0F BF`)
        0x0F => {
            let op2 = *bytes.get(i)?;
            i += 1;
            match op2 {
                0x10 | 0x11 | 0x1F | 0x28 | 0x29 | 0x57 | 0xB6 | 0xB7 | 0xBE | 0xBF => {
                    let mlen = decode_modrm_no_rip(bytes.get(i..)?)?;
                    Some(i + mlen)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn decode_modrm_no_rip(bytes: &[u8]) -> Option<usize> {
    let modrm = *bytes.first()?;
    let md = modrm >> 6;
    let rm = modrm & 0x07;
    if md == 3 {
        return Some(1);
    }
    if md == 0 && rm == 5 {
        return None; // RIP-relative displacement cannot be naively copied without relocation
    }
    let mut len = 1usize;
    let mut base_disp32 = false;
    if rm == 4 {
        let sib = *bytes.get(1)?;
        len += 1;
        if md == 0 && (sib & 0x07) == 5 {
            base_disp32 = true;
        }
    }
    let disp = match md {
        0 if base_disp32 => 4,
        0 => 0,
        1 => 1,
        2 => 4,
        _ => 0,
    };
    (len + disp <= bytes.len()).then_some(len + disp)
}

unsafe fn restore_entry(entry: &DetourEntry) {
    // SAFETY: Verify our detour is still the active target at `patch_site` before restoring bytes.
    let cur = unsafe { std::slice::from_raw_parts(entry.patch_site as *const u8, ABS_JMP64_LEN) };
    if is_abs_jmp64(cur) {
        let cur_dst = u64::from_le_bytes(cur[6..14].try_into().unwrap()) as usize;
        if cur_dst == entry.detour_fn {
            // SAFETY: Restoring exact saved prologue or previous chained target bytes.
            let _ = unsafe { write_executable_bytes(entry.patch_site as *mut u8, &entry.saved_bytes) };
            if entry.owns_trampoline_alloc && entry.trampoline != 0 {
                // SAFETY: Trampoline was allocated by `alloc_trampoline` and unlinked above.
                unsafe { free_trampoline(entry.trampoline) };
            }
        }
    }
}

#[cfg(windows)]
fn is_executable_addr(addr: usize) -> bool {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, VirtualQuery,
    };
    if !(0x10000..=0x0000_7FFF_FFFE_FFFF).contains(&addr) {
        return false;
    }
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: Queries virtual memory metadata for `addr` without dereferencing it.
    let got = unsafe {
        VirtualQuery(
            addr as *const _,
            &raw mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    let exec_mask =
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    got == std::mem::size_of::<MEMORY_BASIC_INFORMATION>()
        && mbi.State == MEM_COMMIT
        && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
        && (mbi.Protect & exec_mask) != 0
}

#[cfg(not(windows))]
fn is_executable_addr(addr: usize) -> bool {
    addr >= 0x1000
}

#[cfg(windows)]
unsafe fn write_executable_bytes(dst: *mut u8, bytes: &[u8]) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualProtect};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut old = 0u32;
    // SAFETY: Temporarily unlocks write access on the verified patch range.
    let ok = unsafe {
        VirtualProtect(dst.cast(), bytes.len(), PAGE_EXECUTE_READWRITE, &raw mut old) != 0
            || VirtualProtect(dst.cast(), bytes.len(), PAGE_READWRITE, &raw mut old) != 0
    };
    if !ok {
        return false;
    }
    // SAFETY: Range is writable and length-checked by caller.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        let mut ignored = 0u32;
        VirtualProtect(dst.cast(), bytes.len(), old, &raw mut ignored);
        FlushInstructionCache(GetCurrentProcess(), dst.cast(), bytes.len());
    }
    true
}

#[cfg(not(windows))]
unsafe fn write_executable_bytes(dst: *mut u8, bytes: &[u8]) -> bool {
    // SAFETY: Used on writable test buffers in non-Windows host unit tests.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
    }
    true
}

#[cfg(windows)]
unsafe fn alloc_trampoline(prologue: &[u8], resume_addr: usize) -> Option<usize> {
    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READWRITE, VirtualAlloc,
        VirtualFree, VirtualProtect,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let total = prologue.len() + ABS_JMP64_LEN;
    // SAFETY: W^X allocation: write while `PAGE_READWRITE`, then transition to `PAGE_EXECUTE_READ`.
    let mem = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            total,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as *mut u8;
    if mem.is_null() {
        return None;
    }
    // SAFETY: `mem` points to `total` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(prologue.as_ptr(), mem, prologue.len());
        let tail = std::slice::from_raw_parts_mut(mem.add(prologue.len()), ABS_JMP64_LEN);
        write_abs_jmp64(tail, resume_addr);
        let mut old = 0u32;
        if VirtualProtect(mem.cast(), total, PAGE_EXECUTE_READ, &raw mut old) == 0 {
            VirtualFree(mem.cast(), 0, MEM_RELEASE);
            return None;
        }
        FlushInstructionCache(GetCurrentProcess(), mem.cast(), total);
    }
    Some(mem as usize)
}

#[cfg(not(windows))]
unsafe fn alloc_trampoline(prologue: &[u8], resume_addr: usize) -> Option<usize> {
    let mut buf = vec![0u8; prologue.len() + ABS_JMP64_LEN].into_boxed_slice();
    buf[..prologue.len()].copy_from_slice(prologue);
    write_abs_jmp64(&mut buf[prologue.len()..], resume_addr);
    let len = buf.len();
    let raw = Box::into_raw(buf) as *mut u8;
    let _ = len;
    Some(raw as usize)
}

#[cfg(windows)]
unsafe fn free_trampoline(addr: usize) {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    // SAFETY: `addr` was returned by `VirtualAlloc` in `alloc_trampoline`.
    unsafe {
        VirtualFree(addr as *mut _, 0, MEM_RELEASE);
    }
}

#[cfg(not(windows))]
unsafe fn free_trampoline(_addr: usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pristine_scan_and_two_phase_patcher_abort_on_conflict_without_mutation() {
        let mut buf = vec![0x90u8; 64];
        buf[16..24].copy_from_slice(&[0x41, 0x57, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x30]);
        let pristine = PristineImage::from_raw_for_test(0x1000, 0x2000, buf.clone());

        assert_eq!(
            pristine.find_pattern_unique("41 57 ?? 56 48 83 EC 30"),
            Ok(0x1010)
        );

        let mut mapped = vec![0u8; 0x2000];
        mapped[0x1000..0x1040].copy_from_slice(&buf);
        // Simulate loader post-map mutation in live memory: pristine scan must still find 0x1010!
        mapped[0x1012] = 0xCC;
        assert_eq!(
            pristine.find_pattern_unique("41 57 41 56 48 83 EC 30"),
            Ok(0x1010)
        );
        mapped[0x1012] = 0x41;

        // Conflicting overlapping patches must leave `mapped` completely untouched.
        let mut conflict_patcher = TwoPhasePatcher::new();
        assert_eq!(
            conflict_patcher.enqueue(QueuedPatch {
                package_id: "pkg.a".into(),
                name: "p1".into(),
                rva: 0x1010,
                expected: vec![0x41, 0x57, 0x41, 0x56],
                write: vec![0x90, 0x90, 0x90, 0x90],
            }),
            XMP_OK
        );
        assert_eq!(
            conflict_patcher.enqueue(QueuedPatch {
                package_id: "pkg.b".into(),
                name: "p2".into(),
                rva: 0x1012,
                expected: vec![0x41, 0x56],
                write: vec![0xEB, 0x04],
            }),
            XMP_OK
        );
        let res = unsafe { conflict_patcher.commit_all(&pristine, mapped.as_mut_ptr() as usize, mapped.len()) };
        assert_eq!(res.unwrap_err().0, XMP_ERR_CONFLICT);
        assert_eq!(&mapped[0x1010..0x1014], &[0x41, 0x57, 0x41, 0x56]);

        // Valid non-overlapping patches commit cleanly.
        let mut ok_patcher = TwoPhasePatcher::new();
        assert_eq!(
            ok_patcher.enqueue(QueuedPatch {
                package_id: "pkg.a".into(),
                name: "p1".into(),
                rva: 0x1010,
                expected: vec![0x41, 0x57],
                write: vec![0x90, 0x90],
            }),
            XMP_OK
        );
        let committed = unsafe { ok_patcher.commit_all(&pristine, mapped.as_mut_ptr() as usize, mapped.len()) }.unwrap();
        assert_eq!(committed, 1);
        assert_eq!(&mapped[0x1010..0x1014], &[0x90, 0x90, 0x41, 0x56]);
    }

    #[test]
    fn prologue_decoder_and_cooperative_detour_chaining_unwind_cleanly() {
        // 19-byte standard x64 prologue: push r15..r12, rsi, rdi, rbp, rbx; sub rsp, 0x4D8
        let prologue: [u8; 19] = [
            0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x55, 0x53, 0x48, 0x81,
            0xEC, 0xD8, 0x04, 0x00, 0x00,
        ];
        assert_eq!(decode_prologue_len(&prologue), Some(19));

        let mut image = vec![0xCCu8; 64];
        image[8..27].copy_from_slice(&prologue);
        let base = image.as_mut_ptr() as usize;
        let target = base + 8;

        let mut mgr = DetourManager::new(base, image.len());
        // Out-of-bounds target rejected (Invariant 4).
        assert_eq!(
            unsafe { mgr.chain_detour(0, base + 100, 0x1234_5678) },
            Err(XMP_ERR_OUT_OF_BOUNDS)
        );

        let (h1, tramp1) = unsafe { mgr.chain_detour(0, target, 0x1111_0000) }.unwrap();
        assert_ne!(tramp1, 0);
        assert_eq!(&image[8..14], &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);

        // Second plugin cooperatively chains onto the same target and gets `0x1111_0000` as its trampoline.
        let (h2, tramp2) = unsafe { mgr.chain_detour(1, target, 0x2222_0000) }.unwrap();
        assert_eq!(tramp2, 0x1111_0000);

        // Reverse unwind restores plugin 1, then original 19-byte prologue.
        assert_eq!(mgr.remove_detour(h2), XMP_OK);
        let cur1 = u64::from_le_bytes(image[14..22].try_into().unwrap()) as usize;
        assert_eq!(cur1, 0x1111_0000);

        assert_eq!(mgr.remove_detour(h1), XMP_OK);
        assert_eq!(&image[8..27], &prologue);
    }
}
