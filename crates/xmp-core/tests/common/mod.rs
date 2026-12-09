//! Synthetic pure-Rust PE64 (`PE32+`) and ELF64 shared-library fixture builders for tests.
//!
//! # Ownership, Threading, and Dataflow
//! [`build_synthetic_pe64_dll`] and [`build_synthetic_elf64_so`] synthesize self-contained
//! owned `Vec<u8>` images in memory with zero external toolchain dependencies so parallel
//! test threads can validate real `object::read` import/export inspection deterministically.

/// Builds a minimal valid 64-bit PE32+ DLL image containing an `.rdata` section with
/// customizable named symbol exports and imported DLL descriptors.
pub fn build_synthetic_pe64_dll(exports: &[&str], imported_dlls: &[&str]) -> Vec<u8> {
    const SEC_RVA: u32 = 0x1000;
    const SEC_RAW: usize = 0x200;

    let mut sec = Vec::new();
    sec.extend_from_slice(&[0xC3; 16]);

    let push_cstr = |buf: &mut Vec<u8>, text: &str| -> u32 {
        let rva = SEC_RVA + (buf.len() as u32);
        buf.extend_from_slice(text.as_bytes());
        buf.push(0);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        rva
    };

    let (exp_dir_rva, exp_dir_size) = if exports.is_empty() {
        (0u32, 0u32)
    } else {
        while !sec.len().is_multiple_of(8) {
            sec.push(0);
        }
        let dir_start = sec.len();
        let dir_rva = SEC_RVA + (dir_start as u32);
        sec.resize(dir_start + 40, 0);

        let funcs_rva = SEC_RVA + (sec.len() as u32);
        for _ in exports {
            sec.extend_from_slice(&SEC_RVA.to_le_bytes());
        }

        let names_table_off = sec.len();
        let names_rva = SEC_RVA + (names_table_off as u32);
        sec.resize(names_table_off + exports.len() * 4, 0);

        let ords_rva = SEC_RVA + (sec.len() as u32);
        for idx in 0..(exports.len() as u16) {
            sec.extend_from_slice(&idx.to_le_bytes());
        }

        let dll_name_rva = push_cstr(&mut sec, "synthetic.dll");
        for (i, &sym) in exports.iter().enumerate() {
            let sym_rva = push_cstr(&mut sec, sym);
            let slot = names_table_off + i * 4;
            sec[slot..slot + 4].copy_from_slice(&sym_rva.to_le_bytes());
        }

        while !sec.len().is_multiple_of(4) {
            sec.push(0);
        }
        let dir_size = (sec.len() - dir_start) as u32;

        let count = exports.len() as u32;
        sec[dir_start + 12..dir_start + 16].copy_from_slice(&dll_name_rva.to_le_bytes());
        sec[dir_start + 16..dir_start + 20].copy_from_slice(&1u32.to_le_bytes());
        sec[dir_start + 20..dir_start + 24].copy_from_slice(&count.to_le_bytes());
        sec[dir_start + 24..dir_start + 28].copy_from_slice(&count.to_le_bytes());
        sec[dir_start + 28..dir_start + 32].copy_from_slice(&funcs_rva.to_le_bytes());
        sec[dir_start + 32..dir_start + 36].copy_from_slice(&names_rva.to_le_bytes());
        sec[dir_start + 36..dir_start + 40].copy_from_slice(&ords_rva.to_le_bytes());

        (dir_rva, dir_size)
    };

    let (imp_dir_rva, imp_dir_size) = if imported_dlls.is_empty() {
        (0u32, 0u32)
    } else {
        let mut dll_entries = Vec::with_capacity(imported_dlls.len());
        for &dll in imported_dlls {
            let dll_name_rva = push_cstr(&mut sec, dll);
            while !sec.len().is_multiple_of(4) {
                sec.push(0);
            }
            let hint_name_rva = SEC_RVA + (sec.len() as u32);
            sec.extend_from_slice(&0u16.to_le_bytes());
            sec.extend_from_slice(b"SyntheticImport\0");
            while !sec.len().is_multiple_of(8) {
                sec.push(0);
            }
            let thunk_rva = SEC_RVA + (sec.len() as u32);
            sec.extend_from_slice(&(u64::from(hint_name_rva)).to_le_bytes());
            sec.extend_from_slice(&0u64.to_le_bytes());
            dll_entries.push((thunk_rva, dll_name_rva));
        }

        while !sec.len().is_multiple_of(4) {
            sec.push(0);
        }
        let imp_start = sec.len();
        let imp_rva = SEC_RVA + (imp_start as u32);
        for (thunk_rva, dll_name_rva) in dll_entries {
            sec.extend_from_slice(&thunk_rva.to_le_bytes());
            sec.extend_from_slice(&0u32.to_le_bytes());
            sec.extend_from_slice(&0u32.to_le_bytes());
            sec.extend_from_slice(&dll_name_rva.to_le_bytes());
            sec.extend_from_slice(&thunk_rva.to_le_bytes());
        }
        sec.extend_from_slice(&[0u8; 20]);
        let imp_size = (sec.len() - imp_start) as u32;
        (imp_rva, imp_size)
    };

    let virtual_size = sec.len() as u32;
    let raw_aligned = sec.len().div_ceil(0x200) * 0x200;
    sec.resize(raw_aligned, 0);

    let mut pe = vec![0u8; SEC_RAW];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    pe[0x54..0x56].copy_from_slice(&240u16.to_le_bytes());
    pe[0x56..0x58].copy_from_slice(&0x2022u16.to_le_bytes());
    pe[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[0x70..0x78].copy_from_slice(&0x0001_8000_0000u64.to_le_bytes());
    pe[0x78..0x7C].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[0x7C..0x80].copy_from_slice(&0x200u32.to_le_bytes());
    let size_of_image = 0x1000u32 + virtual_size.div_ceil(0x1000) * 0x1000;
    pe[0x90..0x94].copy_from_slice(&size_of_image.to_le_bytes());
    pe[0x94..0x98].copy_from_slice(&(SEC_RAW as u32).to_le_bytes());
    pe[0x9C..0x9E].copy_from_slice(&3u16.to_le_bytes());
    pe[0xC4..0xC8].copy_from_slice(&16u32.to_le_bytes());
    pe[0xC8..0xCC].copy_from_slice(&exp_dir_rva.to_le_bytes());
    pe[0xCC..0xD0].copy_from_slice(&exp_dir_size.to_le_bytes());
    pe[0xD0..0xD4].copy_from_slice(&imp_dir_rva.to_le_bytes());
    pe[0xD4..0xD8].copy_from_slice(&imp_dir_size.to_le_bytes());

    let sh = 0x148;
    pe[sh..sh + 8].copy_from_slice(b".rdata\0\0");
    pe[sh + 8..sh + 12].copy_from_slice(&virtual_size.to_le_bytes());
    pe[sh + 12..sh + 16].copy_from_slice(&SEC_RVA.to_le_bytes());
    pe[sh + 16..sh + 20].copy_from_slice(&(raw_aligned as u32).to_le_bytes());
    pe[sh + 20..sh + 24].copy_from_slice(&(SEC_RAW as u32).to_le_bytes());
    pe[sh + 36..sh + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    pe.extend_from_slice(&sec);
    pe
}

/// Builds a minimal valid 64-bit little-endian ELF64 shared object (`.so`) with exported
/// global dynamic function symbols and `DT_NEEDED` shared library dependencies.
pub fn build_synthetic_elf64_so(exports: &[&str], needed_libs: &[&str]) -> Vec<u8> {
    let mut shstrtab = vec![0u8];
    let add_str = |tab: &mut Vec<u8>, s: &str| -> u32 {
        let off = tab.len() as u32;
        tab.extend_from_slice(s.as_bytes());
        tab.push(0);
        off
    };

    let sh_name_shstrtab = add_str(&mut shstrtab, ".shstrtab");
    let sh_name_dynstr = add_str(&mut shstrtab, ".dynstr");
    let sh_name_dynsym = add_str(&mut shstrtab, ".dynsym");
    let sh_name_text = add_str(&mut shstrtab, ".text");
    let sh_name_dynamic = add_str(&mut shstrtab, ".dynamic");

    let mut dynstr = vec![0u8];
    let mut dynsym = vec![0u8; 24];
    for &sym in exports {
        let name_off = add_str(&mut dynstr, sym);
        dynsym.extend_from_slice(&name_off.to_le_bytes());
        dynsym.push(0x12);
        dynsym.push(0);
        dynsym.extend_from_slice(&4u16.to_le_bytes());
        dynsym.extend_from_slice(&0x1000u64.to_le_bytes());
        dynsym.extend_from_slice(&16u64.to_le_bytes());
    }

    let text = vec![0xC3u8; 16];

    let mut dynamic = Vec::new();
    for &lib in needed_libs {
        let lib_off = u64::from(add_str(&mut dynstr, lib));
        dynamic.extend_from_slice(&1i64.to_le_bytes());
        dynamic.extend_from_slice(&lib_off.to_le_bytes());
    }
    dynamic.extend_from_slice(&0i64.to_le_bytes());
    dynamic.extend_from_slice(&0u64.to_le_bytes());

    let mut buf = vec![0u8; 64];
    let append_aligned = |b: &mut Vec<u8>, payload: &[u8]| -> (u64, u64) {
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let off = b.len() as u64;
        b.extend_from_slice(payload);
        (off, payload.len() as u64)
    };

    let (off_shstr, len_shstr) = append_aligned(&mut buf, &shstrtab);
    let (off_dynstr, len_dynstr) = append_aligned(&mut buf, &dynstr);
    let (off_dynsym, len_dynsym) = append_aligned(&mut buf, &dynsym);
    let (off_text, len_text) = append_aligned(&mut buf, &text);
    let (off_dyn, len_dyn) = append_aligned(&mut buf, &dynamic);

    while !buf.len().is_multiple_of(8) {
        buf.push(0);
    }
    let shoff = buf.len() as u64;

    #[allow(clippy::too_many_arguments)]
    fn write_shdr(
        b: &mut Vec<u8>,
        name: u32,
        sh_type: u32,
        flags: u64,
        addr: u64,
        offset: u64,
        size: u64,
        link: u32,
        info: u32,
        align: u64,
        entsize: u64,
    ) {
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&sh_type.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&align.to_le_bytes());
        b.extend_from_slice(&entsize.to_le_bytes());
    }

    write_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    write_shdr(&mut buf, sh_name_shstrtab, 3, 0, 0, off_shstr, len_shstr, 0, 0, 1, 0);
    write_shdr(&mut buf, sh_name_dynstr, 3, 2, 0, off_dynstr, len_dynstr, 0, 0, 1, 0);
    write_shdr(&mut buf, sh_name_dynsym, 11, 2, 0, off_dynsym, len_dynsym, 2, 1, 8, 24);
    write_shdr(&mut buf, sh_name_text, 1, 6, 0x1000, off_text, len_text, 0, 0, 16, 0);
    write_shdr(&mut buf, sh_name_dynamic, 6, 2, 0, off_dyn, len_dyn, 2, 0, 8, 16);

    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&6u16.to_le_bytes());
    buf[62..64].copy_from_slice(&1u16.to_le_bytes());

    buf
}
