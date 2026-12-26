//! Valid seed inputs for every format the engine accepts, built from the
//! published layouts so the corpus does not depend on external files.

use std::io::Write;

use super::Seed;

pub fn le16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn le32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn le64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn be16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

pub fn be32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

pub fn be64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

fn put(bytes: &mut [u8], offset: usize, data: &[u8]) {
    bytes[offset..offset + data.len()].copy_from_slice(data);
}

// ---------------------------------------------------------------------------
// ELF (System V gABI: ELF header, program headers, section headers, symbols)
// ---------------------------------------------------------------------------

pub const X86_64_CODE: [u8; 16] = [
    0x55, 0x48, 0x89, 0xe5, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xcc, 0x31, 0xc0, 0xc3, 0xcc,
];
// stp x29, x30, [sp, #-16]! ; bl +8 ; ldp x29, x30, [sp], #16 ; ret ; ret
pub const AARCH64_CODE: [u8; 20] = [
    0xfd, 0x7b, 0xbf, 0xa9, 0x03, 0x00, 0x00, 0x94, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6,
    0xc0, 0x03, 0x5f, 0xd6,
];
// push {r11, lr} ; bl +4 ; pop {r11, pc} ; bx lr
pub const ARM_CODE: [u8; 16] = [
    0x00, 0x48, 0x2d, 0xe9, 0x00, 0x00, 0x00, 0xeb, 0x00, 0x88, 0xbd, 0xe8, 0x1e, 0xff, 0x2f, 0xe1,
];
pub const I386_CODE: [u8; 12] = [
    0x55, 0x89, 0xe5, 0xe8, 0x02, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0xc3, 0x90,
];

pub const ELF_BASE: u64 = 0x40_0000;
pub const ELF_TEXT_OFFSET: usize = 0x200;

/// A section to place after the text of [`elf64`].
pub struct ElfSection {
    pub name: &'static str,
    pub kind: u32,
    pub flags: u64,
    pub data: Vec<u8>,
}

/// File offsets of the tables in an image built by [`elf64`].
pub struct ElfLayout {
    pub bytes: Vec<u8>,
    pub section_headers: usize,
    pub section_count: usize,
    pub symtab: usize,
    pub strtab: usize,
    pub extra: Vec<(usize, usize)>,
}

/// A linked little-endian ELF64 executable with one executable LOAD, one
/// read-only LOAD, `.text`, optional extra sections, `.symtab`, `.strtab` and
/// `.shstrtab`. `symbols` are `(name, offset in .text, size)` function symbols.
pub fn elf64(
    machine: u16,
    code: &[u8],
    symbols: &[(String, u64, u64)],
    extra: Vec<ElfSection>,
    program_extras: bool,
) -> ElfLayout {
    const EHDR: usize = 64;
    const PHDR: usize = 56;
    const SHDR: usize = 64;
    let text_offset = ELF_TEXT_OFFSET;
    let text_end = text_offset + code.len();
    let mut bytes = vec![0_u8; text_offset];
    bytes.extend_from_slice(code);
    while bytes.len() % 16 != 0 {
        bytes.push(0);
    }
    let data_start = bytes.len();

    // Read-only data: dynamic table, unwind header, extra sections.
    let dynamic_offset = bytes.len();
    for (tag, value) in [
        (12_u64, ELF_BASE + text_offset as u64),       // DT_INIT
        (13, ELF_BASE + text_offset as u64 + 12),      // DT_FINI
        (25, ELF_BASE + dynamic_offset as u64 + 0x60), // DT_INIT_ARRAY
        (27, 8),                                       // DT_INIT_ARRAYSZ
        (0, 0),
        (0, 0),
    ] {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(value.to_le_bytes());
    }
    bytes.extend((ELF_BASE + text_offset as u64 + 12).to_le_bytes());
    bytes.extend([0_u8; 8]);
    let dynamic_size = 6 * 16;
    let unwind_offset = bytes.len();
    // .eh_frame_hdr: version 1, pcrel sdata4 pointer, udata4 count, datarel sdata4 table.
    bytes.extend([1, 0x1b, 0x03, 0x3b]);
    bytes.extend(16_i32.to_le_bytes());
    bytes.extend(1_u32.to_le_bytes());
    bytes.extend((text_offset as i32 - unwind_offset as i32).to_le_bytes());
    bytes.extend(24_i32.to_le_bytes());
    bytes.extend([0_u8; 32]);
    let unwind_size = bytes.len() - unwind_offset;

    let mut extra_ranges = Vec::new();
    for section in &extra {
        while bytes.len() % 16 != 0 {
            bytes.push(0);
        }
        extra_ranges.push((bytes.len(), section.data.len()));
        bytes.extend_from_slice(&section.data);
    }
    while bytes.len() % 16 != 0 {
        bytes.push(0);
    }
    let data_end = bytes.len();

    let mut strtab = vec![0_u8];
    let symtab_offset = bytes.len();
    bytes.extend([0_u8; 24]);
    for (name, value, size) in symbols {
        let name_offset = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        bytes.extend(name_offset.to_le_bytes());
        bytes.push(0x12); // STB_GLOBAL, STT_FUNC
        bytes.push(0);
        bytes.extend(1_u16.to_le_bytes()); // .text
        bytes.extend((ELF_BASE + text_offset as u64 + value).to_le_bytes());
        bytes.extend(size.to_le_bytes());
    }
    let symtab_size = bytes.len() - symtab_offset;
    let strtab_offset = bytes.len();
    bytes.extend_from_slice(&strtab);

    let mut shstrtab = vec![0_u8];
    let mut name_offset = |name: &str| {
        let offset = shstrtab.len() as u32;
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
        offset
    };
    // (name, type, flags, addr, offset, size, link, info, entsize)
    let mut sections: Vec<(u32, u32, u64, u64, usize, usize, u32, u32, u64)> =
        vec![(0, 0, 0, 0, 0, 0, 0, 0, 0)];
    sections.push((
        name_offset(".text"),
        1,
        6,
        ELF_BASE + text_offset as u64,
        text_offset,
        code.len(),
        0,
        0,
        0,
    ));
    for (section, &(offset, size)) in extra.iter().zip(&extra_ranges) {
        sections.push((
            name_offset(section.name),
            section.kind,
            section.flags,
            ELF_BASE + offset as u64,
            offset,
            size,
            0,
            0,
            0,
        ));
    }
    let symtab_index = sections.len() as u32;
    sections.push((
        name_offset(".symtab"),
        2,
        0,
        0,
        symtab_offset,
        symtab_size,
        symtab_index + 1,
        1,
        24,
    ));
    sections.push((
        name_offset(".strtab"),
        3,
        0,
        0,
        strtab_offset,
        strtab.len(),
        0,
        0,
        0,
    ));
    let shstr_name = name_offset(".shstrtab");
    let shstr_offset = bytes.len();
    let shstr_index = sections.len();
    sections.push((shstr_name, 3, 0, 0, shstr_offset, shstrtab.len(), 0, 0, 0));
    bytes.extend_from_slice(&shstrtab);
    while bytes.len() % 8 != 0 {
        bytes.push(0);
    }
    let section_headers = bytes.len();
    for &(name, kind, flags, addr, offset, size, link, info, entsize) in &sections {
        let mut header = [0_u8; SHDR];
        le32(&mut header, 0, name);
        le32(&mut header, 4, kind);
        le64(&mut header, 8, flags);
        le64(&mut header, 16, addr);
        le64(&mut header, 24, offset as u64);
        le64(&mut header, 32, size as u64);
        le32(&mut header, 40, link);
        le32(&mut header, 44, info);
        le64(&mut header, 48, 1);
        le64(&mut header, 56, entsize);
        bytes.extend_from_slice(&header);
    }

    put(&mut bytes, 0, b"\x7fELF\x02\x01\x01");
    le16(&mut bytes, 16, 2); // ET_EXEC
    le16(&mut bytes, 18, machine);
    le32(&mut bytes, 20, 1);
    le64(&mut bytes, 24, ELF_BASE + text_offset as u64);
    le64(&mut bytes, 32, EHDR as u64);
    le64(&mut bytes, 40, section_headers as u64);
    le16(&mut bytes, 52, EHDR as u16);
    le16(&mut bytes, 54, PHDR as u16);
    let program_count: u16 = if program_extras { 4 } else { 2 };
    le16(&mut bytes, 56, program_count);
    le16(&mut bytes, 58, SHDR as u16);
    le16(&mut bytes, 60, sections.len() as u16);
    le16(&mut bytes, 62, shstr_index as u16);
    let mut program = |index: usize, kind: u32, flags: u32, offset: usize, size: usize| {
        let at = EHDR + index * PHDR;
        le32(&mut bytes, at, kind);
        le32(&mut bytes, at + 4, flags);
        le64(&mut bytes, at + 8, offset as u64);
        le64(&mut bytes, at + 16, ELF_BASE + offset as u64);
        le64(&mut bytes, at + 24, ELF_BASE + offset as u64);
        le64(&mut bytes, at + 32, size as u64);
        le64(&mut bytes, at + 40, size as u64);
        le64(&mut bytes, at + 48, 16);
    };
    program(0, 1, 5, 0, text_end);
    program(1, 1, 4, data_start, data_end - data_start);
    if program_extras {
        program(2, 2, 4, dynamic_offset, dynamic_size);
        program(3, 0x6474_e550, 4, unwind_offset, unwind_size);
    }
    ElfLayout {
        bytes,
        section_headers,
        section_count: sections.len(),
        symtab: symtab_offset,
        strtab: strtab_offset,
        extra: extra_ranges,
    }
}

fn elf64_seed(name: &str, layout: ElfLayout) -> Seed {
    let headers = layout.section_headers;
    let count = layout.section_count;
    let len = layout.bytes.len();
    let mut seed = Seed::new(name, layout.bytes)
        .le(2, &[16, 18, 52, 54, 56, 58, 60, 62])
        .le(8, &[24, 32, 40])
        .words(64..64 + 4 * 56, 8, false)
        .words(ELF_TEXT_OFFSET + 16..ELF_TEXT_OFFSET + 16 + 0x80, 8, false)
        .words(headers..headers + count * 64, 8, false)
        .words(headers..headers + count * 64, 4, false)
        .words(layout.symtab..layout.symtab + 96, 4, false)
        .cuts(&[
            64,
            64 + 56,
            64 + 4 * 56,
            ELF_TEXT_OFFSET,
            layout.symtab,
            layout.strtab,
            headers,
        ]);
    for index in 0..count {
        seed = seed.cuts(&[headers + index * 64]);
    }
    for (offset, size) in layout.extra {
        seed = seed
            .words(offset..(offset + size).min(offset + 0x100), 4, false)
            .cuts(&[offset, offset + size]);
    }
    seed.cuts(&[len - 1])
}

/// Sectionless ELF with a single executable LOAD, as produced by firmware.
pub fn elf_sectionless(class64: bool, big_endian: bool, machine: u16, code: &[u8]) -> Vec<u8> {
    let w16 = |bytes: &mut [u8], offset, value: u16| {
        if big_endian {
            be16(bytes, offset, value)
        } else {
            le16(bytes, offset, value)
        }
    };
    let w32 = |bytes: &mut [u8], offset, value: u32| {
        if big_endian {
            be32(bytes, offset, value)
        } else {
            le32(bytes, offset, value)
        }
    };
    let w64 = |bytes: &mut [u8], offset, value: u64| {
        if big_endian {
            be64(bytes, offset, value)
        } else {
            le64(bytes, offset, value)
        }
    };
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    put(&mut bytes, 0, b"\x7fELF");
    bytes[4] = if class64 { 2 } else { 1 };
    bytes[5] = if big_endian { 2 } else { 1 };
    bytes[6] = 1;
    w16(&mut bytes, 16, 2);
    w16(&mut bytes, 18, machine);
    w32(&mut bytes, 20, 1);
    if class64 {
        w64(&mut bytes, 24, 0x1000);
        w64(&mut bytes, 32, 64);
        w16(&mut bytes, 52, 64);
        w16(&mut bytes, 54, 56);
        w16(&mut bytes, 56, 1);
        w32(&mut bytes, 64, 1);
        w32(&mut bytes, 68, 5);
        w64(&mut bytes, 72, 0x100);
        w64(&mut bytes, 80, 0x1000);
        w64(&mut bytes, 88, 0x1000);
        w64(&mut bytes, 96, code.len() as u64);
        w64(&mut bytes, 104, code.len() as u64);
        w64(&mut bytes, 112, 0x1000);
    } else {
        w32(&mut bytes, 24, 0x1000);
        w32(&mut bytes, 28, 52);
        w16(&mut bytes, 40, 52);
        w16(&mut bytes, 42, 32);
        w16(&mut bytes, 44, 1);
        w32(&mut bytes, 52, 1);
        w32(&mut bytes, 56, 0x100);
        w32(&mut bytes, 60, 0x1000);
        w32(&mut bytes, 64, 0x1000);
        w32(&mut bytes, 68, code.len() as u32);
        w32(&mut bytes, 72, code.len() as u32);
        w32(&mut bytes, 76, 5);
        w32(&mut bytes, 80, 0x1000);
    }
    bytes
}

pub fn function_symbols(count: usize, code_len: u64) -> Vec<(String, u64, u64)> {
    (0..count)
        .map(|index| {
            (
                format!("function_{index}"),
                (index as u64 * 12) % code_len,
                1,
            )
        })
        .collect()
}

pub fn elf_seeds() -> Vec<Seed> {
    let symbols = vec![("entry".to_owned(), 0, 11), ("leaf".to_owned(), 12, 3)];
    let mut seeds = vec![
        elf64_seed(
            "elf64-x86_64",
            elf64(62, &X86_64_CODE, &symbols, Vec::new(), true),
        ),
        elf64_seed(
            "elf64-aarch64",
            elf64(
                183,
                &AARCH64_CODE,
                &[("entry".to_owned(), 0, 16), ("leaf".to_owned(), 16, 4)],
                Vec::new(),
                false,
            ),
        ),
    ];
    for (name, class64, big, machine, code) in [
        ("elf64-sectionless", true, false, 62_u16, &X86_64_CODE[..]),
        ("elf32-arm-sectionless", false, false, 40, &ARM_CODE[..]),
        ("elf32-i386-sectionless", false, false, 3, &I386_CODE[..]),
        ("elf32-be-sectionless", false, true, 20, &ARM_CODE[..]),
        ("elf64-be-sectionless", true, true, 21, &AARCH64_CODE[..]),
    ] {
        let bytes = elf_sectionless(class64, big, machine, code);
        let seed = Seed::new(name, bytes);
        seeds.push(if class64 {
            seed.words(16..64, 2, big)
                .words(24..48, 8, big)
                .words(64..120, 8, big)
                .words(64..72, 4, big)
                .cuts(&[52, 64, 120, 0x100])
        } else {
            seed.words(16..52, 2, big)
                .words(24..40, 4, big)
                .words(52..84, 4, big)
                .cuts(&[52, 84, 0x100])
        });
    }
    seeds
}

// ---------------------------------------------------------------------------
// Go pclntab (Go runtime symtab.go: pcHeader, functab, _func) inside ELF
// ---------------------------------------------------------------------------

/// A Go 1.18 or 1.20 pclntab with two functions covering `text` bytes.
pub fn go_pclntab(go120: bool, text_start: u64, pointer_size: usize) -> Vec<u8> {
    const FUNCTAB: usize = 96;
    let func_bytes = 44;
    let first = 20_usize.next_multiple_of(pointer_size);
    let second = (first + func_bytes).next_multiple_of(pointer_size);
    let mut bytes = vec![0_u8; FUNCTAB + second + func_bytes];
    le32(&mut bytes, 0, if go120 { 0xffff_fff1 } else { 0xffff_fff0 });
    bytes[6] = 1; // pc quantum
    bytes[7] = pointer_size as u8;
    let names_offset = 8 + 8 * pointer_size;
    // nfunc, nfiles, textStart, funcnameOffset, cuOffset, filetabOffset,
    // pctabOffset, pclnOffset
    for (index, word) in [
        2,
        0,
        text_start,
        names_offset as u64,
        88,
        88,
        88,
        FUNCTAB as u64,
    ]
    .into_iter()
    .enumerate()
    {
        let start = 8 + index * pointer_size;
        put(&mut bytes, start, &word.to_le_bytes()[..pointer_size]);
    }
    put(&mut bytes, names_offset, b"main.a\0main.b\0");
    // functab: (entryoff, funcoff) pairs, then the end sentinel.
    le32(&mut bytes, FUNCTAB, 0);
    le32(&mut bytes, FUNCTAB + 4, first as u32);
    le32(&mut bytes, FUNCTAB + 8, 12);
    le32(&mut bytes, FUNCTAB + 12, second as u32);
    le32(&mut bytes, FUNCTAB + 16, 16);
    // _func: entryOff, nameOff.
    le32(&mut bytes, FUNCTAB + first, 0);
    le32(&mut bytes, FUNCTAB + first + 4, 0);
    le32(&mut bytes, FUNCTAB + second, 12);
    le32(&mut bytes, FUNCTAB + second + 4, 7);
    bytes
}

pub fn go_elf(go120: bool) -> ElfLayout {
    let text = ELF_BASE + ELF_TEXT_OFFSET as u64;
    elf64(
        62,
        &X86_64_CODE,
        &[],
        vec![ElfSection {
            name: ".gopclntab",
            kind: 1,
            flags: 2,
            data: go_pclntab(go120, text, 8),
        }],
        false,
    )
}

pub fn go_seeds() -> Vec<Seed> {
    vec![
        elf64_seed("go118-elf", go_elf(false)),
        elf64_seed("go120-elf", go_elf(true)),
    ]
}

// ---------------------------------------------------------------------------
// PE/COFF (Microsoft PE format specification)
// ---------------------------------------------------------------------------

pub const PE_HEADER: usize = 0x80;

pub struct PeLayout {
    pub bytes: Vec<u8>,
    pub optional: usize,
    pub directories: usize,
    pub sections: usize,
    pub rdata: usize,
}

/// A PE image with `.text` at RVA 0x1000 and `.rdata` at RVA 0x2000 that
/// carries export, import, exception and delay-import tables.
pub fn pe(wide: bool, machine: u16, code: &[u8]) -> PeLayout {
    let optional_size: usize = if wide { 240 } else { 224 };
    let optional = PE_HEADER + 24;
    let directories = optional + optional_size - 16 * 8;
    let sections = optional + optional_size;
    let text_raw = 0x400;
    let rdata_raw = 0x600;
    let mut bytes = vec![0_u8; 0xa00];
    put(&mut bytes, 0, b"MZ");
    le32(&mut bytes, 0x3c, PE_HEADER as u32);
    put(&mut bytes, PE_HEADER, b"PE\0\0");
    le16(&mut bytes, PE_HEADER + 4, machine);
    le16(&mut bytes, PE_HEADER + 6, 2);
    le16(&mut bytes, PE_HEADER + 20, optional_size as u16);
    le16(&mut bytes, PE_HEADER + 22, if wide { 0x22 } else { 0x102 });
    le16(&mut bytes, optional, if wide { 0x20b } else { 0x10b });
    le32(&mut bytes, optional + 4, 0x200); // SizeOfCode
    le32(&mut bytes, optional + 16, 0x1000); // AddressOfEntryPoint
    le32(&mut bytes, optional + 20, 0x1000); // BaseOfCode
    if wide {
        le64(&mut bytes, optional + 24, 0x1_4000_0000);
    } else {
        le32(&mut bytes, optional + 28, 0x40_0000);
    }
    le32(&mut bytes, optional + 32, 0x1000); // SectionAlignment
    le32(&mut bytes, optional + 36, 0x200); // FileAlignment
    le16(&mut bytes, optional + 40, 6);
    le16(&mut bytes, optional + 48, 6);
    le32(&mut bytes, optional + 56, 0x3000); // SizeOfImage
    le32(&mut bytes, optional + 60, 0x400); // SizeOfHeaders
    le16(&mut bytes, optional + 68, 3);
    le32(&mut bytes, directories - 4, 16);
    // Sections.
    for (index, (name, virtual_size, rva, raw_size, raw, flags)) in [
        (
            b".text\0\0\0",
            0x200_u32,
            0x1000_u32,
            0x200_u32,
            text_raw as u32,
            0x6000_0020_u32,
        ),
        (
            b".rdata\0\0",
            0x400,
            0x2000,
            0x400,
            rdata_raw as u32,
            0x4000_0040,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = sections + index * 40;
        put(&mut bytes, at, name);
        le32(&mut bytes, at + 8, virtual_size);
        le32(&mut bytes, at + 12, rva);
        le32(&mut bytes, at + 16, raw_size);
        le32(&mut bytes, at + 20, raw);
        le32(&mut bytes, at + 36, flags);
    }
    put(&mut bytes, text_raw, code);
    let rva = |offset: usize| 0x2000 + (offset - rdata_raw) as u32;
    let directory = |bytes: &mut [u8], index: usize, at: usize, size: u32| {
        le32(
            bytes,
            directories + index * 8,
            0x2000 + (at - rdata_raw) as u32,
        );
        le32(bytes, directories + index * 8 + 4, size);
    };
    // Export directory at .rdata+0x000.
    let exports = rdata_raw;
    le32(&mut bytes, exports + 12, rva(exports + 0x60)); // Name
    le32(&mut bytes, exports + 16, 1); // Base
    le32(&mut bytes, exports + 20, 2); // NumberOfFunctions
    le32(&mut bytes, exports + 24, 1); // NumberOfNames
    le32(&mut bytes, exports + 28, rva(exports + 0x28));
    le32(&mut bytes, exports + 32, rva(exports + 0x30));
    le32(&mut bytes, exports + 36, rva(exports + 0x34));
    le32(&mut bytes, exports + 0x28, 0x1000);
    le32(&mut bytes, exports + 0x2c, 0x100c);
    le32(&mut bytes, exports + 0x30, rva(exports + 0x70));
    le16(&mut bytes, exports + 0x34, 0);
    put(&mut bytes, exports + 0x60, b"sample.dll\0");
    put(&mut bytes, exports + 0x70, b"entry\0");
    directory(&mut bytes, 0, exports, 0x80);
    // Import directory at .rdata+0x080: one descriptor and the terminator.
    let imports = rdata_raw + 0x80;
    le32(&mut bytes, imports, rva(imports + 0x40)); // OriginalFirstThunk
    le32(&mut bytes, imports + 12, rva(imports + 0x70)); // Name
    le32(&mut bytes, imports + 16, rva(imports + 0x58)); // FirstThunk
    let hint = rva(imports + 0x80);
    if wide {
        le64(&mut bytes, imports + 0x40, u64::from(hint));
        le64(&mut bytes, imports + 0x48, (1 << 63) | 7);
        le64(&mut bytes, imports + 0x58, u64::from(hint));
        le64(&mut bytes, imports + 0x60, (1 << 63) | 7);
    } else {
        le32(&mut bytes, imports + 0x40, hint);
        le32(&mut bytes, imports + 0x44, (1 << 31) | 7);
        le32(&mut bytes, imports + 0x58, hint);
        le32(&mut bytes, imports + 0x5c, (1 << 31) | 7);
    }
    put(&mut bytes, imports + 0x70, b"kernel32.dll\0");
    put(&mut bytes, imports + 0x80, b"\x01\0ExitProcess\0");
    directory(&mut bytes, 1, imports, 40);
    // Exception directory at .rdata+0x180 with one RUNTIME_FUNCTION.
    let exceptions = rdata_raw + 0x180;
    le32(&mut bytes, exceptions, 0x1000);
    le32(&mut bytes, exceptions + 4, 0x100b);
    le32(&mut bytes, exceptions + 8, rva(exceptions + 0x20));
    bytes[exceptions + 0x20] = 1; // UNWIND_INFO version 1, no codes
    directory(&mut bytes, 3, exceptions, 12);
    // Delay import descriptor at .rdata+0x200.
    let delay = rdata_raw + 0x200;
    le32(&mut bytes, delay, 1); // RVA-based
    le32(&mut bytes, delay + 4, rva(imports + 0x70));
    le32(&mut bytes, delay + 8, rva(delay + 0x60));
    le32(&mut bytes, delay + 12, rva(delay + 0x70));
    le32(&mut bytes, delay + 16, rva(delay + 0x90));
    if wide {
        le64(&mut bytes, delay + 0x70, 0x1_4000_1000);
        le64(&mut bytes, delay + 0x90, u64::from(hint));
    } else {
        le32(&mut bytes, delay + 0x70, 0x40_1000);
        le32(&mut bytes, delay + 0x90, hint);
    }
    directory(&mut bytes, 13, delay, 64);
    PeLayout {
        bytes,
        optional,
        directories,
        sections,
        rdata: rdata_raw,
    }
}

fn pe_seed(name: &str, layout: PeLayout) -> Seed {
    let PeLayout {
        bytes,
        optional,
        directories,
        sections,
        rdata,
    } = layout;
    Seed::new(name, bytes)
        .le(4, &[0x3c])
        .le(
            2,
            &[PE_HEADER + 4, PE_HEADER + 6, PE_HEADER + 20, PE_HEADER + 22],
        )
        .words(optional..directories, 4, false)
        .words(optional..optional + 4, 2, false)
        .words(directories..directories + 128, 4, false)
        .words(sections + 8..sections + 24, 4, false)
        .words(sections + 48..sections + 64, 4, false)
        .words(rdata..rdata + 0x300, 4, false)
        .cuts(&[
            0x40,
            PE_HEADER,
            PE_HEADER + 24,
            optional + 2,
            directories,
            sections,
            sections + 40,
            sections + 80,
            0x400,
            0x600,
            rdata + 0x80,
            rdata + 0x180,
            rdata + 0x200,
        ])
}

pub fn pe_seeds() -> Vec<Seed> {
    vec![
        pe_seed("pe32plus-x64", pe(true, 0x8664, &X86_64_CODE)),
        pe_seed("pe32-i386", pe(false, 0x14c, &I386_CODE)),
        pe_seed("pe32plus-arm64", pe(true, 0xaa64, &AARCH64_CODE)),
    ]
}

// ---------------------------------------------------------------------------
// Managed PE (ECMA-335 II.24 metadata root, II.25 CLI header and method bodies)
// ---------------------------------------------------------------------------

pub struct ManagedLayout {
    pub bytes: Vec<u8>,
    pub cli: usize,
    pub metadata: usize,
    pub tables: usize,
    pub bodies: usize,
}

pub fn managed_pe() -> ManagedLayout {
    let layout = pe(false, 0x14c, &[]);
    let mut bytes = layout.bytes;
    // Drop the native tables. A managed image keeps only the CLI directory.
    bytes[layout.directories..layout.directories + 128].fill(0);
    bytes[0x400..0xa00].fill(0);
    le32(&mut bytes, layout.optional + 16, 0);
    let text_raw = 0x400;
    let rva = |offset: usize| 0x1000 + (offset - text_raw) as u32;
    let cli = text_raw;
    let bodies = text_raw + 0x50;
    let metadata = text_raw + 0x80;

    // Method bodies: a tiny `ret`, and a fat body with one exception clause.
    bytes[bodies] = (1 << 2) | 2;
    bytes[bodies + 1] = 0x2a;
    let fat = bodies + 4;
    le16(&mut bytes, fat, 0x301b); // fat, more sections, init locals, 3-dword header
    le16(&mut bytes, fat + 2, 2); // max stack
    le32(&mut bytes, fat + 4, 8); // code size
    le32(&mut bytes, fat + 8, 0); // no locals
    put(
        &mut bytes,
        fat + 12,
        &[0x00, 0xde, 0x03, 0x26, 0xde, 0x00, 0x00, 0x2a],
    );
    // Small exception section: kind 1, size 16, one 12-byte clause.
    put(
        &mut bytes,
        fat + 20,
        &[1, 16, 0, 0, 0, 0, 0, 0, 3, 3, 0, 3, 1, 0, 0, 1],
    );

    // Metadata root.
    let mut root = Vec::new();
    root.extend(b"BSJB");
    root.extend(1_u16.to_le_bytes());
    root.extend(1_u16.to_le_bytes());
    root.extend(0_u32.to_le_bytes());
    root.extend(12_u32.to_le_bytes());
    root.extend(b"v4.0.30319\0\0");
    root.extend(0_u16.to_le_bytes());
    root.extend(5_u16.to_le_bytes());
    let strings = b"\0<Module>\0Program\0Main\0Other\0sample\0\0\0\0";
    let blob = [0_u8, 3, 0, 0, 1, 4, 0, 1, 1, 8, 0, 0];
    let user_strings = [0_u8, 5, b'h', 0, b'i', 0, 0, 0];
    let guid = [0x11_u8; 16];
    let mut tables = Vec::new();
    tables.extend(0_u32.to_le_bytes());
    tables.extend([2, 0, 0, 1]);
    // Module, TypeRef, TypeDef, MethodDef.
    let valid: u64 = 1 | (1 << 1) | (1 << 2) | (1 << 6);
    tables.extend(valid.to_le_bytes());
    tables.extend(0_u64.to_le_bytes());
    for rows in [1_u32, 1, 2, 2] {
        tables.extend(rows.to_le_bytes());
    }
    // Module: generation, name, mvid, encid, encbaseid.
    tables.extend([0, 0, 29, 0, 1, 0, 0, 0, 0, 0]);
    // TypeRef: resolution scope, name, namespace.
    tables.extend([0, 0, 23, 0, 0, 0]);
    // TypeDef: flags, name, namespace, extends, field list, method list.
    tables.extend([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0]);
    tables.extend([1, 0, 0x10, 0, 10, 0, 0, 0, 5, 0, 1, 0, 1, 0]);
    // MethodDef: rva, impl flags, flags, name, signature, param list.
    for (body, name, signature) in [(bodies, 18_u16, 1_u16), (fat, 23, 5)] {
        tables.extend(rva(body).to_le_bytes());
        tables.extend(0_u16.to_le_bytes());
        tables.extend(0x16_u16.to_le_bytes());
        tables.extend(name.to_le_bytes());
        tables.extend(signature.to_le_bytes());
        tables.extend(1_u16.to_le_bytes());
    }
    while tables.len() % 4 != 0 {
        tables.push(0);
    }
    let streams: [(&[u8], &[u8]); 5] = [
        (b"#~\0\0", &tables),
        (b"#Strings\0\0\0\0", strings),
        (b"#US\0", &user_strings),
        (b"#GUID\0\0\0", &guid),
        (b"#Blob\0\0\0", &blob),
    ];
    let headers: usize = streams.iter().map(|(name, _)| 8 + name.len()).sum();
    let mut offset = root.len() + headers;
    let mut tables_offset = 0;
    for (index, (name, data)) in streams.iter().enumerate() {
        if index == 0 {
            tables_offset = offset;
        }
        root.extend((offset as u32).to_le_bytes());
        root.extend((data.len() as u32).to_le_bytes());
        root.extend(*name);
        offset += data.len();
    }
    for (_, data) in streams {
        root.extend(data);
    }
    put(&mut bytes, metadata, &root);

    // CLI header.
    le32(&mut bytes, cli, 72);
    le16(&mut bytes, cli + 4, 2);
    le16(&mut bytes, cli + 6, 5);
    le32(&mut bytes, cli + 8, rva(metadata));
    le32(&mut bytes, cli + 12, root.len() as u32);
    le32(&mut bytes, cli + 16, 1); // ILONLY
    le32(&mut bytes, cli + 20, 0x0600_0001);
    le32(&mut bytes, layout.directories + 14 * 8, rva(cli));
    le32(&mut bytes, layout.directories + 14 * 8 + 4, 72);
    ManagedLayout {
        bytes,
        cli,
        metadata,
        tables: metadata + tables_offset,
        bodies,
    }
}

pub fn managed_seeds() -> Vec<Seed> {
    let layout = managed_pe();
    let (cli, metadata, tables, bodies) =
        (layout.cli, layout.metadata, layout.tables, layout.bodies);
    let native = pe(false, 0x14c, &[]);
    vec![
        Seed::new("managed-pe32", layout.bytes)
            .le(4, &[0x3c])
            .words(native.optional..native.directories, 4, false)
            .words(native.directories..native.directories + 128, 4, false)
            .words(native.sections + 8..native.sections + 24, 4, false)
            .words(cli..cli + 72, 4, false)
            .words(bodies..bodies + 0x30, 2, false)
            .words(bodies..bodies + 0x30, 4, false)
            .words(metadata..metadata + 0x70, 4, false)
            .words(metadata + 12..metadata + 0x70, 2, false)
            .words(tables..tables + 0x70, 2, false)
            .words(tables..tables + 0x30, 4, false)
            .cuts(&[
                cli,
                cli + 72,
                bodies,
                bodies + 2,
                bodies + 16,
                bodies + 24,
                metadata,
                metadata + 16,
                metadata + 32,
                tables,
                tables + 24,
                tables + 40,
            ]),
    ]
}

// ---------------------------------------------------------------------------
// Mach-O (mach-o/loader.h, mach-o/fat.h)
// ---------------------------------------------------------------------------

pub const MACHO_TEXT_VM: u64 = 0x1_0000_0000;
const LC_SEGMENT_64: u32 = 0x19;

fn segment64(
    name: &[u8],
    vm: u64,
    vm_size: u64,
    file: u64,
    file_size: u64,
    protection: u32,
    sections: &[[u8; 80]],
) -> Vec<u8> {
    let mut command = vec![0_u8; 72];
    le32(&mut command, 0, LC_SEGMENT_64);
    le32(&mut command, 4, 72 + 80 * sections.len() as u32);
    put(&mut command, 8, name);
    le64(&mut command, 24, vm);
    le64(&mut command, 32, vm_size);
    le64(&mut command, 40, file);
    le64(&mut command, 48, file_size);
    le32(&mut command, 56, protection);
    le32(&mut command, 60, protection);
    le32(&mut command, 64, sections.len() as u32);
    for section in sections {
        command.extend_from_slice(section);
    }
    command
}

fn section64(name: &[u8], segment: &[u8], address: u64, size: u64, offset: u32) -> [u8; 80] {
    let mut section = [0_u8; 80];
    put(&mut section, 0, name);
    put(&mut section, 16, segment);
    le64(&mut section, 32, address);
    le64(&mut section, 40, size);
    le32(&mut section, 48, offset);
    le32(&mut section, 52, 2);
    le32(&mut section, 64, 0x8000_0400);
    section
}

pub struct MachoLayout {
    pub bytes: Vec<u8>,
    pub commands_end: usize,
    pub encryption_command: Option<usize>,
}

pub const MACHO_CODE_OFFSET: usize = 0x400;
pub const MACHO_SIZE: usize = 0x1000;

/// A thin little-endian 64-bit Mach-O executable. `cryptid` adds
/// LC_ENCRYPTION_INFO_64 covering the code bytes.
pub fn macho(cpu: u32, subtype: u32, code: &[u8], cryptid: Option<u32>) -> MachoLayout {
    let linkedit = 0x800_usize;
    let symtab = linkedit;
    let strtab = linkedit + 0x40;
    let starts = linkedit + 0x80;
    let mut commands = Vec::new();
    commands.push(segment64(b"__PAGEZERO", 0, MACHO_TEXT_VM, 0, 0, 0, &[]));
    commands.push(segment64(
        b"__TEXT",
        MACHO_TEXT_VM,
        0x4000,
        0,
        linkedit as u64,
        5,
        &[section64(
            b"__text",
            b"__TEXT",
            MACHO_TEXT_VM + MACHO_CODE_OFFSET as u64,
            code.len() as u64,
            MACHO_CODE_OFFSET as u32,
        )],
    ));
    commands.push(segment64(
        b"__LINKEDIT",
        MACHO_TEXT_VM + 0x4000,
        0x4000,
        linkedit as u64,
        (MACHO_SIZE - linkedit) as u64,
        1,
        &[],
    ));
    let mut symbols = vec![0_u8; 24];
    le32(&mut symbols, 0, 2); // LC_SYMTAB
    le32(&mut symbols, 4, 24);
    le32(&mut symbols, 8, symtab as u32);
    le32(&mut symbols, 12, 2);
    le32(&mut symbols, 16, strtab as u32);
    le32(&mut symbols, 20, 16);
    commands.push(symbols);
    let mut main = vec![0_u8; 24];
    le32(&mut main, 0, 0x8000_0028); // LC_MAIN
    le32(&mut main, 4, 24);
    le64(&mut main, 8, MACHO_CODE_OFFSET as u64);
    commands.push(main);
    let mut function_starts = vec![0_u8; 16];
    le32(&mut function_starts, 0, 0x26); // LC_FUNCTION_STARTS
    le32(&mut function_starts, 4, 16);
    le32(&mut function_starts, 8, starts as u32);
    le32(&mut function_starts, 12, 8);
    commands.push(function_starts);
    let mut encryption_command = None;
    if let Some(cryptid) = cryptid {
        let mut encryption = vec![0_u8; 24];
        le32(&mut encryption, 0, 0x2c); // LC_ENCRYPTION_INFO_64
        le32(&mut encryption, 4, 24);
        le32(&mut encryption, 8, MACHO_CODE_OFFSET as u32);
        le32(&mut encryption, 12, 0x400);
        le32(&mut encryption, 16, cryptid);
        encryption_command = Some(32 + commands.iter().map(Vec::len).sum::<usize>());
        commands.push(encryption);
    }
    let mut bytes = vec![0_u8; MACHO_SIZE];
    le32(&mut bytes, 0, 0xfeed_facf);
    le32(&mut bytes, 4, cpu);
    le32(&mut bytes, 8, subtype);
    le32(&mut bytes, 12, 2); // MH_EXECUTE
    le32(&mut bytes, 16, commands.len() as u32);
    let size: usize = commands.iter().map(Vec::len).sum();
    le32(&mut bytes, 20, size as u32);
    le32(&mut bytes, 24, 0x0020_0085);
    let mut cursor = 32;
    for command in commands {
        put(&mut bytes, cursor, &command);
        cursor += command.len();
    }
    put(&mut bytes, MACHO_CODE_OFFSET, code);
    // nlist_64 entries: n_strx, n_type (N_SECT | N_EXT), n_sect, n_desc, n_value.
    for (index, (name, value)) in [(1_u32, 0_u64), (7, 16)].into_iter().enumerate() {
        let at = symtab + index * 16;
        le32(&mut bytes, at, name);
        bytes[at + 4] = 0x0f;
        bytes[at + 5] = 1;
        le64(
            &mut bytes,
            at + 8,
            MACHO_TEXT_VM + MACHO_CODE_OFFSET as u64 + value,
        );
    }
    put(&mut bytes, strtab, b"\0_main\0_leaf\0");
    // Function starts: ULEB128 deltas from the __TEXT base.
    put(&mut bytes, starts, &[0x80, 0x08, 0x10, 0x00]);
    MachoLayout {
        bytes,
        commands_end: cursor,
        encryption_command,
    }
}

pub const CPU_ARM64: u32 = 0x0100_000c;
pub const CPU_X86_64: u32 = 0x0100_0007;

fn macho_seed(name: &str, layout: MachoLayout) -> Seed {
    let end = layout.commands_end;
    Seed::new(name, layout.bytes)
        .words(0..end, 4, false)
        .words(32 + 24..end, 8, false)
        .words(0x800..0x8a0, 4, false)
        .cuts(&[
            28,
            32,
            32 + 72,
            32 + 72 + 72,
            32 + 72 + 152,
            end,
            0x400,
            0x800,
            0x840,
            0x880,
        ])
}

/// A universal binary whose slices start at 4 KiB boundaries.
pub fn fat_macho(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x1000 * (slices.len() + 1)];
    be32(&mut bytes, 0, 0xcafe_babe);
    be32(&mut bytes, 4, slices.len() as u32);
    for (index, (cpu, subtype, slice)) in slices.iter().enumerate() {
        let at = 8 + index * 20;
        let offset = 0x1000 * (index + 1);
        be32(&mut bytes, at, *cpu);
        be32(&mut bytes, at + 4, *subtype);
        be32(&mut bytes, at + 8, offset as u32);
        be32(&mut bytes, at + 12, slice.len() as u32);
        be32(&mut bytes, at + 16, 12);
        put(&mut bytes, offset, slice);
    }
    bytes
}

pub fn macho_seeds() -> Vec<Seed> {
    vec![
        macho_seed("macho-arm64", macho(CPU_ARM64, 0, &AARCH64_CODE, None)),
        macho_seed("macho-x86_64", macho(CPU_X86_64, 3, &X86_64_CODE, None)),
        macho_seed(
            "macho-arm64-unencrypted-info",
            macho(CPU_ARM64, 0, &AARCH64_CODE, Some(0)),
        ),
        macho_seed(
            "macho-arm64-fairplay",
            macho(CPU_ARM64, 0, &AARCH64_CODE, Some(1)),
        ),
    ]
}

pub fn fat_seeds() -> Vec<Seed> {
    let arm = macho(CPU_ARM64, 0, &AARCH64_CODE, None).bytes;
    let x86 = macho(CPU_X86_64, 3, &X86_64_CODE, None).bytes;
    let fat = fat_macho(&[(CPU_X86_64, 3, &x86), (CPU_ARM64, 0, &arm)]);
    vec![
        Seed::new("fat-macho", fat)
            .words(0..48, 4, true)
            .words(0x1000..0x1180, 4, false)
            .words(0x2000..0x2180, 4, false)
            .cuts(&[4, 8, 28, 48, 0x1000, 0x1020, 0x2000, 0x2020, 0x2fff]),
    ]
}

/// An MH_FILESET container with two embedded images whose segment file
/// offsets are absolute, as in a kernel collection.
pub fn macho_fileset() -> Vec<u8> {
    let entries: [(&[u8], usize, u64); 2] = [
        (b"com.example.kernel\0", 0x1000, 0xffff_fff0_0700_4000),
        (b"com.example.driver\0", 0x2000, 0xffff_fff0_0800_4000),
    ];
    let mut bytes = vec![0_u8; 0x3000];
    let mut commands = Vec::new();
    commands.push(segment64(
        b"__TEXT",
        0xffff_fff0_0700_0000,
        0x1000,
        0,
        0x1000,
        5,
        &[],
    ));
    for (id, offset, vm) in entries {
        let size = (32 + id.len()).next_multiple_of(8);
        let mut command = vec![0_u8; size];
        le32(&mut command, 0, 0x8000_0035); // LC_FILESET_ENTRY
        le32(&mut command, 4, size as u32);
        le64(&mut command, 8, vm);
        le64(&mut command, 16, offset as u64);
        le32(&mut command, 24, 32);
        put(&mut command, 32, id);
        commands.push(command);
    }
    let header = |bytes: &mut [u8], at: usize, kind: u32, commands: &[Vec<u8>]| {
        le32(bytes, at, 0xfeed_facf);
        le32(bytes, at + 4, CPU_ARM64);
        le32(bytes, at + 12, kind);
        le32(bytes, at + 16, commands.len() as u32);
        le32(
            bytes,
            at + 20,
            commands.iter().map(Vec::len).sum::<usize>() as u32,
        );
        let mut cursor = at + 32;
        for command in commands {
            put(bytes, cursor, command);
            cursor += command.len();
        }
    };
    header(&mut bytes, 0, 0xc, &commands);
    for (_, offset, vm) in entries {
        let text = segment64(
            b"__TEXT_EXEC",
            vm,
            0x800,
            offset as u64,
            0x800,
            5,
            &[section64(
                b"__text",
                b"__TEXT_EXEC",
                vm + 0x400,
                AARCH64_CODE.len() as u64,
                (offset + 0x400) as u32,
            )],
        );
        let data = segment64(
            b"__DATA",
            vm + 0x800,
            0x800,
            offset as u64 + 0x800,
            0x800,
            3,
            &[],
        );
        header(&mut bytes, offset, 2, &[text, data]);
        put(&mut bytes, offset + 0x400, &AARCH64_CODE);
    }
    bytes
}

pub fn fileset_seeds() -> Vec<Seed> {
    vec![
        Seed::new("macho-fileset", macho_fileset())
            .words(0..0x100, 4, false)
            .words(32 + 24..0x100, 8, false)
            .words(0x1000..0x1100, 4, false)
            .words(0x1020..0x1100, 8, false)
            .words(0x2000..0x2100, 4, false)
            .cuts(&[
                28,
                32,
                32 + 72,
                32 + 72 + 56,
                0x1000,
                0x1020,
                0x1400,
                0x2000,
                0x2020,
            ]),
    ]
}

// ---------------------------------------------------------------------------
// dyld shared cache (dyld_cache_format.h)
// ---------------------------------------------------------------------------

pub const DYLD_BASE: u64 = 0x1_8000_0000;
const DYLD_HEADER_BYTES: usize = 552;

fn dyld_base(mapping_offset: usize, legacy: bool) -> Vec<u8> {
    let mut bytes = vec![0_u8; 4096];
    put(&mut bytes, 0, b"dyld_v1   arm64\0");
    le32(&mut bytes, 16, mapping_offset as u32);
    le32(&mut bytes, 20, 1);
    le64(&mut bytes, mapping_offset, DYLD_BASE);
    le64(&mut bytes, mapping_offset + 8, 4096);
    le32(&mut bytes, mapping_offset + 24, 5);
    le32(&mut bytes, mapping_offset + 28, 5);
    let images = if legacy { 24 } else { 448 };
    le32(&mut bytes, images, 1024);
    le32(&mut bytes, images + 4, 2);
    for (entry, address, path, name) in [
        (1024, DYLD_BASE + 0x700, 2000, &b"/usr/lib/A.dylib\0"[..]),
        (1056, DYLD_BASE + 0x800, 2032, b"/usr/lib/B.dylib\0"),
    ] {
        le64(&mut bytes, entry, address);
        le32(&mut bytes, entry + 24, path as u32);
        put(&mut bytes, path, name);
    }
    bytes
}

/// A single-file cache whose first image has a Mach-O header, `__TEXT` and
/// `__text` inside the only mapping.
pub fn dyld_cache() -> Vec<u8> {
    let mut bytes = dyld_base(DYLD_HEADER_BYTES, false);
    let header = 0x700;
    le32(&mut bytes, header, 0xfeed_facf);
    le32(&mut bytes, header + 4, CPU_ARM64);
    le32(&mut bytes, header + 12, 6);
    le32(&mut bytes, header + 16, 2);
    le32(&mut bytes, header + 20, 160);
    le32(&mut bytes, header + 24, 0x8000_0000);
    let text = header + 32;
    le32(&mut bytes, text, LC_SEGMENT_64);
    le32(&mut bytes, text + 4, 152);
    put(&mut bytes, text + 8, b"__TEXT");
    le64(&mut bytes, text + 24, DYLD_BASE + 0x700);
    le64(&mut bytes, text + 32, 0x100);
    le64(&mut bytes, text + 40, 0x700);
    le64(&mut bytes, text + 48, 0x100);
    le32(&mut bytes, text + 56, 5);
    le32(&mut bytes, text + 60, 5);
    le32(&mut bytes, text + 64, 1);
    let section = text + 72;
    put(&mut bytes, section, b"__text");
    put(&mut bytes, section + 16, b"__TEXT");
    le64(&mut bytes, section + 32, DYLD_BASE + 0x7c0);
    le64(&mut bytes, section + 40, 32);
    le32(&mut bytes, section + 48, 0x7c0);
    le32(&mut bytes, text + 152, 0x2c);
    le32(&mut bytes, text + 156, 8);
    put(&mut bytes, 0x7c0, &AARCH64_CODE);
    le32(&mut bytes, 1024 + 24, 2304);
    put(&mut bytes, 2304, b"/usr/lib/A.dylib\0");
    bytes
}

pub const DYLD_FILE_BYTES: usize = 4096;

/// A cache split over three files, as on current systems: a primary file
/// with the image table and two subcache references, a companion holding the
/// image's `__TEXT`, and a companion holding its `__DATA`. Companions are
/// matched to their roles by UUID and VM offset, not by name or order.
pub fn dyld_split() -> [Vec<u8>; 3] {
    const SUBCACHE_ARRAY: usize = 392;
    let mut primary = dyld_base(DYLD_HEADER_BYTES, false);
    le64(&mut primary, 1024, DYLD_BASE + 0x4700);
    le32(&mut primary, SUBCACHE_ARRAY, 1152);
    le32(&mut primary, SUBCACHE_ARRAY + 4, 2);
    for (slot, offset) in [0x4000_u64, 0x8000].into_iter().enumerate() {
        let reference = 1152 + slot * 56;
        primary[reference..reference + 16].fill(slot as u8 + 1);
        le64(&mut primary, reference + 16, offset);
        put(&mut primary, reference + 24, b".a");
    }

    let mut text = dyld_cache();
    text[88..104].fill(1);
    le64(&mut text, DYLD_HEADER_BYTES, DYLD_BASE + 0x4000);
    le64(&mut text, 0x720 + 24, DYLD_BASE + 0x4700);
    // The second segment command grows the load commands to file offset
    // 0x800, so `__text` moves behind them.
    le64(&mut text, 0x720 + 72 + 32, DYLD_BASE + 0x4800);
    le32(&mut text, 0x720 + 72 + 48, 0x800);
    text[0x7c0..0x7c0 + AARCH64_CODE.len()].fill(0);
    put(&mut text, 0x800, &AARCH64_CODE);
    le64(&mut text, 0x720 + 32, 0x180);
    le64(&mut text, 0x720 + 48, 0x180);
    le32(&mut text, 0x700 + 20, 152 + 72);
    let data_command = 0x720 + 152;
    text[data_command..data_command + 72].fill(0);
    le32(&mut text, data_command, LC_SEGMENT_64);
    le32(&mut text, data_command + 4, 72);
    put(&mut text, data_command + 8, b"__DATA");
    le64(&mut text, data_command + 24, DYLD_BASE + 0x8800);
    le64(&mut text, data_command + 32, 0x100);
    le64(&mut text, data_command + 40, 0x800);
    le64(&mut text, data_command + 48, 0x100);
    le32(&mut text, data_command + 56, 3);
    le32(&mut text, data_command + 60, 3);

    let mut data = dyld_base(DYLD_HEADER_BYTES, false);
    data[88..104].fill(2);
    le64(&mut data, DYLD_HEADER_BYTES, DYLD_BASE + 0x8000);
    [primary, text, data]
}

/// The three files of [`dyld_split`] back to back, 4096 bytes each.
pub fn dyld_split_seeds() -> Vec<Seed> {
    let files = dyld_split();
    let mut bytes = Vec::new();
    for file in &files {
        assert_eq!(file.len(), DYLD_FILE_BYTES);
        bytes.extend_from_slice(file);
    }
    let mut seed = Seed::new("dyld-split", bytes);
    for file in 0..3 {
        let base = file * DYLD_FILE_BYTES;
        seed = seed
            .words(base + 16..base + DYLD_HEADER_BYTES, 4, false)
            .words(base + 16..base + DYLD_HEADER_BYTES, 8, false)
            .words(
                base + DYLD_HEADER_BYTES..base + DYLD_HEADER_BYTES + 56,
                8,
                false,
            )
            .words(base + 1024..base + 1088, 8, false)
            .words(base + 1024..base + 1088, 4, false)
            .words(base + 1152..base + 1264, 8, false)
            .words(base + 0x700..base + 0x800, 4, false)
            .words(base + 0x720..base + 0x800, 8, false)
            .cuts(&[
                base,
                base + 16,
                base + 88,
                base + 104,
                base + 392,
                base + DYLD_HEADER_BYTES,
                base + 0x700,
                base + 0x720,
                base + 1024,
                base + 1152,
                base + 1208,
            ]);
    }
    vec![seed]
}

pub fn dyld_seeds() -> Vec<Seed> {
    let annotate = |seed: Seed| {
        seed.words(16..DYLD_HEADER_BYTES, 4, false)
            .words(16..DYLD_HEADER_BYTES, 8, false)
            .words(DYLD_HEADER_BYTES..DYLD_HEADER_BYTES + 56, 8, false)
            .words(1024..1088, 4, false)
            .words(1024..1088, 8, false)
            .words(0x700..0x7c0, 4, false)
            .cuts(&[
                16,
                24,
                32,
                448,
                456,
                DYLD_HEADER_BYTES,
                DYLD_HEADER_BYTES + 32,
                0x700,
                0x720,
                0x7c0,
                1024,
                1056,
                1088,
                2000,
                2304,
            ])
    };
    vec![
        annotate(Seed::new("dyld-cache-image", dyld_cache())),
        annotate(Seed::new(
            "dyld-cache-inventory",
            dyld_base(DYLD_HEADER_BYTES, false),
        )),
        Seed::new("dyld-cache-legacy", dyld_base(32, true))
            .words(16..96, 4, false)
            .words(32..64, 8, false)
            .words(1024..1088, 8, false)
            .cuts(&[16, 24, 32, 64, 1024, 1056, 1088]),
    ]
}

// ---------------------------------------------------------------------------
// ZIP / IPSW / JAR (PKWARE APPNOTE)
// ---------------------------------------------------------------------------

pub fn zip_archive(members: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let method = if deflate {
        zip::CompressionMethod::Deflated
    } else {
        zip::CompressionMethod::Stored
    };
    let options = zip::write::SimpleFileOptions::default().compression_method(method);
    for (name, data) in members {
        if name.ends_with('/') {
            writer.add_directory(*name, options).unwrap();
        } else {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
    }
    writer.finish().unwrap().into_inner()
}

fn zip_seed(name: &str, bytes: Vec<u8>) -> Seed {
    // Locate the records by signature so the annotations follow the writer.
    let find = |signature: &[u8]| -> Vec<usize> {
        bytes
            .windows(4)
            .enumerate()
            .filter_map(|(offset, window)| (window == signature).then_some(offset))
            .collect()
    };
    let locals = find(b"PK\x03\x04");
    let centrals = find(b"PK\x01\x02");
    let ends = find(b"PK\x05\x06");
    let mut seed = Seed::new(name, bytes);
    for &offset in &locals {
        seed = seed
            .le(
                2,
                &[offset + 4, offset + 6, offset + 8, offset + 26, offset + 28],
            )
            .le(4, &[offset + 14, offset + 18, offset + 22])
            .cuts(&[offset, offset + 30]);
    }
    for &offset in &centrals {
        seed = seed
            .le(
                2,
                &[
                    offset + 8,
                    offset + 10,
                    offset + 28,
                    offset + 30,
                    offset + 32,
                    offset + 34,
                ],
            )
            .le(
                4,
                &[
                    offset + 16,
                    offset + 20,
                    offset + 24,
                    offset + 38,
                    offset + 42,
                ],
            )
            .cuts(&[offset, offset + 46]);
    }
    for &offset in &ends {
        seed = seed
            .le(
                2,
                &[offset + 4, offset + 6, offset + 8, offset + 10, offset + 20],
            )
            .le(4, &[offset + 12, offset + 16])
            .cuts(&[offset, offset + 22]);
    }
    seed
}

pub fn ipsw_archive() -> Vec<u8> {
    let payload = im4p(b"krnl", &lzss_payload(), &[]);
    let plist = b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>";
    zip_archive(
        &[
            ("BuildManifest.plist", plist),
            ("Firmware/", b""),
            ("Firmware/all_flash/iBoot.d83.RELEASE.im4p", &payload),
            ("kernelcache.release.iphone14", &payload),
            ("098-12345-012.dmg", &[0x5a; 64]),
            ("Firmware/098-12345-012.dmg.trustcache", &[1, 2, 3, 4]),
        ],
        true,
    )
}

pub fn jar_archive() -> Vec<u8> {
    let class = jvm_class(b"()V", &[0x03, 0x3c, 0xb1], &[]);
    zip_archive(
        &[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n"),
            ("C.class", &class),
            ("pkg/", b""),
            ("pkg/D.class", &class),
        ],
        true,
    )
}

pub fn zip_seeds() -> Vec<Seed> {
    vec![
        zip_seed(
            "zip-stored",
            zip_archive(
                &[("note.txt", b"sample archive note\n"), ("dir/", b"")],
                false,
            ),
        ),
        zip_seed("ipsw", ipsw_archive()),
        zip_seed("jar", jar_archive()),
    ]
}

// ---------------------------------------------------------------------------
// IMG4 / IM4P (DER) with LZSS and LZFSE payloads
// ---------------------------------------------------------------------------

pub fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    if value.len() < 128 {
        encoded.push(value.len() as u8);
    } else {
        let bytes = value.len().to_be_bytes();
        let start = bytes.iter().position(|&byte| byte != 0).unwrap();
        encoded.push(0x80 | (bytes.len() - start) as u8);
        encoded.extend_from_slice(&bytes[start..]);
    }
    encoded.extend_from_slice(value);
    encoded
}

pub fn im4p(kind: &[u8; 4], payload: &[u8], fields: &[u8]) -> Vec<u8> {
    let mut value = b"\x16\x04IM4P\x16\x04".to_vec();
    value.extend(kind);
    value.extend(b"\x16\x04test");
    value.extend(der(0x04, payload));
    value.extend_from_slice(fields);
    der(0x30, &value)
}

/// Adler-32 as specified by RFC 1950.
pub fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1_u32, 0_u32);
    for &byte in bytes {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

/// A `complzss` payload that stores `plain` as literal tokens only. Each flag
/// byte announces eight literals, which is valid for any LZSS decoder.
pub fn lzss_literal_payload(plain: &[u8]) -> Vec<u8> {
    let mut tokens = Vec::new();
    for chunk in plain.chunks(8) {
        tokens.push(0xff >> (8 - chunk.len()));
        tokens.extend_from_slice(chunk);
    }
    let mut payload = vec![0_u8; 384];
    put(&mut payload, 0, b"complzss");
    be32(&mut payload, 8, adler32(plain));
    be32(&mut payload, 12, plain.len() as u32);
    be32(&mut payload, 16, tokens.len() as u32);
    be32(&mut payload, 20, 1);
    payload.extend_from_slice(&tokens);
    payload
}

/// The reference `complzss` vector with back references. It expands to
/// `"    ABABABAB"` repeated three times (36 bytes, Adler-32 0x873007a5).
pub fn lzss_payload() -> Vec<u8> {
    let tokens = b"\x06\xed\xf1AB\xf2\xf3\xee\xff\x00\x03";
    let mut payload = vec![0_u8; 384];
    put(&mut payload, 0, b"complzss");
    be32(&mut payload, 8, 0x8730_07a5);
    be32(&mut payload, 12, 36);
    be32(&mut payload, 16, tokens.len() as u32);
    be32(&mut payload, 20, 1);
    payload.extend_from_slice(tokens);
    payload
}

pub fn lzfse_payload(plain: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    lzfse_rust::encode_bytes(plain, &mut encoded).expect("LZFSE encoding");
    encoded
}

/// The IM4P compression descriptor: `SEQUENCE { INTEGER 1, INTEGER size }`.
pub fn im4p_compression_info(expanded: usize) -> Vec<u8> {
    let bytes = (expanded as u64).to_be_bytes();
    let start = bytes.iter().position(|&byte| byte != 0).unwrap_or(7);
    let mut size = bytes[start..].to_vec();
    if size[0] & 0x80 != 0 {
        size.insert(0, 0);
    }
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend(der(0x02, &size));
    der(0x30, &body)
}

pub fn img4_wrapper(payload: &[u8]) -> Vec<u8> {
    let mut sequence = b"\x16\x04IMG4".to_vec();
    sequence.extend_from_slice(payload);
    sequence.extend(der(0xa0, &der(0x30, b"\x16\x04IM4M")));
    sequence.extend(der(0xa1, &der(0x30, b"\x16\x04IM4R")));
    der(0x30, &sequence)
}

pub fn lzfse_plain() -> Vec<u8> {
    let mut plain = Vec::new();
    for index in 0..600_u32 {
        plain.extend_from_slice(b"zword image4 payload ");
        plain.extend(index.to_le_bytes());
    }
    plain
}

fn der_seed(name: &str, bytes: Vec<u8>) -> Seed {
    // Every DER header sits in the first bytes of a nesting level. Treat the
    // leading region as tag and length octets of widths one to four.
    let head = bytes.len().min(96);
    let len = bytes.len();
    Seed::new(name, bytes)
        .words(0..head, 1, true)
        .words(1..head, 2, true)
        .words(2..head, 4, true)
        .words(len.saturating_sub(48)..len, 1, true)
        .cuts(&[1, 2, 3, 4, 6, 10, 12, 16, 18, 22, 24, 28, 30, 34])
}

pub fn img4_seeds() -> Vec<Seed> {
    let mut entry = b"\x02\x01\x01".to_vec();
    entry.extend(der(0x04, &[0; 16]));
    entry.extend(der(0x04, &[0; 32]));
    let mut keybag = der(0x04, &der(0x30, &der(0x30, &entry)));
    keybag.extend(der(0x30, b"\x02\x01\x01\x02\x02\x01\x00"));
    let properties = b"\xa0\x0a\x30\x08\x16\x04PAYP\x31\x00";
    let lzfse = lzfse_payload(&lzfse_plain());
    let lzfse_info = im4p_compression_info(lzfse_plain().len());
    let lzss = lzss_payload();
    let literal = lzss_literal_payload(b"literal only complzss payload for the hostile corpus");
    let mut seeds = vec![
        der_seed("im4p-lzss", im4p(b"krnl", &lzss, &[])),
        der_seed("im4p-lzss-literal", im4p(b"krnl", &literal, properties)),
        der_seed("im4p-lzfse", im4p(b"krnl", &lzfse, &lzfse_info)),
        der_seed("im4p-raw", im4p(b"rdsk", &[0x5a; 96], &[])),
        der_seed("im4p-keybag", im4p(b"ibot", &[1; 64], &keybag)),
        der_seed("img4-lzss", img4_wrapper(&im4p(b"krnl", &lzss, &[]))),
        der_seed(
            "img4-lzfse",
            img4_wrapper(&im4p(b"krnl", &lzfse, &lzfse_info)),
        ),
    ];
    // Annotate the complzss header fields and the LZFSE block header.
    for seed in &mut seeds {
        if let Some(at) = seed
            .bytes
            .windows(8)
            .position(|window| window == b"complzss")
        {
            for offset in [8, 12, 16, 20] {
                seed.fields.push(super::Field {
                    offset: at + offset,
                    width: 4,
                    big_endian: true,
                });
            }
            seed.cuts.extend([at, at + 8, at + 24, at + 384, at + 385]);
        }
        if let Some(at) = seed.bytes.windows(3).position(|window| window == b"bvx") {
            for offset in (4..40).step_by(4) {
                seed.fields.push(super::Field {
                    offset: at + offset,
                    width: 4,
                    big_endian: false,
                });
            }
            seed.cuts.extend([at, at + 4, at + 8, at + 12, at + 32]);
        }
    }
    seeds
}

// ---------------------------------------------------------------------------
// UDIF disk image (koly trailer, XML plist, mish block maps)
// ---------------------------------------------------------------------------

pub struct DmgRunSpec {
    pub kind: u32,
    pub sector: u64,
    pub sectors: u64,
    pub offset: u64,
    pub length: u64,
}

/// A UDIF image with one BLKX map. `data` is the data fork. Run offsets are
/// relative to the data fork, which starts at file offset eight.
pub fn dmg(runs: &[DmgRunSpec], sectors: u64, data: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let mut map = vec![0_u8; 204 + 40 * (runs.len() + 1)];
    put(&mut map, 0, b"mish");
    be32(&mut map, 4, 1);
    be64(&mut map, 8, 1); // first sector
    be64(&mut map, 16, sectors);
    be64(&mut map, 24, 3); // data offset
    be32(&mut map, 200, runs.len() as u32 + 1);
    for (index, run) in runs.iter().enumerate() {
        let at = 204 + index * 40;
        be32(&mut map, at, run.kind);
        be64(&mut map, at + 8, run.sector);
        be64(&mut map, at + 16, run.sectors);
        be64(&mut map, at + 24, run.offset);
        be64(&mut map, at + 32, run.length);
    }
    let last = map.len() - 40;
    be32(&mut map, last, 0xffff_ffff);
    be64(&mut map, last + 8, sectors);
    let xml = format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n <key>resource-fork</key><dict><key>blkx</key><array>\n <dict><key>Attributes</key><string>0x0050</string><key>ID</key><string>0</string><key>Name</key><string>disk image (Apple_HFS : 1)</string><key>Data</key><data>\n {}\n </data></dict></array></dict></dict></plist>",
        base64::engine::general_purpose::STANDARD.encode(&map)
    );
    let mut bytes = vec![0_u8; 8];
    bytes.extend_from_slice(data);
    let xml_offset = bytes.len();
    bytes.extend_from_slice(xml.as_bytes());
    let mut footer = [0_u8; 512];
    put(&mut footer, 0, b"koly");
    be32(&mut footer, 4, 4);
    be32(&mut footer, 8, 512);
    be64(&mut footer, 24, 5); // running data fork offset
    be64(&mut footer, 32, 3 + data.len() as u64); // data fork length
    be64(&mut footer, 216, xml_offset as u64);
    be64(&mut footer, 224, xml.len() as u64);
    be64(&mut footer, 492, sectors + 1);
    bytes.extend_from_slice(&footer);
    bytes
}

pub fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut writer = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    writer.write_all(bytes).unwrap();
    writer.finish().unwrap()
}

pub fn dmg_plain_sectors() -> Vec<u8> {
    (0..1024_u32).map(|index| (index * 7 % 251) as u8).collect()
}

pub fn dmg_image() -> Vec<u8> {
    let raw = [0x25_u8; 512];
    let compressed = zlib(&dmg_plain_sectors());
    let mut data = raw.to_vec();
    data.extend_from_slice(&compressed);
    // Offsets are relative to the map's data offset, which is three bytes
    // before the first payload byte in this layout.
    dmg(
        &[
            DmgRunSpec {
                kind: 1,
                sector: 0,
                sectors: 1,
                offset: 0,
                length: 512,
            },
            DmgRunSpec {
                kind: 0x8000_0005,
                sector: 1,
                sectors: 2,
                offset: 512,
                length: compressed.len() as u64,
            },
            DmgRunSpec {
                kind: 2,
                sector: 3,
                sectors: 2,
                offset: 0,
                length: 0,
            },
            DmgRunSpec {
                kind: 0x7fff_fffe,
                sector: 5,
                sectors: 0,
                offset: 0,
                length: 0,
            },
            DmgRunSpec {
                kind: 0,
                sector: 5,
                sectors: 1,
                offset: 0,
                length: 0,
            },
        ],
        6,
        &data,
    )
}

pub fn dmg_seeds() -> Vec<Seed> {
    let bytes = dmg_image();
    let footer = bytes.len() - 512;
    let xml = bytes
        .windows(5)
        .position(|window| window == b"<?xml")
        .unwrap();
    vec![
        Seed::new("udif", bytes)
            .words(footer..footer + 64, 4, true)
            .words(footer + 24..footer + 48, 8, true)
            .words(footer + 216..footer + 232, 8, true)
            .words(footer + 488..footer + 512, 4, true)
            .words(footer + 492..footer + 500, 8, true)
            .words(xml..footer, 1, true)
            .cuts(&[
                8,
                520,
                xml,
                xml + 40,
                footer,
                footer + 4,
                footer + 216,
                footer + 511,
            ]),
    ]
}

/// Rewrite the base64 block map inside a UDIF image. Mutations of the encoded
/// text rarely decode, so the block-map fields are mutated in decoded form.
pub fn dmg_with_map(map_edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    use base64::Engine;
    let bytes = dmg_image();
    let find = |needle: &[u8]| {
        bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap()
    };
    let start = find(b"<data>") + 6;
    let end = find(b"</data>");
    let engine = base64::engine::general_purpose::STANDARD;
    let text: Vec<u8> = bytes[start..end]
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let mut map = engine.decode(text).unwrap();
    map_edit(&mut map);
    let encoded = engine.encode(&map);
    let footer_start = bytes.len() - 512;
    let mut rebuilt = bytes[..start].to_vec();
    rebuilt.extend_from_slice(encoded.as_bytes());
    rebuilt.extend_from_slice(&bytes[end..footer_start]);
    let mut footer = bytes[footer_start..].to_vec();
    let xml_offset = be64_at(&footer, 216);
    be64(&mut footer, 224, rebuilt.len() as u64 - xml_offset);
    rebuilt.extend_from_slice(&footer);
    rebuilt
}

pub fn be64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// HFS+ (Apple TN1150: volume header, catalog B-tree)
// ---------------------------------------------------------------------------

pub const HFS_BLOCK: usize = 4096;
pub const HFS_VOLUME_OFFSET: usize = 512;
pub const HFS_VOLUME_BYTES: usize = HFS_BLOCK * 9;

fn hfs_keyed(parent: u32, name: &[u16], data: &[u8]) -> Vec<u8> {
    let key_len = 6 + name.len() * 2;
    let mut record = vec![0_u8; 2 + key_len];
    be16(&mut record, 0, key_len as u16);
    be32(&mut record, 2, parent);
    be16(&mut record, 6, name.len() as u16);
    for (index, unit) in name.iter().copied().enumerate() {
        be16(&mut record, 8 + 2 * index, unit);
    }
    record.extend_from_slice(data);
    record
}

fn hfs_node(kind: u8, height: u8, previous: u32, next: u32, records: &[&[u8]]) -> Vec<u8> {
    let mut node = vec![0_u8; HFS_BLOCK];
    be32(&mut node, 0, next);
    be32(&mut node, 4, previous);
    node[8] = kind;
    node[9] = height;
    be16(&mut node, 10, records.len() as u16);
    let mut written = 14;
    for (index, record) in records.iter().enumerate() {
        be16(&mut node, HFS_BLOCK - (index + 1) * 2, written as u16);
        put(&mut node, written, record);
        written += record.len();
    }
    be16(
        &mut node,
        HFS_BLOCK - (records.len() + 1) * 2,
        written as u16,
    );
    node
}

/// An HFSX volume with a two-level catalog: one folder and one file whose
/// data fork has two extents.
pub fn hfs_volume() -> Vec<u8> {
    let mut input = vec![0_u8; HFS_VOLUME_OFFSET + HFS_VOLUME_BYTES];
    let volume = &mut input[HFS_VOLUME_OFFSET..];
    {
        let header = &mut volume[1024..1536];
        put(header, 0, b"HX");
        be16(header, 2, 5);
        be32(header, 4, 1 << 8);
        be32(header, 32, 1);
        be32(header, 40, HFS_BLOCK as u32);
        be32(header, 44, 9);
        let catalog = &mut header[272..];
        be64(catalog, 0, (HFS_BLOCK * 4) as u64);
        be32(catalog, 12, 4);
        be32(catalog, 16, 1);
        be32(catalog, 20, 4);
    }
    let mut tree_header = [0_u8; 106];
    be16(&mut tree_header, 0, 2);
    be32(&mut tree_header, 2, 1);
    be32(&mut tree_header, 6, 3);
    be32(&mut tree_header, 10, 2);
    be32(&mut tree_header, 14, 3);
    be16(&mut tree_header, 18, HFS_BLOCK as u16);
    be16(&mut tree_header, 20, 516);
    be32(&mut tree_header, 22, 4);
    tree_header[37] = 0xbc;
    be32(&mut tree_header, 38, 6);
    let mut map = [0_u8; HFS_BLOCK - 256];
    map[0] = 0xf0;
    let node0 = hfs_node(1, 0, 0, 0, &[&tree_header, &[0; 128], &map]);
    let node1 = hfs_node(
        0,
        2,
        0,
        0,
        &[
            &hfs_keyed(1, &[65], &2_u32.to_be_bytes()),
            &hfs_keyed(2, &[], &3_u32.to_be_bytes()),
        ],
    );
    let mut folder = [0_u8; 88];
    be16(&mut folder, 0, 1);
    be32(&mut folder, 8, 2);
    let node2 = hfs_node(255, 1, 0, 3, &[&hfs_keyed(1, &[65], &folder)]);
    let mut thread = [0_u8; 12];
    be16(&mut thread, 0, 3);
    be32(&mut thread, 4, 1);
    be16(&mut thread, 8, 1);
    be16(&mut thread, 10, 65);
    let mut file = [0_u8; 248];
    be16(&mut file, 0, 2);
    be32(&mut file, 8, 16);
    be16(&mut file, 42, 0x81a4);
    be64(&mut file, 88, HFS_BLOCK as u64 + 2);
    be32(&mut file, 100, 2);
    be32(&mut file, 104, 7);
    be32(&mut file, 108, 1);
    be32(&mut file, 112, 5);
    be32(&mut file, 116, 1);
    let node3 = hfs_node(
        255,
        1,
        2,
        0,
        &[
            &hfs_keyed(2, &[], &thread),
            &hfs_keyed(2, &[0x66, 0x301], &file),
        ],
    );
    for (index, node) in [node0, node1, node2, node3].iter().enumerate() {
        put(volume, HFS_BLOCK * (index + 1), node);
    }
    volume[HFS_BLOCK * 7..HFS_BLOCK * 8].fill(0x5a);
    put(volume, HFS_BLOCK * 5, b"OK");
    input
}

pub fn hfs_seeds() -> Vec<Seed> {
    let base = HFS_VOLUME_OFFSET;
    let header = base + 1024;
    let mut seed = Seed::new("hfsx", hfs_volume())
        .words(header..header + 48, 4, true)
        .words(header..header + 4, 2, true)
        .words(header + 272..header + 352, 4, true)
        .words(header + 272..header + 280, 8, true)
        .cuts(&[base, header, header + 2, header + 272, header + 512]);
    for node in 1..=4 {
        let start = base + HFS_BLOCK * node;
        seed = seed
            .words(start..start + 8, 4, true)
            .words(start + 8..start + 14, 1, true)
            .words(start + 10..start + 12, 2, true)
            .words(start + 14..start + 14 + 0x140, 2, true)
            .words(start + 14..start + 14 + 0x140, 4, true)
            .words(start + HFS_BLOCK - 16..start + HFS_BLOCK, 2, true)
            .cuts(&[start, start + 14, start + HFS_BLOCK - 8, start + HFS_BLOCK]);
    }
    vec![seed]
}

// ---------------------------------------------------------------------------
// APFS (Apple File System Reference: container, object map, B-trees)
// ---------------------------------------------------------------------------

pub const APFS_BLOCK: usize = 4096;
const NX_TYPE: u32 = 0x8000_0001;
const CHECKPOINT_MAP_TYPE: u32 = 0x4000_000c;
const OMAP_TYPE: u32 = 0x4000_000b;
const BTREE_TYPE: u32 = 0x4000_0002;
const BTREE_NODE_TYPE: u32 = 0x4000_0003;
const VOLUME_TYPE: u32 = 0x0000_000d;

/// Fletcher-64 as the reference defines it for object headers: two running
/// sums over little-endian 32-bit words modulo 2^32 - 1, with the stored
/// check words chosen so that both sums of the whole block come out zero.
pub fn apfs_checksum(block: &[u8]) -> u64 {
    const MODULUS: u64 = 0xffff_ffff;
    let (mut sum1, mut sum2) = (0_u64, 0_u64);
    for word in block[8..].chunks_exact(4) {
        sum1 = (sum1 + u64::from(u32::from_le_bytes(word.try_into().unwrap()))) % MODULUS;
        sum2 = (sum2 + sum1) % MODULUS;
    }
    let low = MODULUS - (sum1 + sum2) % MODULUS;
    let high = MODULUS - (sum1 + low) % MODULUS;
    (high << 32) | low
}

fn apfs_seal(block: &mut [u8]) {
    let checksum = apfs_checksum(block);
    le64(block, 0, checksum);
}

/// Recompute the checksum of every block, as a fuzzer fix-up.
pub fn apfs_reseal(image: &mut Vec<u8>) {
    for block in image.chunks_exact_mut(APFS_BLOCK) {
        if block[8..].iter().any(|&byte| byte != 0) {
            apfs_seal(block);
        }
    }
}

fn apfs_block(image: &mut [u8], number: usize) -> &mut [u8] {
    &mut image[number * APFS_BLOCK..(number + 1) * APFS_BLOCK]
}

fn apfs_header(block: &mut [u8], oid: u64, xid: u64, kind: u32) {
    le64(block, 8, oid);
    le64(block, 16, xid);
    le32(block, 24, kind);
}

fn apfs_record_key(oid: u64, kind: u64) -> [u8; 8] {
    (oid | (kind << 60)).to_le_bytes()
}

fn apfs_drec_key(parent: u64, name: &str) -> Vec<u8> {
    let mut key = apfs_record_key(parent, 9).to_vec();
    key.extend(((name.len() + 1) as u16).to_le_bytes());
    key.extend(name.as_bytes());
    key.push(0);
    key
}

fn apfs_drec(inode: u64, kind: u16) -> [u8; 18] {
    let mut value = [0_u8; 18];
    le64(&mut value, 0, inode);
    le16(&mut value, 16, kind);
    value
}

fn apfs_inode(mode: u16, children: u32) -> [u8; 92] {
    let mut value = [0_u8; 92];
    le16(&mut value, 80, mode);
    le32(&mut value, 56, children);
    value
}

fn apfs_catalog_node(
    block: &mut [u8],
    oid: u64,
    root: bool,
    level: u16,
    records: &[(&[u8], &[u8])],
) {
    apfs_header(block, oid, 5, if root { 2 } else { 3 });
    le32(block, 28, 14);
    le16(block, 32, u16::from(root) | (u16::from(level == 0) << 1));
    le16(block, 34, level);
    le32(block, 36, records.len() as u32);
    let key_base = 56 + 8 * records.len();
    le16(block, 42, (key_base - 56) as u16);
    let value_base = if root { APFS_BLOCK - 40 } else { APFS_BLOCK };
    let mut key_offset = 0;
    let mut value_offset = 0;
    for (index, (key, value)) in records.iter().enumerate() {
        let item = 56 + index * 8;
        value_offset += value.len();
        le16(block, item, key_offset as u16);
        le16(block, item + 2, key.len() as u16);
        le16(block, item + 4, value_offset as u16);
        le16(block, item + 6, value.len() as u16);
        put(block, key_base + key_offset, key);
        put(block, value_base - value_offset, value);
        key_offset += key.len();
    }
    if root {
        le32(block, value_base, 0x40);
        le32(block, value_base + 4, APFS_BLOCK as u32);
    }
    apfs_seal(block);
}

/// A 16-block container with a wrapped checkpoint ring, one volume, a volume
/// object map, a two-level catalog, one directory and one regular file whose
/// six data bytes are `zword!`.
pub fn apfs_container() -> Vec<u8> {
    let mut image = vec![0_u8; 16 * APFS_BLOCK];
    for (number, xid, descriptor_index) in [(0, 3, 1), (1, 5, 3), (3, 3, 1)] {
        let nx = apfs_block(&mut image, number);
        apfs_header(nx, 1, xid, NX_TYPE);
        put(nx, 32, b"NXSB");
        le32(nx, 36, APFS_BLOCK as u32);
        le64(nx, 40, 16);
        le64(nx, 64, 2);
        le32(nx, 104, 4);
        le64(nx, 112, 1);
        le32(nx, 136, descriptor_index);
        le32(nx, 140, 2);
        le64(nx, 160, 5);
        le32(nx, 180, 1);
        le64(nx, 184, 1026);
        apfs_seal(nx);
    }
    for (number, xid) in [(2, 3), (4, 5)] {
        let map = apfs_block(&mut image, number);
        apfs_header(map, number as u64, xid, CHECKPOINT_MAP_TYPE);
        le32(map, 32, 1);
        apfs_seal(map);
    }
    let omap = apfs_block(&mut image, 5);
    apfs_header(omap, 5, 3, OMAP_TYPE);
    le32(omap, 40, BTREE_TYPE);
    le64(omap, 48, 6);
    apfs_seal(omap);

    let root = apfs_block(&mut image, 6);
    apfs_header(root, 6, 3, BTREE_TYPE);
    le32(root, 28, 11);
    le16(root, 32, 5);
    le16(root, 34, 1);
    le32(root, 36, 1);
    le16(root, 42, 4);
    le16(root, 58, 8);
    le64(root, 60, 1026);
    le64(root, 68, 3);
    le64(root, APFS_BLOCK - 48, 9);
    le32(root, APFS_BLOCK - 36, APFS_BLOCK as u32);
    le32(root, APFS_BLOCK - 32, 16);
    le32(root, APFS_BLOCK - 28, 16);
    apfs_seal(root);

    for (number, xid, name) in [(7, 5, b"Synthetic"), (8, 3, b"OldVolume")] {
        let volume = apfs_block(&mut image, number);
        apfs_header(volume, 1026, xid, VOLUME_TYPE);
        put(volume, 32, b"APSB");
        put(volume, 704, name);
        le16(volume, 964, 1);
        apfs_seal(volume);
    }

    let leaf = apfs_block(&mut image, 9);
    apfs_header(leaf, 9, 3, BTREE_NODE_TYPE);
    le32(leaf, 28, 11);
    le16(leaf, 32, 6);
    le32(leaf, 36, 3);
    le16(leaf, 42, 12);
    for (index, xid, number) in [(0, 3, 8), (1, 5, 7), (2, 6, 99)] {
        let offset = index * 16;
        le16(leaf, 56 + index * 4, offset as u16);
        le16(leaf, 58 + index * 4, (offset + 16) as u16);
        le64(leaf, 68 + offset, 1026);
        le64(leaf, 76 + offset, xid);
        le32(leaf, APFS_BLOCK - offset - 12, APFS_BLOCK as u32);
        le64(leaf, APFS_BLOCK - offset - 8, number);
    }
    apfs_seal(leaf);

    // Catalog of the live volume.
    let volume = apfs_block(&mut image, 7);
    le32(volume, 116, 2);
    le64(volume, 128, 10);
    le64(volume, 136, 1025);
    le64(volume, 264, 1);
    apfs_seal(volume);
    let map = apfs_block(&mut image, 10);
    apfs_header(map, 10, 5, OMAP_TYPE);
    le32(map, 40, BTREE_TYPE);
    le64(map, 48, 11);
    apfs_seal(map);
    let map_root = apfs_block(&mut image, 11);
    apfs_header(map_root, 11, 5, BTREE_TYPE);
    le32(map_root, 28, 11);
    le16(map_root, 32, 7);
    le32(map_root, 36, 4);
    le16(map_root, 42, 16);
    for (index, (oid, xid, physical)) in [
        (1025_u64, 5_u64, 12_u64),
        (1029, 5, 13),
        (1030, 5, 14),
        (1030, 6, 100),
    ]
    .into_iter()
    .enumerate()
    {
        let key = index * 16;
        let distance = key + 16;
        let value = APFS_BLOCK - 40 - distance;
        le16(map_root, 56 + index * 4, key as u16);
        le16(map_root, 58 + index * 4, distance as u16);
        le64(map_root, 72 + key, oid);
        le64(map_root, 80 + key, xid);
        le32(map_root, value + 4, APFS_BLOCK as u32);
        le64(map_root, value + 8, physical);
    }
    le32(map_root, APFS_BLOCK - 36, APFS_BLOCK as u32);
    le32(map_root, APFS_BLOCK - 32, 16);
    le32(map_root, APFS_BLOCK - 28, 16);
    apfs_seal(map_root);

    let root_key = apfs_record_key(2, 3);
    let first_key = apfs_drec_key(2, "example.bin");
    let second_key = apfs_drec_key(2, "sample");
    let mut extent_key = [0_u8; 16];
    put(&mut extent_key, 0, &apfs_record_key(1027, 8));
    let mut extent_value = [0_u8; 24];
    le64(&mut extent_value, 0, APFS_BLOCK as u64);
    le64(&mut extent_value, 8, 15);
    let mut regular = apfs_inode(0x8000, 0).to_vec();
    le64(&mut regular, 8, 1027);
    regular.extend([1, 0, 40, 0, 8, 0, 40, 0]);
    regular.extend(6_u64.to_le_bytes());
    regular.extend((APFS_BLOCK as u64).to_le_bytes());
    regular.extend([0_u8; 24]);
    apfs_catalog_node(
        apfs_block(&mut image, 12),
        1025,
        true,
        1,
        &[
            (&root_key, &1029_u64.to_le_bytes()),
            (&second_key, &1030_u64.to_le_bytes()),
        ],
    );
    apfs_catalog_node(
        apfs_block(&mut image, 13),
        1029,
        false,
        0,
        &[
            (&root_key, &apfs_inode(0x4000, 2)),
            (&first_key, &apfs_drec(1027, 8)),
        ],
    );
    apfs_catalog_node(
        apfs_block(&mut image, 14),
        1030,
        false,
        0,
        &[
            (&second_key, &apfs_drec(1028, 4)),
            (&apfs_record_key(1027, 3), &regular),
            (&extent_key, &extent_value),
            (&apfs_record_key(1028, 3), &apfs_inode(0x4000, 0)),
        ],
    );
    put(apfs_block(&mut image, 15), 0, b"zword!");
    image
}

pub fn apfs_seeds() -> Vec<Seed> {
    let mut seed = Seed::new("apfs", apfs_container());
    for block in 0..15 {
        let start = block * APFS_BLOCK;
        seed = seed
            .words(start + 8..start + 200, 4, false)
            .words(start + 8..start + 200, 8, false)
            .words(start + 32..start + 120, 2, false)
            .words(start + APFS_BLOCK - 160..start + APFS_BLOCK, 2, false)
            .words(start + APFS_BLOCK - 160..start + APFS_BLOCK, 8, false)
            .cuts(&[start, start + 32, start + 56, start + APFS_BLOCK - 40]);
    }
    vec![seed]
}

// ---------------------------------------------------------------------------
// SLB2 firmware container
// ---------------------------------------------------------------------------

pub fn slb2() -> Vec<u8> {
    let mut bytes = vec![0_u8; 0xc00];
    put(&mut bytes, 0, b"SLB2");
    le32(&mut bytes, 4, 3);
    le32(&mut bytes, 8, 0x0101_0000);
    le32(&mut bytes, 12, 2);
    le32(&mut bytes, 16, 6);
    le32(&mut bytes, 0x20, 2);
    le32(&mut bytes, 0x24, 0x580);
    put(&mut bytes, 0x30, b"PS5UPDATE1.PUP");
    le32(&mut bytes, 0x50, 5);
    le32(&mut bytes, 0x54, 0x101);
    put(&mut bytes, 0x60, b"PS5UPDATE2.PUP");
    bytes
}

pub fn slb2_seeds() -> Vec<Seed> {
    vec![
        Seed::new("slb2", slb2())
            .words(0..0x80, 4, false)
            .cuts(&[4, 8, 0x20, 0x50, 0x80, 0x200, 0x400]),
    ]
}

// ---------------------------------------------------------------------------
// Game Boy Advance cartridge image (header, then ARM and Thumb code)
// ---------------------------------------------------------------------------

pub fn gba() -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x400];
    // B 0x080000c0; the logo is left blank.
    le32(&mut bytes, 0, 0xea00_002e);
    put(&mut bytes, 0xa0, b"HOSTILE");
    put(&mut bytes, 0xac, b"ZWHEZW");
    bytes[0xb2] = 0x96;
    bytes[0xbd] = bytes[0xa0..0xbd]
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_sub(*byte))
        .wrapping_sub(0x19);
    // ADR R0, thumb + 1; BX R0.
    le32(&mut bytes, 0xc0, 0xe28f_0001);
    le32(&mut bytes, 0xc4, 0xe12f_ff10);
    // PUSH {LR}; CMP R0, #1; BHI; LSLS R0, #2; LDR R1, =table; ADDS R0, R1;
    // LDR R0, [R0]; MOV PC, R0; the pool; the table; its two rows.
    for (index, half) in [
        0xb500_u16, 0x2801, 0xd80d, 0x0080, 0x4902, 0x1840, 0x6800, 0x4687, 0, 0, 0x00e0, 0x0800,
        0x00e9, 0x0800, 0x00ed, 0x0800, 0xdf06, 0xbd00, 0xdf08, 0xbd00,
    ]
    .into_iter()
    .enumerate()
    {
        le16(&mut bytes, 0xc8 + index * 2, half);
    }
    put(&mut bytes, 0x200, b"FLASH1M_V102");
    bytes
}

pub fn gba_seeds() -> Vec<Seed> {
    vec![
        Seed::new("gba", gba())
            .words(0..4, 4, false)
            .words(0xc0..0xf0, 2, false)
            .cuts(&[4, 0xa0, 0xbd, 0xc0, 0xc4, 0xca, 0xe0, 0xe4, 0x208]),
    ]
}

// ---------------------------------------------------------------------------
// DEX (Android dex-format: header, id tables, class data, code items)
// ---------------------------------------------------------------------------

/// One class `LWidget;` with a direct method `a` whose code is `nop`, `nop`,
/// `return-void`, and a native virtual method `b` without code.
pub fn dex() -> Vec<u8> {
    let mut bytes = vec![0_u8; 376];
    put(&mut bytes, 0, b"dex\n039\0");
    for (offset, value) in [
        (32, 376),
        (36, 112),
        (40, 0x1234_5678),
        (52, 252),
        (56, 4),
        (60, 112),
        (64, 2),
        (68, 128),
        (72, 1),
        (76, 136),
        (88, 2),
        (92, 148),
        (96, 1),
        (100, 164),
        (104, 180),
        (108, 196),
        (112, 196),
        (116, 206),
        (120, 209),
        (124, 212),
        (132, 1),
        (136, 1),
        (140, 1),
        (152, 2),
        (160, 3),
        (168, 1),
        (172, u32::MAX),
        (180, u32::MAX),
        (188, 216),
        (240, 3),
        (252, 10),
    ] {
        le32(&mut bytes, offset, value);
    }
    put(&mut bytes, 196, b"\x08LWidget;\0\x01V\0\x01a\0\x01b\0");
    put(&mut bytes, 216, &[0, 0, 1, 1, 0, 9, 0xe4, 1, 1, 0x81, 2, 0]);
    put(&mut bytes, 244, &[0, 0, 0, 0, 0x0e, 0]);
    for (index, (kind, count, offset)) in [
        (0x0000, 1, 0),
        (0x0001, 4, 112),
        (0x0002, 2, 128),
        (0x0003, 1, 136),
        (0x0005, 2, 148),
        (0x0006, 1, 164),
        (0x2002, 4, 196),
        (0x2000, 1, 216),
        (0x2001, 1, 228),
        (0x1000, 1, 252),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 256 + index * 12;
        le32(&mut bytes, at, kind);
        le32(&mut bytes, at + 4, count);
        le32(&mut bytes, at + 8, offset);
    }
    bytes
}

pub fn dex_seeds() -> Vec<Seed> {
    vec![
        Seed::new("dex", dex())
            .words(8..196, 4, false)
            .words(216..256, 1, false)
            .words(228..244, 2, false)
            .words(228..244, 4, false)
            .words(252..376, 4, false)
            .cuts(&[
                8, 32, 112, 128, 136, 148, 164, 196, 216, 228, 244, 252, 256, 375,
            ]),
    ]
}

// ---------------------------------------------------------------------------
// JVM class file (JVMS chapter 4)
// ---------------------------------------------------------------------------

/// Class `C` with one method `m` of the given descriptor and code.
pub fn jvm_class(descriptor: &[u8], code: &[u8], exception_table: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 6];
    bytes.extend([1, 0, 1, b'C', 7, 0, 1, 1, 0, 1, b'm', 1]);
    bytes.extend((descriptor.len() as u16).to_be_bytes());
    bytes.extend(descriptor);
    bytes.extend([1, 0, 4, b'C', b'o', b'd', b'e']);
    // access, this, super, interfaces, fields, methods
    bytes.extend([0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
    // method: access, name, descriptor, one attribute named Code
    bytes.extend([0, 9, 0, 3, 0, 4, 0, 1, 0, 5]);
    let entries = (exception_table.len() / 8) as u16;
    bytes.extend(((12 + code.len() + exception_table.len()) as u32).to_be_bytes());
    bytes.extend([0, 2, 0, 2]); // max_stack, max_locals
    bytes.extend((code.len() as u32).to_be_bytes());
    bytes.extend(code);
    bytes.extend(entries.to_be_bytes());
    bytes.extend(exception_table);
    bytes.extend([0, 0]); // code attributes
    bytes.extend([0, 0]); // class attributes
    bytes
}

pub fn jvm_seeds() -> Vec<Seed> {
    // iconst_0 istore_1 iload_1 ifeq +5 goto +3 nop tableswitch-free return
    let branchy = [
        0x03, 0x3c, 0x1b, 0x99, 0x00, 0x05, 0xa7, 0x00, 0x03, 0x00, 0xb1,
    ];
    // lookupswitch with one pair, padded to a four-byte boundary.
    let mut switchy = vec![0x03, 0xab, 0, 0];
    switchy.extend(20_i32.to_be_bytes());
    switchy.extend(1_i32.to_be_bytes());
    switchy.extend(7_i32.to_be_bytes());
    switchy.extend(20_i32.to_be_bytes());
    switchy.extend([0xb1; 2]);
    let annotate = |name: &str, bytes: Vec<u8>| {
        let len = bytes.len();
        Seed::new(name, bytes)
            .words(8..len, 2, true)
            .words(9..len, 2, true)
            .words(8..len, 4, true)
            .words(10..len, 1, true)
            .cuts(&[4, 8, 10, 14, 17, 21, 31, 43, 53, 57, 61, 65])
    };
    vec![
        annotate("class-simple", jvm_class(b"()V", &[0xb1], &[])),
        annotate(
            "class-branches",
            jvm_class(b"(IJ[Ljava/lang/String;)V", &branchy, &[]),
        ),
        annotate(
            "class-exceptions",
            jvm_class(b"()V", &[0x00, 0xb1, 0xb1], &[0, 0, 0, 1, 0, 2, 0, 2]),
        ),
        annotate("class-switch", jvm_class(b"()V", &switchy, &[])),
    ]
}

// ---------------------------------------------------------------------------
// WebAssembly (core specification, binary format)
// ---------------------------------------------------------------------------

fn wasm_section(id: u8, body: &[u8]) -> Vec<u8> {
    assert!(body.len() < 128);
    let mut section = vec![id, body.len() as u8];
    section.extend_from_slice(body);
    section
}

/// A module with one import, two functions, a memory, an export and a
/// custom name section.
pub fn wasm_module() -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    // type 0: (i32, i32) -> i32 ; type 1: () -> ()
    bytes.extend(wasm_section(
        1,
        &[2, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0],
    ));
    // import env.log : func type 1
    bytes.extend(wasm_section(
        2,
        &[1, 3, b'e', b'n', b'v', 3, b'l', b'o', b'g', 0, 1],
    ));
    bytes.extend(wasm_section(3, &[2, 0, 1]));
    bytes.extend(wasm_section(5, &[1, 0, 1]));
    bytes.extend(wasm_section(7, &[1, 3, b'a', b'd', b'd', 0, 1]));
    // body 0: local.get 0, local.get 1, i32.add, end
    // body 1: one i32 local; block, i32.const 0, br_if 0, call 0, end, end
    bytes.extend(wasm_section(
        10,
        &[
            2, 7, 0, 0x20, 0, 0x20, 1, 0x6a, 0x0b, 13, 1, 1, 0x7f, 0x02, 0x40, 0x41, 0, 0x0d, 0,
            0x10, 0, 0x0b, 0x0b,
        ],
    ));
    bytes.extend(wasm_section(0, &[4, b'n', b'a', b'm', b'e', 0, 2, 1, b'm']));
    bytes
}

pub fn wasm_seeds() -> Vec<Seed> {
    let bytes = wasm_module();
    let len = bytes.len();
    // Section boundaries follow from walking the id and one-byte size pairs.
    let mut cuts = vec![4, 8];
    let mut cursor = 8;
    while cursor + 1 < len {
        cuts.extend([cursor, cursor + 1, cursor + 2]);
        cursor += 2 + bytes[cursor + 1] as usize;
    }
    vec![
        Seed::new("wasm", bytes)
            .words(4..len, 1, false)
            .words(8..len, 2, false)
            .words(8..len, 4, false)
            .cuts(&cuts),
    ]
}

// ---------------------------------------------------------------------------
// Descriptor views
// ---------------------------------------------------------------------------

pub fn view_seeds() -> Vec<Seed> {
    let id = [b'a'; 64];
    let other = [b'b'; 64];
    let mut dyld = b"ZWDYV001".to_vec();
    dyld.extend(id);
    dyld.extend(3_u64.to_le_bytes());
    dyld.extend(other);
    vec![
        Seed::new("dyld-view", dyld)
            .le(8, &[72])
            .cuts(&[8, 72, 80, 144]),
    ]
}
