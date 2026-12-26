//! Hand-assembled ELF, PE, and Mach-O images with known strings and symbols.
//!
//! Every offset below is fixed by this file, following the ELF gABI, the
//! Microsoft PE/COFF specification, and the Mach-O `loader.h` and `nlist.h`
//! layouts. Tests state the expected offsets and addresses as literals taken
//! from these layouts, not from the tool's output.
//!
//! This file is included with `#[path]` by unit, integration, and MCP tests,
//! so it uses only the standard library.
#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

/// A temporary directory removed on drop. Windows keeps it where the program
/// still has a file of it open, as the caches of an open store do to the end
/// of the process. The first one of a process therefore removes those that
/// earlier test runs left over a day ago.
pub struct Scratch(pub PathBuf);

/// Whether `name` is the name of a test directory made before `time`, in
/// nanoseconds since 1970: one of [`Scratch::new`], which ends in the process,
/// the time and a count, or one of the MCP tests, which ends in the process
/// and the time.
pub fn made_before(name: &str, time: u128) -> bool {
    let mut parts = name.rsplit('-');
    if name.starts_with("zword-nav-") {
        parts.next();
    } else if !name.starts_with("zword-mcp-") {
        return false;
    }
    let number = |part: Option<&str>| part?.parse::<u128>().ok();
    let made = parts.next().filter(|part| part.len() == 19);
    number(made).is_some_and(|made| made < time) && number(parts.next()).is_some()
}

impl Scratch {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"));
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        static OLD: std::sync::Once = std::sync::Once::new();
        OLD.call_once(|| {
            const DAY: u128 = 24 * 60 * 60 * 1_000_000_000;
            for entry in fs::read_dir(&base).into_iter().flatten().flatten() {
                let name = entry.file_name();
                if name
                    .to_str()
                    .is_some_and(|name| made_before(name, now - DAY))
                {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        });
        let path = base.join(format!(
            "zword-nav-{name}-{}-{now}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700).create(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(windows)]
        {
            fs::create_dir_all(&path).unwrap();
            let sid = windows_user_sid();
            windows_icacls(&path, &["/grant:r", &format!("*{sid}:(OI)(CI)(F)")]);
            windows_icacls(&path, &["/inheritance:r"]);
        }
        #[cfg(all(not(unix), not(windows)))]
        fs::create_dir_all(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

#[cfg(windows)]
fn windows_user_sid() -> &'static str {
    static SID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SID.get_or_init(|| {
        let output = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .expect("reading test user SID");
        assert!(output.status.success(), "whoami /user failed");
        let text = String::from_utf8(output.stdout).expect("whoami SID is UTF-8");
        let sid = text
            .split('"')
            .nth(3)
            .expect("whoami CSV contains a SID")
            .to_owned();
        assert!(sid.starts_with("S-1-"), "whoami returned no SID");
        sid
    })
}

#[cfg(windows)]
fn windows_icacls(path: &Path, arguments: &[&str]) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(arguments)
        .output()
        .expect("setting private test directory ACL");
    assert!(
        output.status.success(),
        "icacls failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write fixture bytes to a new file in `directory` and return its path.
pub fn write(directory: &Path, bytes: &[u8]) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = directory.join(format!(
        "fixture-{}.bin",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, bytes).unwrap();
    path
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn le16(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_le_bytes());
}

fn le32(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

fn le64(bytes: &mut [u8], at: usize, value: u64) {
    put(bytes, at, &value.to_le_bytes());
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

pub const RUST_LEGACY_SYMBOL: &str = "_ZN4core3fmt5write17h0123456789abcdefE";

/// ELF64 little-endian x86-64 executable.
///
/// | file    | content                                   | address    |
/// |---------|-------------------------------------------|------------|
/// | 0x100   | `.text`: `main` (8 bytes)                 | 0x400100   |
/// | 0x110   | `.text`: `helper` (3 bytes)               | 0x400110   |
/// | 0x120   | `.text`: bytes "CODEXYZ1", then 0xc3      | 0x400120   |
/// | 0x200   | `.rodata`: "Hello, zword!\0"              | 0x600200   |
/// | 0x210   | `.rodata`: UTF-16LE "Wide Zword" + NUL    | 0x600210   |
/// | 0x230   | `.rodata`: UTF-8 "naïve café\0"           | 0x600230   |
/// | 0x240   | `.rodata`: "abc\0"                        | 0x600240   |
/// | 0x248   | `.rodata`: "tail-no-nul", then 0x01       | 0x600248   |
/// | 0x280   | `.data`: "rw-string\0"                    | 0x700280   |
/// | 0x290   | `.data`: GOT slot for `puts`              | 0x700290   |
/// | 0x2c0   | `.comment`: "GCC: fixture 1.0\0"          | not mapped |
/// | 0x300   | `.symtab`: null, helper, main, Rust name  |            |
/// | 0x3c0   | `.dynsym`: null, puts, exported_fn, weak  |            |
/// | 0x460   | `.rela.plt`: JUMP_SLOT for dynsym 1       |            |
///
/// `main` is `lea rax, [rip+0x2000f9]; ret`. The instruction ends at
/// 0x400107, so it addresses 0x600200.
pub fn elf64() -> Vec<u8> {
    const SECTIONS: usize = 11;
    let mut b = vec![0_u8; 0x500 + SECTIONS * 64];
    put(&mut b, 0, b"\x7fELF\x02\x01\x01");
    le16(&mut b, 16, 2); // ET_EXEC
    le16(&mut b, 18, 62); // EM_X86_64
    le32(&mut b, 20, 1);
    le64(&mut b, 24, 0x400100); // e_entry
    le64(&mut b, 32, 0x40); // e_phoff
    le64(&mut b, 40, 0x500); // e_shoff
    le16(&mut b, 52, 64); // e_ehsize
    le16(&mut b, 54, 56); // e_phentsize
    le16(&mut b, 56, 3); // e_phnum
    le16(&mut b, 58, 64); // e_shentsize
    le16(&mut b, 60, SECTIONS as u16); // e_shnum
    le16(&mut b, 62, 10); // e_shstrndx

    // Program headers: PT_LOAD with flags, offset, address, and size.
    for (index, (flags, offset, address, size)) in [
        (5_u32, 0_u64, 0x400000_u64, 0x180_u64), // R+X
        (4, 0x200, 0x600200, 0x80),              // R
        (6, 0x280, 0x700280, 0x40),              // R+W
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x40 + index * 56;
        le32(&mut b, at, 1);
        le32(&mut b, at + 4, flags);
        le64(&mut b, at + 8, offset);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, address);
        le64(&mut b, at + 32, size);
        le64(&mut b, at + 40, size);
        le64(&mut b, at + 48, 0x1000);
    }

    put(
        &mut b,
        0x100,
        &[0x48, 0x8d, 0x05, 0xf9, 0x00, 0x20, 0x00, 0xc3],
    );
    put(&mut b, 0x110, &[0x31, 0xc0, 0xc3]);
    put(&mut b, 0x120, b"CODEXYZ1\xc3");

    put(&mut b, 0x200, b"Hello, zword!\0");
    put(&mut b, 0x210, &utf16le("Wide Zword"));
    put(&mut b, 0x230, b"na\xc3\xafve caf\xc3\xa9\0");
    put(&mut b, 0x240, b"abc\0");
    put(&mut b, 0x248, b"tail-no-nul\x01");

    put(&mut b, 0x280, b"rw-string\0");
    put(&mut b, 0x2c0, b"GCC: fixture 1.0\0");

    // .strtab: helper at 1, main at 8, the Rust name at 13.
    let mut strtab = b"\0helper\0main\0".to_vec();
    strtab.extend_from_slice(RUST_LEGACY_SYMBOL.as_bytes());
    strtab.push(0);
    put(&mut b, 0x360, &strtab);
    // Elf64_Sym: st_name, st_info, st_other, st_shndx, st_value, st_size.
    let symbol = |b: &mut [u8], at: usize, name: u32, info: u8, section: u16, value: u64, size| {
        le32(b, at, name);
        b[at + 4] = info;
        le16(b, at + 6, section);
        le64(b, at + 8, value);
        le64(b, at + 16, size);
    };
    symbol(&mut b, 0x300 + 24, 1, 0x02, 1, 0x400110, 3); // LOCAL FUNC helper
    symbol(&mut b, 0x300 + 48, 8, 0x12, 1, 0x400100, 8); // GLOBAL FUNC main
    symbol(&mut b, 0x300 + 72, 13, 0x12, 1, 0x400110, 3); // GLOBAL FUNC Rust name

    // .dynstr: puts at 1, exported_fn at 6, _ZN3foo3barE at 18.
    put(&mut b, 0x420, b"\0puts\0exported_fn\0_ZN3foo3barE\0");
    symbol(&mut b, 0x3c0 + 24, 1, 0x12, 0, 0, 0); // GLOBAL FUNC UND puts
    symbol(&mut b, 0x3c0 + 48, 6, 0x12, 1, 0x400110, 3); // GLOBAL FUNC exported_fn
    symbol(&mut b, 0x3c0 + 72, 18, 0x21, 2, 0x600200, 14); // WEAK OBJECT

    // Elf64_Rela: r_offset, r_info = sym << 32 | R_X86_64_JUMP_SLOT (7).
    le64(&mut b, 0x460, 0x700290);
    le64(&mut b, 0x468, (1 << 32) | 7);

    let names = [
        "",
        ".text",
        ".rodata",
        ".data",
        ".comment",
        ".symtab",
        ".strtab",
        ".dynsym",
        ".dynstr",
        ".rela.plt",
        ".shstrtab",
    ];
    let mut shstrtab = Vec::new();
    let mut name_offsets = Vec::new();
    for name in names {
        name_offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }
    put(&mut b, 0x480, &shstrtab);

    // sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize.
    let headers: [(u32, u64, u64, u64, u64, u32, u32, u64); SECTIONS] = [
        (0, 0, 0, 0, 0, 0, 0, 0),
        (1, 6, 0x400100, 0x100, 0x40, 0, 0, 0), // .text AX
        (1, 2, 0x600200, 0x200, 0x80, 0, 0, 0), // .rodata A
        (1, 3, 0x700280, 0x280, 0x40, 0, 0, 0), // .data WA
        (1, 0x30, 0, 0x2c0, 0x20, 0, 0, 1),     // .comment MS
        (2, 0, 0, 0x300, 0x60, 6, 2, 24),       // .symtab
        (3, 0, 0, 0x360, 0x60, 0, 0, 0),        // .strtab
        (11, 0, 0, 0x3c0, 0x60, 8, 1, 24),      // .dynsym
        (3, 0, 0, 0x420, 0x40, 0, 0, 0),        // .dynstr
        (4, 0, 0, 0x460, 0x18, 7, 0, 24),       // .rela.plt
        (3, 0, 0, 0x480, 0x80, 0, 0, 0),        // .shstrtab
    ];
    for (index, (kind, flags, address, offset, size, link, info, entry)) in
        headers.into_iter().enumerate()
    {
        let at = 0x500 + index * 64;
        le32(&mut b, at, name_offsets[index]);
        le32(&mut b, at + 4, kind);
        le64(&mut b, at + 8, flags);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, offset);
        le64(&mut b, at + 32, size);
        le32(&mut b, at + 40, link);
        le32(&mut b, at + 44, info);
        le64(&mut b, at + 48, 1);
        le64(&mut b, at + 56, entry);
    }
    b
}

/// PE32+ x86-64 image with base 0x140000000.
///
/// | file  | content                                 | address      |
/// |-------|-----------------------------------------|--------------|
/// | 0x40  | header bytes "DOS stub text\0"          | not mapped   |
/// | 0x200 | `.text` (RVA 0x1000): `ret`             | 0x140001000  |
/// | 0x400 | `.rdata` (RVA 0x2000): "Hello from PE\0"| 0x140002000  |
/// | 0x420 | `.rdata`: UTF-16LE "Wide PE string"+NUL | 0x140002020  |
pub fn pe64() -> Vec<u8> {
    let mut b = vec![0_u8; 0x600];
    put(&mut b, 0, b"MZ");
    le32(&mut b, 0x3c, 0x80); // e_lfanew
    put(&mut b, 0x40, b"DOS stub text\0");
    put(&mut b, 0x80, b"PE\0\0");
    le16(&mut b, 0x84, 0x8664); // Machine
    le16(&mut b, 0x86, 2); // NumberOfSections
    le16(&mut b, 0x94, 0xf0); // SizeOfOptionalHeader
    le16(&mut b, 0x96, 0x22); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    let optional = 0x98;
    le16(&mut b, optional, 0x20b); // PE32+
    le32(&mut b, optional + 16, 0x1000); // AddressOfEntryPoint
    le32(&mut b, optional + 20, 0x1000); // BaseOfCode
    le64(&mut b, optional + 24, 0x1_4000_0000); // ImageBase
    le32(&mut b, optional + 32, 0x1000); // SectionAlignment
    le32(&mut b, optional + 36, 0x200); // FileAlignment
    le16(&mut b, optional + 40, 6); // MajorOperatingSystemVersion
    le16(&mut b, optional + 48, 6); // MajorSubsystemVersion
    le32(&mut b, optional + 56, 0x3000); // SizeOfImage
    le32(&mut b, optional + 60, 0x200); // SizeOfHeaders
    le16(&mut b, optional + 68, 3); // WINDOWS_CUI
    le32(&mut b, optional + 108, 16); // NumberOfRvaAndSizes
    // Name, VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData, Characteristics.
    for (index, (name, virtual_size, rva, raw, characteristics)) in [
        (
            &b".text\0\0\0"[..],
            0x10_u32,
            0x1000_u32,
            0x200_u32,
            0x6000_0020_u32,
        ),
        (&b".rdata\0\0"[..], 0x100, 0x2000, 0x400, 0x4000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x188 + index * 40;
        put(&mut b, at, name);
        le32(&mut b, at + 8, virtual_size);
        le32(&mut b, at + 12, rva);
        le32(&mut b, at + 16, 0x200);
        le32(&mut b, at + 20, raw);
        le32(&mut b, at + 36, characteristics);
    }
    b[0x200] = 0xc3;
    put(&mut b, 0x400, b"Hello from PE\0");
    put(&mut b, 0x420, &utf16le("Wide PE string"));
    b
}

/// PE32+ x86-64 image of a `.text` and a `.rdata` section with the given
/// contents, each padded with zeros to a multiple of 0x200 file bytes.
///
/// | file                  | content | RVA                            |
/// |-----------------------|---------|--------------------------------|
/// | 0x200                 | `.text` (code, entry point)  | 0x1000    |
/// | 0x200 + text raw size | `.rdata` (read-only data)    | after `.text`, 0x1000 aligned |
///
/// The section headers hold the names `.text` and `.rdata`, which are
/// printable runs in the unmapped headers.
pub fn pe64_sections(text: &[u8], rdata: &[u8]) -> Vec<u8> {
    let file_align = |size: usize| (size.max(1) as u32).next_multiple_of(0x200);
    let rva_align = |size: u32| size.next_multiple_of(0x1000);
    let text_raw = file_align(text.len());
    let rdata_raw = file_align(rdata.len());
    let rdata_rva = 0x1000 + rva_align(text_raw);
    let mut b = vec![0_u8; (0x200 + text_raw + rdata_raw) as usize];
    put(&mut b, 0, b"MZ");
    le32(&mut b, 0x3c, 0x80);
    put(&mut b, 0x80, b"PE\0\0");
    le16(&mut b, 0x84, 0x8664);
    le16(&mut b, 0x86, 2);
    le16(&mut b, 0x94, 0xf0);
    le16(&mut b, 0x96, 0x22);
    let optional = 0x98;
    le16(&mut b, optional, 0x20b);
    le32(&mut b, optional + 16, 0x1000);
    le32(&mut b, optional + 20, 0x1000);
    le64(&mut b, optional + 24, 0x1_4000_0000);
    le32(&mut b, optional + 32, 0x1000);
    le32(&mut b, optional + 36, 0x200);
    le16(&mut b, optional + 40, 6);
    le16(&mut b, optional + 48, 6);
    le32(&mut b, optional + 56, rdata_rva + rva_align(rdata_raw));
    le32(&mut b, optional + 60, 0x200);
    le16(&mut b, optional + 68, 3);
    le32(&mut b, optional + 108, 16);
    for (index, (name, size, rva, raw_size, raw, characteristics)) in [
        (
            &b".text\0\0\0"[..],
            text.len() as u32,
            0x1000,
            text_raw,
            0x200,
            0x6000_0020_u32,
        ),
        (
            &b".rdata\0\0"[..],
            rdata.len() as u32,
            rdata_rva,
            rdata_raw,
            0x200 + text_raw,
            0x4000_0040,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x188 + index * 40;
        put(&mut b, at, name);
        le32(&mut b, at + 8, size.max(1));
        le32(&mut b, at + 12, rva);
        le32(&mut b, at + 16, raw_size);
        le32(&mut b, at + 20, raw);
        le32(&mut b, at + 36, characteristics);
    }
    put(&mut b, 0x200, text);
    put(&mut b, (0x200 + text_raw) as usize, rdata);
    b
}

pub const MACHO_LIBRARY: &str = "/usr/lib/libSystem.B.dylib";

/// Thin 64-bit little-endian x86-64 Mach-O executable.
///
/// | file  | content                                        | address      |
/// |-------|------------------------------------------------|--------------|
/// | 0x300 | `__TEXT,__text`: `ret`                         | 0x100000300  |
/// | 0x320 | `__TEXT,__cstring`: "Hello Mach-O\0"           | 0x100000320  |
/// | 0x340 | `__TEXT,__cstring`: UTF-16LE "Wide Mach" + NUL | 0x100000340  |
/// | 0x400 | nlist 0: local `_local_helper` at 0x100000308  |              |
/// | 0x410 | nlist 1: external `_main` at 0x100000300       |              |
/// | 0x420 | nlist 2: undefined `_puts`, library ordinal 1  |              |
/// | 0x440 | string table                                   |              |
pub fn macho64() -> Vec<u8> {
    let mut b = vec![0_u8; 0x500];
    le32(&mut b, 0, 0xfeed_facf);
    le32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    le32(&mut b, 8, 3); // CPU_SUBTYPE_X86_64_ALL
    le32(&mut b, 12, 2); // MH_EXECUTE
    le32(&mut b, 16, 6); // ncmds
    le32(&mut b, 20, 488); // sizeofcmds
    le32(&mut b, 24, 0x85); // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL

    // LC_SEGMENT_64 __TEXT with two sections.
    let text = 0x20;
    le32(&mut b, text, 0x19);
    le32(&mut b, text + 4, 72 + 2 * 80);
    put(&mut b, text + 8, b"__TEXT");
    le64(&mut b, text + 24, 0x1_0000_0000); // vmaddr
    le64(&mut b, text + 32, 0x1000); // vmsize
    le64(&mut b, text + 40, 0); // fileoff
    le64(&mut b, text + 48, 0x400); // filesize
    le32(&mut b, text + 56, 5); // maxprot r-x
    le32(&mut b, text + 60, 5); // initprot r-x
    le32(&mut b, text + 64, 2); // nsects
    for (index, (name, address, size, offset, flags)) in [
        (
            &b"__text"[..],
            0x1_0000_0300_u64,
            0x10_u64,
            0x300_u32,
            0x8000_0400_u32,
        ),
        (&b"__cstring"[..], 0x1_0000_0320, 0x40, 0x320, 2), // S_CSTRING_LITERALS
    ]
    .into_iter()
    .enumerate()
    {
        let at = text + 72 + index * 80;
        put(&mut b, at, name);
        put(&mut b, at + 16, b"__TEXT");
        le64(&mut b, at + 32, address);
        le64(&mut b, at + 40, size);
        le32(&mut b, at + 48, offset);
        le32(&mut b, at + 64, flags);
    }

    // LC_SEGMENT_64 __LINKEDIT.
    let linkedit = text + 232;
    le32(&mut b, linkedit, 0x19);
    le32(&mut b, linkedit + 4, 72);
    put(&mut b, linkedit + 8, b"__LINKEDIT");
    le64(&mut b, linkedit + 24, 0x1_0000_1000);
    le64(&mut b, linkedit + 32, 0x1000);
    le64(&mut b, linkedit + 40, 0x400);
    le64(&mut b, linkedit + 48, 0x100);
    le32(&mut b, linkedit + 56, 1);
    le32(&mut b, linkedit + 60, 1);

    // LC_SYMTAB: symoff, nsyms, stroff, strsize.
    let symtab = linkedit + 72;
    le32(&mut b, symtab, 0x2);
    le32(&mut b, symtab + 4, 24);
    le32(&mut b, symtab + 8, 0x400);
    le32(&mut b, symtab + 12, 3);
    le32(&mut b, symtab + 16, 0x440);
    le32(&mut b, symtab + 20, 0x40);

    // LC_DYSYMTAB: one local, one defined external, one undefined.
    let dysymtab = symtab + 24;
    le32(&mut b, dysymtab, 0xb);
    le32(&mut b, dysymtab + 4, 80);
    le32(&mut b, dysymtab + 8, 0); // ilocalsym
    le32(&mut b, dysymtab + 12, 1); // nlocalsym
    le32(&mut b, dysymtab + 16, 1); // iextdefsym
    le32(&mut b, dysymtab + 20, 1); // nextdefsym
    le32(&mut b, dysymtab + 24, 2); // iundefsym
    le32(&mut b, dysymtab + 28, 1); // nundefsym

    // LC_LOAD_DYLIB with the name at offset 24.
    let dylib = dysymtab + 80;
    le32(&mut b, dylib, 0xc);
    le32(&mut b, dylib + 4, 56);
    le32(&mut b, dylib + 8, 24);
    le32(&mut b, dylib + 12, 2);
    put(&mut b, dylib + 24, MACHO_LIBRARY.as_bytes());

    // LC_MAIN: entryoff.
    let main = dylib + 56;
    le32(&mut b, main, 0x8000_0028);
    le32(&mut b, main + 4, 24);
    le64(&mut b, main + 8, 0x300);
    assert_eq!(main + 24, 0x20 + 488);

    b[0x300] = 0xc3;
    put(&mut b, 0x320, b"Hello Mach-O\0");
    put(&mut b, 0x340, &utf16le("Wide Mach"));

    // String table: _local_helper at 1, _main at 15, _puts at 21.
    put(&mut b, 0x440, b"\0_local_helper\0_main\0_puts\0");
    // nlist_64: n_strx, n_type, n_sect, n_desc, n_value.
    let nlist = |b: &mut [u8], at: usize, name: u32, kind: u8, section: u8, desc: u16, value| {
        le32(b, at, name);
        b[at + 4] = kind;
        b[at + 5] = section;
        le16(b, at + 6, desc);
        le64(b, at + 8, value);
    };
    nlist(&mut b, 0x400, 1, 0x0e, 1, 0, 0x1_0000_0308); // N_SECT
    nlist(&mut b, 0x410, 15, 0x0f, 1, 0, 0x1_0000_0300); // N_SECT | N_EXT
    nlist(&mut b, 0x420, 21, 0x01, 0, 0x0100, 0); // N_UNDF | N_EXT, ordinal 1
    b
}

/// Universal file whose only slice is [`macho64`] at offset 0x1000.
pub fn fat_macho() -> Vec<u8> {
    let thin = macho64();
    let mut b = vec![0_u8; 0x1000];
    put(&mut b, 0, &0xcafe_babe_u32.to_be_bytes());
    put(&mut b, 4, &1_u32.to_be_bytes());
    put(&mut b, 8, &0x0100_0007_u32.to_be_bytes());
    put(&mut b, 12, &3_u32.to_be_bytes());
    put(&mut b, 16, &0x1000_u32.to_be_bytes());
    put(&mut b, 20, &(thin.len() as u32).to_be_bytes());
    put(&mut b, 24, &12_u32.to_be_bytes());
    b.extend_from_slice(&thin);
    b
}

/// One ELF64 section header for [`elf64_custom`], in `Elf64_Shdr` order.
#[derive(Clone, Copy, Default)]
pub struct Section {
    pub name: u32,
    pub kind: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub entry_size: u64,
}

/// ELF64 little-endian x86-64 file of `e_type` `file_type` whose body is
/// `blobs` and whose section header table, appended after `body_size` bytes,
/// is `sections` exactly as given. Section 0 must be the null header and
/// `names` is the index of the section name table (0 for none).
pub fn elf64_custom(
    file_type: u16,
    body_size: usize,
    blobs: &[(usize, &[u8])],
    sections: &[Section],
    names: u16,
) -> Vec<u8> {
    let mut b = vec![0_u8; body_size + sections.len() * 64];
    put(&mut b, 0, b"\x7fELF\x02\x01\x01");
    le16(&mut b, 16, file_type);
    le16(&mut b, 18, 62); // EM_X86_64
    le32(&mut b, 20, 1);
    le64(&mut b, 40, body_size as u64); // e_shoff
    le16(&mut b, 52, 64); // e_ehsize
    le16(&mut b, 58, 64); // e_shentsize
    le16(&mut b, 60, sections.len() as u16); // e_shnum
    le16(&mut b, 62, names); // e_shstrndx
    for (at, bytes) in blobs {
        put(&mut b, *at, bytes);
    }
    for (index, section) in sections.iter().enumerate() {
        let at = body_size + index * 64;
        le32(&mut b, at, section.name);
        le32(&mut b, at + 4, section.kind);
        le64(&mut b, at + 8, section.flags);
        le64(&mut b, at + 16, section.address);
        le64(&mut b, at + 24, section.offset);
        le64(&mut b, at + 32, section.size);
        le32(&mut b, at + 40, section.link);
        le32(&mut b, at + 44, section.info);
        le64(&mut b, at + 48, 1);
        le64(&mut b, at + 56, section.entry_size);
    }
    b
}

/// One `Elf64_Sym`: st_name, st_info, st_other, st_shndx, st_value, st_size.
pub fn elf64_symbol(name: u32, info: u8, section: u16, value: u64, size: u64) -> [u8; 24] {
    let mut b = [0_u8; 24];
    le32(&mut b, 0, name);
    b[4] = info;
    le16(&mut b, 6, section);
    le64(&mut b, 8, value);
    le64(&mut b, 16, size);
    b
}

/// Relocatable ELF64 object (ET_REL). Both data sections have `sh_addr` 0,
/// as in every object file: addresses exist only after linking.
///
/// | file  | content                                              |
/// |-------|------------------------------------------------------|
/// | 0x100 | `.rodata.a` (alloc): "first-text\0"                  |
/// | 0x200 | `.rodata.b` (alloc): "second-text\0"                 |
/// | 0x300 | `.symtab`: null, `in_b` (section 2, value 4), common |
/// | 0x360 | `.strtab`: "\0in_b\0shared\0"                        |
/// | 0x380 | `.shstrtab`                                          |
///
/// `in_b` is a global object at offset 4 of `.rodata.b`. `shared` is a
/// common symbol (SHN_COMMON) of size 16 whose value 8 is its alignment.
pub fn elf64_relocatable() -> Vec<u8> {
    let mut symtab = Vec::new();
    symtab.extend_from_slice(&[0; 24]);
    symtab.extend_from_slice(&elf64_symbol(1, 0x11, 2, 4, 7)); // GLOBAL OBJECT
    symtab.extend_from_slice(&elf64_symbol(6, 0x11, 0xfff2, 8, 16)); // COMMON
    // Names: .rodata.a at 1, .rodata.b at 11, .symtab at 21, .strtab at 29,
    // .shstrtab at 37.
    let names = b"\0.rodata.a\0.rodata.b\0.symtab\0.strtab\0.shstrtab\0";
    let section = |name, kind, flags, offset, size, link, info, entry_size| Section {
        name,
        kind,
        flags,
        address: 0,
        offset,
        size,
        link,
        info,
        entry_size,
    };
    elf64_custom(
        1, // ET_REL
        0x400,
        &[
            (0x100, b"first-text\0"),
            (0x200, b"second-text\0"),
            (0x300, &symtab),
            (0x360, b"\0in_b\0shared\0"),
            (0x380, names),
        ],
        &[
            Section::default(),
            section(1, 1, 2, 0x100, 0x20, 0, 0, 0),
            section(11, 1, 2, 0x200, 0x20, 0, 0, 0),
            section(21, 2, 0, 0x300, 0x48, 4, 1, 24),
            section(29, 3, 0, 0x360, 13, 0, 0, 0),
            section(37, 3, 0, 0x380, names.len() as u64, 0, 0, 0),
        ],
        5,
    )
}

/// ELF32 little-endian i386 executable.
///
/// | file  | content                                         | address    |
/// |-------|-------------------------------------------------|------------|
/// | 0x100 | `.text`: `ret`                                  | 0x08048100 |
/// | 0x120 | `.rodata`: "Hello, elf32!\0"                    | 0x08048120 |
/// | 0x140 | `.symtab`: null, `start` (16 byte Elf32_Sym)    |            |
/// | 0x160 | `.strtab`: "\0start\0"                          |            |
/// | 0x170 | `.dynsym`: null, undefined `write`              |            |
/// | 0x190 | `.dynstr`: "\0write\0"                          |            |
/// | 0x1a0 | `.rel.plt`: R_386_JMP_SLOT (7) for dynsym 1     |            |
/// | 0x1b0 | `.shstrtab`                                     |            |
/// | 0x200 | nine 40 byte section headers                    |            |
pub fn elf32() -> Vec<u8> {
    const SECTIONS: usize = 9;
    let mut b = vec![0_u8; 0x200 + SECTIONS * 40];
    put(&mut b, 0, b"\x7fELF\x01\x01\x01");
    le16(&mut b, 16, 2); // ET_EXEC
    le16(&mut b, 18, 3); // EM_386
    le32(&mut b, 20, 1);
    le32(&mut b, 24, 0x0804_8100); // e_entry
    le32(&mut b, 28, 52); // e_phoff
    le32(&mut b, 32, 0x200); // e_shoff
    le16(&mut b, 40, 52); // e_ehsize
    le16(&mut b, 42, 32); // e_phentsize
    le16(&mut b, 44, 1); // e_phnum
    le16(&mut b, 46, 40); // e_shentsize
    le16(&mut b, 48, SECTIONS as u16); // e_shnum
    le16(&mut b, 50, 8); // e_shstrndx

    // Elf32_Phdr: p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align.
    le32(&mut b, 52, 1);
    le32(&mut b, 56, 0);
    le32(&mut b, 60, 0x0804_8000);
    le32(&mut b, 64, 0x0804_8000);
    le32(&mut b, 68, 0x140);
    le32(&mut b, 72, 0x140);
    le32(&mut b, 76, 5); // R+X
    le32(&mut b, 80, 0x1000);

    b[0x100] = 0xc3;
    put(&mut b, 0x120, b"Hello, elf32!\0");
    // Elf32_Sym: st_name, st_value, st_size, st_info, st_other, st_shndx.
    let symbol = |b: &mut [u8], at: usize, name: u32, value: u32, size: u32, info: u8, section| {
        le32(b, at, name);
        le32(b, at + 4, value);
        le32(b, at + 8, size);
        b[at + 12] = info;
        le16(b, at + 14, section);
    };
    symbol(&mut b, 0x140 + 16, 1, 0x0804_8100, 1, 0x12, 1); // GLOBAL FUNC start
    put(&mut b, 0x160, b"\0start\0");
    symbol(&mut b, 0x170 + 16, 1, 0, 0, 0x12, 0); // GLOBAL FUNC UND write
    put(&mut b, 0x190, b"\0write\0");
    // Elf32_Rel: r_offset, r_info = sym << 8 | type.
    le32(&mut b, 0x1a0, 0x0804_a000);
    le32(&mut b, 0x1a4, (1 << 8) | 7);

    let names = [
        "",
        ".text",
        ".rodata",
        ".symtab",
        ".strtab",
        ".dynsym",
        ".dynstr",
        ".rel.plt",
        ".shstrtab",
    ];
    let mut shstrtab = Vec::new();
    let mut name_offsets = Vec::new();
    for name in names {
        name_offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }
    put(&mut b, 0x1b0, &shstrtab);
    // sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize.
    let headers: [(u32, u32, u32, u32, u32, u32, u32, u32); SECTIONS] = [
        (0, 0, 0, 0, 0, 0, 0, 0),
        (1, 6, 0x0804_8100, 0x100, 1, 0, 0, 0),    // .text AX
        (1, 2, 0x0804_8120, 0x120, 0x10, 0, 0, 0), // .rodata A
        (2, 0, 0, 0x140, 0x20, 4, 1, 16),          // .symtab
        (3, 0, 0, 0x160, 7, 0, 0, 0),              // .strtab
        (11, 0, 0, 0x170, 0x20, 6, 1, 16),         // .dynsym
        (3, 0, 0, 0x190, 7, 0, 0, 0),              // .dynstr
        (9, 0, 0, 0x1a0, 8, 5, 0, 8),              // .rel.plt (SHT_REL)
        (3, 0, 0, 0x1b0, shstrtab.len() as u32, 0, 0, 0),
    ];
    for (index, (kind, flags, address, offset, size, link, info, entry)) in
        headers.into_iter().enumerate()
    {
        let at = 0x200 + index * 40;
        le32(&mut b, at, name_offsets[index]);
        le32(&mut b, at + 4, kind);
        le32(&mut b, at + 8, flags);
        le32(&mut b, at + 12, address);
        le32(&mut b, at + 16, offset);
        le32(&mut b, at + 20, size);
        le32(&mut b, at + 24, link);
        le32(&mut b, at + 28, info);
        le32(&mut b, at + 32, 1);
        le32(&mut b, at + 36, entry);
    }
    b
}

/// ELF64 x86-64 executable without section headers: one R+X load segment
/// that maps `code` from file offset 0x100 at 0x1000, where the entry is.
pub fn elf64_code(code: &[u8]) -> Vec<u8> {
    let mut b = vec![0_u8; 0x100 + code.len()];
    put(&mut b, 0, b"\x7fELF\x02\x01\x01");
    le16(&mut b, 16, 2); // ET_EXEC
    le16(&mut b, 18, 62); // EM_X86_64
    le32(&mut b, 20, 1);
    le64(&mut b, 24, 0x1000); // e_entry
    le64(&mut b, 32, 64); // e_phoff
    le16(&mut b, 52, 64);
    le16(&mut b, 54, 56);
    le16(&mut b, 56, 1);
    le32(&mut b, 64, 1); // PT_LOAD
    le32(&mut b, 68, 5); // R+X
    le64(&mut b, 72, 0x100);
    le64(&mut b, 80, 0x1000);
    le64(&mut b, 88, 0x1000);
    le64(&mut b, 96, code.len() as u64);
    le64(&mut b, 104, code.len() as u64);
    le64(&mut b, 112, 0x1000);
    put(&mut b, 0x100, code);
    b
}

/// A function of `branches` `je rel32` instructions (0F 84, 6 bytes each),
/// then `ret`, then one `ret` target per branch. Every branch target and
/// fall-through starts a block, so the function has `2 * branches + 1`
/// blocks of one instruction each.
pub fn branchy_code(branches: usize) -> Vec<u8> {
    let mut code = Vec::new();
    for index in 0..branches {
        let target = 6 * branches + 1 + index;
        let next = 6 * index + 6;
        code.extend_from_slice(&[0x0f, 0x84]);
        code.extend_from_slice(&((target - next) as i32).to_le_bytes());
    }
    code.push(0xc3);
    code.extend(std::iter::repeat_n(0xc3, branches));
    code
}

/// Damaged copies of `bytes` for robustness tests: every byte of the first
/// `span` bytes set to 0xff and to its complement, every aligned 4 and 8
/// byte field set to all ones, to a value just below overflow, to the file
/// length, and to the sign bit, and a few truncations.
pub fn mutations(bytes: &[u8], span: usize) -> Vec<Vec<u8>> {
    let span = span.min(bytes.len());
    let mut out = Vec::new();
    for at in 0..span {
        for value in [0xff, !bytes[at]] {
            if value != bytes[at] {
                let mut copy = bytes.to_vec();
                copy[at] = value;
                out.push(copy);
            }
        }
    }
    let length = bytes.len() as u64;
    for at in (0..span.saturating_sub(3)).step_by(4) {
        for value in [u32::MAX, u32::MAX - 7, length as u32, 0x8000_0000] {
            let mut copy = bytes.to_vec();
            le32(&mut copy, at, value);
            out.push(copy);
        }
    }
    for at in (0..span.saturating_sub(7)).step_by(8) {
        for value in [u64::MAX, u64::MAX - 7, length, 1 << 63] {
            let mut copy = bytes.to_vec();
            le64(&mut copy, at, value);
            out.push(copy);
        }
    }
    for length in [
        0,
        1,
        3,
        4,
        16,
        27,
        52,
        63,
        64,
        bytes.len() / 2,
        bytes.len() - 1,
    ] {
        out.push(bytes[..length.min(bytes.len())].to_vec());
    }
    out
}
