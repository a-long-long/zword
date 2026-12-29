//! Synthetic dyld shared caches written from Apple's published layouts
//! (`dyld_cache_format.h`, `loader.h`, `nlist.h`, objc4's
//! `objc-shared-cache.h` and `objc-runtime-new.h`), for tests.
//!
//! Every address and encoded value here is computed from the layout below,
//! not from zword's reader: the tests compare zword's answers with these
//! constants.
//!
//! VM layout (base `B`), identical in every variant; only the file that
//! holds each region changes:
//!
//! ```text
//! B+0x0000  cache header, tables, paths (main file)
//! B+0x1000  image 0 libsystem_kernel.dylib __TEXT (0x2000)
//! B+0x4000  image 1 libfoo.dylib __TEXT (0x3000)
//! B+0xD000  ObjC optimization header, header_info_ro, selector table
//! B+0xE000  shared selector strings
//! B+0x10000 branch islands (r-x)            split: subcache .01
//! B+0x11000 __DATA of both images (rw-, slide info)  split: .01
//! B+0x20000 shared __LINKEDIT (r--)         split: subcache .02
//! B+0x30000 nothing of image 1 (r--)        unused_subcache: .03
//! B+0x40000 shared Objective-C names (r--)  shared_names: .04
//! ```
#![allow(dead_code)]

pub const B: u64 = 0x1_8000_0000;
pub const T0: u64 = B + 0x1000;
pub const T1: u64 = B + 0x4000;
pub const OBJC_OPT: u64 = B + 0xD000;
pub const HEADER_INFO: u64 = B + 0xD100;
pub const SELECTOR_TABLE: u64 = B + 0xD400;
pub const SELECTORS: u64 = B + 0xE000;
pub const ISLAND_REGION: u64 = B + 0x10000;
pub const ISLAND: u64 = ISLAND_REGION + 0x800;
/// An Objective-C selector stub outside every image (arm64 and arm64e):
/// `objc_msgSend$doThing` through the GOT slot of `_read`.
pub const OBJC_STUB: u64 = ISLAND_REGION + 0x900;
pub const DATA: u64 = B + 0x11000;
pub const DATA_SIZE: u64 = 0x4000;
pub const LINKEDIT: u64 = B + 0x20000;
pub const LINKEDIT_SIZE: u64 = 0x8000;
pub const UNUSED_REGION: u64 = B + 0x30000;
/// A method list of a category that image 0 adds to `FooClass`.
pub const OTHER_METHOD_LIST: u64 = UNUSED_REGION + 0x800;
pub const NAMES_REGION: u64 = B + 0x40000;
pub const NAMES_SIZE: u64 = 0x2000;
/// The strings of caches with `shared_names`: selectors first.
pub const SHARED_NAMES: u64 = NAMES_REGION + 0x1000;
pub const SHARED_CLASS_NAME: u64 = SHARED_NAMES + 0x40;
pub const SHARED_SUPER_NAME: u64 = SHARED_NAMES + 0x60;
pub const SHARED_PROTOCOL_NAME: u64 = SHARED_NAMES + 0x80;
pub const SHARED_METHOD_TYPES: u64 = SHARED_NAMES + 0xa0;
/// The list of the method lists of `FooClass`: its own and that of image 0.
pub const LIST_OF_LISTS: u64 = SHARED_NAMES + 0x100;

// Image 0 functions.
pub const READ: u64 = T0 + 0x800;
pub const WRITE: u64 = T0 + 0x808;
pub const HELPER: u64 = T0 + 0x810;
pub const RESOLVED_IMPL: u64 = T0 + 0x818;
pub const RESOLVER: u64 = T0 + 0x820;
pub const RESOLVED_STUB: u64 = T0 + 0x828;
pub const TEXT0_FUNCTIONS: [u64; 6] = [READ, WRITE, HELPER, RESOLVED_IMPL, RESOLVER, RESOLVED_STUB];
// Image 1 functions and sections.
pub const FOO: u64 = T1 + 0x800;
pub const BAR: u64 = T1 + 0x840;
pub const METHOD: u64 = T1 + 0x848;
/// The class method `+[FooClass init]` (named only by ObjC metadata).
pub const META_METHOD: u64 = T1 + 0x850;
pub const STUBS: u64 = T1 + 0x900;
pub const AUTH_STUBS: u64 = T1 + 0x920;
pub const CSTRING: u64 = T1 + 0xA00;
pub const CLASS_NAME: u64 = T1 + 0xA40;
pub const METHOD_LIST: u64 = T1 + 0xA80;
/// The metaclass method list: small, without direct selectors, its name
/// offset reaching the selector string itself (caches of iOS 14 and 15).
pub const META_METHOD_LIST: u64 = METHOD_LIST + 0x20;
pub const HELLO: &str = "hello from foo";

// Image 1 __DATA.
pub const D1: u64 = DATA + 0x100;
pub const GOT: u64 = D1;
pub const CLASSLIST: u64 = D1 + 0x20;
pub const SELREFS: u64 = D1 + 0x28;
pub const CONST: u64 = D1 + 0x30;
pub const CLASS: u64 = D1 + 0x40;
pub const METACLASS: u64 = D1 + 0x68;
pub const CLASS_RO: u64 = D1 + 0x90;
pub const META_RO: u64 = D1 + 0xE0;
/// A protocol and its list slot, in caches with `shared_names`.
pub const PROTOCOL: u64 = D1 + 0x130;
pub const PROTOLIST: u64 = D1 + 0x1A0;
pub const D1_SIZE: u64 = 0x200;
// Image 0 __DATA, on the second 4 KiB page.
pub const D0: u64 = DATA + 0x1000;
pub const D0_SIZE: u64 = 0x100;
/// The superclass of `FooClass` in caches with `shared_names`.
pub const SUPERCLASS: u64 = D0 + 0x20;
pub const SUPER_RO: u64 = D0 + 0x50;

pub const SEL_DO_THING: u64 = SELECTORS;
pub const SEL_INIT: u64 = SELECTORS + 8;

pub const AUTH_DIVERSITY: u16 = 0x1234;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Arm64,
    Arm64e,
    X86_64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slide {
    /// v1 bitmaps in the legacy header fields (applies to mapping 1).
    V1Legacy,
    V2,
    V3,
    V5,
}

#[derive(Clone, Debug)]
pub struct Spec {
    pub arch: Arch,
    pub slide: Slide,
    /// Subcaches `.01` (islands and data) and `.02` (linkedit).
    pub split: bool,
    /// An unrelated, valid third subcache for targeted-selection tests.
    pub unused_subcache: bool,
    /// The strings of Objective-C classes and a list of method lists in a
    /// fourth subcache, as in current caches.
    pub shared_names: bool,
    /// With `shared_names`: the types of `doThing` count from the selector
    /// base, as its name does.
    pub direct_types: bool,
    /// Cache-local symbols in a `.symbols` file instead of the main file.
    pub symbols_file: bool,
    /// Header layout before `mappingWithSlide` (mappingOffset 0x138).
    pub legacy_header: bool,
    /// Extra zero bytes appended to the main file (memory scaling runs).
    pub padding: u64,
}

impl Spec {
    pub fn new(arch: Arch, slide: Slide) -> Self {
        Self {
            arch,
            slide,
            split: false,
            unused_subcache: false,
            shared_names: false,
            direct_types: false,
            symbols_file: false,
            legacy_header: slide == Slide::V1Legacy,
            padding: 0,
        }
    }
    pub fn split(mut self) -> Self {
        self.split = true;
        self
    }
    pub fn unused_subcache(mut self) -> Self {
        self.split = true;
        self.unused_subcache = true;
        self
    }
    pub fn shared_names(mut self) -> Self {
        self.shared_names = true;
        self.unused_subcache()
    }
    pub fn direct_types(mut self) -> Self {
        self.direct_types = true;
        self.shared_names()
    }
    /// The addresses of the selector strings `doThing` and `init`.
    pub fn selectors(&self) -> (u64, u64) {
        if self.shared_names {
            (SHARED_NAMES, SHARED_NAMES + 8)
        } else {
            (SEL_DO_THING, SEL_INIT)
        }
    }
    pub fn symbols_file(mut self) -> Self {
        self.symbols_file = true;
        self
    }
    fn x86(&self) -> bool {
        self.arch == Arch::X86_64
    }
    fn page_size(&self) -> u64 {
        match self.slide {
            Slide::V3 | Slide::V5 => 0x4000,
            _ => 0x1000,
        }
    }
}

/// How one data pointer is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pointer {
    Plain(u64),
    /// arm64e signed pointer: target, key (0 ia .. 3 db), address diversity.
    Auth(u64, u8, bool),
}

impl Pointer {
    pub fn target(self) -> u64 {
        match self {
            Self::Plain(target) | Self::Auth(target, ..) => target,
        }
    }
}

/// Every slid pointer of the cache: `(location, pointer)`.
pub fn pointers(spec: &Spec) -> Vec<(u64, Pointer)> {
    let auth = spec.arch == Arch::Arm64e;
    let got0 = if auth {
        Pointer::Auth(READ, 0, true)
    } else {
        Pointer::Plain(READ)
    };
    // Bit 0 of a method list pointer marks a list of lists.
    let (class_name, methods) = if spec.shared_names {
        (SHARED_CLASS_NAME, LIST_OF_LISTS | 1)
    } else {
        (CLASS_NAME, METHOD_LIST)
    };
    let mut list = vec![
        (GOT, got0),
        (GOT + 8, Pointer::Plain(WRITE)),
        (CLASSLIST, Pointer::Plain(CLASS)),
        (SELREFS, Pointer::Plain(spec.selectors().0)),
        (CONST, Pointer::Plain(BAR)),
        (CLASS, Pointer::Plain(METACLASS)),
        (CLASS + 32, Pointer::Plain(CLASS_RO)),
        (METACLASS + 32, Pointer::Plain(META_RO)),
        (CLASS_RO + 24, Pointer::Plain(class_name)),
        (CLASS_RO + 32, Pointer::Plain(methods)),
        (META_RO + 24, Pointer::Plain(class_name)),
        (META_RO + 32, Pointer::Plain(META_METHOD_LIST)),
        (D0, Pointer::Plain(WRITE)),
    ];
    if spec.shared_names {
        list.extend([
            (CLASS + 8, Pointer::Plain(SUPERCLASS)),
            (SUPERCLASS + 32, Pointer::Plain(SUPER_RO)),
            (SUPER_RO + 24, Pointer::Plain(SHARED_SUPER_NAME)),
            (PROTOLIST, Pointer::Plain(PROTOCOL)),
            (PROTOCOL + 8, Pointer::Plain(SHARED_PROTOCOL_NAME)),
        ]);
    }
    if auth {
        // A data-key signed pointer with a discriminator only.
        list.push((D0 + 8, Pointer::Auth(HELPER, 2, false)));
    }
    list.sort_by_key(|(location, _)| *location);
    list
}

pub struct Built {
    /// `(file name suffix, bytes)`; the main file has an empty suffix.
    pub files: Vec<(String, Vec<u8>)>,
}

impl Built {
    /// Write the files as `<dir>/<name><suffix>`; returns the main path.
    pub fn write(&self, dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        for (suffix, bytes) in &self.files {
            std::fs::write(dir.join(format!("{name}{suffix}")), bytes).unwrap();
        }
        dir.join(name)
    }
    pub fn file(&self, suffix: &str) -> &[u8] {
        &self.files.iter().find(|(s, _)| s == suffix).unwrap().1
    }
}

fn put(bytes: &mut Vec<u8>, offset: u64, data: &[u8]) {
    let offset = offset as usize;
    if bytes.len() < offset + data.len() {
        bytes.resize(offset + data.len(), 0);
    }
    bytes[offset..offset + data.len()].copy_from_slice(data);
}
fn put32(bytes: &mut Vec<u8>, offset: u64, value: u32) {
    put(bytes, offset, &value.to_le_bytes());
}
fn put64(bytes: &mut Vec<u8>, offset: u64, value: u64) {
    put(bytes, offset, &value.to_le_bytes());
}
pub fn uleb(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Which file holds each VM region, and at what file offset.
struct Placement {
    split: bool,
}

impl Placement {
    /// `(file suffix, file offset)` of a VM address.
    fn locate(&self, address: u64) -> (&'static str, u64) {
        if !self.split {
            return ("", address - B);
        }
        if address < ISLAND_REGION {
            ("", address - B)
        } else if address < LINKEDIT {
            (".01", address - ISLAND_REGION)
        } else if address < UNUSED_REGION {
            (".02", address - LINKEDIT)
        } else if address < NAMES_REGION {
            (".03", address - UNUSED_REGION)
        } else {
            (".04", address - NAMES_REGION)
        }
    }
}

struct Files {
    main: Vec<u8>,
    sub1: Vec<u8>,
    sub2: Vec<u8>,
    sub3: Vec<u8>,
    sub4: Vec<u8>,
    placement: Placement,
}

impl Files {
    fn file(&mut self, suffix: &str) -> &mut Vec<u8> {
        match suffix {
            "" => &mut self.main,
            ".01" => &mut self.sub1,
            ".02" => &mut self.sub2,
            ".03" => &mut self.sub3,
            _ => &mut self.sub4,
        }
    }
    fn vm(&mut self, address: u64, data: &[u8]) {
        let (suffix, offset) = self.placement.locate(address);
        put(self.file(suffix), offset, data);
    }
    fn vm32(&mut self, address: u64, value: u32) {
        self.vm(address, &value.to_le_bytes());
    }
    fn vm64(&mut self, address: u64, value: u64) {
        self.vm(address, &value.to_le_bytes());
    }
    fn file_offset(&self, address: u64) -> u64 {
        self.placement.locate(address).1
    }
}

// ---- arm64 encodings (Arm ARM C6) ----
pub fn bl(pc: u64, target: u64) -> u32 {
    0x9400_0000 | (((target.wrapping_sub(pc) as i64) >> 2) as u32 & 0x03ff_ffff)
}
pub fn b(pc: u64, target: u64) -> u32 {
    0x1400_0000 | (((target.wrapping_sub(pc) as i64) >> 2) as u32 & 0x03ff_ffff)
}
pub fn adrp(pc: u64, target: u64, rd: u32) -> u32 {
    let pages = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
    let imm = pages as u32 & 0x1f_ffff;
    0x9000_0000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd
}
pub fn add_imm(rd: u32, rn: u32, imm: u64) -> u32 {
    0x9100_0000 | ((imm as u32 & 0xfff) << 10) | (rn << 5) | rd
}
pub fn ldr_x(rt: u32, rn: u32, offset: u64) -> u32 {
    0xf940_0000 | (((offset / 8) as u32 & 0xfff) << 10) | (rn << 5) | rt
}
pub fn movz_x0(value: u16) -> u32 {
    0xd280_0000 | (u32::from(value) << 5)
}
pub const RET: u32 = 0xd65f_03c0;
pub const BR_X16: u32 = 0xd61f_0200;
pub const BRAA_X16_X17: u32 = 0xd71f_0a11;
pub const STP_FP_LR: u32 = 0xa9bf_7bfd;
pub const MOV_FP_SP: u32 = 0x9100_03fd;
pub const LDP_FP_LR: u32 = 0xa8c1_7bfd;

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn rel32(next: u64, target: u64) -> [u8; 4] {
    (target.wrapping_sub(next) as i32).to_le_bytes()
}

/// Code bytes at each function address.
fn code(spec: &Spec) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    if spec.x86() {
        for (index, address) in TEXT0_FUNCTIONS.iter().enumerate() {
            // mov eax, index+1 ; ret
            let mut bytes = vec![0xb8];
            bytes.extend_from_slice(&(index as u32 + 1).to_le_bytes());
            bytes.push(0xc3);
            out.push((*address, bytes));
        }
        // _foo: push rbp; mov rbp,rsp; call stub; call _write; call island;
        // lea rdi,[rip+hello]; call _bar; pop rbp; ret
        let mut foo = vec![0x55, 0x48, 0x89, 0xe5];
        let mut pc = FOO + 4;
        for target in [STUBS, WRITE, ISLAND] {
            foo.push(0xe8);
            foo.extend_from_slice(&rel32(pc + 5, target));
            pc += 5;
        }
        foo.extend_from_slice(&[0x48, 0x8d, 0x3d]);
        foo.extend_from_slice(&rel32(pc + 7, CSTRING));
        pc += 7;
        foo.push(0xe8);
        foo.extend_from_slice(&rel32(pc + 5, BAR));
        foo.extend_from_slice(&[0x5d, 0xc3]);
        out.push((FOO, foo));
        out.push((BAR, vec![0xb8, 7, 0, 0, 0, 0xc3]));
        out.push((METHOD, vec![0xb8, 1, 0, 0, 0, 0xc3]));
        out.push((META_METHOD, vec![0xb8, 2, 0, 0, 0, 0xc3]));
        // jmp [rip+got0]
        let mut stub = vec![0xff, 0x25];
        stub.extend_from_slice(&rel32(STUBS + 6, GOT));
        out.push((STUBS, stub));
        let mut island = vec![0xe9];
        island.extend_from_slice(&rel32(ISLAND + 5, HELPER));
        out.push((ISLAND, island));
        return out;
    }
    for (index, address) in TEXT0_FUNCTIONS.iter().enumerate() {
        if *address == RESOLVED_STUB {
            out.push((*address, words(&[b(*address, RESOLVED_IMPL)])));
        } else {
            out.push((*address, words(&[movz_x0(index as u16 + 1), RET])));
        }
    }
    let foo = [
        STP_FP_LR,
        MOV_FP_SP,
        bl(FOO + 8, STUBS),
        bl(FOO + 12, WRITE),
        bl(FOO + 16, ISLAND),
        adrp(FOO + 20, CSTRING, 0),
        add_imm(0, 0, CSTRING & 0xfff),
        bl(FOO + 28, BAR),
        if spec.arch == Arch::Arm64e {
            bl(FOO + 32, AUTH_STUBS)
        } else {
            movz_x0(0)
        },
        LDP_FP_LR,
        RET,
    ];
    out.push((FOO, words(&foo)));
    out.push((BAR, words(&[movz_x0(7), RET])));
    out.push((METHOD, words(&[movz_x0(1), RET])));
    out.push((META_METHOD, words(&[movz_x0(2), RET])));
    out.push((
        STUBS,
        words(&[adrp(STUBS, GOT, 16), ldr_x(16, 16, GOT & 0xfff), BR_X16]),
    ));
    if spec.arch == Arch::Arm64e {
        out.push((
            AUTH_STUBS,
            words(&[
                adrp(AUTH_STUBS, GOT + 8, 17),
                add_imm(17, 17, (GOT + 8) & 0xfff),
                ldr_x(16, 17, 0),
                BRAA_X16_X17,
            ]),
        ));
    }
    out.push((
        ISLAND,
        words(&[
            adrp(ISLAND, HELPER, 16),
            add_imm(16, 16, HELPER & 0xfff),
            BR_X16,
        ]),
    ));
    // adrp x1, selref; ldr x1, [x1, #selref]; then a GOT stub.
    let mut objc = vec![adrp(OBJC_STUB, SELREFS, 1), ldr_x(1, 1, SELREFS & 0xfff)];
    if spec.arch == Arch::Arm64e {
        objc.extend([
            adrp(OBJC_STUB + 8, GOT, 17),
            add_imm(17, 17, GOT & 0xfff),
            ldr_x(16, 17, 0),
            BRAA_X16_X17,
        ]);
    } else {
        objc.extend([
            adrp(OBJC_STUB + 8, GOT, 16),
            ldr_x(16, 16, GOT & 0xfff),
            BR_X16,
        ]);
    }
    out.push((OBJC_STUB, words(&objc)));
    out
}

// ---- Mach-O ----
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_DYLIB: u32 = 6;
const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_ID_DYLIB: u32 = 0xd;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_UUID: u32 = 0x1b;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const S_ATTR_CODE: u32 = 0x8000_0400;

struct Section {
    segment: &'static str,
    name: &'static str,
    address: u64,
    size: u64,
    flags: u32,
    reserved2: u32,
}

struct Segment {
    name: &'static str,
    address: u64,
    size: u64,
    protection: u32,
    sections: Vec<Section>,
}

fn name16(name: &str) -> [u8; 16] {
    let mut out = [0; 16];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

fn lc_dylib(command: u32, name: &str) -> Vec<u8> {
    let mut body = Vec::new();
    let size = (24 + name.len() + 1).div_ceil(8) * 8;
    body.extend(command.to_le_bytes());
    body.extend((size as u32).to_le_bytes());
    body.extend(24_u32.to_le_bytes());
    body.extend(2_u32.to_le_bytes());
    body.extend(0x10000_u32.to_le_bytes());
    body.extend(0x10000_u32.to_le_bytes());
    body.extend(name.as_bytes());
    body.resize(size, 0);
    body
}

struct LinkeditPlan {
    symoff: u64,
    nsyms: u32,
    stroff: u64,
    strsize: u32,
    exports: u64,
    exports_size: u32,
    starts: u64,
    starts_size: u32,
}

#[allow(clippy::too_many_arguments)]
fn mach_header(
    files: &Files,
    spec: &Spec,
    install: &str,
    deps: &[&str],
    segments: &[Segment],
    linkedit: &LinkeditPlan,
    uuid: u8,
) -> Vec<u8> {
    let mut commands = Vec::new();
    let mut count = 0_u32;
    for segment in segments {
        let size = 72 + 80 * segment.sections.len() as u32;
        commands.extend(LC_SEGMENT_64.to_le_bytes());
        commands.extend(size.to_le_bytes());
        commands.extend(name16(segment.name));
        commands.extend(segment.address.to_le_bytes());
        commands.extend(segment.size.to_le_bytes());
        commands.extend(files.file_offset(segment.address).to_le_bytes());
        commands.extend(segment.size.to_le_bytes());
        commands.extend(segment.protection.to_le_bytes());
        commands.extend(segment.protection.to_le_bytes());
        commands.extend((segment.sections.len() as u32).to_le_bytes());
        commands.extend(0_u32.to_le_bytes());
        for section in &segment.sections {
            commands.extend(name16(section.name));
            commands.extend(name16(section.segment));
            commands.extend(section.address.to_le_bytes());
            commands.extend(section.size.to_le_bytes());
            commands.extend((files.file_offset(section.address) as u32).to_le_bytes());
            commands.extend(2_u32.to_le_bytes());
            commands.extend(0_u32.to_le_bytes());
            commands.extend(0_u32.to_le_bytes());
            commands.extend(section.flags.to_le_bytes());
            commands.extend(0_u32.to_le_bytes());
            commands.extend(section.reserved2.to_le_bytes());
            commands.extend(0_u32.to_le_bytes());
        }
        count += 1;
    }
    let linkedit_file = |address: u64| files.file_offset(address) as u32;
    // LC_SYMTAB
    commands.extend(LC_SYMTAB.to_le_bytes());
    commands.extend(24_u32.to_le_bytes());
    commands.extend(linkedit_file(linkedit.symoff).to_le_bytes());
    commands.extend(linkedit.nsyms.to_le_bytes());
    commands.extend(linkedit_file(linkedit.stroff).to_le_bytes());
    commands.extend(linkedit.strsize.to_le_bytes());
    // LC_DYSYMTAB (80 bytes, no indirect symbols)
    commands.extend(LC_DYSYMTAB.to_le_bytes());
    commands.extend(80_u32.to_le_bytes());
    commands.extend([0_u8; 72]);
    // LC_DYLD_EXPORTS_TRIE, LC_FUNCTION_STARTS
    for (command, address, size) in [
        (
            LC_DYLD_EXPORTS_TRIE,
            linkedit.exports,
            linkedit.exports_size,
        ),
        (LC_FUNCTION_STARTS, linkedit.starts, linkedit.starts_size),
    ] {
        commands.extend(command.to_le_bytes());
        commands.extend(16_u32.to_le_bytes());
        commands.extend(linkedit_file(address).to_le_bytes());
        commands.extend(size.to_le_bytes());
    }
    commands.extend(LC_UUID.to_le_bytes());
    commands.extend(24_u32.to_le_bytes());
    commands.extend([uuid; 16]);
    commands.extend(lc_dylib(LC_ID_DYLIB, install));
    count += 6;
    for dep in deps {
        commands.extend(lc_dylib(LC_LOAD_DYLIB, dep));
        count += 1;
    }
    let (cpu, subtype) = match spec.arch {
        Arch::Arm64 => (0x0100_000c_u32, 0_u32),
        Arch::Arm64e => (0x0100_000c, 0x8000_0002),
        Arch::X86_64 => (0x0100_0007, 3),
    };
    let mut header = Vec::new();
    header.extend(MH_MAGIC_64.to_le_bytes());
    header.extend((cpu as u32).to_le_bytes());
    header.extend((subtype as u32).to_le_bytes());
    header.extend(MH_DYLIB.to_le_bytes());
    header.extend(count.to_le_bytes());
    header.extend((commands.len() as u32).to_le_bytes());
    header.extend(0x8000_0000_u32.to_le_bytes()); // MH_DYLIB_IN_CACHE
    header.extend(0_u32.to_le_bytes());
    header.extend(commands);
    assert!(
        header.len() < 0x800,
        "load commands overflow the header area"
    );
    header
}

/// One 64-bit nlist: `(name, type, section, value)`.
fn symtab(entries: &[(&str, u8, u8, u64)]) -> (Vec<u8>, Vec<u8>) {
    let mut strings = vec![b' ', 0];
    let mut table = Vec::new();
    for (name, kind, section, value) in entries {
        let strx = strings.len() as u32;
        strings.extend(name.as_bytes());
        strings.push(0);
        table.extend(strx.to_le_bytes());
        table.push(*kind);
        table.push(*section);
        table.extend(0_u16.to_le_bytes());
        table.extend(value.to_le_bytes());
    }
    (table, strings)
}

pub const N_SECT_EXT: u8 = 0x0f;
pub const N_SECT_LOCAL: u8 = 0x0e;
pub const N_UNDF_EXT: u8 = 0x01;

/// A one-level export trie: root edges are full names.
/// Each terminal: `(name, terminal info bytes)`.
pub fn export_trie(terminals: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let child_size = |info: &Vec<u8>| {
        let mut node = Vec::new();
        uleb(info.len() as u64, &mut node);
        node.len() + info.len() + 1
    };
    // Grow the root size guess until child offsets fit.
    let mut root_size = 2;
    loop {
        let mut root = vec![0_u8, terminals.len() as u8];
        let mut offset = root_size;
        for (name, info) in terminals {
            root.extend(name.as_bytes());
            root.push(0);
            uleb(offset as u64, &mut root);
            offset += child_size(info);
        }
        if root.len() == root_size {
            for (_, info) in terminals {
                uleb(info.len() as u64, &mut root);
                root.extend(info);
                root.push(0);
            }
            return root;
        }
        root_size = root.len();
    }
}

pub fn regular_export(offset: u64) -> Vec<u8> {
    let mut info = vec![0];
    uleb(offset, &mut info);
    info
}

fn starts(text: u64, functions: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut last = text;
    for function in functions {
        uleb(function - last, &mut out);
        last = *function;
    }
    out.push(0);
    out
}

// ---- slide info ----

/// Encode one pointer as stored with its chain `next` (in the version's
/// stride units) for chained versions.
fn encode(spec: &Spec, pointer: Pointer, next: u64) -> u64 {
    match spec.slide {
        Slide::V1Legacy => pointer.target(),
        Slide::V2 => {
            // delta_mask 0x00FFFF0000000000: delta in 4-byte units at bit 40.
            let value_add = if spec.x86() { 0 } else { B };
            (pointer.target() - value_add) | (next << 40)
        }
        Slide::V3 => match pointer {
            Pointer::Plain(target) => {
                let high8 = target >> 56;
                (high8 << 43) | (target & 0x7ff_ffff_ffff) | (next << 51)
            }
            Pointer::Auth(target, key, address_diversity) => {
                (1 << 63)
                    | (next << 51)
                    | (u64::from(key) << 49)
                    | (u64::from(address_diversity) << 48)
                    | (u64::from(AUTH_DIVERSITY) << 32)
                    | (target - B)
            }
        },
        Slide::V5 => match pointer {
            Pointer::Plain(target) => (target - B) | ((target >> 56) << 34) | (next << 52),
            Pointer::Auth(target, key, address_diversity) => {
                (1 << 63)
                    | (next << 52)
                    | (u64::from(key >= 2) << 51)
                    | (u64::from(address_diversity) << 50)
                    | (u64::from(AUTH_DIVERSITY) << 34)
                    | (target - B)
            }
        },
    }
}

/// Write the slid pointers into the data region and return the slide info blob.
fn slide_info(spec: &Spec, files: &mut Files) -> Vec<u8> {
    let page = spec.page_size();
    let pages = DATA_SIZE / page;
    let list = pointers(spec);
    let mut info = Vec::new();
    match spec.slide {
        Slide::V1Legacy => {
            // toc[page] -> bitmap index; entries are 128-byte bitmaps.
            let mut toc = Vec::new();
            let mut entries = Vec::new();
            for index in 0..pages {
                let mut bitmap = [0_u8; 128];
                for (location, pointer) in &list {
                    let offset = location - DATA;
                    if offset / page == index {
                        let word = (offset % page) / 4;
                        bitmap[(word / 8) as usize] |= 1 << (word % 8);
                        files.vm64(*location, encode(spec, *pointer, 0));
                    }
                }
                toc.push(index as u16);
                entries.extend(bitmap);
            }
            put32(&mut info, 0, 1);
            put32(&mut info, 4, 24);
            put32(&mut info, 8, toc.len() as u32);
            let entries_offset = 24 + 2 * toc.len() as u64;
            put32(&mut info, 12, entries_offset as u32);
            put32(&mut info, 16, pages as u32);
            put32(&mut info, 20, 128);
            for (index, value) in toc.iter().enumerate() {
                put(&mut info, 24 + 2 * index as u64, &value.to_le_bytes());
            }
            put(&mut info, entries_offset, &entries);
        }
        Slide::V2 | Slide::V3 | Slide::V5 => {
            let stride = if spec.slide == Slide::V2 { 4 } else { 8 };
            let mut starts = Vec::new();
            for index in 0..pages {
                let in_page: Vec<_> = list
                    .iter()
                    .filter(|(location, _)| (location - DATA) / page == index)
                    .collect();
                match in_page.first() {
                    None => starts.push(if spec.slide == Slide::V2 {
                        0x4000
                    } else {
                        0xffff
                    }),
                    Some((first, _)) => {
                        let offset = (first - DATA) % page;
                        starts.push(if spec.slide == Slide::V2 {
                            (offset / 4) as u16
                        } else {
                            offset as u16
                        });
                    }
                }
                for (position, (location, pointer)) in in_page.iter().enumerate() {
                    let next = in_page
                        .get(position + 1)
                        .map_or(0, |(following, _)| (following - location) / stride);
                    files.vm64(*location, encode(spec, *pointer, next));
                }
            }
            put32(
                &mut info,
                0,
                match spec.slide {
                    Slide::V2 => 2,
                    Slide::V3 => 3,
                    _ => 5,
                },
            );
            put32(&mut info, 4, page as u32);
            if spec.slide == Slide::V2 {
                put32(&mut info, 8, 40);
                put32(&mut info, 12, starts.len() as u32);
                put32(&mut info, 16, 40 + 2 * starts.len() as u32);
                put32(&mut info, 20, 0);
                put64(&mut info, 24, 0x00ff_ff00_0000_0000);
                put64(&mut info, 32, if spec.x86() { 0 } else { B });
                for (index, start) in starts.iter().enumerate() {
                    put(&mut info, 40 + 2 * index as u64, &start.to_le_bytes());
                }
            } else {
                put32(&mut info, 8, starts.len() as u32);
                put64(&mut info, 16, B);
                for (index, start) in starts.iter().enumerate() {
                    put(&mut info, 24 + 2 * index as u64, &start.to_le_bytes());
                }
            }
        }
    }
    info
}

// ---- ObjC ----

fn objc(spec: &Spec, files: &mut Files) {
    let (do_thing, init) = spec.selectors();
    // objc_optimization header (dyld ObjCOptimizationHeader): version 1,
    // flags, then cache VM offsets.
    files.vm32(OBJC_OPT, 1);
    files.vm32(OBJC_OPT + 4, 0);
    files.vm64(OBJC_OPT + 8, HEADER_INFO - B);
    files.vm64(OBJC_OPT + 24, SELECTOR_TABLE - B);
    files.vm64(OBJC_OPT + 48, do_thing - B);
    // header_info_ro: count, entsize, then {mhdr_offset, info_offset}
    // relative to each field.
    files.vm32(HEADER_INFO, 2);
    files.vm32(HEADER_INFO + 4, 16);
    for (index, header) in [T0, T1].into_iter().enumerate() {
        let entry = HEADER_INFO + 8 + 16 * index as u64;
        files.vm64(entry, header.wrapping_sub(entry));
        files.vm64(entry + 8, 0);
    }
    // objc_stringhash_t: capacity 4, occupied 2, shift, mask 3, sentinel
    // target 0, roundedTabSize 8, salt, scramble[256], tab[8],
    // checkbytes[4], offsets[4] (relative to the table; 16 = empty).
    let t = SELECTOR_TABLE;
    files.vm32(t, 4);
    files.vm32(t + 4, 2);
    files.vm32(t + 8, 62);
    files.vm32(t + 12, 3);
    files.vm32(t + 16, 0);
    files.vm32(t + 20, 8);
    let offsets = t + 32 + 1024 + 8 + 4;
    let entries = [(do_thing - t) as i32, 16, (init - t) as i32, 16];
    for (index, offset) in entries.iter().enumerate() {
        files.vm(offsets + 4 * index as u64, &offset.to_le_bytes());
    }
    files.vm(do_thing, b"doThing\0");
    files.vm(init, b"init\0");
    // Image 1 class: class_ro_t name/methods are slid pointers (see
    // `pointers`); the method list is relative with direct selectors.
    if !spec.shared_names {
        files.vm(CLASS_NAME, b"FooClass\0");
    }
    files.vm32(METHOD_LIST, 0x8000_0000 | 0x4000_0000 | 12);
    files.vm32(METHOD_LIST + 4, 1);
    let entry = METHOD_LIST + 8;
    // The first string at the base of direct selectors.
    files.vm(entry, &0_i32.to_le_bytes());
    files.vm(entry + 4, &0_i32.to_le_bytes());
    files.vm(
        entry + 8,
        &(METHOD.wrapping_sub(entry + 8) as i32).to_le_bytes(),
    );
    // The metaclass list: small, no direct-selector flag, one method whose
    // name offset is relative to the entry and reaches "init" itself.
    files.vm32(META_METHOD_LIST, 0x8000_0000 | 12);
    files.vm32(META_METHOD_LIST + 4, 1);
    let entry = META_METHOD_LIST + 8;
    files.vm(entry, &(init.wrapping_sub(entry) as i32).to_le_bytes());
    files.vm(entry + 4, &0_i32.to_le_bytes());
    files.vm(
        entry + 8,
        &(META_METHOD.wrapping_sub(entry + 8) as i32).to_le_bytes(),
    );
    // class_ro_t flags: meta for the metaclass.
    files.vm32(META_RO, 1);
    if spec.shared_names {
        shared_names(files);
    }
    if spec.direct_types {
        files.vm32(METHOD_LIST, 0x8000_0000 | 0x4000_0000 | 0x2000_0000 | 12);
        let distance = (SHARED_METHOD_TYPES - do_thing) as u32;
        files.vm(METHOD_LIST + 12, &distance.to_le_bytes());
    }
}

/// The strings and lists outside of image 1 that its class uses.
fn shared_names(files: &mut Files) {
    files.vm(SHARED_CLASS_NAME, b"FooClass\0");
    files.vm(SHARED_SUPER_NAME, b"BaseClass\0");
    files.vm(SHARED_PROTOCOL_NAME, b"Drawable\0");
    files.vm(SHARED_METHOD_TYPES, b"v16@0:8\0");
    let types = METHOD_LIST + 12;
    let distance = SHARED_METHOD_TYPES.wrapping_sub(types) as i32;
    files.vm(types, &distance.to_le_bytes());
    // relative_list_list_t: entry size, count, then for each list the index
    // of its image in 16 bits and its distance from the entry in 48.
    files.vm32(LIST_OF_LISTS, 8);
    files.vm32(LIST_OF_LISTS + 4, 2);
    for (index, (image, list)) in [(0, OTHER_METHOD_LIST), (1, METHOD_LIST)]
        .into_iter()
        .enumerate()
    {
        let entry = LIST_OF_LISTS + 8 + 8 * index as u64;
        files.vm64(entry, (list.wrapping_sub(entry) << 16) | image);
    }
    // The other image's method is also called `doThing`.
    files.vm32(OTHER_METHOD_LIST, 0x8000_0000 | 0x4000_0000 | 12);
    files.vm32(OTHER_METHOD_LIST + 4, 1);
    let imp = OTHER_METHOD_LIST + 16;
    files.vm(imp, &(WRITE.wrapping_sub(imp) as i32).to_le_bytes());
    // protocol_t: size.
    files.vm32(PROTOCOL + 64, 96);
}

pub const IMAGE0: &str = "/usr/lib/system/libsystem_kernel.dylib";
pub const IMAGE1: &str = "/usr/lib/libfoo.dylib";
pub const REEXPORT_LIB: &str = "/usr/lib/libbar.dylib";

/// Image 0 linkedit, image 1 linkedit, local symbols.
pub const L0: u64 = LINKEDIT + 0x1000;
pub const L1: u64 = LINKEDIT + 0x2000;

pub fn magic(arch: Arch) -> [u8; 16] {
    let text: &[u8] = match arch {
        Arch::Arm64 => b"dyld_v1   arm64",
        Arch::Arm64e => b"dyld_v1  arm64e",
        Arch::X86_64 => b"dyld_v1  x86_64",
    };
    let mut out = [0; 16];
    out[..text.len()].copy_from_slice(text);
    out
}

pub fn uuid(tag: u8) -> [u8; 16] {
    let mut out = [tag; 16];
    out[0] = 0xd1;
    out
}

pub const MAIN_UUID: u8 = 1;
pub const SUB1_UUID: u8 = 2;
pub const SUB2_UUID: u8 = 3;
pub const SUB3_UUID: u8 = 5;
pub const SUB4_UUID: u8 = 6;
pub const SYMBOLS_UUID: u8 = 9;

struct MappingRow {
    address: u64,
    size: u64,
    file_offset: u64,
    protection: u32,
    slide: Option<(u64, u64)>,
}

/// Write a cache header with its mapping tables at `mapping_offset`.
fn header(
    file: &mut Vec<u8>,
    arch: Arch,
    mapping_offset: u32,
    tag: u8,
    mappings: &[MappingRow],
    with_slide: bool,
) {
    put(file, 0, &magic(arch));
    put32(file, 16, mapping_offset);
    put32(file, 20, mappings.len() as u32);
    put(file, 88, &uuid(tag));
    let table = u64::from(mapping_offset);
    for (index, row) in mappings.iter().enumerate() {
        let at = table + 32 * index as u64;
        put64(file, at, row.address);
        put64(file, at + 8, row.size);
        put64(file, at + 16, row.file_offset);
        put32(file, at + 24, row.protection);
        put32(file, at + 28, row.protection);
    }
    if with_slide {
        let slide_table = table + 32 * mappings.len() as u64;
        put32(file, 312, slide_table as u32);
        put32(file, 316, mappings.len() as u32);
        for (index, row) in mappings.iter().enumerate() {
            let at = slide_table + 56 * index as u64;
            put64(file, at, row.address);
            put64(file, at + 8, row.size);
            put64(file, at + 16, row.file_offset);
            let (offset, size) = row.slide.unwrap_or((0, 0));
            put64(file, at + 24, offset);
            put64(file, at + 32, size);
            put64(file, at + 40, 0);
            put32(file, at + 48, row.protection);
            put32(file, at + 52, row.protection);
        }
    }
}

const RX: u32 = 5;
const RW: u32 = 3;
const R: u32 = 1;

/// Build a cache.
pub fn build(spec: &Spec) -> Built {
    let mut files = Files {
        main: Vec::new(),
        sub1: Vec::new(),
        sub2: Vec::new(),
        sub3: Vec::new(),
        sub4: Vec::new(),
        placement: Placement { split: spec.split },
    };
    // Code.
    for (address, bytes) in code(spec) {
        files.vm(address, &bytes);
    }
    files.vm(CSTRING, format!("{HELLO}\0").as_bytes());
    if !spec.legacy_header {
        objc(spec, &mut files);
    } else {
        files.vm(CLASS_NAME, b"FooClass\0");
    }

    // Linkedit: symbol tables, strings, export tries, function starts.
    let (table0, strings0) = symtab(&[
        ("_read", N_SECT_EXT, 1, READ),
        ("_write", N_SECT_EXT, 1, WRITE),
        ("<redacted>", N_SECT_LOCAL, 1, HELPER),
    ]);
    let (table1, strings1) = symtab(&[
        ("_foo", N_SECT_EXT, 1, FOO),
        ("_read", N_UNDF_EXT, 0, 0),
        ("_write", N_UNDF_EXT, 0, 0),
    ]);
    let mut stub_resolver = vec![0x10];
    uleb(RESOLVED_STUB - T0, &mut stub_resolver);
    uleb(RESOLVER - T0, &mut stub_resolver);
    let mut reexport = vec![0x08, 1];
    reexport.extend(b"_bar_real\0");
    let trie0 = export_trie(&[
        ("_read", regular_export(READ - T0)),
        ("_reexported", reexport),
        ("_resolved", stub_resolver),
        ("_write", regular_export(WRITE - T0)),
    ]);
    let trie1 = export_trie(&[("_foo", regular_export(FOO - T1))]);
    let starts0 = starts(T0, &TEXT0_FUNCTIONS);
    let starts1 = starts(T1, &[FOO, BAR, METHOD, META_METHOD]);
    let plan =
        |base: u64, table: &[u8], strings: &[u8], trie: &[u8], starts: &[u8], nsyms: usize| {
            assert!(table.len() <= 0x400 && strings.len() <= 0x400 && trie.len() <= 0x400);
            LinkeditPlan {
                symoff: base,
                nsyms: nsyms as u32,
                stroff: base + 0x400,
                strsize: strings.len() as u32,
                exports: base + 0x800,
                exports_size: trie.len() as u32,
                starts: base + 0xC00,
                starts_size: starts.len() as u32,
            }
        };
    let plan0 = plan(L0, &table0, &strings0, &trie0, &starts0, 3);
    let plan1 = plan(L1, &table1, &strings1, &trie1, &starts1, 3);
    for (plan, table, strings, trie, starts) in [
        (&plan0, &table0, &strings0, &trie0, &starts0),
        (&plan1, &table1, &strings1, &trie1, &starts1),
    ] {
        files.vm(plan.symoff, table);
        files.vm(plan.stroff, strings);
        files.vm(plan.exports, trie);
        files.vm(plan.starts, starts);
    }
    // Make the regions span their full sizes in their files.
    files.vm(LINKEDIT + LINKEDIT_SIZE - 1, &[0]);
    files.vm(DATA + DATA_SIZE - 1, &[0]);
    files.vm(ISLAND_REGION + 0xfff, &[0]);
    files.vm(B + 0xffff, &[0]);

    // Mach-O headers.
    let x86 = spec.x86();
    let text_flags = S_ATTR_CODE;
    let image0 = [
        Segment {
            name: "__TEXT",
            address: T0,
            size: 0x2000,
            protection: RX,
            sections: vec![Section {
                segment: "__TEXT",
                name: "__text",
                address: READ,
                size: 0x30,
                flags: text_flags,
                reserved2: 0,
            }],
        },
        Segment {
            name: "__DATA",
            address: D0,
            size: D0_SIZE,
            protection: RW,
            sections: vec![Section {
                segment: "__DATA",
                name: "__const",
                address: D0,
                size: 0x10,
                flags: 0,
                reserved2: 0,
            }],
        },
        Segment {
            name: "__LINKEDIT",
            address: LINKEDIT,
            size: LINKEDIT_SIZE,
            protection: R,
            sections: Vec::new(),
        },
    ];
    let mut text1 = vec![
        Section {
            segment: "__TEXT",
            name: "__text",
            address: FOO,
            size: 0x50,
            flags: text_flags,
            reserved2: 0,
        },
        Section {
            segment: "__TEXT",
            name: "__stubs",
            address: STUBS,
            size: if x86 { 6 } else { 12 },
            flags: text_flags | 0x8,
            reserved2: if x86 { 6 } else { 12 },
        },
    ];
    if spec.arch == Arch::Arm64e {
        text1.push(Section {
            segment: "__TEXT",
            name: "__auth_stubs",
            address: AUTH_STUBS,
            size: 16,
            flags: text_flags | 0x8,
            reserved2: 16,
        });
    }
    text1.extend([
        Section {
            segment: "__TEXT",
            name: "__cstring",
            address: CSTRING,
            size: HELLO.len() as u64 + 1,
            flags: 0x2,
            reserved2: 0,
        },
        Section {
            segment: "__TEXT",
            name: "__objc_classname",
            address: CLASS_NAME,
            size: 9,
            flags: 0x2,
            reserved2: 0,
        },
        Section {
            segment: "__TEXT",
            name: "__objc_methlist",
            address: METHOD_LIST,
            size: META_METHOD_LIST + 20 - METHOD_LIST,
            flags: 0,
            reserved2: 0,
        },
    ]);
    let data_sections = vec![
        Section {
            segment: "__DATA",
            name: "__got",
            address: GOT,
            size: 16,
            flags: 0x6,
            reserved2: 0,
        },
        Section {
            segment: "__DATA",
            name: "__objc_classlist",
            address: CLASSLIST,
            size: 8,
            flags: 0,
            reserved2: 0,
        },
        Section {
            segment: "__DATA",
            name: "__objc_selrefs",
            address: SELREFS,
            size: 8,
            flags: 0x5,
            reserved2: 0,
        },
        Section {
            segment: "__DATA",
            name: "__const",
            address: CONST,
            size: 8,
            flags: 0,
            reserved2: 0,
        },
        Section {
            segment: "__DATA",
            name: "__objc_data",
            address: CLASS,
            size: 0x50,
            flags: 0,
            reserved2: 0,
        },
        Section {
            segment: "__DATA",
            name: "__objc_const",
            address: CLASS_RO,
            size: 0x98,
            flags: 0,
            reserved2: 0,
        },
    ];
    let mut data_sections = data_sections;
    if spec.shared_names {
        for (name, address, size) in [("__objc_protolist", PROTOLIST, 8), ("__data", PROTOCOL, 96)]
        {
            data_sections.push(Section {
                segment: "__DATA",
                name,
                address,
                size,
                flags: 0,
                reserved2: 0,
            });
        }
    }
    let image1 = [
        Segment {
            name: "__TEXT",
            address: T1,
            size: 0x3000,
            protection: RX,
            sections: text1,
        },
        Segment {
            name: "__DATA",
            address: D1,
            size: D1_SIZE,
            protection: RW,
            sections: if spec.legacy_header {
                data_sections
                    .into_iter()
                    .filter(|section| !section.name.starts_with("__objc"))
                    .collect()
            } else {
                data_sections
            },
        },
        Segment {
            name: "__LINKEDIT",
            address: LINKEDIT,
            size: LINKEDIT_SIZE,
            protection: R,
            sections: Vec::new(),
        },
    ];
    let header0 = mach_header(&files, spec, IMAGE0, &[REEXPORT_LIB], &image0, &plan0, 0x10);
    let header1 = mach_header(&files, spec, IMAGE1, &[IMAGE0], &image1, &plan1, 0x11);
    files.vm(T0, &header0);
    files.vm(T1, &header1);
    files.vm(T0 + 0x1fff, &[0]);
    files.vm(T1 + 0x2fff, &[0]);

    // Slide info (writes the encoded pointers).
    let slide = slide_info(spec, &mut files);

    // Cache-local symbols: one `dyld_cache_local_symbols_info`.
    let local_entries: [(u64, &[(&str, u8, u8, u64)]); 2] = [
        (
            T0,
            &[
                ("_internal_helper", N_SECT_LOCAL, 1, HELPER),
                ("_resolved_impl", N_SECT_LOCAL, 1, RESOLVED_IMPL),
            ],
        ),
        (T1, &[("_bar", N_SECT_LOCAL, 1, BAR)]),
    ];
    let mut nlist = Vec::new();
    let mut strings = vec![b' ', 0];
    let mut entries = Vec::new();
    let mut index = 0_u32;
    for (image, symbols) in local_entries {
        for (name, kind, section, value) in symbols {
            nlist.extend((strings.len() as u32).to_le_bytes());
            strings.extend(name.as_bytes());
            strings.push(0);
            nlist.push(*kind);
            nlist.push(*section);
            nlist.extend(0_u16.to_le_bytes());
            nlist.extend(value.to_le_bytes());
        }
        if spec.legacy_header {
            // 32-bit entries keyed by the image header's file offset.
            entries.extend((files.file_offset(image) as u32).to_le_bytes());
        } else {
            entries.extend((image - B).to_le_bytes());
        }
        entries.extend(index.to_le_bytes());
        entries.extend((symbols.len() as u32).to_le_bytes());
        index += symbols.len() as u32;
    }
    let mut local = vec![0; 24];
    let nlist_offset = 24_u32;
    let strings_offset = nlist_offset + nlist.len() as u32;
    let entries_offset = strings_offset + strings.len() as u32;
    put32(&mut local, 0, nlist_offset);
    put32(&mut local, 4, index);
    put32(&mut local, 8, strings_offset);
    put32(&mut local, 12, strings.len() as u32);
    put32(&mut local, 16, entries_offset);
    put32(&mut local, 20, 2);
    local.extend(&nlist);
    local.extend(&strings);
    local.extend(&entries);

    // Header and tables of each file.
    let mapping_offset: u32 = if spec.legacy_header { 0x138 } else { 0x200 };
    let modern = !spec.legacy_header;
    let row = |files: &Files, address: u64, size: u64, protection: u32| MappingRow {
        address,
        size,
        file_offset: files.file_offset(address),
        protection,
        slide: None,
    };
    let data_file = files.placement.locate(DATA).0;
    let slide_offset = {
        let length = files.file(data_file).len() as u64;
        length.div_ceil(0x1000) * 0x1000
    };
    put(files.file(data_file), slide_offset, &slide);
    let mut data_row = row(&files, DATA, DATA_SIZE, RW);
    data_row.slide = Some((slide_offset, slide.len() as u64));

    let mut main_rows = vec![row(&files, B, 0x10000, RX)];
    if !spec.split {
        main_rows.push(data_row);
        main_rows.push(row(&files, ISLAND_REGION, 0x1000, RX));
        main_rows.push(row(&files, LINKEDIT, LINKEDIT_SIZE, R));
    }
    let mut main = std::mem::take(&mut files.main);
    // Cache-local symbols live in the main file unless a .symbols file is used.
    let mut symbols_file = None;
    if spec.symbols_file {
        let mut file = Vec::new();
        put(&mut file, 0, &magic(spec.arch));
        put32(&mut file, 16, mapping_offset);
        put32(&mut file, 20, 0);
        put(&mut file, 88, &uuid(SYMBOLS_UUID));
        put64(&mut file, 72, 0x1000);
        put64(&mut file, 80, local.len() as u64);
        put(&mut file, 0x1000, &local);
        symbols_file = Some(file);
    } else {
        let offset = (main.len() as u64).div_ceil(0x1000) * 0x1000;
        put(&mut main, offset, &local);
        put64(&mut main, 72, offset);
        put64(&mut main, 80, local.len() as u64);
    }
    header(
        &mut main,
        spec.arch,
        mapping_offset,
        MAIN_UUID,
        &main_rows,
        modern,
    );
    if spec.legacy_header {
        // Legacy single slide info (applies to mapping 1 = data).
        put64(&mut main, 56, slide_offset);
        put64(&mut main, 64, slide.len() as u64);
    }
    // Image table and imagesText.
    let images_table = 0x400_u64;
    let text_table = 0x500_u64;
    let paths = 0x800_u64;
    let (images_field, count_field) = if modern { (448, 452) } else { (24, 28) };
    put32(&mut main, images_field, images_table as u32);
    put32(&mut main, count_field, 2);
    put64(&mut main, 136, text_table);
    put64(&mut main, 144, 2);
    let mut path = paths;
    for (index, (address, name, size)) in [(T0, IMAGE0, 0x2000_u32), (T1, IMAGE1, 0x3000)]
        .into_iter()
        .enumerate()
    {
        let entry = images_table + 32 * index as u64;
        put64(&mut main, entry, address);
        put32(&mut main, entry + 24, path as u32);
        let text = text_table + 32 * index as u64;
        put(&mut main, text, &[0x10 + index as u8; 16]);
        put64(&mut main, text + 16, address);
        put32(&mut main, text + 24, size);
        put32(&mut main, text + 28, path as u32);
        put(&mut main, path, format!("{name}\0").as_bytes());
        path += 0x80;
    }
    if modern {
        put64(&mut main, 224, B);
        put64(&mut main, 232, 0x10_0000);
        put32(&mut main, 216, 2);
        put64(&mut main, 464, OBJC_OPT - B);
        put64(&mut main, 472, 56);
    }
    if spec.symbols_file {
        put(&mut main, 400, &uuid(SYMBOLS_UUID));
    }
    if spec.split {
        let array = 0x600_u64;
        put32(&mut main, 392, array as u32);
        put32(
            &mut main,
            396,
            2 + u32::from(spec.unused_subcache) + u32::from(spec.shared_names),
        );
        let mut subcache_rows = vec![
            (SUB1_UUID, ISLAND_REGION - B, ".01"),
            (SUB2_UUID, LINKEDIT - B, ".02"),
        ];
        if spec.unused_subcache {
            subcache_rows.push((SUB3_UUID, UNUSED_REGION - B, ".03"));
        }
        if spec.shared_names {
            subcache_rows.push((SUB4_UUID, NAMES_REGION - B, ".04"));
        }
        for (index, (tag, offset, suffix)) in subcache_rows.into_iter().enumerate() {
            let entry = array + 56 * index as u64;
            put(&mut main, entry, &uuid(tag));
            put64(&mut main, entry + 16, offset);
            put(&mut main, entry + 24, suffix.as_bytes());
        }
    }
    if spec.padding != 0 {
        let length = main.len() as u64 + spec.padding;
        main.resize(length as usize, 0);
    }
    let mut out = vec![(String::new(), main)];
    if spec.split {
        let mut sub1 = std::mem::take(&mut files.sub1);
        let rows = vec![
            MappingRow {
                address: ISLAND_REGION,
                size: 0x1000,
                file_offset: 0,
                protection: RX,
                slide: None,
            },
            MappingRow {
                address: DATA,
                size: DATA_SIZE,
                file_offset: 0x1000,
                protection: RW,
                slide: Some((slide_offset, slide.len() as u64)),
            },
        ];
        header(&mut sub1, spec.arch, mapping_offset, SUB1_UUID, &rows, true);
        let mut sub2 = std::mem::take(&mut files.sub2);
        let rows = vec![MappingRow {
            address: LINKEDIT,
            size: LINKEDIT_SIZE,
            file_offset: 0,
            protection: R,
            slide: None,
        }];
        header(&mut sub2, spec.arch, mapping_offset, SUB2_UUID, &rows, true);
        out.push((".01".to_owned(), sub1));
        out.push((".02".to_owned(), sub2));
        if spec.unused_subcache {
            let mut sub3 = std::mem::take(&mut files.sub3);
            header(
                &mut sub3,
                spec.arch,
                mapping_offset,
                SUB3_UUID,
                &[MappingRow {
                    address: UNUSED_REGION,
                    size: 0x1000,
                    file_offset: 0,
                    protection: R,
                    slide: None,
                }],
                true,
            );
            sub3.resize(0x1000, 0);
            out.push((".03".to_owned(), sub3));
        }
        if spec.shared_names {
            let mut sub4 = std::mem::take(&mut files.sub4);
            let rows = [MappingRow {
                address: NAMES_REGION,
                size: NAMES_SIZE,
                file_offset: 0,
                protection: R,
                slide: None,
            }];
            header(&mut sub4, spec.arch, mapping_offset, SUB4_UUID, &rows, true);
            sub4.resize(NAMES_SIZE as usize, 0);
            out.push((".04".to_owned(), sub4));
        }
    }
    if let Some(file) = symbols_file {
        out.push((".symbols".to_owned(), file));
    }
    Built { files: out }
}
