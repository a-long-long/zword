//! Hand-built PE32 (i386) images that state C++ classes in their data: MSVC
//! RTTI as 32-bit MSVC lays it out, and Itanium C++ ABI typeinfo as MinGW
//! i686 lays it out with the C++ runtime linked statically.
//!
//! The images follow the Microsoft PE/COFF specification (file header,
//! PE32 optional header, section table, "The .reloc Section") and the
//! structures named in each builder's table. Every address in a table is a
//! literal of this layout, not something read back from the tool:
//!
//! | section  | RVA    | file   | size  | content                         |
//! |----------|--------|--------|-------|---------------------------------|
//! | `.text`  | 0x1000 | 0x400  | 0x200 | `ret` at 0x1000 + 8n (n < 16)   |
//! | `.rdata` | 0x2000 | 0x600  | 0x800 | read-only tables                |
//! | `.data`  | 0x3000 | 0xe00  | 0x200 | type descriptors                |
//! | `.reloc` | 0x4000 | 0x1000 | 0x400 | base relocations (when asked)   |
//!
//! The image base is 0x400000. A pointer written with [`Pe32::pointer`] is
//! an absolute virtual address and gets a `IMAGE_REL_BASED_HIGHLOW` row, as
//! a linker gives every such word of an image that can be rebased.
//!
//! This file is included with `#[path]` by unit and integration tests, so
//! it uses only the standard library.
#![allow(dead_code)]

pub const IMAGE_BASE: u32 = 0x40_0000;
const TEXT_RAW: usize = 0x400;
const RDATA_RAW: usize = 0x600;
const DATA_RAW: usize = 0xe00;
const RELOC_RAW: usize = 0x1000;
const RELOC_SIZE: usize = 0x400;
const PE: usize = 0x80;
const OPTIONAL: usize = PE + 24;
const OPTIONAL_SIZE: usize = 224;
const DIRECTORIES: usize = OPTIONAL + 96;
const SECTIONS: usize = OPTIONAL + OPTIONAL_SIZE;

/// File offset of the first byte of `.rdata` (RVA 0x2000) and one past the
/// last byte of `.data`: the range a test may damage without touching
/// headers, code or relocations.
pub const TABLES_FILE_RANGE: std::ops::Range<usize> = RDATA_RAW..RELOC_RAW;

/// The virtual address of the `n`th one-instruction function.
pub const fn function(n: u32) -> u32 {
    IMAGE_BASE + 0x1000 + 8 * n
}

/// The virtual address of an RVA.
pub const fn va(rva: u32) -> u32 {
    IMAGE_BASE + rva
}

pub struct Pe32 {
    bytes: Vec<u8>,
    /// RVAs of the words written with [`Pe32::pointer`], in order.
    relocations: Vec<u32>,
}

impl Default for Pe32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Pe32 {
    pub fn new() -> Self {
        let mut bytes = vec![0_u8; RELOC_RAW + RELOC_SIZE];
        let mut le16 = |at: usize, value: u16| {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        };
        le16(0, 0x5a4d); // "MZ"
        le16(PE + 4, 0x14c); // IMAGE_FILE_MACHINE_I386
        le16(PE + 6, 4); // NumberOfSections
        le16(PE + 20, OPTIONAL_SIZE as u16);
        le16(PE + 22, 0x102); // EXECUTABLE_IMAGE | 32BIT_MACHINE
        le16(OPTIONAL, 0x10b); // PE32
        le16(OPTIONAL + 40, 6); // MajorOperatingSystemVersion
        le16(OPTIONAL + 48, 6); // MajorSubsystemVersion
        le16(OPTIONAL + 68, 3); // WINDOWS_CUI
        let mut le32 = |at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        le32(0x3c, PE as u32);
        le32(PE, 0x4550); // "PE\0\0"
        le32(OPTIONAL + 4, 0x200); // SizeOfCode
        le32(OPTIONAL + 8, 0xa00); // SizeOfInitializedData
        le32(OPTIONAL + 16, 0x1000); // AddressOfEntryPoint
        le32(OPTIONAL + 20, 0x1000); // BaseOfCode
        le32(OPTIONAL + 24, 0x2000); // BaseOfData
        le32(OPTIONAL + 28, IMAGE_BASE);
        le32(OPTIONAL + 32, 0x1000); // SectionAlignment
        le32(OPTIONAL + 36, 0x200); // FileAlignment
        le32(OPTIONAL + 56, 0x5000); // SizeOfImage
        le32(OPTIONAL + 60, 0x400); // SizeOfHeaders
        le32(OPTIONAL + 92, 16); // NumberOfRvaAndSizes
        for (index, (name, size, rva, raw, characteristics)) in [
            (
                &b".text\0\0\0"[..],
                0x200_u32,
                0x1000_u32,
                TEXT_RAW,
                0x6000_0020_u32,
            ),
            (b".rdata\0\0", 0x800, 0x2000, RDATA_RAW, 0x4000_0040),
            (b".data\0\0\0", 0x200, 0x3000, DATA_RAW, 0xc000_0040),
            (
                b".reloc\0\0",
                RELOC_SIZE as u32,
                0x4000,
                RELOC_RAW,
                0x4200_0040,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let at = SECTIONS + index * 40;
            bytes[at..at + 8].copy_from_slice(name);
            for (field, value) in [(8, size), (12, rva), (16, size), (20, raw as u32)] {
                bytes[at + field..at + field + 4].copy_from_slice(&value.to_le_bytes());
            }
            bytes[at + 36..at + 40].copy_from_slice(&characteristics.to_le_bytes());
        }
        // `ret` every eight bytes, `int3` between.
        for (index, byte) in bytes[TEXT_RAW..TEXT_RAW + 0x200].iter_mut().enumerate() {
            *byte = if index % 8 == 0 && index < 16 * 8 {
                0xc3
            } else {
                0xcc
            };
        }
        Self {
            bytes,
            relocations: Vec::new(),
        }
    }

    /// Mark `.rdata` executable code, as `.text` is: the layout of an image
    /// whose linker merged its read-only data into the code section (the
    /// tables then lie in a section with `IMAGE_SCN_CNT_CODE |
    /// IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ`).
    pub fn rdata_is_executable(&mut self) {
        let at = SECTIONS + 40 + 36;
        self.bytes[at..at + 4].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
    }

    /// The file offset of an RVA of `.text`, `.rdata` or `.data`.
    pub fn file_offset(rva: u32) -> usize {
        match rva {
            0x1000..0x1200 => TEXT_RAW + (rva - 0x1000) as usize,
            0x2000..0x2800 => RDATA_RAW + (rva - 0x2000) as usize,
            0x3000..0x3200 => DATA_RAW + (rva - 0x3000) as usize,
            _ => panic!("RVA {rva:#x} is outside .text, .rdata and .data"),
        }
    }

    /// A 32-bit value that is not an address (no relocation).
    pub fn u32(&mut self, rva: u32, value: u32) {
        let at = Self::file_offset(rva);
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// The absolute address `target` (a virtual address), relocated.
    pub fn pointer(&mut self, rva: u32, target: u32) {
        self.u32(rva, target);
        self.relocate(rva);
    }

    /// A relocation of the word at an RVA, whatever it holds.
    pub fn relocate(&mut self, rva: u32) {
        self.relocations.push(rva);
    }

    /// Consecutive pointers from `rva`.
    pub fn pointers(&mut self, rva: u32, targets: &[u32]) {
        for (index, target) in targets.iter().enumerate() {
            self.pointer(rva + 4 * index as u32, *target);
        }
    }

    pub fn text(&mut self, rva: u32, text: &[u8]) {
        let at = Self::file_offset(rva);
        self.bytes[at..at + text.len()].copy_from_slice(text);
    }

    /// The image. With `relocations`, the base relocation directory lists
    /// every pointer; without, the image has no relocation directory (a
    /// link with a fixed base) and the `.reloc` section stays empty.
    pub fn finish(mut self, relocations: bool) -> Vec<u8> {
        if !relocations {
            return self.bytes;
        }
        // One block per 4 KiB page: PageRVA, BlockSize, then 16-bit rows
        // (type 3 HIGHLOW in the top four bits), padded to a multiple of
        // four bytes with ABSOLUTE rows.
        self.relocations.sort_unstable();
        let mut at = RELOC_RAW;
        let mut index = 0;
        while index < self.relocations.len() {
            let page = self.relocations[index] & !0xfff;
            let mut rows: Vec<u16> = Vec::new();
            while index < self.relocations.len() && self.relocations[index] & !0xfff == page {
                rows.push(0x3000 | (self.relocations[index] & 0xfff) as u16);
                index += 1;
            }
            if rows.len() % 2 == 1 {
                rows.push(0);
            }
            let size = 8 + 2 * rows.len();
            assert!(at + size <= RELOC_RAW + RELOC_SIZE, ".reloc holds the rows");
            self.bytes[at..at + 4].copy_from_slice(&page.to_le_bytes());
            self.bytes[at + 4..at + 8].copy_from_slice(&(size as u32).to_le_bytes());
            for (row, value) in rows.iter().enumerate() {
                let slot = at + 8 + 2 * row;
                self.bytes[slot..slot + 2].copy_from_slice(&value.to_le_bytes());
            }
            at += size;
        }
        let directory = DIRECTORIES + 5 * 8;
        self.bytes[directory..directory + 4].copy_from_slice(&0x4000_u32.to_le_bytes());
        self.bytes[directory + 4..directory + 8]
            .copy_from_slice(&((at - RELOC_RAW) as u32).to_le_bytes());
        // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.
        self.bytes[OPTIONAL + 70..OPTIONAL + 72].copy_from_slice(&0x40_u16.to_le_bytes());
        self.bytes
    }
}

// ---------------------------------------------------------------------------
// MSVC RTTI, 32-bit
// ---------------------------------------------------------------------------

/// `TypeDescriptor`: `pVFTable` (of `type_info`), `spare`, the decorated
/// name.
pub fn type_descriptor(pe: &mut Pe32, rva: u32, name: &[u8]) {
    pe.pointer(rva, va(MSVC_TYPE_INFO_VFTABLE));
    pe.u32(rva + 4, 0);
    pe.text(rva + 8, name);
}

/// `RTTIBaseClassDescriptor`: `pTypeDescriptor`, `numContainedBases`,
/// `PMD { mdisp, pdisp, vdisp }`, `attributes`, `pClassDescriptor`.
#[allow(clippy::too_many_arguments)]
pub fn base_class(
    pe: &mut Pe32,
    rva: u32,
    descriptor: u32,
    contained: u32,
    pmd: (i32, i32, i32),
    attributes: u32,
    hierarchy: u32,
) {
    pe.pointer(rva, va(descriptor));
    pe.u32(rva + 4, contained);
    pe.u32(rva + 8, pmd.0 as u32);
    pe.u32(rva + 12, pmd.1 as u32);
    pe.u32(rva + 16, pmd.2 as u32);
    pe.u32(rva + 20, attributes);
    pe.pointer(rva + 24, va(hierarchy));
}

/// `RTTIClassHierarchyDescriptor`: `signature` (0), `attributes`,
/// `numBaseClasses`, `pBaseClassArray`; and the array itself at `array`.
pub fn hierarchy(pe: &mut Pe32, rva: u32, attributes: u32, array: u32, bases: &[u32]) {
    pe.u32(rva, 0);
    pe.u32(rva + 4, attributes);
    pe.u32(rva + 8, bases.len() as u32);
    pe.pointer(rva + 12, va(array));
    for (index, base) in bases.iter().enumerate() {
        pe.pointer(array + 4 * index as u32, va(*base));
    }
}

/// `RTTICompleteObjectLocator`: `signature` (0), `offset`, `cdOffset`,
/// `pTypeDescriptor`, `pClassDescriptor`.
pub fn locator(pe: &mut Pe32, rva: u32, offset: u32, descriptor: u32, hierarchy: u32) {
    pe.u32(rva, 0);
    pe.u32(rva + 4, offset);
    pe.u32(rva + 8, 0);
    pe.pointer(rva + 12, va(descriptor));
    pe.pointer(rva + 16, va(hierarchy));
}

/// A vftable: the locator pointer at `rva`, slot 0 at `rva + 4`.
pub fn vftable(pe: &mut Pe32, rva: u32, locator: u32, slots: &[u32]) {
    pe.pointer(rva, va(locator));
    pe.pointers(rva + 4, slots);
}

/// `type_info`'s vftable (two words in `.rdata`; every descriptor points
/// at it).
pub const MSVC_TYPE_INFO_VFTABLE: u32 = 0x27f0;

/// MSVC RTTI for:
///
/// ```text
/// struct Shape { virtual ~Shape(); virtual int area() = 0; virtual name(); };
/// struct Circle : Shape {};
/// struct Named { virtual label(); int id; };
/// struct Printable { virtual print(); int width; };
/// struct Widget : Named, Printable {};
/// struct Base { virtual f(); int x; };
/// struct Left : virtual Base { int l; };
/// ```
///
/// | RVA    | content                                                        |
/// |--------|----------------------------------------------------------------|
/// | 0x3000 | type descriptors, 0x20 apart: Shape, Circle, Named, Printable, |
/// |        | Widget, Base, Left (`.?AUShape@@` ...)                         |
/// | 0x2000 | hierarchy Shape (attributes 0), array 0x2010: [0x2020]         |
/// | 0x2020 | base class Shape (0 contained, PMD 0,-1,0)                     |
/// | 0x2040 | hierarchy Circle (0), array 0x2050: [0x2060, 0x2020]           |
/// | 0x2060 | base class Circle (1 contained)                                |
/// | 0x2080 | hierarchy Named (0), array 0x2090: [0x20a0]; base class 0x20a0 |
/// | 0x20c0 | hierarchy Printable (0), array 0x20d0: [0x20e0]; base 0x20e0   |
/// | 0x2100 | hierarchy Widget (1 multiple), array 0x2110:                   |
/// |        | [0x2120, 0x20a0, 0x2140]                                       |
/// | 0x2120 | base class Widget (2 contained)                                |
/// | 0x2140 | base class Printable in Widget (PMD 8,-1,0)                    |
/// | 0x2160 | hierarchy Base (0), array 0x2170: [0x2180]; base class 0x2180  |
/// | 0x21a0 | hierarchy Left (2 virtual), array 0x21b0: [0x21c0, 0x21e0]     |
/// | 0x21c0 | base class Left (1 contained)                                  |
/// | 0x21e0 | base class Base in Left (PMD 0,0,4: virtual; attributes 0x50)  |
/// | 0x2200 | locators, 0x20 apart: Shape, Circle, Named, Printable,         |
/// |        | Widget (offset 0), Widget (offset 8), Base, Left (offset 8)    |
/// | 0x2300 | vftable Shape: locator, then f0, f1, f2 (slot 0 at 0x2304)     |
/// | 0x2310 | vftable Circle: f3, f4, f2 (0x2314)                            |
/// | 0x2320 | vftable Named: f5 (0x2324)                                     |
/// | 0x2328 | vftable Printable: f6 (0x232c)                                 |
/// | 0x2330 | vftable Widget for Named: f7 (0x2334)                          |
/// | 0x2338 | vftable Widget for Printable: f8 (0x233c)                      |
/// | 0x2340 | vftable Base: f9 (0x2344)                                      |
/// | 0x2348 | vftable Left for Base: f10 (0x234c)                            |
/// | 0x27f0 | `type_info` vftable: f11, f12                                  |
pub fn msvc_rtti() -> Pe32 {
    let mut pe = Pe32::new();
    pe.pointers(MSVC_TYPE_INFO_VFTABLE, &[function(11), function(12)]);
    for (index, name) in [
        &b".?AUShape@@\0"[..],
        b".?AUCircle@@\0",
        b".?AUNamed@@\0",
        b".?AUPrintable@@\0",
        b".?AUWidget@@\0",
        b".?AUBase@@\0",
        b".?AULeft@@\0",
    ]
    .into_iter()
    .enumerate()
    {
        type_descriptor(&mut pe, 0x3000 + 0x20 * index as u32, name);
    }
    const SHAPE: u32 = 0x3000;
    const CIRCLE: u32 = 0x3020;
    const NAMED: u32 = 0x3040;
    const PRINTABLE: u32 = 0x3060;
    const WIDGET: u32 = 0x3080;
    const BASE: u32 = 0x30a0;
    const LEFT: u32 = 0x30c0;
    let plain = (0, -1, 0);
    hierarchy(&mut pe, 0x2000, 0, 0x2010, &[0x2020]);
    base_class(&mut pe, 0x2020, SHAPE, 0, plain, 0x40, 0x2000);
    hierarchy(&mut pe, 0x2040, 0, 0x2050, &[0x2060, 0x2020]);
    base_class(&mut pe, 0x2060, CIRCLE, 1, plain, 0x40, 0x2040);
    hierarchy(&mut pe, 0x2080, 0, 0x2090, &[0x20a0]);
    base_class(&mut pe, 0x20a0, NAMED, 0, plain, 0x40, 0x2080);
    hierarchy(&mut pe, 0x20c0, 0, 0x20d0, &[0x20e0]);
    base_class(&mut pe, 0x20e0, PRINTABLE, 0, plain, 0x40, 0x20c0);
    hierarchy(&mut pe, 0x2100, 1, 0x2110, &[0x2120, 0x20a0, 0x2140]);
    base_class(&mut pe, 0x2120, WIDGET, 2, plain, 0x40, 0x2100);
    base_class(&mut pe, 0x2140, PRINTABLE, 0, (8, -1, 0), 0x40, 0x20c0);
    hierarchy(&mut pe, 0x2160, 0, 0x2170, &[0x2180]);
    base_class(&mut pe, 0x2180, BASE, 0, plain, 0x40, 0x2160);
    hierarchy(&mut pe, 0x21a0, 2, 0x21b0, &[0x21c0, 0x21e0]);
    base_class(&mut pe, 0x21c0, LEFT, 1, plain, 0x40, 0x21a0);
    base_class(&mut pe, 0x21e0, BASE, 0, (0, 0, 4), 0x50, 0x2160);
    for (index, (offset, descriptor, hierarchy)) in [
        (0, SHAPE, 0x2000),
        (0, CIRCLE, 0x2040),
        (0, NAMED, 0x2080),
        (0, PRINTABLE, 0x20c0),
        (0, WIDGET, 0x2100),
        (8, WIDGET, 0x2100),
        (0, BASE, 0x2160),
        (8, LEFT, 0x21a0),
    ]
    .into_iter()
    .enumerate()
    {
        locator(
            &mut pe,
            0x2200 + 0x20 * index as u32,
            offset,
            descriptor,
            hierarchy,
        );
    }
    vftable(
        &mut pe,
        0x2300,
        0x2200,
        &[function(0), function(1), function(2)],
    );
    vftable(
        &mut pe,
        0x2310,
        0x2220,
        &[function(3), function(4), function(2)],
    );
    vftable(&mut pe, 0x2320, 0x2240, &[function(5)]);
    vftable(&mut pe, 0x2328, 0x2260, &[function(6)]);
    vftable(&mut pe, 0x2330, 0x2280, &[function(7)]);
    vftable(&mut pe, 0x2338, 0x22a0, &[function(8)]);
    vftable(&mut pe, 0x2340, 0x22c0, &[function(9)]);
    vftable(&mut pe, 0x2348, 0x22e0, &[function(10)]);
    pe
}

// ---------------------------------------------------------------------------
// Itanium C++ ABI typeinfo, 32-bit (MinGW i686, static C++ runtime)
// ---------------------------------------------------------------------------

/// Itanium typeinfo with 4-byte words, stated by data alone (no import,
/// symbol or pseudo-relocation names the typeinfo classes), for:
///
/// ```text
/// struct Shape { virtual a(); virtual b(); };
/// struct Circle : Shape {};
/// struct Named { virtual label(); int id; };
/// struct Printable { virtual print(); int width; };
/// struct Widget : Named, Printable {};
/// struct Base { virtual f(); int x; };
/// struct Left : virtual Base { int l; };
/// ```
///
/// | RVA    | content                                                         |
/// |--------|-----------------------------------------------------------------|
/// | 0x2000 | `__class_type_info` vtable: 0, typeinfo 0x2040, f0, f1          |
/// |        | (address point 0x2008)                                          |
/// | 0x2010 | `__si_class_type_info` vtable: 0, 0x2050, f0, f1 (0x2018)       |
/// | 0x2020 | `__vmi_class_type_info` vtable: 0, 0x2060, f0, f1 (0x2028)      |
/// | 0x2040 | typeinfo of `__class_type_info`: 0x2018, name 0x2200, base      |
/// |        | 0x2070 (libstdc++ derives it from `std::type_info`)             |
/// | 0x2050 | typeinfo of `__si_class_type_info`: 0x2018, 0x2230, base 0x2040 |
/// | 0x2060 | typeinfo of `__vmi_class_type_info`: 0x2018, 0x2260, base 0x2040|
/// | 0x2070 | typeinfo of `std::type_info`: 0x2008, name 0x2290               |
/// | 0x2080 | typeinfo `Shape` (class): 0x2008, name 0x22a0                   |
/// | 0x2088 | typeinfo `Circle` (si): 0x2018, name 0x22a8, base 0x2080        |
/// | 0x2094 | typeinfo `Named` (class): 0x2008, name 0x22b0                   |
/// | 0x209c | typeinfo `Printable` (class): 0x2008, name 0x22b8               |
/// | 0x20a4 | typeinfo `Widget` (vmi): 0x2028, name 0x22c4, flags 0, 2 bases: |
/// |        | {0x2094, offset 0 public}, {0x209c, offset 8 public}            |
/// | 0x20c4 | typeinfo `Base` (class): 0x2008, name 0x22cc                    |
/// | 0x20cc | typeinfo `Left` (vmi): 0x2028, name 0x22d4, flags 0, 1 base:    |
/// |        | {0x20c4, offset -12 virtual public}                             |
/// | 0x2100 | vtable `Shape`: 0, 0x2080, f2, f3 (0x2108)                      |
/// | 0x2110 | vtable `Circle`: 0, 0x2088, f4, f3 (0x2118)                     |
/// | 0x2120 | vtable `Named`: 0, 0x2094, f5 (0x2128)                          |
/// | 0x212c | vtable `Printable`: 0, 0x209c, f6 (0x2134)                      |
/// | 0x2138 | vtable `Widget`: 0, 0x20a4, f7 (0x2140); -8, 0x20a4, f8 (0x214c)|
/// | 0x2150 | vtable `Base`: 0, 0x20c4, f9 (0x2158)                           |
/// | 0x215c | vtable `Left`: vbase offset 8, 0, 0x20cc, f11 (0x2168);         |
/// |        | vcall offset -8, -8, 0x20cc, f10 (0x2178)                       |
/// | 0x2200 | the names (see the code)                                        |
pub fn itanium_static_rtti() -> Pe32 {
    let mut pe = Pe32::new();
    let ret = [function(0), function(1)];
    for (table, object) in [(0x2000, 0x2040), (0x2010, 0x2050), (0x2020, 0x2060)] {
        pe.u32(table, 0);
        pe.pointers(table + 4, &[va(object), ret[0], ret[1]]);
    }
    const CLASS: u32 = 0x2008;
    const SI: u32 = 0x2018;
    const VMI: u32 = 0x2028;
    pe.pointers(0x2040, &[va(SI), va(0x2200), va(0x2070)]);
    pe.pointers(0x2050, &[va(SI), va(0x2230), va(0x2040)]);
    pe.pointers(0x2060, &[va(SI), va(0x2260), va(0x2040)]);
    pe.pointers(0x2070, &[va(CLASS), va(0x2290)]);
    pe.pointers(0x2080, &[va(CLASS), va(0x22a0)]);
    pe.pointers(0x2088, &[va(SI), va(0x22a8), va(0x2080)]);
    pe.pointers(0x2094, &[va(CLASS), va(0x22b0)]);
    pe.pointers(0x209c, &[va(CLASS), va(0x22b8)]);
    // Widget: vptr, name, flags, base count, then {typeinfo, offset_flags}
    // per base (offset << 8, bit 0 virtual, bit 1 public).
    pe.pointers(0x20a4, &[va(VMI), va(0x22c4)]);
    pe.u32(0x20ac, 0);
    pe.u32(0x20b0, 2);
    pe.pointer(0x20b4, va(0x2094));
    pe.u32(0x20b8, 2);
    pe.pointer(0x20bc, va(0x209c));
    pe.u32(0x20c0, (8 << 8) | 2);
    pe.pointers(0x20c4, &[va(CLASS), va(0x22cc)]);
    pe.pointers(0x20cc, &[va(VMI), va(0x22d4)]);
    pe.u32(0x20d4, 0);
    pe.u32(0x20d8, 1);
    pe.pointer(0x20dc, va(0x20c4));
    pe.u32(0x20e0, ((-12_i32 << 8) | 3) as u32);
    // Vtables: offset-to-top, typeinfo, slots.
    pe.u32(0x2100, 0);
    pe.pointers(0x2104, &[va(0x2080), function(2), function(3)]);
    pe.u32(0x2110, 0);
    pe.pointers(0x2114, &[va(0x2088), function(4), function(3)]);
    pe.u32(0x2120, 0);
    pe.pointers(0x2124, &[va(0x2094), function(5)]);
    pe.u32(0x212c, 0);
    pe.pointers(0x2130, &[va(0x209c), function(6)]);
    pe.u32(0x2138, 0);
    pe.pointers(0x213c, &[va(0x20a4), function(7)]);
    pe.u32(0x2144, (-8_i32) as u32);
    pe.pointers(0x2148, &[va(0x20a4), function(8)]);
    pe.u32(0x2150, 0);
    pe.pointers(0x2154, &[va(0x20c4), function(9)]);
    pe.u32(0x215c, 8);
    pe.u32(0x2160, 0);
    pe.pointers(0x2164, &[va(0x20cc), function(11)]);
    pe.u32(0x216c, (-8_i32) as u32);
    pe.u32(0x2170, (-8_i32) as u32);
    pe.pointers(0x2174, &[va(0x20cc), function(10)]);
    for (rva, text) in [
        (0x2200_u32, &b"N10__cxxabiv117__class_type_infoE\0"[..]),
        (0x2230, b"N10__cxxabiv120__si_class_type_infoE\0"),
        (0x2260, b"N10__cxxabiv121__vmi_class_type_infoE\0"),
        (0x2290, b"St9type_info\0"),
        (0x22a0, b"5Shape\0"),
        (0x22a8, b"6Circle\0"),
        (0x22b0, b"5Named\0"),
        (0x22b8, b"9Printable\0"),
        (0x22c4, b"6Widget\0"),
        (0x22cc, b"4Base\0"),
        (0x22d4, b"4Left\0"),
    ] {
        pe.text(rva, text);
    }
    pe
}
