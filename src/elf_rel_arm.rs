//! Little-endian ELF32 ARM relocatable objects (`ET_REL`, `EM_ARM`: compiler
//! `.o` files and 32-bit ARM Linux kernel modules `.ko`) laid out as a linked
//! ELF32 image, by the rules of the parent module with what the ARM ELF ABI
//! adds:
//!
//! - relocation tables are `SHT_REL`: the addend of a relocation is stored in
//!   the instruction or word it relocates and is read from the object's own
//!   bytes, never from a site another relocation has written (`SHT_RELA`
//!   tables, which no ARM toolchain emits by default, carry it in the row);
//! - a function symbol with bit 0 set is Thumb code (the ABI's T). The bit is
//!   kept in the symbol tables of the image and enters the linked value of
//!   address relocations, as a linker does; `$a`, `$t` and `$d` mapping
//!   symbols move with their sections, so the image says which bytes are A32
//!   code, T32 code and data in code as the object did;
//! - a `BL` whose target is a function in the other instruction set is
//!   written as `BLX` (and a `BLX` to the same set as `BL`). A jump or a
//!   conditional call cannot change the instruction set; a linker adds a
//!   veneer, zword does not, so that relocation is not applied;
//! - each undefined symbol that is code gets a 12-byte import stub (`.plt`)
//!   that jumps through its import slot (`.got`, 4 bytes, bound by an
//!   `R_ARM_GLOB_DAT` row of `.rel.dyn` to a `.dynsym` entry): the A32 entry
//!   a linker writes (`add ip, pc, #..; add ip, ip, #..; ldr pc, [ip,
//!   #..]!`), and, for a symbol Thumb code jumps to (a jump cannot change
//!   the instruction set), a T32 one (`movw ip, #..; movt ip, #..; ldr.w
//!   pc, [ip]`); a symbol reached both ways has both. Each stub carries the
//!   symbol's name. An undefined symbol is code when a branch or an
//!   `R_ARM_PREL31` relocation names it, when it is typed `STT_FUNC`, or
//!   when its address is loaded into a register (`MOVW`/`MOVT`, or a
//!   literal an `LDR` reads) that the next instructions call or jump
//!   through (`-mlong-calls` code): that last one is inferred from the
//!   code, the others are observed. Any other undefined symbol is data and
//!   gets a zero-filled data cell;
//! - an object is not a final link, so a weak undefined symbol that is code
//!   (by the same evidence) is an import like any other undefined function:
//!   a named stub, whose `.dynsym` and `.symtab` entries keep the weak
//!   binding. A weak undefined symbol that is data has the address 0, as a
//!   linker gives it when nothing defines it. The layout's warnings name
//!   both kinds;
//! - `_GLOBAL_OFFSET_TABLE_` is the address of the import slots;
//! - the object's `.ARM.attributes` section is copied, unloaded.
//!
//! Every relocation type is treated in one of two ways
//! ([`RELOCATION_TYPES`] lists each type of ELF for the Arm Architecture,
//! IHI 0044, table 4-9 onwards, with its treatment; a number the table does
//! not list is treated the second way):
//!
//! - applied by the ABI's formula, after a check that the site holds the
//!   instruction the type relocates and that the value is in the range of
//!   its field: `R_ARM_NONE`, `PC24`, `ABS32`, `REL32`, `ABS16`, `ABS8`,
//!   `THM_CALL` (Thumb-2 `BL`/`BLX` and the Thumb-1 pair, which is the same
//!   encoding within 4 MiB), `GOTOFF32`, `BASE_PREL`, `GOT_BREL`, `PLT32`,
//!   `CALL`, `JUMP24`, `THM_JUMP24`, `TARGET1` (as `ABS32`), `V4BX` (the
//!   `bx` is kept), `TARGET2` (as `GOT_PREL`), `PREL31`, `MOVW_ABS_NC`,
//!   `MOVT_ABS`, `MOVW_PREL_NC`, `MOVT_PREL`, `THM_MOVW_ABS_NC`,
//!   `THM_MOVT_ABS`, `THM_MOVW_PREL_NC`, `THM_MOVT_PREL`, `THM_JUMP19`,
//!   `ABS32_NOI`, `REL32_NOI`, `GOT_PREL`, `GNU_VTENTRY` and
//!   `GNU_VTINHERIT` (nothing to write), `THM_JUMP11` (16-bit `b`) and
//!   `THM_JUMP8` (16-bit `b<cond>`);
//! - never applied: every other type (the TLS, static-base, group and
//!   12-bit forms, `THM_ABS5`, `THM_PC8`, the dynamic types and unknown
//!   numbers), and `THM_JUMP6` (`cbz`/`cbnz`): the assemblers the fixtures
//!   are built with leave none (GNU as resolves a `cbz` to a label of its
//!   section and rejects one to another section or an undefined symbol,
//!   clang assembles that one without a relocation), so there is no object
//!   of a toolchain to take the stored addend and the PC bias of such a
//!   site from, and a formula of zword's own would give a branch to a real
//!   but wrong address. Its site is a branch and is trapped like any other
//!   16-bit branch that is not applied.
//!
//! A relocation that is not applied (a type of the second kind, a site that
//! does not hold the instruction of its type, a value out of range, a
//! branch that needs a veneer, a symbol without an address, a table that
//! names another symbol table) leaves the site's bytes as stored and is
//! counted in the report, which makes the image partial. The site is also
//! marked, in code and in data: its address and type are written to the
//! `.zword.unapplied` section of the image ([`UNAPPLIED_SECTION`]), and the
//! analysis of a function whose instructions hold the site, load it from a
//! literal pool, or form an address at which it lies (`adr`, `add` with the
//! PC, a `MOVW`/`MOVT` pair, a literal word that is an address) is
//! `partial` with the type and the address as the reason. A branch in code
//! among them is in addition pointed at the unresolved-relocation marker,
//! or replaced by `udf` where the marker is out of its reach (every 16-bit
//! branch), so that it never reads as a branch to an address of the object.
//!
//! The names zword gives to what it synthesizes are reserved. An allocated
//! section of the object that is named `.zword.*` or like a synthesized
//! table ([`RESERVED_SECTIONS`]), and a symbol named `__zword_*`, are
//! renamed with [`RENAMED_PREFIX`] and reported: no name of the image that
//! says "zword made this" is the object's.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, ensure};

use super::{
    ExternSymbol, ForeignRows, LAYOUT_BASE, LAYOUT_VERSION, LaidOutSection, LayoutReport,
    MARKER_BYTES, MAX_ALIGN, MAX_LOADED_SECTIONS, MAX_OBJECT_BYTES, MAX_RELOCATIONS, MAX_SECTIONS,
    MAX_SYMBOLS, ObjectLayout, PAGE, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHN_ABS, SHN_COMMON,
    SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_DYNAMIC, SHT_DYNSYM, SHT_NOBITS, SHT_REL, SHT_RELA,
    SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX, STB_LOCAL, STT_FILE, STT_FUNC, STT_OBJECT,
    STT_SECTION, STT_TLS, Section, SectionHeader, Symbol, UNRESOLVED_MARKER, Unapplied, align_up,
    append_trailer, bounded_report_json_with, flags_of, layout_budget, name_at, name_budget,
    name_sections, section_bytes, u16_at, u32_at,
};

pub(super) const EM_ARM: u16 = 40;
const SHT_ARM_ATTRIBUTES: u32 = 0x7000_0003;
const STT_NOTYPE: u8 = 0;
const STT_GNU_IFUNC: u8 = 10;
const STB_WEAK: u8 = 2;
/// The symbol a compiler names the GOT origin by.
const GOT_ORIGIN: &str = "_GLOBAL_OFFSET_TABLE_";
/// Instructions after a load of an undefined symbol's address that are read
/// for a call or jump through the loaded register.
const POINTER_USE_WINDOW: usize = 12;
/// Instruction words read in all for the evidence that literal-pool words
/// are called, in one object: this many and four per byte of the object.
/// Each code section is read once, near its literals, so the sections of an
/// object whose headers do not share bytes never reach it (at most half a
/// word per byte is read, and [`POINTER_USE_WINDOW`] words after an `LDR`).
const POINTER_EVIDENCE_BUDGET: u64 = 1 << 22;
/// Unapplied relocation sites that the image lists
/// ([`UNAPPLIED_SECTION`]): the lowest addresses. An object with more gets
/// the overflow row, and every function of the image is partial.
pub const MAX_UNAPPLIED_SITES: usize = 1 << 16;
/// The section of the laid-out image that lists the relocation sites, of
/// code and of data, whose relocation was not applied: 8-byte rows
/// (address, relocation type; little-endian words) in address order. A last
/// row of two 0xffff_ffff words says the object had more than
/// [`MAX_UNAPPLIED_SITES`], or sites the layout did not visit. The section
/// is not loaded, has entries of 8 bytes and is the only one of its name:
/// the image reader takes no other for it.
pub const UNAPPLIED_SECTION: &str = ".zword.unapplied";
/// The start of every section name zword synthesizes for itself.
pub const RESERVED_SECTION_PREFIX: &str = ".zword.";
/// The names of the tables and regions zword synthesizes under the names a
/// linker uses, and the other names by which a reader finds the stubs and
/// slots of a linked image. An allocated section of the object with one of
/// these names is renamed like one named `.zword.*` (a kernel module built
/// with module PLTs has a `.plt` that the kernel's loader fills, which is
/// not the stubs of this layout).
pub const RESERVED_SECTIONS: &[&str] = &[
    ".plt",
    ".plt.sec",
    ".plt.got",
    ".got",
    ".got.plt",
    ".dynsym",
    ".dynstr",
    ".rel.dyn",
    ".rel.plt",
    ".dynamic",
    ".symtab",
    ".strtab",
    ".shstrtab",
    ".ARM.attributes",
];
/// The start of every symbol name zword synthesizes for itself
/// ([`UNRESOLVED_MARKER`]).
pub const RESERVED_SYMBOL_PREFIX: &str = "__zword_";
/// What a section or symbol of the object with a reserved name is renamed
/// with: `.zword.x` becomes `.object.zword.x`, `.got` `.object.got` and
/// `__zword_x` `__object__zword_x`.
pub const RENAMED_PREFIX: &str = "object";
/// Layout warnings the image reader keeps (`image::MAX_LAYOUT_WARNINGS`):
/// the warnings are written most important first, and what does not fit is
/// folded into the last one.
const WARNING_SLOTS: usize = 8;
/// Addresses of an ELF32 image.
const ADDRESS_SPACE: u64 = 1 << 32;
const STUB_BYTES: u64 = 12;
const SLOT_BYTES: u64 = 4;
/// The image reader reads at most this much of `.ARM.attributes`.
const MAX_ATTRIBUTE_BYTES: u64 = 64 * 1024;
/// Limits of the reader of ARM/Thumb modes of a linked image
/// (`image::arm32_mode_index`): past them the image opens without modes.
const MODE_INDEX_SECTIONS: usize = 16_384;
const MODE_INDEX_SYMBOLS: usize = 250_000;

const R_ARM_NONE: u32 = 0;
const R_ARM_PC24: u32 = 1;
const R_ARM_ABS32: u32 = 2;
const R_ARM_REL32: u32 = 3;
const R_ARM_ABS16: u32 = 5;
const R_ARM_ABS8: u32 = 8;
const R_ARM_THM_CALL: u32 = 10;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_GOTOFF32: u32 = 24;
const R_ARM_BASE_PREL: u32 = 25;
const R_ARM_GOT_BREL: u32 = 26;
const R_ARM_PLT32: u32 = 27;
const R_ARM_CALL: u32 = 28;
const R_ARM_JUMP24: u32 = 29;
const R_ARM_THM_JUMP24: u32 = 30;
const R_ARM_TARGET1: u32 = 38;
const R_ARM_V4BX: u32 = 40;
const R_ARM_TARGET2: u32 = 41;
const R_ARM_PREL31: u32 = 42;
const R_ARM_MOVW_ABS_NC: u32 = 43;
const R_ARM_MOVT_ABS: u32 = 44;
const R_ARM_MOVW_PREL_NC: u32 = 45;
const R_ARM_MOVT_PREL: u32 = 46;
const R_ARM_THM_MOVW_ABS_NC: u32 = 47;
const R_ARM_THM_MOVT_ABS: u32 = 48;
const R_ARM_THM_MOVW_PREL_NC: u32 = 49;
const R_ARM_THM_MOVT_PREL: u32 = 50;
const R_ARM_THM_JUMP19: u32 = 51;
const R_ARM_THM_JUMP6: u32 = 52;
const R_ARM_ABS32_NOI: u32 = 55;
const R_ARM_REL32_NOI: u32 = 56;
const R_ARM_GOT_PREL: u32 = 96;
const R_ARM_GNU_VTENTRY: u32 = 100;
const R_ARM_GNU_VTINHERIT: u32 = 101;
const R_ARM_THM_JUMP11: u32 = 102;
const R_ARM_THM_JUMP8: u32 = 103;

/// What this module does with a relocation of a type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Treatment {
    /// Applied by the ABI's formula after a check of the site's instruction
    /// and of the value's range (or the type has nothing to write).
    Applied,
    /// Never applied: counted, and its site marked.
    Marked,
}

/// Every relocation type of ELF for the Arm Architecture (IHI 0044, tables
/// 4-9 to 4-17 and the GNU additions) with its treatment. A number that is
/// not listed is [`Treatment::Marked`].
pub const RELOCATION_TYPES: &[(u32, &str, Treatment)] = {
    use Treatment::{Applied as A, Marked as M};
    &[
        (R_ARM_NONE, "R_ARM_NONE", A),
        (R_ARM_PC24, "R_ARM_PC24", A),
        (R_ARM_ABS32, "R_ARM_ABS32", A),
        (R_ARM_REL32, "R_ARM_REL32", A),
        (4, "R_ARM_LDR_PC_G0", M),
        (R_ARM_ABS16, "R_ARM_ABS16", A),
        (6, "R_ARM_ABS12", M),
        (7, "R_ARM_THM_ABS5", M),
        (R_ARM_ABS8, "R_ARM_ABS8", A),
        (9, "R_ARM_SBREL32", M),
        (R_ARM_THM_CALL, "R_ARM_THM_CALL", A),
        (11, "R_ARM_THM_PC8", M),
        (12, "R_ARM_BREL_ADJ", M),
        (13, "R_ARM_TLS_DESC", M),
        (14, "R_ARM_THM_SWI8", M),
        (15, "R_ARM_XPC25", M),
        (16, "R_ARM_THM_XPC22", M),
        (17, "R_ARM_TLS_DTPMOD32", M),
        (18, "R_ARM_TLS_DTPOFF32", M),
        (19, "R_ARM_TLS_TPOFF32", M),
        (20, "R_ARM_COPY", M),
        (R_ARM_GLOB_DAT, "R_ARM_GLOB_DAT", M),
        (22, "R_ARM_JUMP_SLOT", M),
        (23, "R_ARM_RELATIVE", M),
        (R_ARM_GOTOFF32, "R_ARM_GOTOFF32", A),
        (R_ARM_BASE_PREL, "R_ARM_BASE_PREL", A),
        (R_ARM_GOT_BREL, "R_ARM_GOT_BREL", A),
        (R_ARM_PLT32, "R_ARM_PLT32", A),
        (R_ARM_CALL, "R_ARM_CALL", A),
        (R_ARM_JUMP24, "R_ARM_JUMP24", A),
        (R_ARM_THM_JUMP24, "R_ARM_THM_JUMP24", A),
        (31, "R_ARM_BASE_ABS", M),
        (32, "R_ARM_ALU_PCREL_7_0", M),
        (33, "R_ARM_ALU_PCREL_15_8", M),
        (34, "R_ARM_ALU_PCREL_23_15", M),
        (35, "R_ARM_LDR_SBREL_11_0_NC", M),
        (36, "R_ARM_ALU_SBREL_19_12_NC", M),
        (37, "R_ARM_ALU_SBREL_27_20_CK", M),
        (R_ARM_TARGET1, "R_ARM_TARGET1", A),
        (39, "R_ARM_SBREL31", M),
        (R_ARM_V4BX, "R_ARM_V4BX", A),
        (R_ARM_TARGET2, "R_ARM_TARGET2", A),
        (R_ARM_PREL31, "R_ARM_PREL31", A),
        (R_ARM_MOVW_ABS_NC, "R_ARM_MOVW_ABS_NC", A),
        (R_ARM_MOVT_ABS, "R_ARM_MOVT_ABS", A),
        (R_ARM_MOVW_PREL_NC, "R_ARM_MOVW_PREL_NC", A),
        (R_ARM_MOVT_PREL, "R_ARM_MOVT_PREL", A),
        (R_ARM_THM_MOVW_ABS_NC, "R_ARM_THM_MOVW_ABS_NC", A),
        (R_ARM_THM_MOVT_ABS, "R_ARM_THM_MOVT_ABS", A),
        (R_ARM_THM_MOVW_PREL_NC, "R_ARM_THM_MOVW_PREL_NC", A),
        (R_ARM_THM_MOVT_PREL, "R_ARM_THM_MOVT_PREL", A),
        (R_ARM_THM_JUMP19, "R_ARM_THM_JUMP19", A),
        (R_ARM_THM_JUMP6, "R_ARM_THM_JUMP6", M),
        (53, "R_ARM_THM_ALU_PREL_11_0", M),
        (54, "R_ARM_THM_PC12", M),
        (R_ARM_ABS32_NOI, "R_ARM_ABS32_NOI", A),
        (R_ARM_REL32_NOI, "R_ARM_REL32_NOI", A),
        (57, "R_ARM_ALU_PC_G0_NC", M),
        (58, "R_ARM_ALU_PC_G0", M),
        (59, "R_ARM_ALU_PC_G1_NC", M),
        (60, "R_ARM_ALU_PC_G1", M),
        (61, "R_ARM_ALU_PC_G2", M),
        (62, "R_ARM_LDR_PC_G1", M),
        (63, "R_ARM_LDR_PC_G2", M),
        (64, "R_ARM_LDRS_PC_G0", M),
        (65, "R_ARM_LDRS_PC_G1", M),
        (66, "R_ARM_LDRS_PC_G2", M),
        (67, "R_ARM_LDC_PC_G0", M),
        (68, "R_ARM_LDC_PC_G1", M),
        (69, "R_ARM_LDC_PC_G2", M),
        (70, "R_ARM_ALU_SB_G0_NC", M),
        (71, "R_ARM_ALU_SB_G0", M),
        (72, "R_ARM_ALU_SB_G1_NC", M),
        (73, "R_ARM_ALU_SB_G1", M),
        (74, "R_ARM_ALU_SB_G2", M),
        (75, "R_ARM_LDR_SB_G0", M),
        (76, "R_ARM_LDR_SB_G1", M),
        (77, "R_ARM_LDR_SB_G2", M),
        (78, "R_ARM_LDRS_SB_G0", M),
        (79, "R_ARM_LDRS_SB_G1", M),
        (80, "R_ARM_LDRS_SB_G2", M),
        (81, "R_ARM_LDC_SB_G0", M),
        (82, "R_ARM_LDC_SB_G1", M),
        (83, "R_ARM_LDC_SB_G2", M),
        (84, "R_ARM_MOVW_BREL_NC", M),
        (85, "R_ARM_MOVT_BREL", M),
        (86, "R_ARM_MOVW_BREL", M),
        (87, "R_ARM_THM_MOVW_BREL_NC", M),
        (88, "R_ARM_THM_MOVT_BREL", M),
        (89, "R_ARM_THM_MOVW_BREL", M),
        (90, "R_ARM_TLS_GOTDESC", M),
        (91, "R_ARM_TLS_CALL", M),
        (92, "R_ARM_TLS_DESCSEQ", M),
        (93, "R_ARM_THM_TLS_CALL", M),
        (94, "R_ARM_PLT32_ABS", M),
        (95, "R_ARM_GOT_ABS", M),
        (R_ARM_GOT_PREL, "R_ARM_GOT_PREL", A),
        (97, "R_ARM_GOT_BREL12", M),
        (98, "R_ARM_GOTOFF12", M),
        (99, "R_ARM_GOTRELAX", M),
        (R_ARM_GNU_VTENTRY, "R_ARM_GNU_VTENTRY", A),
        (R_ARM_GNU_VTINHERIT, "R_ARM_GNU_VTINHERIT", A),
        (R_ARM_THM_JUMP11, "R_ARM_THM_JUMP11", A),
        (R_ARM_THM_JUMP8, "R_ARM_THM_JUMP8", A),
        (104, "R_ARM_TLS_GD32", M),
        (105, "R_ARM_TLS_LDM32", M),
        (106, "R_ARM_TLS_LDO32", M),
        (107, "R_ARM_TLS_IE32", M),
        (108, "R_ARM_TLS_LE32", M),
        (109, "R_ARM_TLS_LDO12", M),
        (110, "R_ARM_TLS_LE12", M),
        (111, "R_ARM_TLS_IE12GP", M),
        (129, "R_ARM_THM_TLS_DESCSEQ16", M),
        (130, "R_ARM_THM_TLS_DESCSEQ32", M),
        (131, "R_ARM_THM_GOT_BREL12", M),
        (160, "R_ARM_IRELATIVE", M),
    ]
};

/// The treatment of relocation type `kind` ([`RELOCATION_TYPES`]).
pub fn treatment(kind: u32) -> Treatment {
    RELOCATION_TYPES
        .iter()
        .find(|row| row.0 == kind)
        .map_or(Treatment::Marked, |row| row.2)
}

/// The ABI's name of relocation type `kind`, when it has one.
pub fn relocation_name(kind: u32) -> Option<&'static str> {
    RELOCATION_TYPES
        .iter()
        .find(|row| row.0 == kind)
        .map(|row| row.1)
}

/// Types that write nothing: a marker and the two C++ vtable hints for a
/// linker's garbage collection.
fn writes_nothing(kind: u32) -> bool {
    matches!(kind, R_ARM_NONE | R_ARM_GNU_VTENTRY | R_ARM_GNU_VTINHERIT)
}

/// The bytes a relocation of `kind` reads and writes at its site: a 16-bit
/// Thumb instruction or a halfword, a byte, or a word. An unlisted type
/// relocates something this module does not know, so any byte of its
/// section is a site.
fn site_width(kind: u32) -> usize {
    match kind {
        R_ARM_THM_JUMP11 | R_ARM_THM_JUMP8 | R_ARM_ABS16 => 2,
        R_ARM_ABS8 => 1,
        _ if treatment(kind) == Treatment::Marked => 1,
        _ => 4,
    }
}

/// A32 `udf #0` (Arm ARM, A32 permanently undefined: `cond=1110 0111 1111
/// imm12 1111 imm4`).
const A32_UDF: u32 = 0xe7f0_00f0;
/// T32 `udf #0` (16-bit, `1101 1110 imm8`).
const T16_UDF: u16 = 0xde00;

/// Whether a header (at least 20 bytes) is a little-endian ELF32 ARM
/// relocatable object.
pub(super) fn is_arm_object(header: &[u8]) -> bool {
    header.len() >= 20
        && &header[..4] == b"\x7fELF"
        && header[4] == 1
        && header[5] == 1
        && u16::from_le_bytes([header[16], header[17]]) == 1
        && u16::from_le_bytes([header[18], header[19]]) == EM_ARM
}

/// The instruction set of the code an address names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Arm,
    Thumb,
}

/// A symbol's laid-out address (bit 0 clear for a function) and, for a
/// function or an import stub, its instruction set. A section symbol, an
/// object and an untyped label have none: a branch to them keeps the
/// instruction set of the branch (the ABI's T is 0).
#[derive(Clone, Copy)]
struct Resolved {
    address: u64,
    mode: Option<Mode>,
}

impl Resolved {
    fn t(self) -> u64 {
        u64::from(self.mode == Some(Mode::Thumb))
    }
}

fn is_function(symbol: &Symbol) -> bool {
    matches!(symbol.kind(), STT_FUNC | STT_GNU_IFUNC)
}

/// Whether a section name is one zword synthesizes ([`RESERVED_SECTIONS`],
/// `.zword.*`).
fn is_reserved_section(name: &str) -> bool {
    name.starts_with(RESERVED_SECTION_PREFIX) || RESERVED_SECTIONS.contains(&name)
}

/// The type an allocated section of the object has in the image. A reader
/// finds the tables of a linked image by type (the symbol tables, their
/// strings, the dynamic table, the relocations, the build attributes), and
/// those of the image are the ones zword writes: a laid-out section of
/// such a type, or of one zword does not know, is plain bytes there.
fn image_section_type(kind: u32) -> u32 {
    const SHT_PROGBITS: u32 = 1;
    const SHT_NOTE: u32 = 7;
    const SHT_INIT_ARRAY: u32 = 14;
    const SHT_FINI_ARRAY: u32 = 15;
    const SHT_PREINIT_ARRAY: u32 = 16;
    const SHT_ARM_EXIDX: u32 = 0x7000_0001;
    match kind {
        SHT_PROGBITS | SHT_NOBITS | SHT_NOTE | SHT_INIT_ARRAY | SHT_FINI_ARRAY
        | SHT_PREINIT_ARRAY | SHT_ARM_EXIDX => kind,
        _ => SHT_PROGBITS,
    }
}

/// `$a`, `$t`, `$d`, with an optional `.suffix` (ELF for the Arm
/// Architecture, 4.5.5).
pub(crate) fn is_mapping_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 2
        && bytes[0] == b'$'
        && matches!(bytes[1], b'a' | b't' | b'd')
        && (bytes.len() == 2 || bytes[2] == b'.')
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((i64::from(value)) << shift) >> shift
}

fn fits(value: i64, bits: u32) -> bool {
    let limit = 1i64 << (bits - 1);
    (-limit..limit).contains(&value)
}

fn halves(field: &[u8]) -> (u16, u16) {
    (
        u16::from_le_bytes([field[0], field[1]]),
        u16::from_le_bytes([field[2], field[3]]),
    )
}

fn word_of(field: &[u8]) -> u32 {
    u32::from_le_bytes([field[0], field[1], field[2], field[3]])
}

fn put_word(field: &mut [u8], word: u32) {
    field[..4].copy_from_slice(&word.to_le_bytes());
}

fn put_halves(field: &mut [u8], first: u16, second: u16) {
    field[..2].copy_from_slice(&first.to_le_bytes());
    field[2..4].copy_from_slice(&second.to_le_bytes());
}

/// A32 `B`, `BL` or `BLX <label>`: bits 27..25 are 101.
fn is_a32_branch(word: u32) -> bool {
    word & 0x0e00_0000 == 0x0a00_0000
}

/// T32 `BL` or `BLX <label>` (two halfwords).
fn is_t32_call(first: u16, second: u16) -> bool {
    first & 0xf800 == 0xf000 && second & 0xc000 == 0xc000
}

/// T32 `B.W <label>` (encoding T4).
fn is_t32_jump(first: u16, second: u16) -> bool {
    first & 0xf800 == 0xf000 && second & 0xd000 == 0x9000
}

/// T32 `B<cond>.W <label>` (encoding T3; a condition of 111x is another
/// instruction).
fn is_t32_conditional_jump(first: u16, second: u16) -> bool {
    first & 0xf800 == 0xf000 && second & 0xd000 == 0x8000 && first & 0x0380 != 0x0380
}

/// T32 16-bit `B <label>` (encoding T2).
fn is_t16_jump(first: u16) -> bool {
    first & 0xf800 == 0xe000
}

/// T32 16-bit `B<cond> <label>` (encoding T1; conditions 1110 and 1111 are
/// `udf` and `svc`).
fn is_t16_conditional_jump(first: u16) -> bool {
    first & 0xf000 == 0xd000 && first & 0x0e00 != 0x0e00
}

/// T32 `CBZ` or `CBNZ` (16-bit).
fn is_t16_compare_jump(first: u16) -> bool {
    first & 0xf500 == 0xb100
}

/// The addend a `SHT_REL` relocation of `kind` stores at its site.
/// `None` for a type this module does not apply.
fn implicit_addend(kind: u32, field: &[u8]) -> Option<i64> {
    let word = word_of(field);
    let (first, second) = halves(field);
    Some(match kind {
        R_ARM_NONE | R_ARM_V4BX | R_ARM_GNU_VTENTRY | R_ARM_GNU_VTINHERIT => 0,
        R_ARM_ABS16 => i64::from(first as i16),
        R_ARM_ABS8 => i64::from(field[0] as i8),
        R_ARM_THM_JUMP11 => sign_extend(u32::from(first & 0x7ff) << 1, 12),
        R_ARM_THM_JUMP8 => sign_extend(u32::from(first & 0xff) << 1, 9),
        R_ARM_ABS32 | R_ARM_REL32 | R_ARM_TARGET1 | R_ARM_ABS32_NOI | R_ARM_REL32_NOI
        | R_ARM_GOTOFF32 | R_ARM_BASE_PREL | R_ARM_GOT_BREL | R_ARM_GOT_PREL | R_ARM_TARGET2 => {
            i64::from(word as i32)
        }
        R_ARM_PREL31 => sign_extend(word & 0x7fff_ffff, 31),
        R_ARM_PC24 | R_ARM_PLT32 | R_ARM_CALL | R_ARM_JUMP24 => {
            let offset = sign_extend(word & 0x00ff_ffff, 24) << 2;
            // BLX <label> has a halfword bit (H, bit 24).
            if word >> 28 == 0xf {
                offset | i64::from((word >> 24) & 1) << 1
            } else {
                offset
            }
        }
        R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS | R_ARM_MOVW_PREL_NC | R_ARM_MOVT_PREL => {
            sign_extend(((word >> 4) & 0xf000) | (word & 0xfff), 16)
        }
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 => {
            let s = u32::from(first >> 10) & 1;
            let i1 = !(u32::from(second >> 13) ^ s) & 1;
            let i2 = !(u32::from(second >> 11) ^ s) & 1;
            let value = (s << 24)
                | (i1 << 23)
                | (i2 << 22)
                | ((u32::from(first) & 0x3ff) << 12)
                | ((u32::from(second) & 0x7ff) << 1);
            sign_extend(value, 25)
        }
        R_ARM_THM_JUMP19 => {
            let s = u32::from(first >> 10) & 1;
            let j1 = u32::from(second >> 13) & 1;
            let j2 = u32::from(second >> 11) & 1;
            let value = (s << 20)
                | (j2 << 19)
                | (j1 << 18)
                | ((u32::from(first) & 0x3f) << 12)
                | ((u32::from(second) & 0x7ff) << 1);
            sign_extend(value, 21)
        }
        R_ARM_THM_MOVW_ABS_NC
        | R_ARM_THM_MOVT_ABS
        | R_ARM_THM_MOVW_PREL_NC
        | R_ARM_THM_MOVT_PREL => {
            let value = ((u32::from(first) & 0xf) << 12)
                | ((u32::from(first >> 10) & 1) << 11)
                | ((u32::from(second >> 12) & 7) << 8)
                | (u32::from(second) & 0xff);
            sign_extend(value, 16)
        }
        _ => return None,
    })
}

/// What a relocation formula reads: the symbol's address S and instruction
/// set, the addend A, the place P, the symbol's GOT slot and the GOT origin.
struct Formula {
    symbol: Resolved,
    a: i64,
    p: u64,
    slot: Option<u64>,
    got: u64,
}

impl Formula {
    /// S + A.
    fn sa(&self) -> i64 {
        self.symbol.address as i64 + self.a
    }
    /// (S + A) | T.
    fn sat(&self) -> i64 {
        self.sa() | self.symbol.t() as i64
    }
    fn slot(&self) -> Result<i64, String> {
        self.slot
            .map(|slot| slot as i64)
            .ok_or_else(|| "no GOT slot".to_owned())
    }
}

/// A value written as a 32-bit word: any value a 32-bit sum wraps to.
fn word_value(value: i64) -> Result<u32, String> {
    if (-(1i64 << 32)..(1i64 << 32)).contains(&value) {
        Ok(value as u32)
    } else {
        Err(format!("value 0x{value:x} does not fit 32 bits"))
    }
}

fn t32_branch_halves(first: u16, second: u16, value: i64) -> (u16, u16) {
    let value = value as u32;
    let s = (value >> 24) & 1;
    let j1 = (!((value >> 23) ^ s)) & 1;
    let j2 = (!((value >> 22) ^ s)) & 1;
    (
        (first & 0xf800) | ((s as u16) << 10) | (((value >> 12) & 0x3ff) as u16),
        (second & 0xd000)
            | ((j1 as u16) << 13)
            | ((j2 as u16) << 11)
            | (((value >> 1) & 0x7ff) as u16),
    )
}

/// Apply one relocation to `field` (the site bytes of the image, as many
/// as [`site_width`] gives). `stored` is the same site in the object, four
/// bytes padded with zeros past the end of its section, whose instruction
/// the type must match. The formulas are those of ELF for the Arm
/// Architecture, table 4-9 (static data), 4-10 to 4-13 (A32 and T32
/// instructions).
fn apply(kind: u32, c: &Formula, stored: &[u8], field: &mut [u8]) -> Result<(), String> {
    let word = word_of(stored);
    let (first, second) = halves(stored);
    let p = c.p as i64;
    let got = c.got as i64;
    // A Thumb jump cannot change the instruction set.
    let thumb_jump = |bits: u32| -> Result<i64, String> {
        if c.symbol.mode == Some(Mode::Arm) {
            return Err(
                "a Thumb jump to ARM code needs a veneer, which zword does not synthesize"
                    .to_owned(),
            );
        }
        let value = c.sa() - p;
        if !fits(value, bits) || value & 1 != 0 {
            return Err(format!(
                "branch distance 0x{value:x} is out of range or odd"
            ));
        }
        Ok(value)
    };
    match kind {
        R_ARM_V4BX | R_ARM_GNU_VTENTRY | R_ARM_GNU_VTINHERIT => {}
        R_ARM_ABS16 => {
            let value = c.sa();
            if !(-0x8000..0x1_0000).contains(&value) {
                return Err(format!("value 0x{value:x} does not fit 16 bits"));
            }
            field[..2].copy_from_slice(&(value as u16).to_le_bytes());
        }
        R_ARM_ABS8 => {
            let value = c.sa();
            if !(-0x80..0x100).contains(&value) {
                return Err(format!("value 0x{value:x} does not fit 8 bits"));
            }
            field[0] = value as u8;
        }
        R_ARM_THM_JUMP11 => {
            if !is_t16_jump(first) {
                return Err("the site is not a 16-bit T32 B".to_owned());
            }
            let value = thumb_jump(12)?;
            let first = (first & 0xf800) | ((value >> 1) as u16 & 0x7ff);
            field[..2].copy_from_slice(&first.to_le_bytes());
        }
        R_ARM_THM_JUMP8 => {
            if !is_t16_conditional_jump(first) {
                return Err("the site is not a 16-bit T32 conditional B".to_owned());
            }
            let value = thumb_jump(9)?;
            let first = (first & 0xff00) | ((value >> 1) as u16 & 0xff);
            field[..2].copy_from_slice(&first.to_le_bytes());
        }
        R_ARM_ABS32 | R_ARM_TARGET1 => put_word(field, word_value(c.sat())?),
        R_ARM_ABS32_NOI => put_word(field, word_value(c.sa())?),
        R_ARM_REL32 => put_word(field, word_value(c.sat() - p)?),
        R_ARM_REL32_NOI => put_word(field, word_value(c.sa() - p)?),
        R_ARM_GOTOFF32 => put_word(field, word_value(c.sat() - got)?),
        R_ARM_BASE_PREL => put_word(field, word_value(got + c.a - p)?),
        R_ARM_GOT_BREL => put_word(field, word_value(c.slot()? + c.a - got)?),
        R_ARM_GOT_PREL | R_ARM_TARGET2 => put_word(field, word_value(c.slot()? + c.a - p)?),
        R_ARM_PREL31 => {
            let value = c.sat() - p;
            if !fits(value, 31) {
                return Err(format!("value 0x{value:x} does not fit 31 signed bits"));
            }
            put_word(field, (word & 0x8000_0000) | (value as u32 & 0x7fff_ffff));
        }
        R_ARM_PC24 | R_ARM_PLT32 | R_ARM_CALL | R_ARM_JUMP24 => {
            if !is_a32_branch(word) {
                return Err("the site is not an A32 branch".to_owned());
            }
            let condition = word >> 28;
            let blx = condition == 0xf;
            let call = blx || (condition == 0xe && word & 0x0100_0000 != 0);
            let value = c.sa() - p;
            if !fits(value, 26) {
                return Err(format!("branch distance 0x{value:x} is out of range"));
            }
            // A target without an instruction set keeps the instruction.
            let thumb = match c.symbol.mode {
                Some(mode) => mode == Mode::Thumb,
                None => blx,
            };
            if thumb {
                if !call {
                    return Err(
                        "a jump or conditional call to Thumb code needs a veneer, which \
                                zword does not synthesize"
                            .to_owned(),
                    );
                }
                if value & 1 != 0 {
                    return Err(format!("branch distance 0x{value:x} is odd"));
                }
                let h = ((value >> 1) & 1) as u32;
                put_word(
                    field,
                    0xfa00_0000 | (h << 24) | ((value >> 2) as u32 & 0x00ff_ffff),
                );
            } else {
                if value & 3 != 0 {
                    return Err(format!(
                        "branch distance 0x{value:x} is not a multiple of 4"
                    ));
                }
                let head = if blx { 0xeb00_0000 } else { word & 0xff00_0000 };
                put_word(field, head | ((value >> 2) as u32 & 0x00ff_ffff));
            }
        }
        R_ARM_THM_CALL => {
            if !is_t32_call(first, second) {
                return Err("the site is not a T32 BL or BLX".to_owned());
            }
            let blx = second & 0x1000 == 0;
            let arm = match c.symbol.mode {
                Some(mode) => mode == Mode::Arm,
                None => blx,
            };
            // BLX computes from Align(PC, 4).
            let value = if arm { c.sa() - (p & !3) } else { c.sa() - p };
            if !fits(value, 25) {
                return Err(format!("branch distance 0x{value:x} is out of range"));
            }
            if value & if arm { 3 } else { 1 } != 0 {
                return Err(format!("branch distance 0x{value:x} is misaligned"));
            }
            let (first, second) = t32_branch_halves(first, second, value);
            let second = if arm {
                second & !0x1000
            } else {
                second | 0x1000
            };
            put_halves(field, first, second);
        }
        R_ARM_THM_JUMP24 => {
            if !is_t32_jump(first, second) {
                return Err("the site is not a T32 B.W".to_owned());
            }
            let value = thumb_jump(25)?;
            let (first, second) = t32_branch_halves(first, second, value);
            put_halves(field, first, second);
        }
        R_ARM_THM_JUMP19 => {
            if !is_t32_conditional_jump(first, second) {
                return Err("the site is not a T32 conditional B.W".to_owned());
            }
            let value = thumb_jump(21)? as u32;
            let (s, j2, j1) = ((value >> 20) & 1, (value >> 19) & 1, (value >> 18) & 1);
            put_halves(
                field,
                (first & 0xfbc0) | ((s as u16) << 10) | (((value >> 12) & 0x3f) as u16),
                (second & 0xd000)
                    | ((j1 as u16) << 13)
                    | ((j2 as u16) << 11)
                    | (((value >> 1) & 0x7ff) as u16),
            );
        }
        R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS | R_ARM_MOVW_PREL_NC | R_ARM_MOVT_PREL => {
            let high = matches!(kind, R_ARM_MOVT_ABS | R_ARM_MOVT_PREL);
            let opcode = if high { 0x0340_0000 } else { 0x0300_0000 };
            if word & 0x0ff0_0000 != opcode || word >> 28 == 0xf {
                return Err(format!(
                    "the site is not an A32 {}",
                    if high { "MOVT" } else { "MOVW" }
                ));
            }
            let value = match kind {
                R_ARM_MOVW_ABS_NC => c.sat(),
                R_ARM_MOVT_ABS => c.sa() >> 16,
                R_ARM_MOVW_PREL_NC => c.sat() - p,
                _ => (c.sa() - p) >> 16,
            } as u32
                & 0xffff;
            put_word(
                field,
                (word & 0xfff0_f000) | ((value & 0xf000) << 4) | (value & 0xfff),
            );
        }
        R_ARM_THM_MOVW_ABS_NC
        | R_ARM_THM_MOVT_ABS
        | R_ARM_THM_MOVW_PREL_NC
        | R_ARM_THM_MOVT_PREL => {
            let high = matches!(kind, R_ARM_THM_MOVT_ABS | R_ARM_THM_MOVT_PREL);
            let opcode = if high { 0xf2c0 } else { 0xf240 };
            if first & 0xfbf0 != opcode || second & 0x8000 != 0 {
                return Err(format!(
                    "the site is not a T32 {}",
                    if high { "MOVT" } else { "MOVW" }
                ));
            }
            let value = match kind {
                R_ARM_THM_MOVW_ABS_NC => c.sat(),
                R_ARM_THM_MOVT_ABS => c.sa() >> 16,
                R_ARM_THM_MOVW_PREL_NC => c.sat() - p,
                _ => (c.sa() - p) >> 16,
            } as u32
                & 0xffff;
            put_halves(
                field,
                (first & 0xfbf0)
                    | ((value >> 12) as u16 & 0xf)
                    | (((value >> 11) as u16 & 1) << 10),
                (second & 0x8f00) | (((value >> 8) as u16 & 7) << 12) | (value as u16 & 0xff),
            );
        }
        _ => return Err("unsupported type".to_owned()),
    }
    Ok(())
}

/// What to do with a branch whose relocation was not applied: its stored
/// displacement would read as a branch to a real address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Unresolved {
    /// Point an A32 `B`/`BL`/`BLX` or a T32 `BL`/`BLX` at the marker.
    Point,
    /// A T32 `B.W` or `B<cond>.W` cannot reach the A32 marker: trap.
    Trap,
    /// Nor can a 16-bit T32 `B`, `B<cond>`, `CBZ` or `CBNZ`: a 16-bit trap.
    TrapNarrow,
}

/// Whether the site of an unapplied relocation of `kind` holds a branch:
/// the branch type it is handled as, and what to do with it. `stored` is
/// the site in the object, four bytes padded with zeros past the end of
/// its section. A branch type says which instruction set its site is in;
/// for a type this module never applies the object's mapping symbols do
/// (`mapping`: `a` or `t` at the site), and without one the site is left
/// as stored, since nothing says whether it is A32 or T32 (it is still
/// listed as an unapplied site).
fn unresolved_branch(kind: u32, stored: &[u8], mapping: Option<u8>) -> Option<(u32, Unresolved)> {
    let (first, second) = halves(stored);
    let a32 = || is_a32_branch(word_of(stored)).then_some((R_ARM_CALL, Unresolved::Point));
    let wide = || {
        if is_t32_call(first, second) {
            Some((R_ARM_THM_CALL, Unresolved::Point))
        } else if is_t32_jump(first, second) || is_t32_conditional_jump(first, second) {
            Some((R_ARM_THM_JUMP24, Unresolved::Trap))
        } else {
            None
        }
    };
    let narrow = || {
        (is_t16_jump(first) || is_t16_conditional_jump(first) || is_t16_compare_jump(first))
            .then_some((R_ARM_THM_JUMP11, Unresolved::TrapNarrow))
    };
    match kind {
        R_ARM_PC24 | R_ARM_PLT32 | R_ARM_CALL | R_ARM_JUMP24 => a32(),
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19 => wide(),
        R_ARM_THM_JUMP11 | R_ARM_THM_JUMP8 => narrow(),
        // Never applied, so the mapping symbols say what its site holds;
        // without one its type does (`cbz`, `cbnz`).
        R_ARM_THM_JUMP6 if mapping.is_none() => narrow(),
        // A type that relocates data or a `MOVW`/`MOVT`: not a branch.
        _ if treatment(kind) == Treatment::Applied => None,
        _ => match mapping {
            Some(b'a') => a32(),
            Some(b't') => wide().or_else(narrow),
            _ => None,
        },
    }
}

/// Point the branch of `kind` at `place` to the A32 marker. False, with the
/// bytes unchanged, when it is out of reach.
fn point_at_marker(kind: u32, field: &mut [u8], place: u64, marker: u64) -> bool {
    if kind == R_ARM_THM_CALL {
        // BLX reads PC as the place + 4, aligned down to 4.
        let value = marker as i64 - (place & !3) as i64 - 4;
        if !fits(value, 25) || value & 3 != 0 {
            return false;
        }
        let (first, second) = halves(field);
        let (first, second) = t32_branch_halves(first, second, value);
        put_halves(field, first, second & !0x1000);
        return true;
    }
    let value = marker as i64 - place as i64 - 8;
    if !fits(value, 26) || value & 3 != 0 {
        return false;
    }
    let word = word_of(field);
    let head = if word >> 28 == 0xf {
        0xeb00_0000
    } else {
        word & 0xff00_0000
    };
    put_word(field, head | ((value >> 2) as u32 & 0x00ff_ffff));
    true
}

/// Replace the branch of `kind` at `field` (two bytes of a 16-bit branch,
/// four of any other) by `udf #0` of the same length.
fn trap(kind: u32, field: &mut [u8]) {
    match kind {
        R_ARM_THM_JUMP11 => field[..2].copy_from_slice(&T16_UDF.to_le_bytes()),
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19 => {
            put_halves(field, T16_UDF, T16_UDF);
        }
        _ => put_word(field, A32_UDF),
    }
}

/// Whether the code at `at` calls or jumps through register `reg` before
/// writing it: `bx`/`blx reg` or `mov pc, reg` within
/// [`POINTER_USE_WINDOW`] instructions, with no other branch before it. The
/// evidence that an address loaded into `reg` is a function's.
fn register_is_called(code: &[u8], mut at: usize, reg: u32, thumb: bool) -> bool {
    for _ in 0..POINTER_USE_WINDOW {
        if !thumb {
            let Some(field) = code.get(at..at.saturating_add(4)) else {
                return false;
            };
            let word = word_of(field);
            at += 4;
            // bx / blx <Rm>; mov pc, <Rm>.
            if word & 0x0fff_ffd0 == 0x012f_ff10 || word & 0x0fff_fff0 == 0x01a0_f000 {
                return word & 0xf == reg;
            }
            if is_a32_branch(word) {
                return false;
            }
            // movt keeps the low half.
            if word & 0x0ff0_0000 == 0x0340_0000 {
                continue;
            }
            // A data-processing instruction (other than a compare) or a
            // load that writes the register.
            let class = (word >> 26) & 3;
            let compare = (word >> 23) & 3 == 2 && word & (1 << 20) != 0;
            let writes = (class == 0 && !compare) || (class == 1 && word & (1 << 20) != 0);
            if writes && (word >> 12) & 0xf == reg {
                return false;
            }
            continue;
        }
        let Some(field) = code.get(at..at.saturating_add(2)) else {
            return false;
        };
        let first = u32::from(u16::from_le_bytes([field[0], field[1]]));
        if first >= 0xe800 {
            let Some(field) = code.get(at + 2..at.saturating_add(4)) else {
                return false;
            };
            let second = u32::from(u16::from_le_bytes([field[0], field[1]]));
            at += 4;
            // bl, blx, b.w, b<cond>.w and the other control instructions.
            if first & 0xf800 == 0xf000 && second & 0x8000 != 0 {
                return false;
            }
            // movt keeps the low half; movw and ldr.w write the register.
            if first & 0xfbf0 == 0xf2c0 {
                continue;
            }
            if (first & 0xfbf0 == 0xf240 && (second >> 8) & 0xf == reg)
                || (first & 0xff70 == 0xf850 && second >> 12 == reg)
            {
                return false;
            }
            continue;
        }
        at += 2;
        // bx / blx <Rm>.
        if first & 0xff07 == 0x4700 {
            return (first >> 3) & 0xf == reg;
        }
        // b<cond>, svc, udf, b, cbz, cbnz.
        if first & 0xf000 == 0xd000 || first & 0xf800 == 0xe000 || first & 0xf500 == 0xb100 {
            return false;
        }
        // movs #imm, ldr [pc], ldr [rn, #imm]; mov <Rd>, <Rm>.
        let low = matches!(first & 0xf800, 0x2000 | 0x4800) && (first >> 8) & 7 == reg
            || first & 0xf800 == 0x6800 && first & 7 == reg;
        let moved = first & 0xff00 == 0x4600 && ((first & 7) | ((first >> 4) & 8)) == reg;
        if low || moved {
            return false;
        }
    }
    false
}

/// Whether a `MOVW` of an undefined symbol's address at `site` of `code`
/// loads a register that is then called or jumped through.
fn movw_is_called(code: &[u8], site: usize, thumb: bool) -> bool {
    let Some(field) = code.get(site..site.saturating_add(4)) else {
        return false;
    };
    let reg = if thumb {
        u32::from(halves(field).1 >> 8) & 0xf
    } else {
        (word_of(field) >> 12) & 0xf
    };
    register_is_called(code, site + 4, reg, thumb)
}

/// The words of `code` among `literals` (offsets of `R_ARM_ABS32` words of
/// undefined symbols in literal pools, in ascending order) that a
/// PC-relative `LDR` loads into a register that is then called or jumped
/// through. `mode_at` gives the object's mapping symbol at an offset (`a`,
/// `t` or `d`).
///
/// The section is read once: only the bytes an `LDR` of one of the literals
/// can stand in, each position once however many literals are near it, so
/// the work is linear in the section and does not depend on the order of
/// the relocation table. `budget` counts the instruction words read; `None`
/// when it runs out (sections that share bytes).
fn called_literals(
    code: &[u8],
    literals: &[usize],
    mode_at: &dyn Fn(u64) -> Option<u8>,
    budget: &mut u64,
) -> Option<HashSet<usize>> {
    let mut called = HashSet::new();
    let mut spend = |words: u64| -> Option<()> {
        *budget = budget.checked_sub(words)?;
        Some(())
    };
    let mut at = 0usize;
    for &literal in literals {
        // A32 `ldr <Rt>, [pc, #imm12]` reads at most 4095 bytes past PC
        // (the instruction + 8); T32 `ldr.w` 4095 past Align(PC, 4), `ldr`
        // (16-bit) 1020.
        at = at.max(literal.saturating_sub(4095 + 8) & !1);
        while at < literal {
            spend(1)?;
            let Some(field) = code.get(at..at.saturating_add(4)) else {
                break;
            };
            // The literal an `LDR` here reads, the register it loads and
            // where the next instruction is.
            let mut loads: [Option<(usize, u32, usize, bool)>; 2] = [None, None];
            match mode_at(at as u64) {
                Some(b'a') if at % 4 == 0 => {
                    let word = word_of(field);
                    if word & 0x0fff_0000 == 0x059f_0000 {
                        let target = at + 8 + (word & 0xfff) as usize;
                        loads[0] = Some((target, (word >> 12) & 0xf, at + 4, false));
                    }
                }
                Some(b't') => {
                    let (first, second) = halves(field);
                    let pc = (at + 4) & !3;
                    if first & 0xf800 == 0x4800 {
                        let target = pc + usize::from(first & 0xff) * 4;
                        loads[0] = Some((target, u32::from(first >> 8) & 7, at + 2, true));
                    }
                    if first == 0xf8df {
                        let target = pc + usize::from(second & 0xfff);
                        loads[1] = Some((target, u32::from(second >> 12), at + 4, true));
                    }
                }
                _ => {}
            }
            for (target, reg, next, thumb) in loads.into_iter().flatten() {
                if literals.binary_search(&target).is_ok() && !called.contains(&target) {
                    spend(POINTER_USE_WINDOW as u64)?;
                    if register_is_called(code, next, reg, thumb) {
                        called.insert(target);
                    }
                }
            }
            at += 2;
        }
    }
    Some(called)
}

/// The 12 bytes of an import stub at `stub` that jumps through `slot`.
fn stub_code(mode: Mode, stub: u64, slot: u64) -> Result<[u8; STUB_BYTES as usize]> {
    let mut code = [0u8; STUB_BYTES as usize];
    match mode {
        Mode::Arm => {
            // add ip, pc, #offset[27:20]; add ip, ip, #offset[19:12];
            // ldr pc, [ip, #offset[11:0]]!  (PC reads as the stub + 8).
            let offset = slot
                .checked_sub(stub + 8)
                .filter(|offset| *offset < 1 << 28)
                .context("import slot out of reach of its stub")? as u32;
            put_word(&mut code[0..], 0xe28f_c600 | (offset >> 20));
            put_word(&mut code[4..], 0xe28c_ca00 | ((offset >> 12) & 0xff));
            put_word(&mut code[8..], 0xe5bc_f000 | (offset & 0xfff));
        }
        Mode::Thumb => {
            // movw ip, #slot[15:0]; movt ip, #slot[31:16]; ldr.w pc, [ip].
            let slot = u32::try_from(slot).context("import slot address")?;
            let wide = |opcode: u16, value: u32| -> (u16, u16) {
                (
                    opcode | ((value >> 12) as u16 & 0xf) | (((value >> 11) as u16 & 1) << 10),
                    (((value >> 8) as u16 & 7) << 12) | 0x0c00 | (value as u16 & 0xff),
                )
            };
            let (first, second) = wide(0xf240, slot & 0xffff);
            put_halves(&mut code[0..], first, second);
            let (first, second) = wide(0xf2c0, slot >> 16);
            put_halves(&mut code[4..], first, second);
            put_halves(&mut code[8..], 0xf8dc, 0xf000);
        }
    }
    Ok(code)
}

/// The bytes at `offset` of `section`, as stored in the object: up to four,
/// padded with zeros past the end of the section, and how many of them are
/// the section's. `None` outside the section or in zero-fill.
fn stored_bytes(bytes: &[u8], section: &Section, offset: u64) -> Option<([u8; 4], usize)> {
    if section.kind == SHT_NOBITS || offset >= section.size {
        return None;
    }
    let available = (section.size - offset).min(4) as usize;
    let at = usize::try_from(section.offset.checked_add(offset)?).ok()?;
    let stored = bytes.get(at..at.checked_add(available)?)?;
    let mut padded = [0u8; 4];
    padded[..available].copy_from_slice(stored);
    Some((padded, available))
}

/// The relocation sites, of code and of data, whose relocation was not
/// applied, by address, with the type of the first relocation that failed
/// there. At most [`MAX_UNAPPLIED_SITES`] are kept: the lowest addresses,
/// in whatever order the tables name them.
#[derive(Default)]
struct UnappliedSites {
    sites: BTreeMap<u32, u32>,
    /// There are sites that are not kept: more than
    /// [`MAX_UNAPPLIED_SITES`], or rows the layout did not visit.
    overflow: bool,
}

impl UnappliedSites {
    fn note(&mut self, address: u64, kind: u32) {
        let Ok(address) = u32::try_from(address) else {
            return;
        };
        if self.sites.contains_key(&address) {
            return;
        }
        if self.sites.len() == MAX_UNAPPLIED_SITES {
            self.overflow = true;
            // Keep the lowest addresses: a site below the highest kept one
            // takes its place.
            match self.sites.last_key_value() {
                Some((&highest, _)) if address < highest => {
                    self.sites.pop_last();
                }
                _ => return,
            }
        }
        self.sites.insert(address, kind);
    }

    /// The rows of [`UNAPPLIED_SECTION`].
    fn rows(&self) -> Vec<u8> {
        let mut rows = Vec::with_capacity(8 * (self.sites.len() + 1));
        for (&address, &kind) in &self.sites {
            rows.extend_from_slice(&address.to_le_bytes());
            rows.extend_from_slice(&kind.to_le_bytes());
        }
        if self.overflow {
            rows.extend_from_slice(&[0xff; 8]);
        }
        rows
    }
}

/// The first `limit` names, each cut to 64 characters, for a warning.
fn first_names(names: &[&str], limit: usize) -> String {
    let mut text = names
        .iter()
        .take(limit)
        .map(|name| name.chars().take(64).collect::<String>())
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > limit {
        text.push_str(", ...");
    }
    text
}

/// The warnings in the order given, within [`WARNING_SLOTS`]: when there
/// are more, the last slot counts the rest and gives the start of each.
fn fold_warnings(mut warnings: Vec<String>) -> Vec<String> {
    if warnings.len() <= WARNING_SLOTS {
        return warnings;
    }
    let rest = warnings.split_off(WARNING_SLOTS - 1);
    let starts = rest
        .iter()
        .map(|warning| {
            let mut start: String = warning.chars().take(200).collect();
            if start.len() < warning.len() {
                start.push_str("...");
            }
            start
        })
        .collect::<Vec<_>>()
        .join(" | ");
    warnings.push(format!(
        "{} more notes of this layout, shortened: {starts}",
        rest.len()
    ));
    warnings
}

/// Lay out a little-endian ELF32 ARM relocatable object.
pub(super) fn layout(bytes: &[u8], source_sha256: &str) -> Result<ObjectLayout> {
    ensure!(
        bytes.len() as u64 <= MAX_OBJECT_BYTES,
        "object exceeds the {} MiB layout limit",
        MAX_OBJECT_BYTES >> 20
    );
    ensure!(
        is_arm_object(bytes),
        "not a little-endian ELF32 ARM relocatable object"
    );
    ensure!(bytes.len() >= 52, "ELF32 header is truncated");
    let section_offset = u64::from(u32_at(bytes, 32)?);
    let section_entry = u16_at(bytes, 46)?;
    let mut section_count = u64::from(u16_at(bytes, 48)?);
    let mut names_index = u32::from(u16_at(bytes, 50)?);
    ensure!(
        section_offset != 0 && section_entry == 40,
        "relocatable object has no ELF32 section header table"
    );
    let header_at = |index: u64| -> Result<usize> {
        let at = section_offset
            .checked_add(index.checked_mul(40).context("section index overflow")?)
            .context("section header offset overflow")?;
        let at = usize::try_from(at)?;
        ensure!(
            at.checked_add(40).is_some_and(|end| end <= bytes.len()),
            "section header {index} lies past the end of the object"
        );
        Ok(at)
    };
    if section_count == 0 {
        section_count = u64::from(u32_at(bytes, header_at(0)? + 20)?);
    }
    if names_index == u32::from(SHN_XINDEX) {
        names_index = u32_at(bytes, header_at(0)? + 24)?;
    }
    ensure!(
        (1..=MAX_SECTIONS as u64).contains(&section_count),
        "relocatable object declares {section_count} sections"
    );
    let mut sections = Vec::with_capacity(section_count as usize);
    for index in 0..section_count {
        let at = header_at(index)?;
        let section = Section {
            name: u32_at(bytes, at)?.to_string(),
            kind: u32_at(bytes, at + 4)?,
            flags: u64::from(u32_at(bytes, at + 8)?),
            offset: u64::from(u32_at(bytes, at + 16)?),
            size: u64::from(u32_at(bytes, at + 20)?),
            link: u32_at(bytes, at + 24)?,
            info: u32_at(bytes, at + 28)?,
            align: u64::from(u32_at(bytes, at + 32)?),
            entry_size: u64::from(u32_at(bytes, at + 36)?),
        };
        if section.kind != SHT_NOBITS && section.kind != 0 {
            section_bytes(bytes, &section)?;
        }
        sections.push(section);
    }
    let names = sections
        .get(names_index as usize)
        .filter(|table| table.kind == SHT_STRTAB)
        .map(|table| section_bytes(bytes, table))
        .transpose()?
        .unwrap_or_default();
    let mut section_name_bytes = name_sections(&mut sections, names, bytes.len())?;

    // Notes of lesser weight than the summaries written at the end; they
    // follow them in the report (see `fold_warnings`).
    let mut notes: Vec<String> = Vec::new();
    // The names zword synthesizes are not the object's to use: a section
    // that will be laid out under one is renamed (the others are not
    // written to the image under their names).
    let mut renamed_sections: Vec<String> = Vec::new();
    let mut retyped_sections: Vec<String> = Vec::new();
    for section in &mut sections {
        if section.flags & SHF_ALLOC == 0 || section.size == 0 || section.kind == 0 {
            continue;
        }
        if image_section_type(section.kind) != section.kind {
            retyped_sections.push(format!("{} (type 0x{:x})", section.name, section.kind));
        }
        if is_reserved_section(&section.name) {
            renamed_sections.push(section.name.clone());
            section.name = format!(".{RENAMED_PREFIX}{}", section.name);
            section_name_bytes += RENAMED_PREFIX.len() as u64 + 1;
        }
    }
    if !retyped_sections.is_empty() {
        let names: Vec<&str> = retyped_sections.iter().map(String::as_str).collect();
        notes.push(format!(
            "{} allocated sections of the object have the type of a table (symbols, strings, \
             relocations, the dynamic table, build attributes) or a type zword does not know, \
             and are plain bytes (SHT_PROGBITS) in this image, whose tables are the ones zword \
             wrote: {}",
            names.len(),
            first_names(&names, 8)
        ));
    }

    if !renamed_sections.is_empty() {
        let names: Vec<&str> = renamed_sections.iter().map(String::as_str).collect();
        notes.push(format!(
            "{} allocated sections of the object have a name zword reserves for what it \
             synthesizes ({RESERVED_SECTION_PREFIX}* and the tables of a linked image) and are \
             named .{RENAMED_PREFIX}<name> in this image, so a section of such a name here is \
             zword's: {}",
            names.len(),
            first_names(&names, 8)
        ));
    }

    let mut report = LayoutReport {
        format: "elf_relocatable".to_owned(),
        architecture: "arm".to_owned(),
        layout_version: LAYOUT_VERSION,
        source_sha256: source_sha256.to_owned(),
        ..LayoutReport::default()
    };

    // Allocated sections: code, then read-only data, then writable data,
    // then zero-fill, each group in section-table order on a fresh page.
    let group = |index: &usize| -> u8 {
        let section = &sections[*index];
        if section.kind == SHT_NOBITS {
            3
        } else if section.flags & SHF_EXECINSTR != 0 {
            0
        } else if section.flags & SHF_WRITE == 0 {
            1
        } else {
            2
        }
    };
    let mut ordered: Vec<usize> = (0..sections.len())
        .filter(|&index| {
            let section = &sections[index];
            section.flags & SHF_ALLOC != 0 && section.size != 0 && section.kind != 0
        })
        .collect();
    ordered.sort_by_key(|index| (group(index), *index));
    if ordered.len() > MAX_LOADED_SECTIONS {
        notes.push(format!(
            "{} of {} allocated sections were laid out: the image reader maps at most \
             {MAX_LOADED_SECTIONS} sections",
            MAX_LOADED_SECTIONS,
            ordered.len()
        ));
        ordered.truncate(MAX_LOADED_SECTIONS);
    }
    let laid_out: HashSet<usize> = ordered.iter().copied().collect();
    let odd_alignments = ordered
        .iter()
        .filter(|&&index| {
            let align = sections[index].align;
            align > MAX_ALIGN || (align != 0 && !align.is_power_of_two())
        })
        .count();
    if odd_alignments != 0 {
        notes.push(format!(
            "{odd_alignments} laid-out sections declare an alignment (sh_addralign) that is not \
             a power of two or is above {MAX_ALIGN} bytes: zword rounded it up to a power of two \
             and used at most {MAX_ALIGN}, so their addresses may be less aligned than the \
             object's code assumes"
        ));
    }

    // The symbol table.
    let symtab_index = sections
        .iter()
        .position(|section| section.kind == SHT_SYMTAB);
    let mut symbols: Vec<Symbol> = Vec::new();
    if let Some(symtab_index) = symtab_index {
        let table = &sections[symtab_index];
        ensure!(
            table.entry_size == 16 || table.entry_size == 0,
            "symbol table entry size is {}",
            table.entry_size
        );
        let raw = section_bytes(bytes, table)?;
        let count = raw.len() / 16;
        ensure!(count <= MAX_SYMBOLS, "symbol table has {count} rows");
        let strings = sections
            .get(table.link as usize)
            .map(|strings| section_bytes(bytes, strings))
            .transpose()?
            .unwrap_or_default();
        let extended = sections
            .iter()
            .find(|section| {
                section.kind == SHT_SYMTAB_SHNDX && section.link as usize == symtab_index
            })
            .map(|section| section_bytes(bytes, section))
            .transpose()?;
        symbols.reserve(count);
        // A symbol of the object under a name zword reserves for what it
        // synthesizes is renamed, defined or not.
        let mut renamed_symbols: Vec<String> = Vec::new();
        let mut renamed_symbol_count = 0u64;
        // Every row may name the same 4 KiB string (see `name_budget`).
        let name_budget = name_budget(bytes.len());
        let mut name_bytes = 0u64;
        for index in 0..count {
            let row = &raw[index * 16..index * 16 + 16];
            let mut shndx = u32::from(u16::from_le_bytes([row[14], row[15]]));
            if shndx == u32::from(SHN_XINDEX) {
                shndx = extended
                    .and_then(|table| u32_at(table, index * 4).ok())
                    .unwrap_or(u32::MAX);
            }
            let mut name = name_at(strings, u32::from_le_bytes(row[0..4].try_into()?));
            if name.starts_with(RESERVED_SYMBOL_PREFIX) {
                if renamed_symbols.len() < 8 {
                    renamed_symbols.push(name.chars().take(64).collect());
                }
                renamed_symbol_count += 1;
                name = format!("__{RENAMED_PREFIX}{name}");
            }
            name_bytes += name.len() as u64;
            ensure!(
                name_bytes <= name_budget,
                "symbol names add up to more than {name_budget} bytes (twice the object plus \
                 16 MiB): rows share long names, so the object is not laid out"
            );
            symbols.push(Symbol {
                name,
                info: row[12],
                other: row[13],
                shndx,
                value: u64::from(u32::from_le_bytes(row[4..8].try_into()?)),
                size: u64::from(u32::from_le_bytes(row[8..12].try_into()?)),
            });
        }
        if renamed_symbol_count != 0 {
            notes.push(format!(
                "{renamed_symbol_count} symbols of the object have a name zword reserves for \
                 what it synthesizes ({RESERVED_SYMBOL_PREFIX}*) and are named \
                 __{RENAMED_PREFIX}<name> in this image, so a symbol of such a name here is \
                 zword's: {}{}",
                renamed_symbols.join(", "),
                if renamed_symbol_count > renamed_symbols.len() as u64 {
                    ", ..."
                } else {
                    ""
                }
            ));
        }
    } else {
        notes
            .push("relocatable object has no symbol table: no function starts or names".to_owned());
    }

    // The object's mapping symbols of code, per section in offset order:
    // they say which bytes are A32, T32 and data for the alignment of code
    // sections, for the evidence that a loaded address is called, and for
    // branch sites of relocation types this module does not know.
    let mut mapping: HashMap<usize, Vec<(u64, u8)>> = HashMap::new();
    for symbol in &symbols {
        if is_mapping_name(&symbol.name)
            && symbol.kind() == STT_NOTYPE
            && laid_out.contains(&(symbol.shndx as usize))
            && sections[symbol.shndx as usize].flags & SHF_EXECINSTR != 0
        {
            mapping
                .entry(symbol.shndx as usize)
                .or_default()
                .push((symbol.value, symbol.name.as_bytes()[1]));
        }
    }
    for rows in mapping.values_mut() {
        rows.sort_unstable();
    }
    let mapping_at = |section: usize, offset: u64| -> Option<u8> {
        let rows = mapping.get(&section)?;
        let after = rows.partition_point(|&(at, _)| at <= offset);
        after.checked_sub(1).map(|index| rows[index].1)
    };

    // A code section with A32 code (or without mapping symbols, so possibly
    // A32) is laid out at a multiple of 4, whatever alignment it declares:
    // A32 instructions are word-aligned, and a `$a` at an address that is 2
    // modulo 4 is not a mapping symbol the image reader takes.
    let a32_alignment = |index: usize| -> u64 {
        match mapping.get(&index) {
            Some(rows) if rows.iter().all(|&(_, letter)| letter != b'a') => 2,
            _ => 4,
        }
    };

    // The relocation tables of laid-out sections.
    struct Table {
        target: usize,
        rows: usize,
        offset: usize,
        rela: bool,
        /// Its `sh_link` is not the object's symbol table: the symbols its
        /// rows name are unknown, so none is applied, and every row is an
        /// unapplied relocation of its site like any other.
        foreign: bool,
    }
    let mut tables = Vec::new();
    let mut total_rows = 0usize;
    let mut table_bytes = 0usize;
    // (tables, rows, the first table's name and index).
    let mut foreign_tables: (u64, u64, Option<(String, usize)>) = (0, 0, None);
    let mut foreign_rows = ForeignRows::default();
    for (index, section) in sections.iter().enumerate() {
        if !matches!(section.kind, SHT_RELA | SHT_REL) {
            continue;
        }
        let rela = section.kind == SHT_RELA;
        let width: u64 = if rela { 12 } else { 8 };
        let rows = (section.size / width) as usize;
        let target = section.info as usize;
        if !laid_out.contains(&target) || sections.get(target).is_none_or(|s| s.size == 0) {
            report.relocations_skipped += rows as u64;
            continue;
        }
        let foreign = Some(section.link as usize) != symtab_index;
        if foreign {
            foreign_tables.0 += 1;
            foreign_tables.1 += rows as u64;
            foreign_tables
                .2
                .get_or_insert_with(|| (section.name.chars().take(64).collect(), index));
            // Counted apart from the object's own relocations, and visited
            // only within their own limits (see `ForeignRows`).
            if foreign_rows.admit(rows, width as usize, bytes.len()) {
                tables.push(Table {
                    target,
                    rows,
                    offset: usize::try_from(section.offset)?,
                    rela,
                    foreign,
                });
            } else {
                report.relocations_unapplied += rows as u64;
            }
            continue;
        }
        total_rows = total_rows.saturating_add(rows);
        ensure!(
            total_rows <= MAX_RELOCATIONS,
            "object has more than {MAX_RELOCATIONS} relocations"
        );
        // See the parent module: headers may alias one table.
        table_bytes = table_bytes.saturating_add(rows.saturating_mul(width as usize));
        ensure!(
            table_bytes <= bytes.len(),
            "relocation tables add up to {table_bytes} bytes in a {}-byte object: section \
             headers share one table, so the object is not laid out",
            bytes.len()
        );
        tables.push(Table {
            target,
            rows,
            offset: usize::try_from(section.offset)?,
            rela,
            foreign,
        });
    }
    // (offset in the target section, symbol, type, the row's addend).
    let row_of = |table: &Table, row: usize| -> Result<(u64, usize, u32, Option<i64>)> {
        let width = if table.rela { 12 } else { 8 };
        let at = table.offset + row * width;
        let offset = u64::from(u32_at(bytes, at)?);
        let info = u32_at(bytes, at + 4)?;
        let addend = if table.rela {
            Some(i64::from(u32_at(bytes, at + 8)? as i32))
        } else {
            None
        };
        Ok((offset, (info >> 8) as usize, info & 0xff, addend))
    };
    let stored_site =
        |table: &Table, offset: u64| stored_bytes(bytes, &sections[table.target], offset);

    // Undefined symbols and symbols referenced through the GOT. An extern
    // is code when a branch or PREL31 relocation names it, when its symbol
    // is typed as a function, or when its address is loaded into a register
    // that is then called or jumped through; it is data otherwise, and the
    // largest positive addend of a data extern sizes its data cell. Every
    // row is read for each kind of evidence, so the answer does not depend
    // on the order of the tables. A weak undefined symbol that is code is
    // an extern like any other; one that is data is not (its address is 0).
    // The GOT origin is not an extern, and a type that writes nothing names
    // a symbol without referring to its address.
    #[derive(Clone, Copy)]
    struct ExternUse {
        arm_branch: bool,
        thumb_call: bool,
        thumb_jump: bool,
        /// Code by its type or a PREL31 reference.
        function: bool,
        /// Its address is loaded into a register that is then called.
        called: bool,
        reach: u64,
        /// Every symbol of this name is weak.
        weak: bool,
    }
    impl ExternUse {
        fn branch(&self) -> bool {
            self.arm_branch || self.thumb_call || self.thumb_jump
        }
        fn code(&self) -> bool {
            self.branch() || self.function || self.called
        }
        /// Only the inferred evidence makes it code.
        fn inferred(&self) -> bool {
            self.called && !self.branch() && !self.function
        }
        /// A Thumb jump cannot become `BLX`: it needs a T32 stub.
        fn thumb_stub(&self) -> bool {
            self.thumb_jump
        }
        /// Everything else reaches an A32 stub (a Thumb call as `BLX`),
        /// unless only Thumb code branches to the symbol and a T32 stub
        /// exists for its jumps: its calls then stay `BL` to that one.
        fn arm_stub(&self) -> bool {
            self.code() && (self.arm_branch || self.function || self.called || !self.thumb_jump)
        }
    }
    let is_weak_undefined =
        |symbol: &Symbol| symbol.shndx == u32::from(SHN_UNDEF) && symbol.binding() == STB_WEAK;
    let is_got_origin =
        |symbol: &Symbol| symbol.shndx == u32::from(SHN_UNDEF) && symbol.name == GOT_ORIGIN;
    let mut extern_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut extern_of_symbol: HashMap<usize, usize> = HashMap::new();
    let mut got_of_symbol: HashMap<usize, usize> = HashMap::new();
    let mut extern_names: Vec<String> = Vec::new();
    // The first object symbol of each extern name, for its binding and type.
    let mut extern_first: Vec<usize> = Vec::new();
    let mut extern_use: Vec<ExternUse> = Vec::new();
    let mut got_symbols: Vec<usize> = Vec::new();
    let code_of = |table: &Table| -> Option<&[u8]> {
        let target = &sections[table.target];
        if target.flags & SHF_EXECINSTR != 0 && target.kind != SHT_NOBITS {
            section_bytes(bytes, target).ok()
        } else {
            None
        }
    };
    // The addend of an address word, from the row or the site.
    let word_addend = |table: &Table, offset: u64, kind: u32, addend: Option<i64>| {
        addend.or_else(|| {
            stored_site(table, offset)
                .filter(|site| site.1 == 4)
                .and_then(|site| implicit_addend(kind, &site.0))
        })
    };
    // Literal-pool words of code sections that hold the address of an
    // undefined symbol, per section, and those among them whose address is
    // loaded and called (`called_literals`).
    let mut literal_words: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for table in tables.iter().filter(|table| !table.foreign) {
        if code_of(table).is_none() {
            continue;
        }
        for row in 0..table.rows {
            let (offset, symbol, kind, addend) = row_of(table, row)?;
            if matches!(kind, R_ARM_ABS32 | R_ARM_TARGET1)
                && symbol != 0
                && symbols.get(symbol).is_some_and(|entry| {
                    entry.shndx == u32::from(SHN_UNDEF) && !is_got_origin(entry)
                })
                && word_addend(table, offset, kind, addend) == Some(0)
                && let Ok(site) = usize::try_from(offset)
            {
                literal_words.entry(table.target).or_default().push(site);
            }
        }
    }
    let mut evidence_budget =
        POINTER_EVIDENCE_BUDGET.saturating_add((bytes.len() as u64).saturating_mul(4));
    let mut literal_calls: Option<HashMap<usize, HashSet<usize>>> = Some(HashMap::new());
    for (&target, literals) in &mut literal_words {
        literals.sort_unstable();
        literals.dedup();
        let Ok(code) = section_bytes(bytes, &sections[target]) else {
            continue;
        };
        let mode_at = |at: u64| mapping_at(target, at);
        match called_literals(code, literals, &mode_at, &mut evidence_budget) {
            Some(called) => {
                if let Some(calls) = &mut literal_calls {
                    calls.insert(target, called);
                }
            }
            // The work limit: which literals were read before it depends on
            // the order of the sections, so none counts.
            None => {
                literal_calls = None;
                break;
            }
        }
    }
    drop(literal_words);
    for table in tables.iter().filter(|table| !table.foreign) {
        let target_code = code_of(table);
        for row in 0..table.rows {
            let (offset, symbol, kind, addend) = row_of(table, row)?;
            let Some(entry) = symbols.get(symbol) else {
                continue;
            };
            if writes_nothing(kind) || symbol == 0 || is_got_origin(entry) {
                continue;
            }
            if entry.shndx == u32::from(SHN_UNDEF) {
                let id = match extern_of_symbol.get(&symbol) {
                    Some(&id) => id,
                    None => {
                        let name = if entry.name.is_empty() {
                            format!("undefined_symbol_{symbol}")
                        } else {
                            entry.name.clone()
                        };
                        let next = extern_names.len();
                        let id = *extern_index.entry(name.clone()).or_insert_with(|| {
                            extern_names.push(name);
                            extern_first.push(symbol);
                            extern_use.push(ExternUse {
                                arm_branch: false,
                                thumb_call: false,
                                thumb_jump: false,
                                function: false,
                                called: false,
                                reach: 0,
                                weak: true,
                            });
                            next
                        });
                        extern_of_symbol.insert(symbol, id);
                        id
                    }
                };
                let usage = &mut extern_use[id];
                if is_function(entry) {
                    usage.function = true;
                }
                if entry.binding() != STB_WEAK {
                    usage.weak = false;
                }
                match kind {
                    R_ARM_PC24 | R_ARM_PLT32 | R_ARM_CALL | R_ARM_JUMP24 => usage.arm_branch = true,
                    R_ARM_THM_CALL => usage.thumb_call = true,
                    R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19 | R_ARM_THM_JUMP11 | R_ARM_THM_JUMP8
                    | R_ARM_THM_JUMP6 => usage.thumb_jump = true,
                    // Exception tables name functions (personality
                    // routines) this way.
                    R_ARM_PREL31 => usage.function = true,
                    R_ARM_MOVW_ABS_NC | R_ARM_THM_MOVW_ABS_NC => {
                        if let (Some(code), Ok(site)) = (target_code, usize::try_from(offset))
                            && movw_is_called(code, site, kind == R_ARM_THM_MOVW_ABS_NC)
                        {
                            usage.called = true;
                        }
                    }
                    R_ARM_ABS32 | R_ARM_TARGET1 | R_ARM_ABS32_NOI | R_ARM_REL32
                    | R_ARM_REL32_NOI => {
                        let addend = word_addend(table, offset, kind, addend);
                        usage.reach = usage
                            .reach
                            .max(addend.unwrap_or(0).clamp(0, 1 << 20) as u64);
                        if let (Some(calls), Ok(site)) = (&literal_calls, usize::try_from(offset))
                            && calls
                                .get(&table.target)
                                .is_some_and(|called| called.contains(&site))
                        {
                            usage.called = true;
                        }
                    }
                    _ => {}
                }
            } else if matches!(kind, R_ARM_GOT_BREL | R_ARM_GOT_PREL | R_ARM_TARGET2)
                && !got_of_symbol.contains_key(&symbol)
            {
                got_of_symbol.insert(symbol, got_symbols.len());
                got_symbols.push(symbol);
            }
        }
    }
    drop(extern_index);
    // A weak undefined symbol that nothing shows to be code is not an
    // extern: it keeps the address 0. The others keep their order.
    let weak_data: Vec<bool> = extern_use
        .iter()
        .map(|usage| usage.weak && !usage.code())
        .collect();
    if weak_data.contains(&true) {
        let mut next = 0usize;
        let renumbered: Vec<Option<usize>> = weak_data
            .iter()
            .map(|&dropped| {
                (!dropped).then(|| {
                    next += 1;
                    next - 1
                })
            })
            .collect();
        let mut keep = weak_data.iter().map(|dropped| !dropped);
        extern_names.retain(|_| keep.next().unwrap_or(true));
        let mut keep = weak_data.iter().map(|dropped| !dropped);
        extern_first.retain(|_| keep.next().unwrap_or(true));
        let mut keep = weak_data.iter().map(|dropped| !dropped);
        extern_use.retain(|_| keep.next().unwrap_or(true));
        extern_of_symbol.retain(|_, id| match renumbered[*id] {
            Some(new) => {
                *id = new;
                true
            }
            None => false,
        });
    }
    // Function symbols whose value is not inside their section: such a
    // symbol would be placed in another section or in padding, so it is
    // not placed, and relocations that name it are not applied.
    let stray_functions: HashSet<usize> = symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| {
            is_function(symbol)
                && symbol.shndx != u32::from(SHN_UNDEF)
                && sections.get(symbol.shndx as usize).is_some_and(|section| {
                    section.flags & SHF_ALLOC != 0 && (symbol.value & !1) >= section.size
                })
        })
        .map(|(index, _)| index)
        .collect();

    // Addresses, in the order of the parent module (layout v2): code; a
    // guard page; the stubs; the import slots and GOT slots; the page of
    // the unresolved-branch marker; the data cells of data externs; then
    // read-only data, writable data and zero-fill. Everything is below
    // 4 GiB. Code is aligned to at least 2 so that bit 0 of a function's
    // address is free for the Thumb bit, and A32 code to 4.
    let mut addresses: HashMap<usize, u64> = HashMap::new();
    let mut place =
        |members: &[usize], mut cursor: u64, report: &mut LayoutReport| -> Result<u64> {
            for &index in members {
                let section = &sections[index];
                let align = if section.flags & SHF_EXECINSTR != 0 {
                    section.align.max(a32_alignment(index))
                } else {
                    section.align
                };
                cursor = align_up(cursor, align)?;
                addresses.insert(index, cursor);
                report.sections.push(LaidOutSection {
                    name: section.name.clone(),
                    object_index: index as u32,
                    address: cursor,
                    size: section.size,
                    object_file_offset: (section.kind != SHT_NOBITS).then_some(section.offset),
                    executable: section.flags & SHF_EXECINSTR != 0,
                    writable: section.flags & SHF_WRITE != 0,
                });
                cursor = cursor
                    .checked_add(section.size)
                    .context("layout address overflow")?;
                ensure!(
                    cursor < ADDRESS_SPACE - (64 << 20),
                    "laid-out sections exceed the 32-bit address space"
                );
            }
            Ok(cursor)
        };
    let members_of = |kind: u8| -> Vec<usize> {
        ordered
            .iter()
            .copied()
            .filter(|index| group(index) == kind)
            .collect()
    };
    let code_end = place(&members_of(0), LAYOUT_BASE, &mut report)?;
    // The stubs, in extern order: (extern, instruction set). An extern has
    // an A32 stub, a T32 stub or both; the first is the address of the
    // symbol for everything but a Thumb branch that has the T32 one.
    let mut stub_list: Vec<(usize, Mode)> = Vec::new();
    let mut stubs_of: Vec<(Option<usize>, Option<usize>)> = Vec::with_capacity(extern_use.len());
    for (id, usage) in extern_use.iter().enumerate() {
        let mut pair = (None, None);
        if usage.arm_stub() {
            pair.0 = Some(stub_list.len());
            stub_list.push((id, Mode::Arm));
        }
        if usage.thumb_stub() {
            pair.1 = Some(stub_list.len());
            stub_list.push((id, Mode::Thumb));
        }
        stubs_of.push(pair);
    }
    let within = |address: u64| -> Result<u64> {
        ensure!(
            address < ADDRESS_SPACE - (64 << 20),
            "the layout exceeds the 32-bit address space"
        );
        Ok(address)
    };
    let stub_start = within(align_up(code_end, PAGE)? + PAGE)?;
    let stub_end = within(stub_start + STUB_BYTES * stub_list.len() as u64)?;
    let got_start = align_up(stub_end, PAGE)?;
    let slot_count = extern_names.len() + got_symbols.len();
    let got_end = within(got_start + SLOT_BYTES * slot_count as u64)?;
    // Reserved whether or not a branch needs it, so that addresses do not
    // depend on which relocations apply.
    let marker_start = align_up(got_end, PAGE)?;
    let data_start = marker_start + PAGE;
    let mut data_cell: HashMap<usize, (u64, u64)> = HashMap::new();
    let mut data_end = data_start;
    for (id, usage) in extern_use.iter().enumerate() {
        if !usage.code() {
            let size = align_up(usage.reach + 8, 16)?;
            data_cell.insert(id, (data_end, size));
            data_end = within(data_end + size)?;
        }
    }
    let mut cursor = data_end;
    for kind in 1..4 {
        let members = members_of(kind);
        if !members.is_empty() {
            cursor = place(&members, align_up(cursor, PAGE)?, &mut report)?;
        }
    }
    drop(place);

    // An empty allocated section is a label at the end of its kind.
    let mut group_ends = HashMap::new();
    for &index in &ordered {
        let end = addresses[&index] + sections[index].size;
        let slot = group_ends.entry(group(&index)).or_insert(end);
        *slot = (*slot).max(end);
    }
    for (index, section) in sections.iter().enumerate() {
        if section.flags & SHF_ALLOC != 0 && section.size == 0 && section.kind != 0 {
            let address = group_ends.get(&group(&index)).copied().unwrap_or(cursor);
            addresses.insert(index, address);
        }
    }

    // Common symbols get zero-fill space after the sections.
    let mut common: HashMap<usize, u64> = HashMap::new();
    let mut common_start = None;
    let mut common_end = cursor;
    for (index, symbol) in symbols.iter().enumerate() {
        if symbol.shndx != u32::from(SHN_COMMON) || symbol.size == 0 {
            continue;
        }
        if common_start.is_none() {
            common_end = align_up(common_end, PAGE)?;
            common_start = Some(common_end);
        }
        common_end = align_up(common_end, symbol.value.max(1))?;
        common.insert(index, common_end);
        common_end = within(
            common_end
                .checked_add(symbol.size)
                .context("common symbol overflow")?,
        )?;
    }
    cursor = common_end;
    let dynamic_start = within(align_up(cursor, PAGE)?)?;
    let stub_address = |index: usize| stub_start + STUB_BYTES * index as u64;
    let slot_of_extern = |id: usize| got_start + SLOT_BYTES * id as u64;
    let slot_of_got = |id: usize| got_start + SLOT_BYTES * (extern_names.len() + id) as u64;

    // Symbol values.
    let symbol_address = |index: usize| -> Option<Resolved> {
        let symbol = symbols.get(index)?;
        if index == 0 {
            return Some(Resolved {
                address: 0,
                mode: None,
            });
        }
        // Bit 0 of a function symbol's value is the Thumb bit.
        let of_value = |base: u64| -> Option<Resolved> {
            let (value, mode) = if is_function(symbol) {
                let mode = if symbol.value & 1 != 0 {
                    Mode::Thumb
                } else {
                    Mode::Arm
                };
                (symbol.value & !1, Some(mode))
            } else {
                (symbol.value, None)
            };
            let address = base.checked_add(value).filter(|at| *at < ADDRESS_SPACE)?;
            Some(Resolved { address, mode })
        };
        match symbol.shndx {
            _ if is_got_origin(symbol) => Some(Resolved {
                address: got_start,
                mode: None,
            }),
            shndx if shndx == u32::from(SHN_UNDEF) => {
                let Some(&id) = extern_of_symbol.get(&index) else {
                    // Weak, and data as far as the object shows: a linker
                    // gives it the value 0 when nothing defines it.
                    return is_weak_undefined(symbol).then_some(Resolved {
                        address: 0,
                        mode: None,
                    });
                };
                Some(match stubs_of[id] {
                    (Some(stub), _) => Resolved {
                        address: stub_address(stub),
                        mode: Some(Mode::Arm),
                    },
                    (None, Some(stub)) => Resolved {
                        address: stub_address(stub),
                        mode: Some(Mode::Thumb),
                    },
                    (None, None) => Resolved {
                        address: data_cell[&id].0,
                        mode: None,
                    },
                })
            }
            shndx if shndx == u32::from(SHN_ABS) => of_value(0),
            shndx if shndx == u32::from(SHN_COMMON) => {
                common.get(&index).map(|&address| Resolved {
                    address,
                    mode: None,
                })
            }
            shndx if shndx >= u32::from(SHN_LORESERVE) && shndx < 0x1_0000 => None,
            _ if stray_functions.contains(&index) => None,
            shndx => of_value(*addresses.get(&(shndx as usize))?),
        }
    };
    // The target of a branch of `kind`: a Thumb branch to an extern that has
    // a T32 stub goes there (a jump has to, and a call need not switch).
    let branch_target = |index: usize, kind: u32| -> Option<Resolved> {
        if matches!(kind, R_ARM_THM_CALL | R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19)
            && let Some(&id) = extern_of_symbol.get(&index)
            && let (_, Some(stub)) = stubs_of[id]
        {
            return Some(Resolved {
                address: stub_address(stub),
                mode: Some(Mode::Thumb),
            });
        }
        symbol_address(index)
    };
    let slot_address = |index: usize| -> Option<u64> {
        if let Some(&id) = extern_of_symbol.get(&index) {
            return Some(slot_of_extern(id));
        }
        got_of_symbol.get(&index).map(|&id| slot_of_got(id))
    };

    // The derived image: the object's ELF header, then one contiguous
    // region per kind of section, each padded to whole pages. The total is
    // checked against the object first (see `layout_budget`).
    let mut materialised = 0u64;
    for kind in 0..3 {
        let mut members = ordered.iter().filter(|index| group(index) == kind);
        let Some(&first) = members.next() else {
            continue;
        };
        let last = members.next_back().copied().unwrap_or(first);
        let end = addresses[&last]
            .checked_add(sections[last].size)
            .context("layout address overflow")?;
        materialised = materialised.saturating_add(align_up(end, PAGE)? - addresses[&first]);
    }
    let budget = layout_budget(bytes.len());
    ensure!(
        materialised <= budget,
        "the object's {} loaded sections lay out to {materialised} bytes of image from a \
         {}-byte object, over the layout limit of {budget} bytes (four times the object plus \
         64 MiB): alignment padding or sections sharing one byte range multiply the output, \
         so the object is not laid out",
        ordered.len(),
        bytes.len()
    );
    // What zword adds to the sections, counted before any of it is built:
    // the stubs, the import and GOT slots, the marker, the attributes, the
    // dynamic tables, the symbol and string tables (extern names are
    // written to `.dynstr` and again to `.strtab`), the section names and
    // headers, the program headers and the padding between them. An upper
    // bound: the image is never larger than the regions plus this.
    let extern_name_bytes: u64 = extern_names.iter().map(|name| name.len() as u64 + 1).sum();
    // In `.strtab`, an extern is named once per stub or data cell and an
    // undefined symbol of the object not at all.
    let stub_name_bytes: u64 = extern_names
        .iter()
        .zip(&stubs_of)
        .map(|(name, pair)| {
            let copies = u64::from(pair.0.is_some()) + u64::from(pair.1.is_some());
            (name.len() as u64 + 1) * copies.max(1)
        })
        .sum();
    let symbol_name_bytes: u64 = symbols
        .iter()
        .filter(|symbol| symbol.shndx != u32::from(SHN_UNDEF))
        .map(|symbol| symbol.name.len() as u64 + 1)
        .sum();
    let (extern_count, stub_count) = (extern_names.len() as u64, stub_list.len() as u64);
    let synthesized = 52
        + STUB_BYTES * stub_count
        + SLOT_BYTES * slot_count as u64
        + MARKER_BYTES as u64
        + MAX_ATTRIBUTE_BYTES
        // .dynsym, .rel.dyn, .dynstr, .dynamic
        + 24 * (extern_count + 1)
        + extern_name_bytes
        + 64
        // .symtab: the object's rows, a name and a mapping symbol per stub,
        // a name per data cell, the marker and the GOT origin; .strtab
        + 16 * (symbols.len() as u64 + 2 * stub_count + extern_count + 8)
        + symbol_name_bytes
        + stub_name_bytes
        + 3 * stub_count
        + 128
        // section headers and their names, program headers, padding
        + 40 * (ordered.len() as u64 + 16)
        + section_name_bytes
        + ordered.len() as u64
        + 256
        + 32 * 16
        + 16 * 32
        // the list of unapplied sites: a row per relocation at most
        + 8 * (total_rows
            .saturating_add(foreign_rows.rows)
            .min(MAX_UNAPPLIED_SITES) as u64 + 1);
    ensure!(
        materialised.saturating_add(synthesized) <= budget,
        "the object lays out to {materialised} bytes of sections and {synthesized} bytes of \
         synthesized tables ({extern_count} imports, {} symbols, {} section headers and their \
         names) from a {}-byte object, over the layout limit of {budget} bytes (four times the \
         object plus 64 MiB): rows share long names, so the object is not laid out",
        symbols.len(),
        ordered.len(),
        bytes.len()
    );
    let mut out = bytes[..52].to_vec();
    let mut new_offsets: HashMap<usize, u64> = HashMap::new();
    // (first address, file offset, mapped bytes, memory bytes, flags)
    let mut regions: Vec<(u64, u64, u64, u64, u32)> = Vec::new();
    for kind in 0..4 {
        let members = members_of(kind);
        let (Some(&first), Some(&last)) = (members.first(), members.last()) else {
            continue;
        };
        let start = addresses[&first];
        let end = align_up(addresses[&last] + sections[last].size, PAGE)?;
        let flags = flags_of(kind == 0, kind >= 2);
        if kind == 3 {
            regions.push((start, 0, 0, end - start, flags));
            continue;
        }
        let region_offset = align_up(out.len() as u64, 16)?;
        out.resize(region_offset as usize, 0);
        let mut region = vec![0u8; (end - start) as usize];
        for &index in &members {
            let at = (addresses[&index] - start) as usize;
            let data = section_bytes(bytes, &sections[index])?;
            region[at..at + data.len()].copy_from_slice(data);
            new_offsets.insert(index, region_offset + (addresses[&index] - start));
        }
        out.extend_from_slice(&region);
        regions.push((start, region_offset, end - start, end - start, flags));
    }

    // Relocations. Branch sites whose relocation was not applied are
    // collected, one entry per site however many rows name it: (offset in
    // the image, address, branch type).
    let mut unresolved: Vec<(usize, u64, u32, Unresolved)> = Vec::new();
    let mut unresolved_sites: HashSet<usize> = HashSet::new();
    // Every site whose relocation was not applied, in code or in data,
    // branch or not. The rows of a table that is not visited have sites
    // that are not listed.
    let mut unapplied_sites = UnappliedSites {
        overflow: foreign_rows.unvisited_rows != 0,
        ..UnappliedSites::default()
    };
    {
        // Why a row was not applied. The text is made only for the examples
        // the report keeps: a table may hold millions of failing rows, each
        // naming a 4 KiB symbol.
        enum Failure {
            ForeignTable,
            ZeroFill,
            Outside,
            Unsupported,
            NoSymbol,
            Apply(String),
        }
        let mut unapplied = Unapplied {
            report: &mut report,
        };
        let mut applied = 0u64;
        for table in &tables {
            let target = &sections[table.target];
            let base = addresses[&table.target];
            let file_offset = new_offsets.get(&table.target).copied().unwrap_or(0);
            let nobits = target.kind == SHT_NOBITS;
            let code = target.flags & SHF_EXECINSTR != 0;
            for row in 0..table.rows {
                let (offset, symbol, kind, row_addend) = row_of(table, row)?;
                if writes_nothing(kind) {
                    continue;
                }
                let stored = stored_site(table, offset);
                let failure: Option<Failure> = 'apply: {
                    if table.foreign {
                        break 'apply Some(Failure::ForeignTable);
                    }
                    if nobits {
                        break 'apply Some(Failure::ZeroFill);
                    }
                    let Some((stored, available)) = stored else {
                        break 'apply Some(Failure::Outside);
                    };
                    if treatment(kind) == Treatment::Marked {
                        break 'apply Some(Failure::Unsupported);
                    }
                    let width = site_width(kind);
                    if available < width {
                        break 'apply Some(Failure::Outside);
                    }
                    let Some(addend) = row_addend.or_else(|| implicit_addend(kind, &stored)) else {
                        break 'apply Some(Failure::Unsupported);
                    };
                    let at = usize::try_from(file_offset + offset)?;
                    let field = &mut out[at..at + width];
                    let Some(resolved) = branch_target(symbol, kind) else {
                        break 'apply Some(Failure::NoSymbol);
                    };
                    let context = Formula {
                        symbol: resolved,
                        a: addend,
                        p: base + offset,
                        slot: slot_address(symbol),
                        got: got_start,
                    };
                    match apply(kind, &context, &stored, field) {
                        Ok(()) => {
                            applied += 1;
                            None
                        }
                        Err(why) => Some(Failure::Apply(why)),
                    }
                };
                let Some(failure) = failure else { continue };
                unapplied.record(|| {
                    let site = format!("{}+0x{offset:x}", target.name);
                    match failure {
                        Failure::ForeignTable => format!(
                            "type {kind} at {site}: its relocation section names another \
                             symbol table"
                        ),
                        Failure::ZeroFill => format!("type {kind} at {site}: zero-fill section"),
                        Failure::Outside => format!("type {kind} at {site}: outside its section"),
                        Failure::Unsupported => format!("type {kind} at {site}: unsupported type"),
                        Failure::NoSymbol => format!(
                            "type {kind} at {site}: symbol {} has no laid-out address",
                            symbols
                                .get(symbol)
                                .map_or("?", |symbol| symbol.name.as_str())
                        ),
                        Failure::Apply(why) => format!("type {kind} at {site}: {why}"),
                    }
                });
                // A site of the section is listed whatever the section
                // holds: a function that reads it reads no linked value.
                if offset < target.size {
                    unapplied_sites.note(base + offset, kind);
                }
                if code && let Some((stored, _)) = stored {
                    if let Some((branch, action)) =
                        unresolved_branch(kind, &stored, mapping_at(table.target, offset))
                        && unresolved_sites.insert((file_offset + offset) as usize)
                    {
                        unresolved.push((
                            (file_offset + offset) as usize,
                            base + offset,
                            branch,
                            action,
                        ));
                    }
                }
            }
        }
        report.relocations_applied = applied;
    }
    // One A32 marker function (`udf #0`), on the page reserved after the
    // import slots, that unresolved branch sites target. A Thumb jump cannot
    // reach A32 code and a branch may be out of range: those are replaced by
    // `udf` where they stand.
    let mut marker = None;
    for (at, place, kind, action) in &unresolved {
        let width = if *action == Unresolved::TrapNarrow {
            2
        } else {
            4
        };
        let field = &mut out[*at..*at + width];
        if matches!(action, Unresolved::Point)
            && point_at_marker(*kind, field, *place, marker_start)
        {
            marker = Some(marker_start);
            report.unresolved_branches += 1;
        } else {
            trap(*kind, field);
            report.unresolved_branches_trapped += 1;
        }
    }

    // Extern and GOT slot contents.
    let mut got = vec![0u8; SLOT_BYTES as usize * slot_count];
    for (id, &symbol) in got_symbols.iter().enumerate() {
        let value = symbol_address(symbol).map_or(0, |resolved| resolved.address | resolved.t());
        let at = SLOT_BYTES as usize * (extern_names.len() + id);
        got[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
    }
    for id in 0..extern_names.len() {
        // The stub a report row names is the symbol's address: the A32
        // stub when there are two.
        let (here, kind) = match stubs_of[id] {
            (Some(stub), _) | (None, Some(stub)) => (stub_address(stub), "code"),
            (None, None) => (data_cell[&id].0, "data"),
        };
        report.externs.push(ExternSymbol {
            name: extern_names[id].clone(),
            kind: kind.to_owned(),
            stub: here,
            slot: slot_of_extern(id),
        });
    }
    let mut stubs = Vec::with_capacity(STUB_BYTES as usize * stub_list.len());
    for (index, &(id, mode)) in stub_list.iter().enumerate() {
        stubs.extend_from_slice(&stub_code(mode, stub_address(index), slot_of_extern(id))?);
    }

    let mut writer = Writer::new(out);
    // Section header 0 is null; the laid-out sections follow in layout order.
    let mut new_index: HashMap<usize, u32> = HashMap::new();
    for laid in &report.sections {
        let section = &sections[laid.object_index as usize];
        let index = writer.section(SectionHeader {
            name: section.name.clone(),
            kind: image_section_type(section.kind),
            flags: section.flags & (SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR),
            address: laid.address,
            offset: new_offsets
                .get(&(laid.object_index as usize))
                .copied()
                .unwrap_or(0),
            size: section.size,
            link: 0,
            info: 0,
            align: section.align.clamp(1, MAX_ALIGN),
            entry_size: section.entry_size,
        });
        new_index.insert(laid.object_index as usize, index);
    }
    for &(address, offset, file_size, memory_size, flags) in &regions {
        writer.load(offset, address, file_size, memory_size, flags);
    }
    let common_index = common_start.map(|start| {
        let index = writer.section(SectionHeader {
            name: ".zword.common".to_owned(),
            kind: SHT_NOBITS,
            flags: SHF_ALLOC | SHF_WRITE,
            address: start,
            offset: 0,
            size: common_end - start,
            link: 0,
            info: 0,
            align: 16,
            entry_size: 0,
        });
        writer.load(0, start, 0, common_end - start, 6);
        index
    });
    let extern_data_index = (data_end > data_start).then(|| {
        let index = writer.section(SectionHeader {
            name: ".zword.extern".to_owned(),
            kind: SHT_NOBITS,
            flags: SHF_ALLOC | SHF_WRITE,
            address: data_start,
            offset: 0,
            size: data_end - data_start,
            link: 0,
            info: 0,
            align: 16,
            entry_size: 0,
        });
        writer.load(0, data_start, 0, data_end - data_start, 6);
        index
    });
    let mut stub_section = None;
    if !stubs.is_empty() {
        stub_section = Some(writer.next_index());
        let offset = writer.append(&stubs, 16);
        writer.section(SectionHeader {
            name: ".plt".to_owned(),
            kind: 1,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            address: stub_start,
            offset,
            size: stubs.len() as u64,
            link: 0,
            info: 0,
            align: 4,
            entry_size: STUB_BYTES,
        });
        writer.load(
            offset,
            stub_start,
            stubs.len() as u64,
            stubs.len() as u64,
            5,
        );
    }
    let mut got_section = None;
    if slot_count != 0 {
        let offset = writer.append(&got, 4);
        got_section = Some(writer.next_index());
        writer.section(SectionHeader {
            name: ".got".to_owned(),
            kind: 1,
            flags: SHF_ALLOC | SHF_WRITE,
            address: got_start,
            offset,
            size: got.len() as u64,
            link: 0,
            info: 0,
            align: 4,
            entry_size: SLOT_BYTES,
        });
        writer.load(offset, got_start, got.len() as u64, got.len() as u64, 6);
    }
    let marker_section = marker.map(|address| {
        let bytes = A32_UDF.to_le_bytes().repeat(MARKER_BYTES / 4);
        let index = writer.next_index();
        let offset = writer.append(&bytes, 16);
        writer.section(SectionHeader {
            name: ".zword.unresolved".to_owned(),
            kind: 1,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            address,
            offset,
            size: bytes.len() as u64,
            link: 0,
            info: 0,
            align: 16,
            entry_size: 0,
        });
        writer.load(offset, address, bytes.len() as u64, bytes.len() as u64, 5);
        (index, address)
    });
    // The unapplied relocation sites, unloaded: the analysis of a function
    // that holds, loads or addresses one says so (`image::Image::
    // arm32_unapplied_relocation`).
    if !unapplied_sites.sites.is_empty() || unapplied_sites.overflow {
        let rows = unapplied_sites.rows();
        let offset = writer.append(&rows, 4);
        writer.section(SectionHeader {
            name: UNAPPLIED_SECTION.to_owned(),
            kind: 1,
            flags: 0,
            address: 0,
            offset,
            size: rows.len() as u64,
            link: 0,
            info: 0,
            align: 4,
            entry_size: 8,
        });
    }
    // The object's build attributes (CPU architecture and profile, which
    // instruction sets are used, the floating-point argument convention),
    // unloaded as in a linked image.
    let mut attributes = sections.iter().filter(|section| {
        section.kind == SHT_ARM_ATTRIBUTES && (1..=MAX_ATTRIBUTE_BYTES).contains(&section.size)
    });
    if let (Some(section), None) = (attributes.next(), attributes.next()) {
        let offset = writer.append(section_bytes(bytes, section)?, 1);
        writer.section(SectionHeader {
            // Under its ABI name, whatever the object calls it.
            name: ".ARM.attributes".to_owned(),
            kind: SHT_ARM_ATTRIBUTES,
            flags: 0,
            address: 0,
            offset,
            size: section.size,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        });
    }
    let mut dynamic_symbols = 0usize;
    if !extern_names.is_empty() {
        // .dynsym, .dynstr, .rel.dyn and .dynamic in one read-only region.
        let mut dynstr = vec![0u8];
        let mut dynsym = vec![0u8; 16];
        for (id, name) in extern_names.iter().enumerate() {
            let name_offset = dynstr.len() as u32;
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
            // The binding and type of the first object symbol of this name.
            let original = symbols.get(extern_first[id]);
            let binding = original.map_or(1, |symbol| symbol.binding().max(1));
            let kind = original.map_or(0, |symbol| symbol.kind());
            dynsym.extend_from_slice(&name_offset.to_le_bytes());
            dynsym.extend_from_slice(&0u32.to_le_bytes());
            dynsym.extend_from_slice(&0u32.to_le_bytes());
            dynsym.push((binding << 4) | kind);
            dynsym.push(0);
            dynsym.extend_from_slice(&0u16.to_le_bytes());
        }
        dynamic_symbols = extern_names.len() + 1;
        let mut rel = Vec::with_capacity(8 * extern_names.len());
        for id in 0..extern_names.len() {
            rel.extend_from_slice(&(slot_of_extern(id) as u32).to_le_bytes());
            rel.extend_from_slice(&((((id + 1) as u32) << 8) | R_ARM_GLOB_DAT).to_le_bytes());
        }
        let dynsym_address = dynamic_start;
        let dynstr_address = align_up(dynsym_address + dynsym.len() as u64, 4)?;
        let rel_address = align_up(dynstr_address + dynstr.len() as u64, 4)?;
        let dynamic_address = align_up(rel_address + rel.len() as u64, 4)?;
        let mut dynamic = Vec::new();
        // DT_SYMTAB, DT_STRTAB, DT_STRSZ, DT_SYMENT, DT_REL, DT_RELSZ,
        // DT_RELENT, DT_NULL.
        for (tag, value) in [
            (6u32, dynsym_address),
            (5, dynstr_address),
            (10, dynstr.len() as u64),
            (11, 16),
            (17, rel_address),
            (18, rel.len() as u64),
            (19, 8),
            (0, 0),
        ] {
            dynamic.extend_from_slice(&tag.to_le_bytes());
            dynamic.extend_from_slice(&(within(value)? as u32).to_le_bytes());
        }
        within(dynamic_address + dynamic.len() as u64)?;
        let mut region = dynsym.clone();
        let pad = |region: &mut Vec<u8>, address: u64| {
            region.resize((address - dynsym_address) as usize, 0);
        };
        pad(&mut region, dynstr_address);
        region.extend_from_slice(&dynstr);
        pad(&mut region, rel_address);
        region.extend_from_slice(&rel);
        pad(&mut region, dynamic_address);
        region.extend_from_slice(&dynamic);
        let offset = writer.append(&region, 4);
        let at = |address: u64| offset + (address - dynsym_address);
        let dynstr_index = writer.next_index() + 1;
        let dynsym_index = writer.section(SectionHeader {
            name: ".dynsym".to_owned(),
            kind: SHT_DYNSYM,
            flags: SHF_ALLOC,
            address: dynsym_address,
            offset: at(dynsym_address),
            size: dynsym.len() as u64,
            link: dynstr_index,
            info: 1,
            align: 4,
            entry_size: 16,
        });
        writer.section(SectionHeader {
            name: ".dynstr".to_owned(),
            kind: SHT_STRTAB,
            flags: SHF_ALLOC,
            address: dynstr_address,
            offset: at(dynstr_address),
            size: dynstr.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        });
        writer.section(SectionHeader {
            name: ".rel.dyn".to_owned(),
            kind: SHT_REL,
            flags: SHF_ALLOC,
            address: rel_address,
            offset: at(rel_address),
            size: rel.len() as u64,
            link: dynsym_index,
            info: 0,
            align: 4,
            entry_size: 8,
        });
        writer.section(SectionHeader {
            name: ".dynamic".to_owned(),
            kind: SHT_DYNAMIC,
            flags: SHF_ALLOC | SHF_WRITE,
            address: dynamic_address,
            offset: at(dynamic_address),
            size: dynamic.len() as u64,
            link: dynstr_index,
            info: 0,
            align: 4,
            entry_size: 8,
        });
        writer.load(
            offset,
            dynsym_address,
            region.len() as u64,
            region.len() as u64,
            4,
        );
        writer.dynamic(at(dynamic_address), dynamic_address, dynamic.len() as u64);
    }

    // The symbol table at linked addresses: locals first, as ELF requires.
    let mut strtab = vec![0u8];
    let mut locals: Vec<[u8; 16]> = Vec::new();
    let mut globals: Vec<[u8; 16]> = Vec::new();
    let entry = |strtab: &mut Vec<u8>,
                 name: &str,
                 info: u8,
                 other: u8,
                 shndx: u16,
                 value: u64,
                 size: u64|
     -> [u8; 16] {
        let name_offset = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        let mut row = [0u8; 16];
        row[0..4].copy_from_slice(&name_offset.to_le_bytes());
        row[4..8].copy_from_slice(&(value as u32).to_le_bytes());
        row[8..12].copy_from_slice(&(size.min(u64::from(u32::MAX)) as u32).to_le_bytes());
        row[12] = info;
        row[13] = other;
        row[14..16].copy_from_slice(&shndx.to_le_bytes());
        row
    };
    let mut moved = 0usize;
    // Mapping symbols of code: the image reader takes all of them or none,
    // so one that is not a mapping symbol by the ABI (local, untyped, size
    // 0, inside its section, at an instruction boundary) or that contradicts
    // an earlier one at the same address is left out and counted.
    let mut mapped: HashMap<u64, u8> = HashMap::new();
    let mut mapping_dropped = 0u64;
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        if matches!(symbol.kind(), STT_SECTION | STT_FILE) || symbol.name.is_empty() {
            continue;
        }
        let (shndx, value) = match symbol.shndx {
            shndx if shndx == u32::from(SHN_UNDEF) => continue,
            shndx if shndx == u32::from(SHN_ABS) => {
                (SHN_ABS, symbol.value.min(u64::from(u32::MAX)))
            }
            shndx if shndx == u32::from(SHN_COMMON) => {
                let (Some(section), Some(&address)) = (common_index, common.get(&index)) else {
                    continue;
                };
                (section as u16, address)
            }
            shndx => {
                let (Some(&section), Some(resolved)) =
                    (new_index.get(&(shndx as usize)), symbol_address(index))
                else {
                    continue;
                };
                let object_section = &sections[shndx as usize];
                if is_mapping_name(&symbol.name) && object_section.flags & SHF_EXECINSTR != 0 {
                    let letter = symbol.name.as_bytes()[1];
                    let step = match letter {
                        b'a' => 4,
                        b't' => 2,
                        _ => 1,
                    };
                    let valid = symbol.kind() == STT_NOTYPE
                        && symbol.binding() == STB_LOCAL
                        && symbol.size == 0
                        && symbol.value < object_section.size
                        && resolved.address % step == 0
                        && object_section.kind != SHT_NOBITS
                        && *mapped.entry(resolved.address).or_insert(letter) == letter;
                    if !valid {
                        mapping_dropped += 1;
                        continue;
                    }
                }
                (section as u16, resolved.address | resolved.t())
            }
        };
        // TLS symbol values are offsets in a TLS block, not addresses.
        let kind = if symbol.kind() == STT_TLS {
            STT_OBJECT
        } else {
            symbol.kind()
        };
        let row = entry(
            &mut strtab,
            &symbol.name,
            (symbol.binding() << 4) | kind,
            symbol.other,
            shndx,
            value,
            symbol.size,
        );
        if symbol.binding() == STB_LOCAL {
            locals.push(row);
        } else {
            globals.push(row);
        }
        moved += 1;
    }
    // The synthesized stubs and data cells are named after their externs
    // (an extern with an A32 and a T32 stub names both); the stubs and the
    // marker get mapping symbols.
    if let Some(section) = stub_section {
        let mut previous = None;
        for (index, &(_, mode)) in stub_list.iter().enumerate() {
            if previous != Some(mode) {
                let name = if mode == Mode::Arm { "$a" } else { "$t" };
                locals.push(entry(
                    &mut strtab,
                    name,
                    STT_NOTYPE,
                    0,
                    section as u16,
                    stub_address(index),
                    0,
                ));
                previous = Some(mode);
            }
        }
        for (index, &(id, mode)) in stub_list.iter().enumerate() {
            let binding = if extern_use[id].weak { STB_WEAK } else { 1 };
            globals.push(entry(
                &mut strtab,
                &extern_names[id],
                (binding << 4) | STT_FUNC,
                0,
                section as u16,
                stub_address(index) | u64::from(mode == Mode::Thumb),
                STUB_BYTES,
            ));
        }
    }
    if let Some(section) = extern_data_index {
        for (id, row) in report.externs.iter().enumerate() {
            if let Some(&(_, size)) = data_cell.get(&id) {
                globals.push(entry(
                    &mut strtab,
                    &row.name,
                    (1 << 4) | STT_OBJECT,
                    0,
                    section as u16,
                    row.stub,
                    size,
                ));
            }
        }
    }
    // The GOT origin, when the object names it and there are slots.
    if let Some(section) = got_section
        && symbols.iter().any(is_got_origin)
    {
        locals.push(entry(
            &mut strtab,
            GOT_ORIGIN,
            STT_OBJECT,
            2,
            section as u16,
            got_start,
            0,
        ));
    }
    if let Some((section, address)) = marker_section {
        locals.push(entry(
            &mut strtab,
            "$a",
            STT_NOTYPE,
            0,
            section as u16,
            address,
            0,
        ));
        globals.push(entry(
            &mut strtab,
            UNRESOLVED_MARKER,
            (1 << 4) | STT_FUNC,
            0,
            section as u16,
            address,
            MARKER_BYTES as u64,
        ));
    }
    let first_global = 1 + locals.len() as u32;
    let symbol_rows = 1 + locals.len() + globals.len();
    let mut symtab = vec![0u8; 16];
    for row in locals.into_iter().chain(globals) {
        symtab.extend_from_slice(&row);
    }
    let functions = symbols
        .iter()
        .enumerate()
        .filter(|(index, symbol)| {
            symbol.kind() == STT_FUNC
                && symbol.shndx != u32::from(SHN_UNDEF)
                && !stray_functions.contains(index)
        })
        .count();
    let symtab_offset = writer.append(&symtab, 4);
    let strtab_index = writer.next_index() + 1;
    writer.section(SectionHeader {
        name: ".symtab".to_owned(),
        kind: SHT_SYMTAB,
        flags: 0,
        address: 0,
        offset: symtab_offset,
        size: symtab.len() as u64,
        link: strtab_index,
        info: first_global,
        align: 4,
        entry_size: 16,
    });
    let strtab_offset = writer.append(&strtab, 1);
    writer.section(SectionHeader {
        name: ".strtab".to_owned(),
        kind: SHT_STRTAB,
        flags: 0,
        address: 0,
        offset: strtab_offset,
        size: strtab.len() as u64,
        link: 0,
        info: 0,
        align: 1,
        entry_size: 0,
    });

    // The warnings, most important first: the summary, what was not
    // applied and how it is marked, what was synthesized, then the notes.
    // The image reader keeps [`WARNING_SLOTS`] of them.
    let mut warnings = vec![format!(
        "relocatable arm ELF object laid out by zword (layout v{LAYOUT_VERSION}): {} \
         allocated sections were given synthetic addresses from 0x{LAYOUT_BASE:x} (code, \
         read-only data, writable data, zero-fill) and copied into one region per kind; the \
         layout report gives each section's object file offset; {} relocations were applied \
         with the addends stored at their sites, so bytes at relocation sites are linked \
         values, not the stored bytes; {moved} symbols ({functions} function symbols) were \
         moved to their laid-out addresses, mapping symbols and Thumb bits included",
        report.sections.len(),
        report.relocations_applied
    )];
    if report.relocations_unapplied != 0 {
        let mut text = format!(
            "{} relocations were not applied (unsupported type, no symbol address, value out \
             of range, a site that is not the instruction the type relocates, a branch that \
             needs a veneer, a relocation section that names another symbol table, or a site \
             outside its section); their sites keep the object's bytes, so a target read there \
             is not the linked target. First: {}",
            report.relocations_unapplied,
            report.unapplied_examples.join("; ")
        );
        if let (tables, rows, Some((name, index))) = &foreign_tables {
            text.push_str(&format!(
                ". {rows} of them are the rows of {tables} relocation sections that name a \
                 symbol table other than the object's (first: {name}, index {index})"
            ));
        }
        if foreign_rows.unvisited_rows != 0 {
            text.push_str(&format!(
                "; {} of those rows, in {} such sections, are past what is read of them (as \
                 many rows as the object has bytes for, {MAX_RELOCATIONS} at most): their \
                 sites were not visited, so a branch there keeps its stored displacement",
                foreign_rows.unvisited_rows, foreign_rows.unvisited_tables
            ));
        }
        let sites = unapplied_sites.sites.len();
        if sites != 0 || unapplied_sites.overflow {
            text.push_str(&format!(
                ". {sites} sites, in code and in data, are listed in {UNAPPLIED_SECTION}{}",
                if unapplied_sites.overflow {
                    " (the lowest addresses; there are more, so every function of this image \
                     is partial)"
                } else {
                    ": a function whose instructions hold one, load one or form the address \
                     of one is partial and names it"
                }
            ));
        }
        warnings.push(text);
    }
    if let Some(address) = marker {
        warnings.push(super::unresolved_warning(
            report.unresolved_branches,
            address,
        ));
    }
    if report.unresolved_branches_trapped != 0 {
        warnings.push(format!(
            "{} branches whose relocation was not applied could not be pointed at \
             {UNRESOLVED_MARKER} (a Thumb jump cannot enter its A32 code, a 16-bit branch \
             cannot reach it, or it is out of range) and were replaced by an undefined \
             instruction (udf) where they stand: their real targets are unknown, and code \
             reaching them does not continue",
            report.unresolved_branches_trapped
        ));
    }
    if !extern_names.is_empty() {
        let code = extern_use.iter().filter(|usage| usage.code()).count();
        let both = stubs_of
            .iter()
            .filter(|pair| pair.0.is_some() && pair.1.is_some())
            .count();
        warnings.push(format!(
            "{} undefined symbols are imports of this layout: {code} that are code are reached \
             through {} import stubs (.plt) at 0x{stub_start:x} ({both} of them have an A32 and \
             a T32 stub of the same name, for Thumb code that jumps to them), {} others through \
             zero-filled data cells (.zword.extern) at 0x{data_start:x}, each with an import \
             slot (.got) at 0x{got_start:x}; zword synthesized these, they are not in the object",
            extern_names.len(),
            stub_list.len(),
            extern_names.len() - code,
        ));
        let inferred: Vec<&str> = extern_use
            .iter()
            .zip(&extern_names)
            .filter(|(usage, _)| usage.inferred())
            .map(|(_, name)| name.as_str())
            .collect();
        if !inferred.is_empty() {
            warnings.push(format!(
                "{} of the imports that are code are so by inference only: no branch names \
                 them, but their address is loaded into a register that the following \
                 instructions call or jump through (long calls). First: {}",
                inferred.len(),
                first_names(&inferred, 8)
            ));
        }
    }
    if literal_calls.is_none() {
        warnings.push(format!(
            "the search for calls through addresses loaded from literal pools stopped at its \
             work limit ({} instruction words; section headers of this object share bytes): no \
             undefined symbol was taken as code because of such a load, whichever literals had \
             been read, so a symbol that is only called that way is a data cell here and its \
             calls are indirect calls through that cell",
            POINTER_EVIDENCE_BUDGET.saturating_add((bytes.len() as u64).saturating_mul(4))
        ));
    }
    {
        // Weak undefined symbols, by name: imports (code) and the rest.
        let weak_imports: Vec<&str> = extern_use
            .iter()
            .zip(&extern_names)
            .filter(|(usage, _)| usage.weak)
            .map(|(_, name)| name.as_str())
            .collect();
        let mut seen = HashSet::new();
        let weak_zero: Vec<&str> = symbols
            .iter()
            .enumerate()
            .filter(|(index, symbol)| {
                is_weak_undefined(symbol)
                    && !extern_of_symbol.contains_key(index)
                    && seen.insert(symbol.name.as_str())
            })
            .map(|(_, symbol)| symbol.name.as_str())
            .collect();
        if !weak_imports.is_empty() || !weak_zero.is_empty() {
            let mut text = format!(
                "{} undefined symbols are weak",
                weak_imports.len() + weak_zero.len()
            );
            if !weak_imports.is_empty() {
                text.push_str(&format!(
                    ". {} are code and are imports like any other undefined function (an \
                     object is not a final link: the program it is linked into may define \
                     them), with stubs and dynamic symbols of weak binding: {}",
                    weak_imports.len(),
                    first_names(&weak_imports, 8)
                ));
            }
            if !weak_zero.is_empty() {
                text.push_str(&format!(
                    ". {} are not shown to be code and are not imports: their address is 0, \
                     as a linker gives them when nothing defines them, so a test of such an \
                     address reads as never taken and a read through it as a read near 0, \
                     whatever the program this object is linked into defines: {}",
                    weak_zero.len(),
                    first_names(&weak_zero, 8)
                ));
            }
            warnings.push(text);
        }
    }
    if !stray_functions.is_empty() {
        let mut indexes: Vec<usize> = stray_functions.iter().copied().collect();
        indexes.sort_unstable();
        let names: Vec<&str> = indexes
            .iter()
            .map(|&index| symbols[index].name.as_str())
            .collect();
        warnings.push(format!(
            "{} function symbols have a value outside their section and were not placed (no \
             function start or name is made for them, and a relocation that names one is not \
             applied): {}",
            names.len(),
            first_names(&names, 8)
        ));
    }
    warnings.append(&mut notes);
    if mapping_dropped != 0 {
        warnings.push(format!(
            "{mapping_dropped} ARM mapping symbols ($a, $t, $d) of code sections were left out: \
             they are typed, global, sized, outside their section, off an instruction boundary \
             or contradict another at the same address, so the instruction set at those \
             addresses is not marked"
        ));
    }
    if writer.sections.len() + 1 > MODE_INDEX_SECTIONS
        || symbol_rows + dynamic_symbols > MODE_INDEX_SYMBOLS
    {
        warnings.push(format!(
            "the laid-out image has {} sections and {} symbols, more than zword reads ARM and \
             Thumb modes from ({MODE_INDEX_SECTIONS} sections, {MODE_INDEX_SYMBOLS} symbols): \
             its mapping symbols and Thumb bits are not used, and code is decoded without them",
            writer.sections.len() + 1,
            symbol_rows + dynamic_symbols
        ));
    }
    report.warnings = fold_warnings(warnings.clone());
    // A report cut to its size limit says so in a warning of its own, which
    // is folded with the rest: a reader keeps `WARNING_SLOTS` of them.
    let report_json = bounded_report_json_with(&report, &mut |stored, note| {
        let mut all = warnings.clone();
        all.push(note);
        *stored = fold_warnings(all);
    })?;
    let bytes = writer.finish(&report_json)?;
    Ok(ObjectLayout { bytes, report })
}

/// Appends synthesized regions, section headers and program headers to the
/// object's ELF32 header and rewrites it as a linked image (the ELF32
/// counterpart of the parent module's writer).
struct Writer {
    bytes: Vec<u8>,
    sections: Vec<SectionHeader>,
    /// (type, flags, offset, address, file size, memory size)
    programs: Vec<(u32, u32, u64, u64, u64, u64)>,
}

impl Writer {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            sections: vec![SectionHeader {
                name: String::new(),
                kind: 0,
                flags: 0,
                address: 0,
                offset: 0,
                size: 0,
                link: 0,
                info: 0,
                align: 0,
                entry_size: 0,
            }],
            programs: Vec::new(),
        }
    }

    fn next_index(&self) -> u32 {
        self.sections.len() as u32
    }

    fn section(&mut self, header: SectionHeader) -> u32 {
        self.sections.push(header);
        self.sections.len() as u32 - 1
    }

    fn load(&mut self, offset: u64, address: u64, file_size: u64, memory_size: u64, flags: u32) {
        self.programs
            .push((1, flags, offset, address, file_size, memory_size));
    }

    fn dynamic(&mut self, offset: u64, address: u64, size: u64) {
        self.programs.push((2, 6, offset, address, size, size));
    }

    /// Append `data` at the next multiple of `align` and return its offset.
    fn append(&mut self, data: &[u8], align: usize) -> u64 {
        let align = align.max(1);
        let padded = self.bytes.len().div_ceil(align) * align;
        self.bytes.resize(padded, 0);
        self.bytes.extend_from_slice(data);
        padded as u64
    }

    fn finish(mut self, report: &[u8]) -> Result<Vec<u8>> {
        let mut shstrtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(self.sections.len() + 1);
        for section in &self.sections {
            if section.name.is_empty() {
                name_offsets.push(0u32);
                continue;
            }
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(section.name.as_bytes());
            shstrtab.push(0);
        }
        let shstrtab_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let shstrtab_offset = self.append(&shstrtab, 1);
        name_offsets.push(shstrtab_name);
        self.sections.push(SectionHeader {
            name: ".shstrtab".to_owned(),
            kind: SHT_STRTAB,
            flags: 0,
            address: 0,
            offset: shstrtab_offset,
            size: shstrtab.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        });
        ensure!(
            self.sections.len() < usize::from(SHN_LORESERVE),
            "derived image needs too many section headers"
        );
        ensure!(
            self.programs.len() <= 4096,
            "derived image needs too many program headers"
        );
        let narrow = |value: u64| -> Result<[u8; 4]> {
            Ok(u32::try_from(value)
                .context("derived image field exceeds 32 bits")?
                .to_le_bytes())
        };
        let mut table = Vec::with_capacity(self.sections.len() * 40);
        for (section, name) in self.sections.iter().zip(&name_offsets) {
            table.extend_from_slice(&name.to_le_bytes());
            table.extend_from_slice(&section.kind.to_le_bytes());
            table.extend_from_slice(&narrow(section.flags)?);
            table.extend_from_slice(&narrow(section.address)?);
            table.extend_from_slice(&narrow(section.offset)?);
            table.extend_from_slice(&narrow(section.size)?);
            table.extend_from_slice(&section.link.to_le_bytes());
            table.extend_from_slice(&section.info.to_le_bytes());
            table.extend_from_slice(&narrow(section.align)?);
            table.extend_from_slice(&narrow(section.entry_size)?);
        }
        let section_offset = self.append(&table, 4);
        let mut programs = Vec::with_capacity(self.programs.len() * 32);
        for &(kind, flags, offset, address, file_size, memory_size) in &self.programs {
            programs.extend_from_slice(&kind.to_le_bytes());
            programs.extend_from_slice(&narrow(offset)?);
            programs.extend_from_slice(&narrow(address)?);
            programs.extend_from_slice(&narrow(address)?);
            programs.extend_from_slice(&narrow(file_size)?);
            programs.extend_from_slice(&narrow(memory_size)?);
            programs.extend_from_slice(&flags.to_le_bytes());
            programs.extend_from_slice(&1u32.to_le_bytes());
        }
        let program_offset = self.append(&programs, 4);
        // ELF32 header: ET_EXEC, no entry, the new tables; e_flags (the
        // EABI version and float ABI) stay the object's.
        let (program_offset, section_offset) = (narrow(program_offset)?, narrow(section_offset)?);
        let header = &mut self.bytes;
        header[16..18].copy_from_slice(&2u16.to_le_bytes());
        header[24..28].copy_from_slice(&0u32.to_le_bytes());
        header[28..32].copy_from_slice(&program_offset);
        header[32..36].copy_from_slice(&section_offset);
        header[40..42].copy_from_slice(&52u16.to_le_bytes());
        header[42..44].copy_from_slice(&32u16.to_le_bytes());
        header[44..46].copy_from_slice(&(self.programs.len() as u16).to_le_bytes());
        header[46..48].copy_from_slice(&40u16.to_le_bytes());
        header[48..50].copy_from_slice(&(self.sections.len() as u16).to_le_bytes());
        header[50..52].copy_from_slice(&((self.sections.len() - 1) as u16).to_le_bytes());
        Ok(append_trailer(self.bytes, report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn formula(address: u64, mode: Option<Mode>, a: i64, p: u64) -> Formula {
        Formula {
            symbol: Resolved { address, mode },
            a,
            p,
            slot: Some(0x13008),
            got: 0x13000,
        }
    }

    fn applied(kind: u32, stored: u32, c: &Formula) -> Result<u32, String> {
        let stored = stored.to_le_bytes();
        let mut field = stored;
        let addend = implicit_addend(kind, &stored).unwrap();
        let c = Formula {
            symbol: c.symbol,
            a: addend,
            p: c.p,
            slot: c.slot,
            got: c.got,
        };
        apply(kind, &c, &stored, &mut field).map(|()| u32::from_le_bytes(field))
    }

    /// T32 words are two little-endian halfwords, first halfword first.
    fn t32(first: u16, second: u16) -> u32 {
        u32::from(first) | u32::from(second) << 16
    }

    /// A32 branch relocations (IHI 0044, table 4-10: ((S + A) | T) - P with
    /// the stored addend -8 that accounts for the PC reading ahead).
    #[test]
    fn a32_branches_take_their_stored_addend_and_switch_to_blx_for_thumb() {
        // bl with addend -8 (imm24 0xfffffe) at 0x10010 to an ARM function
        // at 0x10040: (0x10040 - 8 - 0x10010) >> 2 = 0xa.
        let arm = formula(0x10040, Some(Mode::Arm), 0, 0x10010);
        assert_eq!(applied(R_ARM_CALL, 0xebff_fffe, &arm), Ok(0xeb00_000a));
        // The same to a Thumb function at 0x10042 becomes blx with H set:
        // distance 0x2a, imm24 0xa, H 1.
        let thumb = formula(0x10042, Some(Mode::Thumb), 0, 0x10010);
        assert_eq!(applied(R_ARM_CALL, 0xebff_fffe, &thumb), Ok(0xfb00_000a));
        // blx to an ARM function becomes bl.
        assert_eq!(applied(R_ARM_CALL, 0xfaff_fffe, &arm), Ok(0xeb00_000a));
        // b and bne cannot change the instruction set.
        assert!(applied(R_ARM_JUMP24, 0xeaff_fffe, &thumb).is_err());
        assert!(applied(R_ARM_CALL, 0x1bff_fffe, &thumb).is_err());
        assert_eq!(applied(R_ARM_JUMP24, 0x1aff_fffe, &arm), Ok(0x1a00_000a));
        // A section symbol has no instruction set: the instruction stays.
        let label = formula(0x10040, None, 0, 0x10010);
        assert_eq!(applied(R_ARM_CALL, 0xebff_fffe, &label), Ok(0xeb00_000a));
        // Not a branch at the site.
        assert!(applied(R_ARM_CALL, 0xe1a0_0000, &arm).is_err());
        // Out of the 32 MiB range.
        let far = formula(0x0400_0000, Some(Mode::Arm), 0, 0x10010);
        assert!(applied(R_ARM_JUMP24, 0xeaff_fffe, &far).is_err());
    }

    /// T32 BL/BLX (table 4-13; encoding T1/T2 of BL in the Arm ARM: imm32 =
    /// SignExtend(S:I1:I2:imm10:imm11:0), I = NOT(J EOR S)).
    #[test]
    fn t32_calls_take_their_stored_addend_and_switch_to_blx_for_arm() {
        // bl with addend -4: f7ff fffe. At 0x10010 to Thumb 0x10040:
        // 0x10040 - 4 - 0x10010 = 0x2c: imm11 0x16, S 0, J1 J2 1.
        let thumb = formula(0x10040, Some(Mode::Thumb), 0, 0x10010);
        assert_eq!(
            applied(R_ARM_THM_CALL, t32(0xf7ff, 0xfffe), &thumb),
            Ok(t32(0xf000, 0xf816))
        );
        // To an ARM function from 0x10012: blx, from Align(P, 4) = 0x10010:
        // 0x10040 - 4 - 0x10010 = 0x2c, bit 12 of the second halfword clear.
        let arm = formula(0x10040, Some(Mode::Arm), 0, 0x10012);
        assert_eq!(
            applied(R_ARM_THM_CALL, t32(0xf7ff, 0xfffe), &arm),
            Ok(t32(0xf000, 0xe816))
        );
        // b.w (f7ff bffe) to ARM code needs a veneer.
        assert!(applied(R_ARM_THM_JUMP24, t32(0xf7ff, 0xbffe), &arm).is_err());
        assert_eq!(
            applied(R_ARM_THM_JUMP24, t32(0xf7ff, 0xbffe), &thumb),
            Ok(t32(0xf000, 0xb816))
        );
        // A backward call: 0x10000 - 4 - 0x10010 = -0x14.
        let back = formula(0x10000, Some(Mode::Thumb), 0, 0x10010);
        assert_eq!(
            applied(R_ARM_THM_CALL, t32(0xf7ff, 0xfffe), &back),
            Ok(t32(0xf7ff, 0xfff6))
        );
    }

    /// MOVW/MOVT pairs (tables 4-11 and 4-12) and data words (table 4-9).
    #[test]
    fn address_relocations_carry_the_thumb_bit() {
        // movw r0, #0 / movt r0, #0 against 0x12345678 + 4.
        let object = formula(0x1234_5678, None, 0, 0x10000);
        assert_eq!(
            applied(R_ARM_MOVW_ABS_NC, 0xe300_0004, &object),
            Ok(0xe305_067c)
        );
        assert_eq!(
            applied(R_ARM_MOVT_ABS, 0xe340_0000, &object),
            Ok(0xe341_0234)
        );
        // T32 movw r0 (f240 0000) / movt r0 (f2c0 0000) against 0x12345678:
        // imm4 5, i 0, imm3 6, imm8 0x78; imm4 1, i 0, imm3 2, imm8 0x34.
        assert_eq!(
            applied(R_ARM_THM_MOVW_ABS_NC, t32(0xf240, 0x0000), &object),
            Ok(t32(0xf245, 0x6078))
        );
        assert_eq!(
            applied(R_ARM_THM_MOVT_ABS, t32(0xf2c0, 0x0000), &object),
            Ok(t32(0xf2c1, 0x2034))
        );
        // A word naming a Thumb function has bit 0 set; MOVT does not.
        let thumb = formula(0x10040, Some(Mode::Thumb), 0, 0x20000);
        assert_eq!(applied(R_ARM_ABS32, 0, &thumb), Ok(0x10041));
        assert_eq!(applied(R_ARM_ABS32_NOI, 0, &thumb), Ok(0x10040));
        assert_eq!(applied(R_ARM_TARGET1, 8, &thumb), Ok(0x10049));
        assert_eq!(applied(R_ARM_REL32, 0, &thumb), Ok(0xffff_0041));
        // PREL31 keeps bit 31 of the stored word (an exidx entry).
        assert_eq!(applied(R_ARM_PREL31, 0x8000_0000, &thumb), Ok(0xffff_0041));
        // Not a MOVW at the site.
        assert!(applied(R_ARM_MOVW_ABS_NC, 0xe1a0_0000, &object).is_err());
        assert!(applied(R_ARM_THM_MOVW_ABS_NC, t32(0xf000, 0xf800), &object).is_err());
        // GOT forms: slot 0x13008, GOT origin 0x13000.
        assert_eq!(applied(R_ARM_GOT_BREL, 0, &object), Ok(8));
        assert_eq!(applied(R_ARM_GOT_PREL, 0, &object), Ok(0x3008));
        assert_eq!(applied(R_ARM_BASE_PREL, 0, &object), Ok(0x3000));
        // An unknown type is refused, with no addend read.
        assert_eq!(implicit_addend(200, &[0; 4]), None);
        assert!(apply(200, &object, &[0; 4], &mut [0; 4]).is_err());
    }

    /// The stubs: the A32 PLT entry of GNU ld and a T32 `movw; movt; ldr.w`.
    #[test]
    fn import_stubs_jump_through_their_slots() {
        // Stub at 0x12000, slot 0x13004: offset from stub + 8 is 0xffc.
        let code = stub_code(Mode::Arm, 0x12000, 0x13004).unwrap();
        assert_eq!(word_of(&code[0..]), 0xe28f_c600);
        assert_eq!(word_of(&code[4..]), 0xe28c_ca00);
        assert_eq!(word_of(&code[8..]), 0xe5bc_fffc);
        let code = stub_code(Mode::Thumb, 0x12000, 0x0001_3004).unwrap();
        // movw ip, #0x3004: imm4 3, i 0, imm3 0, imm8 4, Rd 12.
        assert_eq!(halves(&code[0..]), (0xf243, 0x0c04));
        // movt ip, #1.
        assert_eq!(halves(&code[4..]), (0xf2c0, 0x0c01));
        assert_eq!(halves(&code[8..]), (0xf8dc, 0xf000));
        assert!(stub_code(Mode::Arm, 0x13000, 0x12000).is_err());
    }

    /// Unresolved branches: A32 branches and T32 calls go to the A32
    /// marker; T32 jumps become `udf`.
    #[test]
    fn unresolved_branches_reach_the_marker_or_trap() {
        let mut field = 0xeaff_fffeu32.to_le_bytes();
        assert!(point_at_marker(R_ARM_JUMP24, &mut field, 0x10010, 0x14000));
        // (0x14000 - 0x10010 - 8) >> 2 = 0xffa.
        assert_eq!(u32::from_le_bytes(field), 0xea00_0ffa);
        let mut field = t32(0xf7ff, 0xfffe).to_le_bytes();
        assert!(point_at_marker(
            R_ARM_THM_CALL,
            &mut field,
            0x10012,
            0x14000
        ));
        // blx: bit 12 of the second halfword is clear, and the field holds
        // 0x14000 - Align(0x10012, 4) - 4, the distance from the PC the
        // instruction reads (place + 4, aligned down).
        assert_eq!(halves(&field).1 & 0x1000, 0);
        assert_eq!(
            implicit_addend(R_ARM_THM_CALL, &field),
            Some(0x14000 - 0x10010 - 4)
        );
        assert!(matches!(
            unresolved_branch(R_ARM_THM_JUMP24, &t32(0xf7ff, 0xbffe).to_le_bytes(), None),
            Some((R_ARM_THM_JUMP24, Unresolved::Trap))
        ));
        assert!(
            unresolved_branch(R_ARM_ABS32, &0xebff_fffeu32.to_le_bytes(), Some(b'a')).is_none()
        );
        // An unknown type: the mapping symbol at the site says how to read it.
        let bl = 0xebff_fffeu32.to_le_bytes();
        assert!(unresolved_branch(200, &bl, None).is_none());
        assert!(unresolved_branch(200, &bl, Some(b'd')).is_none());
        assert!(matches!(
            unresolved_branch(200, &bl, Some(b'a')),
            Some((R_ARM_CALL, Unresolved::Point))
        ));
        assert!(matches!(
            unresolved_branch(200, &t32(0xf7ff, 0xfffe).to_le_bytes(), Some(b't')),
            Some((R_ARM_THM_CALL, Unresolved::Point))
        ));
        let mut field = [0u8; 4];
        trap(R_ARM_THM_JUMP24, &mut field);
        assert_eq!(halves(&field), (0xde00, 0xde00));
        trap(R_ARM_CALL, &mut field);
        assert_eq!(word_of(&field), 0xe7f0_00f0);
    }
}
