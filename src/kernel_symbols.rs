//! Symbolication of Apple kernelcaches.
//!
//! Every name records where it came from and how far it can be trusted:
//!
//! * `observed`: read from a symbol table or a kernel structure that states
//!   the binding (`LC_SYMTAB`, `kmod_info` start/stop pointers);
//! * `inferred_high`: a structure located and validated against public XNU
//!   data (the `sysent` and `mach_trap_table` tables with their argument
//!   counts, MIG subsystems at a known base ID, `OSMetaClass` constructor
//!   calls whose arguments name the class);
//! * `inferred_medium`: structural names without a public name source (a
//!   vtable slot, an unnamed MIG routine, a call stub to a named target);
//! * `inferred_low`: names taken from panic and assertion format arguments.
//!
//! The analysis reads the collection through bounded positional reads. Code
//! is scanned once in fixed-size chunks with a small AArch64 constant
//! tracker (ADRP/ADR/ADD/MOVZ/MOVK/MOV/LDR) that records only call sites
//! whose arguments matter, so memory stays proportional to the findings,
//! not to the code size.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::kernelcache::{CPU_TYPE_ARM64, Evidence, Kernelcache, Status};
use crate::xnu_tables;

/// Bump when the analysis output changes so cached results are rebuilt.
/// 2: kmod_info start/stop at their packed offsets, `nosys` for sysent
/// entry 0, sound register tracking for loads, atomics and writeback.
/// 3: a panic-string name is given only to the one function that prints it.
/// 4: only name file-backed kmod_info records with a non-null address,
/// recognize IOKit class literals in validated executable __TEXT, and
/// extend the IOKit virtual method labels.
pub const ANALYSIS_VERSION: u32 = 4;
/// `kmod_info.start` and `.stop` (64-bit, `#pragma pack(4)`).
pub const KMOD_INFO_START: u64 = 180;
pub const KMOD_INFO_STOP: u64 = 188;
const SCAN_CHUNK: usize = 1 << 20;
const MAX_CANDIDATE_SLOTS: usize = 64 * 1024 * 1024;
/// Pages of executable address space one code scan steps over because they
/// have no file bytes (1 GiB). A segment may declare any size; without this
/// a declared range of 2^62 bytes is a scan that never ends.
const MAX_UNBACKED_PAGES: u64 = 1 << 18;
const MAX_CTOR_SITES: usize = 1 << 20;
const MAX_PANIC_SITES: usize = 1 << 20;
const MAX_GETMETA: usize = 1 << 20;
const MAX_VTABLE_SLOTS: usize = 4096;
const MAX_NAMES: usize = 4 * 1024 * 1024;
const MAX_STRING: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Observed,
    InferredHigh,
    InferredMedium,
    InferredLow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    SymbolTable,
    KmodInfo,
    Sysent,
    MachTrapTable,
    MigSubsystem,
    OsMetaClass,
    Vtable,
    PacDiscriminator,
    Stub,
    PanicString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameKind {
    Function,
    Data,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelName {
    pub address: u64,
    pub name: String,
    pub kind: NameKind,
    pub source: NameSource,
    pub confidence: Confidence,
    /// Bundle identifier of the image holding the address.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub image: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Syscall {
    pub number: usize,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    pub handler: u64,
    pub arg_count: u16,
    pub arg_bytes: u16,
    pub return_type: u32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub munger: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallTable {
    pub address: u64,
    pub entry_size: u64,
    pub count: usize,
    /// Entries whose handler is the shared reserved-number handler.
    pub reserved_handler: Option<u64>,
    pub entries: Vec<Syscall>,
    pub status: Status,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachTrap {
    pub number: usize,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    pub handler: u64,
    pub arg_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachTrapTable {
    pub address: u64,
    pub entry_size: u64,
    pub count: usize,
    pub invalid_handler: u64,
    pub entries: Vec<MachTrap>,
    pub status: Status,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigRoutine {
    pub id: u32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub stub: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub implementation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigSubsystem {
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    pub server: u64,
    pub start: u32,
    pub end: u32,
    pub max_size: u32,
    /// `classic` (40-byte routine descriptors) or `kern` (16-byte).
    pub layout: String,
    pub routines: Vec<MigRoutine>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub image: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualMethod {
    pub slot: usize,
    /// `vtable + 8 * slot`; not stored.
    #[serde(skip, default)]
    pub slot_address: u64,
    pub target: u64,
    pub name: String,
    /// True when the parent has the same target and diversity in this slot.
    pub inherited: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pac_diversity: Option<u16>,
    /// Known mangled name whose `ptrauth_string_discriminator` equals the
    /// slot's diversity and agrees with its class lineage, when unambiguous.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub discriminator_match: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IokitClass {
    pub name: String,
    pub metaclass: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub super_metaclass: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub superclass: Option<String>,
    pub size: u64,
    pub constructor_call: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub get_meta_class: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub vtable: Option<u64>,
    /// Number of vtable slots.
    #[serde(default)]
    pub slot_count: usize,
    /// The slots this class introduces or overrides, by slot. Inherited
    /// slots are omitted; see [`KernelAnalysis::vtable_methods`].
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub methods: Vec<VirtualMethod>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub image: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KextEntry {
    pub bundle_id: String,
    pub kmod_info: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub stop: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub code_bytes: u64,
    pub instructions: u64,
    pub direct_calls: u64,
    pub stubs_resolved: u64,
    pub constructor_sites: usize,
    pub fixup_slots_tested: u64,
    pub elapsed_ms: u64,
}

/// One section of the analysis with its own status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Part {
    pub name: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelAnalysis {
    pub version: u32,
    pub status: Status,
    pub architecture: String,
    pub parts: Vec<Part>,
    pub names: Vec<KernelName>,
    pub syscalls: Option<SyscallTable>,
    pub mach_traps: Option<MachTrapTable>,
    pub mig: Vec<MigSubsystem>,
    pub classes: Vec<IokitClass>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub metaclass_constructor: Option<u64>,
    pub kexts: Vec<KextEntry>,
    pub stats: ScanStats,
    pub warnings: Vec<String>,
}

impl KernelAnalysis {
    /// Names sorted by address, first name per address and source.
    pub fn names_in(&self, start: u64, end: u64) -> impl Iterator<Item = &KernelName> {
        let first = self.names.partition_point(|name| name.address < start);
        self.names[first..]
            .iter()
            .take_while(move |name| name.address < end)
    }

    /// Every vtable slot of class `index` (at most `limit`), with inherited
    /// slots taken from the nearest ancestor that defines them.
    pub fn vtable_methods(&self, index: usize, limit: usize) -> Vec<VirtualMethod> {
        let by_name: HashMap<&str, usize> = self
            .classes
            .iter()
            .enumerate()
            .map(|(index, class)| (class.name.as_str(), index))
            .collect();
        let class = &self.classes[index];
        let mut lineage = vec![index];
        let mut current = class.superclass.as_deref();
        while let Some(name) = current {
            let Some(&parent) = by_name.get(name) else {
                break;
            };
            if lineage.contains(&parent) || lineage.len() > 64 {
                break;
            }
            lineage.push(parent);
            current = self.classes[parent].superclass.as_deref();
        }
        let mut methods = Vec::new();
        for slot in 0..class.slot_count.min(limit) {
            let found = lineage.iter().enumerate().find_map(|(depth, &owner)| {
                let methods = &self.classes[owner].methods;
                methods
                    .binary_search_by_key(&slot, |method| method.slot)
                    .ok()
                    .map(|position| (depth, &methods[position]))
            });
            if let Some((depth, method)) = found {
                let mut method = method.clone();
                method.inherited = depth > 0;
                method.slot_address = class.vtable.unwrap_or_default() + 8 * slot as u64;
                methods.push(method);
            }
        }
        methods
    }

    pub fn name_at(&self, address: u64) -> Option<&KernelName> {
        let first = self.names.partition_point(|name| name.address < address);
        self.names.get(first).filter(|name| name.address == address)
    }
}

// ---------------------------------------------------------------------------
// AArch64 instruction patterns.

const RET: u32 = 0xd65f_03c0;
const RETAA: u32 = 0xd65f_0bff;
const RETAB: u32 = 0xd65f_0fff;
const PACIBSP: u32 = 0xd503_237f;
const PACIASP: u32 = 0xd503_233f;
const BR_X16: u32 = 0xd61f_0200;
const BRAA_X16_X17: u32 = 0xd71f_0a11;
const LDR_X16_X17: u32 = 0xf940_0230;

fn sign_extend(value: u64, bits: u32) -> i64 {
    ((value << (64 - bits)) as i64) >> (64 - bits)
}

fn adrp(insn: u32, pc: u64) -> Option<(usize, u64)> {
    if insn & 0x9f00_0000 != 0x9000_0000 {
        return None;
    }
    let immlo = u64::from((insn >> 29) & 3);
    let immhi = u64::from((insn >> 5) & 0x7ffff);
    let imm = sign_extend((immhi << 2) | immlo, 21) << 12;
    Some(((insn & 31) as usize, (pc & !0xfff).wrapping_add(imm as u64)))
}

fn adr(insn: u32, pc: u64) -> Option<(usize, u64)> {
    if insn & 0x9f00_0000 != 0x1000_0000 {
        return None;
    }
    let immlo = u64::from((insn >> 29) & 3);
    let immhi = u64::from((insn >> 5) & 0x7ffff);
    let imm = sign_extend((immhi << 2) | immlo, 21);
    Some(((insn & 31) as usize, pc.wrapping_add(imm as u64)))
}

/// `ADD Xd, Xn, #imm{, LSL #12}`: (d, n, imm).
fn add_imm64(insn: u32) -> Option<(usize, usize, u64)> {
    if insn & 0xff80_0000 != 0x9100_0000 {
        return None;
    }
    let shift = if insn & (1 << 22) != 0 { 12 } else { 0 };
    Some((
        (insn & 31) as usize,
        ((insn >> 5) & 31) as usize,
        u64::from((insn >> 10) & 0xfff) << shift,
    ))
}

/// `LDR Xt, [Xn, #imm]` (unsigned offset): (t, n, byte offset).
fn ldr_imm64(insn: u32) -> Option<(usize, usize, u64)> {
    if insn & 0xffc0_0000 != 0xf940_0000 {
        return None;
    }
    Some((
        (insn & 31) as usize,
        ((insn >> 5) & 31) as usize,
        u64::from((insn >> 10) & 0xfff) * 8,
    ))
}

fn bl_target(insn: u32, pc: u64) -> Option<u64> {
    (insn & 0xfc00_0000 == 0x9400_0000)
        .then(|| pc.wrapping_add((sign_extend(u64::from(insn & 0x03ff_ffff), 26) * 4) as u64))
}

fn b_target(insn: u32, pc: u64) -> Option<u64> {
    (insn & 0xfc00_0000 == 0x1400_0000)
        .then(|| pc.wrapping_add((sign_extend(u64::from(insn & 0x03ff_ffff), 26) * 4) as u64))
}

fn is_return(insn: u32) -> bool {
    matches!(insn, RET | RETAA | RETAB)
}

fn is_indirect_branch(insn: u32) -> bool {
    // BR, BRAA/BRAB/BRAAZ/BRABZ (not BLR variants).
    insn & 0xffff_fc1f == 0xd61f_0000 || insn & 0xfeff_f800 == 0xd61f_0800
}

/// True for load/store encodings that do not write their bits 0..=4
/// register (stores and prefetches).
#[cfg(test)]
fn is_store(insn: u32) -> bool {
    load_store_writes(insn).is_some_and(|written| !written.contains(&Some((insn & 31) as usize)))
}

/// The general registers a load/store instruction may write (Arm ARM C4.1.4
/// "Loads and Stores"), or `None` when `insn` is not a load or store. Over-
/// approximates: forgetting a register only loses a constant, keeping a
/// written one would invent a wrong constant.
///
/// * every load into a general register writes Rt (and Rt2 for pairs),
///   including the sign-extending LDRS* forms (opc = 1x) that a single
///   L bit test misses; PRFM (size 11, opc 10) writes nothing;
/// * exclusive, ordered, compare-and-swap (bits 29..=28 = 00) may write Rt,
///   Rt2 and the status/compare register Rs;
/// * atomic memory operations (LDADD, SWP, ...) write Rt;
/// * pre- and post-indexed forms and LDRAA/LDRAB with W write back Rn.
fn load_store_writes(insn: u32) -> Option<[Option<usize>; 4]> {
    if insn & 0x0a00_0000 != 0x0800_0000 {
        return None;
    }
    let rt = (insn & 31) as usize;
    let rn = ((insn >> 5) & 31) as usize;
    let rt2 = ((insn >> 10) & 31) as usize;
    let rs = ((insn >> 16) & 31) as usize;
    let simd = insn & (1 << 26) != 0;
    let gpr = |register: usize| (!simd).then_some(register);
    let mut written = [None; 4];
    match (insn >> 28) & 3 {
        // Exclusive, ordered and compare-and-swap forms.
        // With V set: SIMD structure loads/stores, which may write back Rn.
        0b00 => {
            written = [gpr(rt), gpr(rt2), Some(rs), simd.then_some(rn)];
        }
        // Load literal (the caller tracks LDR Xt, label itself); with bit
        // 24 set, LDAPR/STLR unscaled and memory-tag forms (STG may write
        // back Rn).
        0b01 => {
            written[0] = gpr(rt);
            if insn & (1 << 24) != 0 {
                written[2] = Some(rn);
            }
        }
        // Load/store pairs: bits 24..=23 = 01 post-index, 11 pre-index.
        0b10 => {
            let load = insn & (1 << 22) != 0;
            if load {
                written[0] = gpr(rt);
                written[1] = gpr(rt2);
            }
            if matches!((insn >> 23) & 3, 0b01 | 0b11) {
                written[2] = Some(rn);
            }
        }
        // Single register forms.
        _ => {
            let size = insn >> 30;
            let opc = (insn >> 22) & 3;
            let unsigned_offset = insn & (1 << 24) != 0;
            let register_form = insn & (1 << 21) != 0;
            let low = (insn >> 10) & 3;
            if !unsigned_offset && register_form && low & 1 != 0 && !simd && size == 3 {
                // LDRAA/LDRAB: always a load; bit 11 is writeback.
                written[0] = Some(rt);
                if low & 2 != 0 {
                    written[2] = Some(rn);
                }
            } else if !unsigned_offset && register_form && low == 0 {
                // Atomic memory operations write the old value to Rt.
                written[0] = gpr(rt);
            } else {
                let prefetch = !simd && size == 3 && opc == 2;
                if opc != 0 && !prefetch {
                    written[0] = gpr(rt);
                }
                // Unscaled 00 and unprivileged 10 do not write back.
                if !unsigned_offset && !register_form && low & 1 != 0 {
                    written[2] = Some(rn);
                }
            }
        }
    }
    Some(written)
}

/// Registers known to hold constants during a straight-line scan.
#[derive(Clone)]
struct Registers {
    values: [Option<u64>; 32],
}

impl Registers {
    fn new() -> Self {
        Self { values: [None; 32] }
    }

    fn clear(&mut self) {
        self.values = [None; 32];
    }

    fn get(&self, register: usize) -> Option<u64> {
        if register == 31 {
            None
        } else {
            self.values[register]
        }
    }

    fn set(&mut self, register: usize, value: Option<u64>) {
        if register < 31 {
            self.values[register] = value;
        }
    }

    fn clobber_call(&mut self) {
        for value in &mut self.values[..19] {
            *value = None;
        }
        self.values[30] = None;
    }
}

#[derive(Debug, Clone, Copy)]
struct CallSite {
    site: u64,
    target: u64,
    function: u64,
    args: [Option<u64>; 4],
    /// The first outgoing stack argument word, `[SP, #0]`.
    stack0: Option<u64>,
}

/// Constants stored to the first outgoing stack argument words.
struct StackSlots([Option<u64>; 8]);

impl StackSlots {
    fn clear(&mut self) {
        self.0 = [None; 8];
    }

    fn set(&mut self, offset: u64, value: Option<u64>) {
        if offset % 8 == 0
            && let Some(slot) = self.0.get_mut((offset / 8) as usize)
        {
            *slot = value;
        }
    }
}

fn is_bti(insn: u32) -> bool {
    // HINT #32..#38 with bits 6..7 selecting c, j or jc.
    insn & 0xffff_ff3f == 0xd503_241f && insn != 0xd503_241f
}

// ---------------------------------------------------------------------------
// Analysis.

struct Analyzer<'a> {
    cache: &'a Kernelcache,
    names: Vec<KernelName>,
    warnings: Vec<String>,
    parts: Vec<Part>,
    stats: ScanStats,
    stub_memo: HashMap<u64, Option<u64>>,
}

impl<'a> Analyzer<'a> {
    fn image_id(&self, address: u64) -> Option<String> {
        self.cache
            .image_for(address)
            .map(|image| image.bundle_id.clone())
    }

    fn push_name(
        &mut self,
        address: u64,
        name: String,
        kind: NameKind,
        source: NameSource,
        confidence: Confidence,
    ) {
        if self.names.len() >= MAX_NAMES || address == 0 || name.is_empty() {
            return;
        }
        let image = self.image_id(address);
        self.names.push(KernelName {
            address,
            name,
            kind,
            source,
            confidence,
            image,
        });
    }

    fn string_at(&self, address: u64) -> Option<String> {
        if self.cache.is_executable(address) {
            return None;
        }
        let mut bytes = [0u8; MAX_STRING];
        let mut length = MAX_STRING;
        while length >= 8 && self.cache.read_va(address, &mut bytes[..length]).is_err() {
            length /= 2;
        }
        if length < 8 && self.cache.read_va(address, &mut bytes[..1]).is_err() {
            return None;
        }
        let end = bytes[..length].iter().position(|&b| b == 0)?;
        let text = std::str::from_utf8(&bytes[..end]).ok()?;
        (!text.is_empty() && text.bytes().all(|b| (0x20..0x7f).contains(&b)))
            .then(|| text.to_owned())
    }

    /// A cheap prefilter for panic and assertion formats that name their
    /// function: the string starts with `%s`, `"%s` or `[%s`.
    fn looks_like_format(&self, address: u64) -> bool {
        let mut prefix = [0u8; 3];
        self.cache.read_va(address, &mut prefix).is_ok()
            && (prefix.starts_with(b"%s") || prefix == *b"\"%s" || prefix == *b"[%s")
    }

    /// The target of a call stub at `address`, through its GOT slot.
    fn stub_target(&mut self, address: u64) -> Option<u64> {
        if let Some(known) = self.stub_memo.get(&address) {
            return *known;
        }
        let resolved = self.decode_stub(address);
        // Only stubs are remembered: most call targets are ordinary
        // functions, and remembering those would grow with the code size.
        if resolved.is_some() {
            self.stats.stubs_resolved += 1;
            if self.stub_memo.len() < 1 << 18 {
                self.stub_memo.insert(address, resolved);
            }
        }
        resolved
    }

    fn decode_stub(&self, address: u64) -> Option<u64> {
        let mut bytes = [0u8; 16];
        self.cache.read_va(address, &mut bytes).ok()?;
        let word =
            |index: usize| u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
        let (register, page) = adrp(word(0), address)?;
        let slot = if register == 16 {
            let (t, n, offset) = ldr_imm64(word(1))?;
            (t == 16 && n == 16 && word(2) == BR_X16).then(|| page.wrapping_add(offset))?
        } else if register == 17 {
            let (d, n, offset) = add_imm64(word(1))?;
            (d == 17 && n == 17 && word(2) == LDR_X16_X17 && word(3) == BRAA_X16_X17)
                .then(|| page.wrapping_add(offset))?
        } else {
            return None;
        };
        self.cache.code_pointer(slot)
    }

    // -- code scan ----------------------------------------------------------

    fn scan_code(&mut self) -> (Vec<CallSite>, Vec<CallSite>, Vec<(u64, u64)>) {
        let mut ctor_sites = Vec::new();
        let mut panic_sites = Vec::new();
        let mut getmeta = Vec::new();
        let ranges: Vec<(u64, u64)> = self.cache.executable_ranges().to_vec();
        let mut buffer = vec![0u8; SCAN_CHUNK];
        let mut registers = Registers::new();
        let mut stack = StackSlots([None; 8]);
        let mut unbacked = 0u64;
        'ranges: for (start, end) in ranges {
            let mut chunk_start = start & !3;
            registers.clear();
            let mut function = chunk_start;
            let mut boundary = true;
            let mut window = [0u32; 3];
            while chunk_start < end {
                let length = ((end - chunk_start) as usize).min(SCAN_CHUNK) & !3;
                if length == 0 {
                    break;
                }
                if !self
                    .cache
                    .read_scan_chunk(chunk_start, &mut buffer[..length])
                {
                    // Unbacked (zero-fill) or split mapping: skip one page.
                    unbacked += 1;
                    let next = chunk_start
                        .checked_add(0x1000)
                        .filter(|_| unbacked <= MAX_UNBACKED_PAGES);
                    let Some(next) = next else {
                        self.warnings.push(format!(
                            "the code scan stopped at 0x{chunk_start:x}: more than \
                             {MAX_UNBACKED_PAGES} pages of executable address space have no \
                             file bytes"
                        ));
                        break 'ranges;
                    };
                    chunk_start = next;
                    registers.clear();
                    continue;
                }
                self.stats.code_bytes += length as u64;
                for (index, word) in buffer[..length].chunks_exact(4).enumerate() {
                    let insn = u32::from_le_bytes(word.try_into().unwrap());
                    let pc = chunk_start + index as u64 * 4;
                    self.stats.instructions += 1;
                    if boundary && insn != 0 && insn != 0xd503_201f {
                        function = pc;
                        boundary = false;
                    }
                    // Landing pads and return-address signing open a
                    // function: BTI c/j/jc, PACIBSP/PACIASP (unless they
                    // follow a BTI that already did).
                    if is_bti(insn) {
                        function = pc;
                        boundary = false;
                        registers.clear();
                        stack.clear();
                    } else if (insn == PACIBSP || insn == PACIASP) && !is_bti(window[2]) {
                        function = pc;
                        registers.clear();
                        stack.clear();
                    }
                    window = [window[1], window[2], insn];
                    // getMetaClass: [BTI c;] ADRP x0; ADD x0, x0, #lo; RET at
                    // a function start.
                    if is_return(insn)
                        && let Some((0, page)) = adrp(window[0], pc.wrapping_sub(8))
                        && let Some((0, 0, low)) = add_imm64(window[1])
                        && (function == pc.wrapping_sub(8) || function == pc.wrapping_sub(12))
                        && getmeta.len() < MAX_GETMETA
                    {
                        getmeta.push((function, page.wrapping_add(low)));
                    }
                    // Outgoing stack arguments (Darwin passes variadic
                    // arguments on the stack): STR/STP Xt, [SP, #imm].
                    if insn & 0xffc0_03e0 == 0xf900_03e0 {
                        let offset = u64::from((insn >> 10) & 0xfff) * 8;
                        stack.set(offset, registers.get((insn & 31) as usize));
                    } else if insn & 0xffc0_03e0 == 0xa900_03e0 {
                        let offset = sign_extend(u64::from((insn >> 15) & 0x7f), 7) * 8;
                        if offset >= 0 {
                            let offset = offset as u64;
                            stack.set(offset, registers.get((insn & 31) as usize));
                            stack.set(offset + 8, registers.get(((insn >> 10) & 31) as usize));
                        }
                    }
                    if let Some((d, value)) = adrp(insn, pc).or_else(|| adr(insn, pc)) {
                        registers.set(d, Some(value));
                    } else if let Some((d, n, imm)) = add_imm64(insn) {
                        let value = registers.get(n).map(|base| base.wrapping_add(imm));
                        registers.set(d, value);
                    } else if let Some((t, n, offset)) = ldr_imm64(insn) {
                        let value = registers
                            .get(n)
                            .and_then(|base| self.cache.pointer_target(base.wrapping_add(offset)));
                        registers.set(t, value);
                    } else if insn & 0xff00_0000 == 0x5800_0000 {
                        // LDR Xt, label: a literal pool pointer.
                        let offset = sign_extend(u64::from((insn >> 5) & 0x7ffff), 19) * 4;
                        let value = self.cache.pointer_target(pc.wrapping_add(offset as u64));
                        registers.set((insn & 31) as usize, value);
                    } else if insn & 0x3b00_0000 == 0x1800_0000 {
                        // Other literal loads write Rt without a pointer.
                        registers.set((insn & 31) as usize, None);
                    } else if insn & 0x7f80_0000 == 0x5280_0000 {
                        // MOVZ (32/64): imm16 << hw*16.
                        let hw = (insn >> 21) & 3;
                        let value = u64::from((insn >> 5) & 0xffff) << (hw * 16);
                        registers.set((insn & 31) as usize, Some(value));
                    } else if insn & 0x7f80_0000 == 0x7280_0000 {
                        // MOVK: keep the other halfwords.
                        let d = (insn & 31) as usize;
                        let hw = (insn >> 21) & 3;
                        let value = registers.get(d).map(|old| {
                            (old & !(0xffff << (hw * 16)))
                                | (u64::from((insn >> 5) & 0xffff) << (hw * 16))
                        });
                        registers.set(d, value);
                    } else if insn & 0x7fe0_ffe0 == 0x2a00_03e0 {
                        // MOV Wd/Xd, Wm/Xm (ORR with the zero register).
                        let m = ((insn >> 16) & 31) as usize;
                        let value = if m == 31 { Some(0) } else { registers.get(m) };
                        // MOV Wd, Wm zero-extends the low 32 bits.
                        let value = if insn & (1 << 31) == 0 {
                            value.map(|value| value & 0xffff_ffff)
                        } else {
                            value
                        };
                        registers.set((insn & 31) as usize, value);
                    } else if let Some(target) = bl_target(insn, pc) {
                        self.stats.direct_calls += 1;
                        let args = [
                            registers.get(0),
                            registers.get(1),
                            registers.get(2),
                            registers.get(3),
                        ];
                        let resolved = self.stub_target(target).unwrap_or(target);
                        let site = CallSite {
                            site: pc,
                            target: resolved,
                            function,
                            args,
                            stack0: stack.0[0],
                        };
                        if args[0].is_some()
                            && args[1].is_some()
                            && args[3].is_some_and(|size| (1..=0x10_0000).contains(&size))
                            && ctor_sites.len() < MAX_CTOR_SITES
                        {
                            ctor_sites.push(site);
                        }
                        if args[0].is_some()
                            && (args[1].is_some() || site.stack0.is_some())
                            && panic_sites.len() < MAX_PANIC_SITES
                            && self.looks_like_format(args[0].unwrap_or_default())
                        {
                            panic_sites.push(site);
                        }
                        registers.clobber_call();
                        stack.clear();
                    } else if is_return(insn)
                        || b_target(insn, pc).is_some()
                        || is_indirect_branch(insn)
                    {
                        registers.clear();
                        stack.clear();
                        boundary = true;
                    } else if insn & 0xfeff_f800 == 0xd63f_0800 || insn & 0xfffffc1f == 0xd63f_0000
                    {
                        // BLR / BLRAA family.
                        registers.clobber_call();
                    } else if let Some(written) = load_store_writes(insn) {
                        // Loads, atomics, exclusives and writeback forms.
                        for register in written.into_iter().flatten() {
                            registers.set(register, None);
                        }
                    } else {
                        // Any other instruction may write its bits 0..=4
                        // register; forget it.
                        registers.set((insn & 31) as usize, None);
                    }
                }
                chunk_start += length as u64;
            }
        }
        self.stats.constructor_sites = ctor_sites.len();
        (ctor_sites, panic_sites, getmeta)
    }

    // -- data tables --------------------------------------------------------

    fn find_sysent(&mut self) -> Option<SyscallTable> {
        let cache = self.cache;
        let mut found = None;
        let mut tested = 0u64;
        cache.for_each_candidate_slot(MAX_CANDIDATE_SLOTS, |slot| {
            if found.is_some() {
                return;
            }
            tested += 1;
            for (entry_size, return_at, munge) in [(24u64, 16u64, true), (16, 8, false)] {
                if probe_sysent(cache, slot, entry_size, return_at) {
                    found = Some((slot, entry_size, return_at, munge));
                    return;
                }
            }
        });
        self.stats.fixup_slots_tested += tested;
        let (base, entry_size, return_at, munge) = found?;
        let mut entries = Vec::new();
        let mut handlers: HashMap<u64, usize> = HashMap::new();
        for number in 0..1024usize {
            let at = base + number as u64 * entry_size;
            let Some(handler) = cache.code_pointer(at) else {
                break;
            };
            let (Some(return_type), Some(packed)) = (
                cache.u32_va(at + return_at),
                cache.u32_va(at + return_at + 4),
            ) else {
                break;
            };
            let arg_count = (packed & 0xffff) as u16;
            let arg_bytes = (packed >> 16) as u16;
            if return_type > 7 || arg_count > 16 {
                break;
            }
            *handlers.entry(handler).or_default() += 1;
            entries.push(Syscall {
                number,
                name: xnu_tables::syscall_name(number).map(str::to_owned),
                handler,
                arg_count,
                arg_bytes,
                return_type,
                munger: munge.then(|| cache.pointer_target(at + 8)).flatten(),
            });
        }
        // The reserved-number handler (`enosys`) serves the most entries.
        let reserved = handlers
            .iter()
            .max_by_key(|(_, count)| **count)
            .filter(|(_, count)| **count >= 8)
            .map(|(handler, _)| *handler);
        let transcribed = xnu_tables::SYSCALLS.len();
        let status = if entries.len() + 16 >= transcribed {
            Status::Complete
        } else {
            Status::Partial
        };
        // syscalls.master binds number 0 (the indirect syscall) to `nosys`,
        // so its handler is `nosys`, not a function named `syscall`. A
        // handler that serves more than one number is a shared placeholder
        // (`nosys`, `enosys`, or a configured-out call), never the one call
        // a transcribed name would claim.
        let nosys = entries.first().map(|entry| entry.handler);
        for entry in &entries {
            if entry.number == 0
                || Some(entry.handler) == reserved
                || Some(entry.handler) == nosys
                || handlers.get(&entry.handler).is_some_and(|&count| count > 1)
            {
                continue;
            }
            if let Some(name) = &entry.name {
                self.push_name(
                    entry.handler,
                    format!("_{name}"),
                    NameKind::Function,
                    NameSource::Sysent,
                    Confidence::InferredHigh,
                );
            }
        }
        if let Some(nosys) = nosys {
            self.push_name(
                nosys,
                "_nosys".into(),
                NameKind::Function,
                NameSource::Sysent,
                Confidence::InferredMedium,
            );
        }
        if let Some(reserved) = reserved.filter(|&reserved| Some(reserved) != nosys) {
            self.push_name(
                reserved,
                "_enosys".into(),
                NameKind::Function,
                NameSource::Sysent,
                Confidence::InferredMedium,
            );
        }
        self.push_name(
            base,
            "_sysent".into(),
            NameKind::Data,
            NameSource::Sysent,
            Confidence::InferredHigh,
        );
        Some(SyscallTable {
            address: base,
            entry_size,
            count: entries.len(),
            reserved_handler: reserved,
            entries,
            status,
            evidence: format!(
                "entries 1..=7 match the argument counts and return types of exit, fork, read, \
                 write, open, close and wait4; {transcribed} names are transcribed from \
                 syscalls.master"
            ),
        })
    }

    fn find_mach_traps(&mut self) -> Option<MachTrapTable> {
        let cache = self.cache;
        let mut found = None;
        cache.for_each_candidate_slot(MAX_CANDIDATE_SLOTS, |slot| {
            if found.is_some() {
                return;
            }
            // The handler is the second field: the entry starts 8 bytes
            // before a pointer slot.
            let Some(base) = slot.checked_sub(8) else {
                return;
            };
            for entry_size in [24u64, 32, 40] {
                if probe_traps(cache, base, entry_size) {
                    found = Some((base, entry_size));
                    return;
                }
            }
        });
        let (base, entry_size) = found?;
        let invalid = cache.code_pointer(base + 8)?;
        let mut entries = Vec::new();
        for number in 0..xnu_tables::MACH_TRAP_COUNT {
            let at = base + number as u64 * entry_size;
            let (Some(handler), Some(arg_count)) =
                (cache.code_pointer(at + 8), trap_arg_count(cache, at))
            else {
                break;
            };
            entries.push(MachTrap {
                number,
                name: xnu_tables::mach_trap(number).map(|(name, _)| name.to_owned()),
                handler,
                arg_count,
            });
        }
        let status = if entries.len() == xnu_tables::MACH_TRAP_COUNT {
            Status::Complete
        } else {
            Status::Partial
        };
        for entry in &entries {
            if entry.handler == invalid {
                continue;
            }
            if let Some(name) = &entry.name {
                self.push_name(
                    entry.handler,
                    format!("_{name}"),
                    NameKind::Function,
                    NameSource::MachTrapTable,
                    Confidence::InferredHigh,
                );
            }
        }
        self.push_name(
            invalid,
            "_kern_invalid".into(),
            NameKind::Function,
            NameSource::MachTrapTable,
            Confidence::InferredHigh,
        );
        self.push_name(
            base,
            "_mach_trap_table".into(),
            NameKind::Data,
            NameSource::MachTrapTable,
            Confidence::InferredHigh,
        );
        Some(MachTrapTable {
            address: base,
            entry_size,
            count: entries.len(),
            invalid_handler: invalid,
            entries,
            status,
            evidence: "entries 0..=9 share one handler with no arguments, trap 26..=29 take no \
                       arguments and mach_msg_trap (31) takes 7, as in syscall_sw.c"
                .into(),
        })
    }

    fn find_mig(&mut self) -> Vec<MigSubsystem> {
        let cache = self.cache;
        let mut found = Vec::new();
        cache.for_each_candidate_slot(MAX_CANDIDATE_SLOTS, |slot| {
            if found.len() >= 4096 {
                return;
            }
            if let Some(subsystem) = probe_mig(cache, slot) {
                found.push(subsystem);
            }
        });
        for subsystem in &mut found {
            subsystem.image = self.image_id(subsystem.address);
        }
        for subsystem in &found {
            let prefix = subsystem
                .name
                .clone()
                .unwrap_or_else(|| format!("mig_{}", subsystem.start));
            self.push_name(
                subsystem.address,
                format!("_{prefix}_subsystem"),
                NameKind::Data,
                NameSource::MigSubsystem,
                Confidence::InferredMedium,
            );
            self.push_name(
                subsystem.server,
                format!("_{prefix}_server"),
                NameKind::Function,
                NameSource::MigSubsystem,
                Confidence::InferredMedium,
            );
            for routine in &subsystem.routines {
                let (label, confidence) = match &routine.name {
                    Some(name) => (name.clone(), Confidence::InferredHigh),
                    None => (
                        format!("{prefix}_{}", routine.id),
                        Confidence::InferredMedium,
                    ),
                };
                if let Some(stub) = routine.stub {
                    self.push_name(
                        stub,
                        format!("__X{label}"),
                        NameKind::Function,
                        NameSource::MigSubsystem,
                        confidence,
                    );
                }
                if let Some(implementation) = routine.implementation {
                    self.push_name(
                        implementation,
                        format!("_{label}"),
                        NameKind::Function,
                        NameSource::MigSubsystem,
                        confidence,
                    );
                }
            }
        }
        found
    }

    fn kmod_entries(&mut self) -> (Vec<KextEntry>, usize) {
        let cache = self.cache;
        let mut entries = Vec::new();
        let mut incomplete = 0;
        for image in &cache.images {
            let partial_module =
                image.evidence == Evidence::MergedPrelink && image.status != Status::Complete;
            // Interface-only extensions can explicitly record a null pointer.
            let Some(info) = image.kmod_info.filter(|&address| address != 0) else {
                incomplete += usize::from(partial_module);
                continue;
            };
            // struct kmod_info (libkern/libkern/kmod.h) is declared under
            // `#pragma pack(push, 4)`: next 0, info_version 8, id 12,
            // name[64] 16, version[64] 80, reference_count 144,
            // reference_list 148, address 156, size 164, hdr_size 172,
            // start 180, stop 188 (sizeof 196, as kmod_info_64_v1_t).
            // Check the entire address range before adding any field offsets.
            let mut record = [0u8; KMOD_INFO_STOP as usize + 8];
            if !cache.read_kmod_info(info, &mut record) {
                incomplete += 1;
                continue;
            }
            incomplete += usize::from(partial_module);
            let text = |offset: usize| {
                let bytes = &record[offset..offset + 64];
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(64);
                std::str::from_utf8(&bytes[..end])
                    .ok()
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned)
            };
            // A merged record can be readable while its code interval is
            // missing or contradicted by one of these pointers. Keep the
            // metadata, but do not name another module's code for this one.
            let entry_point = |offset| {
                if partial_module {
                    return None;
                }
                cache.code_pointer(info.checked_add(offset)?)
            };
            let entry = KextEntry {
                bundle_id: image.bundle_id.clone(),
                kmod_info: info,
                name: text(16),
                version: text(80),
                start: entry_point(KMOD_INFO_START),
                stop: entry_point(KMOD_INFO_STOP),
            };
            entries.push(entry);
        }
        // With chained fixups code_pointer returns only a decoded slot.
        // The record address is observed even when a callable address
        // depends on the inferred local collection level.
        let entry_confidence = if matches!(
            cache.fixup_summary,
            crate::kernelcache::FixupSummary::Chained {
                inferred_local_level: Some(_),
                ..
            }
        ) {
            Confidence::InferredHigh
        } else {
            Confidence::Observed
        };
        for entry in &entries {
            if let Some(start) = entry.start {
                self.push_name(
                    start,
                    format!("{}::kmod_start", entry.bundle_id),
                    NameKind::Function,
                    NameSource::KmodInfo,
                    entry_confidence,
                );
            }
            if let Some(stop) = entry.stop {
                self.push_name(
                    stop,
                    format!("{}::kmod_stop", entry.bundle_id),
                    NameKind::Function,
                    NameSource::KmodInfo,
                    entry_confidence,
                );
            }
            self.push_name(
                entry.kmod_info,
                format!("{}::kmod_info", entry.bundle_id),
                NameKind::Data,
                NameSource::KmodInfo,
                Confidence::Observed,
            );
        }
        (entries, incomplete)
    }

    fn symbol_tables(&mut self) -> usize {
        let cache = self.cache;
        let mut count = 0;
        for image in &cache.images {
            match cache.image_symbols(image) {
                Ok(symbols) => {
                    for (address, name) in symbols {
                        let kind = if cache.is_executable(address) {
                            NameKind::Function
                        } else {
                            NameKind::Data
                        };
                        self.push_name(
                            address,
                            name,
                            kind,
                            NameSource::SymbolTable,
                            Confidence::Observed,
                        );
                        count += 1;
                    }
                }
                Err(error) => self.warnings.push(format!(
                    "{}: symbol table not read: {error:#}",
                    image.bundle_id
                )),
            }
        }
        count
    }

    // -- IOKit classes --------------------------------------------------------

    fn iokit_classes(
        &mut self,
        ctor_sites: &[CallSite],
        getmeta: &[(u64, u64)],
    ) -> (Option<u64>, Vec<IokitClass>) {
        let cache = self.cache;
        let literals = executable_class_literals(cache);
        // A static metaclass needs writable storage, often in the zero-fill
        // tail of __DATA. Validate the declared mapping, not just file bytes.
        let storage = IokitSpans::new(cache.top.segments.iter().filter_map(|s| {
            if s.initial_protection & 2 == 0
                || s.executable()
                || (s.file_size != 0 && s.file_offset.checked_add(s.file_size)? > cache.source.size)
            {
                return None;
            }
            Some((s.vmaddr, s.vmaddr.checked_add(s.vmsize)?))
        }));
        // The scan follows executable segment permissions. Exclude typed
        // literal sections in both the collection and embedded images, even
        // when a malformed declaration cannot supply class names.
        let pools = IokitSpans::new(
            std::iter::once(&cache.top)
                .chain(cache.images.iter().filter_map(|image| image.macho.as_ref()))
                .flat_map(|image| &image.segments)
                .flat_map(|segment| &segment.sections)
                .filter(|s| s.name == "__cstring" || matches!(s.flags & 0xff, 2..=5 | 0xe))
                .map(|s| (s.address, s.address.saturating_add(s.size))),
        );
        let instruction = |pc: u64| {
            if pc == 0
                || pc & 3 != 0
                || pools.end_at(pc + 3) > pc
                || !cache.is_executable(pc)
                || !cache.is_executable(pc + 3)
            {
                return None;
            }
            cache.u32_va(pc)
        };
        // Count distinct metaclasses per destination, never repeated calls
        // for the same object.
        let mut votes = HashSet::new();
        let mut counts: HashMap<u64, usize> = HashMap::new();
        let mut named: Vec<(CallSite, String)> = Vec::new();
        for site in ctor_sites {
            let (Some(this), Some(name_address)) = (site.args[0], site.args[1]) else {
                continue;
            };
            if this == 0
                || this & 7 != 0
                || storage.end_at(this).saturating_sub(this) < 8
                || cache.is_executable(this)
                || pools.end_at(this + 7) > this
            {
                continue;
            }
            let Some(direct) = instruction(site.site).and_then(|word| bl_target(word, site.site))
            else {
                continue;
            };
            if instruction(site.target).is_none()
                || (direct != site.target && instruction(direct).is_none())
            {
                continue;
            }
            let name = if let Some(pool) = &literals
                && pool.contains(&name_address)
            {
                // Include the NUL in the bound, even for the final literal.
                let limit = (pool.end - name_address).min(MAX_STRING as u64);
                cache.c_string(name_address, limit as usize)
            } else {
                self.string_at(name_address)
            };
            let Some(name) = name else {
                continue;
            };
            if !is_class_name(&name) || !votes.insert((site.target, this)) {
                continue;
            }
            *counts.entry(site.target).or_default() += 1;
            named.push((*site, name));
        }
        drop(votes);
        let Some((&best, &best_count)) = counts
            .iter()
            .max_by_key(|&(&target, &count)| (count, std::cmp::Reverse(target)))
        else {
            return (None, Vec::new());
        };
        if best_count < 3 {
            return (None, Vec::new());
        }
        // Constructor overloads (with zone arguments) share the pattern.
        let constructors: HashSet<u64> = counts
            .iter()
            .filter(|(_, count)| **count * 10 >= best_count && **count >= 3)
            .map(|(target, _)| *target)
            .collect();
        for &constructor in &constructors {
            self.push_name(
                constructor,
                if constructor == best {
                    "__ZN11OSMetaClassC2EPKcPKS_j".into()
                } else {
                    format!("__ZN11OSMetaClassC2_variant_{constructor:x}")
                },
                NameKind::Function,
                NameSource::OsMetaClass,
                Confidence::InferredMedium,
            );
        }
        let mut classes: Vec<IokitClass> = Vec::new();
        let mut by_meta: HashMap<u64, usize> = HashMap::new();
        for (site, name) in named {
            if !constructors.contains(&site.target) {
                continue;
            }
            let metaclass = site.args[0].unwrap_or_default();
            if by_meta.contains_key(&metaclass) {
                continue;
            }
            by_meta.insert(metaclass, classes.len());
            classes.push(IokitClass {
                name,
                metaclass,
                super_metaclass: site.args[2].filter(|&value| value != 0),
                superclass: None,
                size: site.args[3].unwrap_or_default() & 0xffff_ffff,
                constructor_call: site.site,
                get_meta_class: None,
                vtable: None,
                slot_count: 0,
                methods: Vec::new(),
                image: self.image_id(site.site),
            });
        }
        let names: HashMap<u64, String> = classes
            .iter()
            .map(|class| (class.metaclass, class.name.clone()))
            .collect();
        for class in &mut classes {
            class.superclass = class
                .super_metaclass
                .and_then(|meta| names.get(&meta).cloned());
        }
        // getMetaClass functions return the class's metaclass instance.
        let mut getmeta_of: HashMap<u64, u64> = HashMap::new();
        for &(function, value) in getmeta {
            if let Some(&index) = by_meta.get(&value) {
                classes[index].get_meta_class.get_or_insert(function);
                getmeta_of.insert(function, value);
            }
        }
        // Find the vtable slots holding each getMetaClass.
        let mut slots_of: HashMap<u64, Vec<u64>> = HashMap::new();
        if !getmeta_of.is_empty() {
            cache.for_each_candidate_slot(MAX_CANDIDATE_SLOTS, |slot| {
                if let Some(target) = cache.pointer_target(slot)
                    && getmeta_of.contains_key(&target)
                {
                    let list = slots_of.entry(target).or_default();
                    if list.len() < 8 {
                        list.push(slot);
                    }
                }
            });
        }
        for class in &mut classes {
            let Some(function) = class.get_meta_class else {
                continue;
            };
            let Some(slots) = slots_of.get(&function) else {
                continue;
            };
            for &slot in slots {
                if let Some((start, entries)) = vtable_around(cache, slot) {
                    class.vtable = Some(start);
                    class.methods = entries
                        .into_iter()
                        .enumerate()
                        .map(|(index, (slot_address, target, diversity))| VirtualMethod {
                            slot: index,
                            slot_address,
                            target,
                            name: if target == function {
                                "getMetaClass".into()
                            } else {
                                format!("vmethod_{index}")
                            },
                            inherited: false,
                            pac_diversity: diversity,
                            discriminator_match: None,
                        })
                        .collect();
                    break;
                }
            }
        }
        self.name_methods(&mut classes);
        // Only identical entries can be reconstructed from the parent.
        // Keep a child's differing (including absent) diversity in the cache.
        for class in &mut classes {
            class.slot_count = class.methods.len();
            class.methods.retain(|method| !method.inherited);
        }
        (Some(best), classes)
    }

    /// Mark identical inherited slots and name each method once, by the
    /// class that introduces it.
    fn name_methods(&mut self, classes: &mut [IokitClass]) {
        // A repeated class name cannot establish which declaration owns a
        // slot. Leave the entire affected chain structural, including cycles.
        let mut index_of = HashMap::new();
        for (index, class) in classes.iter().enumerate() {
            index_of
                .entry(class.name.as_str())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(index));
        }
        let ancestors = |start: usize| {
            let mut chain = Vec::new();
            let mut current = start;
            loop {
                let class = &classes[current];
                if index_of[class.name.as_str()] != Some(current) {
                    return None;
                }
                let Some(name) = class.superclass.as_deref() else {
                    return Some(chain);
                };
                let parent = index_of.get(name).copied().flatten()?;
                if parent == start
                    || chain.contains(&parent)
                    || chain.len() >= 64
                    || class.super_metaclass != Some(classes[parent].metaclass)
                {
                    return None;
                }
                chain.push(parent);
                current = parent;
            }
        };
        let chains: Vec<_> = (0..classes.len()).map(ancestors).collect();
        // Depth order: parents are labelled before children.
        let mut order: Vec<usize> = (0..classes.len()).collect();
        order.sort_by_key(|&index| chains[index].as_ref().map_or(usize::MAX, Vec::len));
        let known = known_discriminators();
        // Carry only the known keys of each lineage, never rescan entire
        // ancestor vtables for each descendant slot. Leaves need no cache.
        let parents: HashSet<_> = chains
            .iter()
            .flatten()
            .filter_map(|c| c.first().copied())
            .collect();
        let mut positions: HashMap<usize, SlotPositions> = HashMap::new();
        for &index in &order {
            let Some(chain) = &chains[index] else {
                continue;
            };
            // A class without a recovered vtable contributes no new keys.
            // Descendants can use the nearest ancestor's positions directly.
            if classes[index].methods.is_empty() {
                continue;
            }
            let mut slots = chain
                .iter()
                .find_map(|i| positions.get(i))
                .cloned()
                .unwrap_or_default();
            let mut methods = std::mem::take(&mut classes[index].methods);
            label_slots(
                &mut methods,
                &classes[index].name,
                classes,
                chain,
                &known,
                &mut slots,
            );
            classes[index].methods = methods;
            if parents.contains(&index) && !slots.is_empty() {
                positions.insert(index, slots);
            }
        }
        drop(positions);
        drop(chains);
        let mut named: HashSet<u64> = HashSet::new();
        for &index in &order {
            let class = &classes[index];
            for method in &class.methods {
                if method.inherited || !named.insert(method.target) {
                    continue;
                }
                let (source, confidence) = if method.discriminator_match.is_some() {
                    (NameSource::PacDiscriminator, Confidence::InferredHigh)
                } else if method.name == "getMetaClass" {
                    (NameSource::OsMetaClass, Confidence::InferredHigh)
                } else {
                    (NameSource::Vtable, Confidence::InferredMedium)
                };
                let name = format!("{}::{}", class.name, method.name);
                self.push_name(method.target, name, NameKind::Function, source, confidence);
            }
        }
        for class in classes.iter() {
            self.push_name(
                class.metaclass,
                format!("{}::gMetaClass", class.name),
                NameKind::Data,
                NameSource::OsMetaClass,
                Confidence::InferredHigh,
            );
            if let Some(vtable) = class.vtable {
                self.push_name(
                    vtable,
                    format!("vtable for {}", class.name),
                    NameKind::Data,
                    NameSource::Vtable,
                    Confidence::InferredMedium,
                );
            }
        }
    }

    // -- low-confidence names --------------------------------------------------

    /// Name each resolved call stub `<target image>!<target name>` so calls
    /// from a kext into the kernel or another kext read by their target.
    fn stub_names(&mut self) -> usize {
        let named: HashMap<u64, String> = self
            .names
            .iter()
            .filter(|name| name.kind == NameKind::Function)
            .map(|name| (name.address, name.name.clone()))
            .collect();
        let mut stubs: Vec<(u64, u64)> = self
            .stub_memo
            .iter()
            .filter_map(|(&stub, &target)| Some((stub, target?)))
            .collect();
        stubs.sort_unstable();
        let mut count = 0;
        for (stub, target) in stubs {
            let Some(name) = named.get(&target) else {
                continue;
            };
            let image = self
                .image_id(target)
                .unwrap_or_else(|| "unknown".to_owned());
            self.push_name(
                stub,
                format!("{image}!{name}"),
                NameKind::Function,
                NameSource::Stub,
                Confidence::InferredMedium,
            );
            count += 1;
        }
        count
    }

    /// Name functions from the `__func__` text their panic formats print.
    /// Returns the names given and the names left out because several
    /// functions print them: a panic of an inlined helper prints the
    /// helper's name in each function it was inlined into, so such a name
    /// does not tell which function it is. A name that already names
    /// another function is left out for the same reason.
    fn panic_names(&mut self, panic_sites: &[CallSite]) -> (usize, usize) {
        let mut named: HashSet<&str> = HashSet::new();
        let mut functions: HashSet<u64> = HashSet::new();
        for name in &self.names {
            if name.kind == NameKind::Function {
                functions.insert(name.address);
                named.insert(&name.name);
            }
        }
        // Each candidate name with the functions whose panics print it.
        let mut candidates: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        for site in panic_sites {
            if functions.contains(&site.function) {
                continue;
            }
            let Some(format) = site.args[0] else {
                continue;
            };
            let Some(text) = self.string_at(format) else {
                continue;
            };
            if !["%s:", "%s(", "%s ", "\"%s\"", "[%s]"]
                .iter()
                .any(|prefix| text.starts_with(prefix))
            {
                continue;
            }
            // Darwin arm64 passes variadic arguments on the stack; other
            // callers pass them in x1.
            let Some(name) = site
                .stack0
                .and_then(|address| self.string_at(address))
                .filter(|name| is_function_name(name))
                .or_else(|| site.args[1].and_then(|address| self.string_at(address)))
            else {
                continue;
            };
            if !is_function_name(&name) {
                continue;
            }
            candidates.entry(name).or_default().insert(site.function);
        }
        let candidate_count = candidates.len();
        // One function per name; a function keeps the first name (in name
        // order) that is its own alone.
        let unique: Vec<(String, u64)> = candidates
            .into_iter()
            .filter_map(|(name, sites)| {
                let mut sites = sites.into_iter();
                match (sites.next(), sites.next()) {
                    (Some(function), None) if !named.contains(name.as_str()) => {
                        Some((name, function))
                    }
                    _ => None,
                }
            })
            .collect();
        let shared = candidate_count - unique.len();
        let mut given = 0;
        let mut taken: HashSet<u64> = HashSet::new();
        for (name, function) in unique {
            if !taken.insert(function) {
                continue;
            }
            self.push_name(
                function,
                name,
                NameKind::Function,
                NameSource::PanicString,
                Confidence::InferredLow,
            );
            given += 1;
        }
        (given, shared)
    }
}

fn probe_sysent(cache: &Kernelcache, base: u64, entry_size: u64, return_at: u64) -> bool {
    // Entry 0 (the indirect syscall) must be a handler too.
    if cache.code_pointer(base).is_none() {
        return false;
    }
    for &(number, arg_count, return_type) in xnu_tables::SYSENT_PROBES {
        let at = base + number as u64 * entry_size;
        let (Some(actual_return), Some(packed)) = (
            cache.u32_va(at + return_at),
            cache.u32_va(at + return_at + 4),
        ) else {
            return false;
        };
        if actual_return != return_type || (packed & 0xffff) as u16 != arg_count {
            return false;
        }
        if cache.code_pointer(at).is_none() {
            return false;
        }
    }
    true
}

/// The argument count of a `mach_trap_t`: an `int` in older kernels, the
/// first byte of `{u8 arg_count, u8 u32_words, u8 returns_port, u8 pad}`
/// in newer ones (osfmk/kern/syscall_sw.h). The low byte serves both.
fn trap_arg_count(cache: &Kernelcache, at: u64) -> Option<u32> {
    let value = cache.u32_va(at)?;
    // The newer layout keeps its padding byte zero.
    (value >> 24 == 0).then_some(value & 0xff)
}

fn probe_traps(cache: &Kernelcache, base: u64, entry_size: u64) -> bool {
    let Some(invalid) = cache.code_pointer(base + 8) else {
        return false;
    };
    let entry = |number: u64| {
        let at = base + number * entry_size;
        Some((trap_arg_count(cache, at)?, cache.code_pointer(at + 8)?))
    };
    for number in 0..10 {
        if entry(number) != Some((0, invalid)) {
            return false;
        }
    }
    for number in 26..=29 {
        match entry(number) {
            Some((0, handler)) if handler != invalid => {}
            _ => return false,
        }
    }
    matches!(entry(31), Some((7, handler)) if handler != invalid)
        && entry(xnu_tables::MACH_TRAP_COUNT as u64 - 1).is_some()
}

fn probe_mig(cache: &Kernelcache, slot: u64) -> Option<MigSubsystem> {
    let server = cache.code_pointer(slot)?;
    let start = cache.u32_va(slot + 8)?;
    let end = cache.u32_va(slot + 12)?;
    let max_size = cache.u32_va(slot + 16)?;
    let count = end.checked_sub(start)?;
    if count == 0 || count > 512 || !(24..=0x10_0000).contains(&max_size) {
        return None;
    }
    if cache.u64_va(slot + 24)? != 0 {
        return None;
    }
    let known = xnu_tables::mig_subsystem_name(start);
    if known.is_none() && start % 100 != 0 {
        return None;
    }
    let base = slot + 32;
    // Classic routine descriptors are 40 bytes {impl, stub, argc, descr
    // count, arg descr, max reply}; recent kernels drop the descriptor
    // pointer (32 bytes {impl, stub, argc, descr count, reply descr count,
    // max reply}); a stub-only form is 16 bytes {stub, reply size}.
    for (layout, stride) in [("classic", 40u64), ("compact", 32), ("kern", 16u64)] {
        let mut routines = Vec::new();
        let mut present = 0usize;
        let mut valid = true;
        for index in 0..u64::from(count) {
            let at = base + index * stride;
            let id = start + index as u32;
            let (implementation, stub) = if stride >= 32 {
                let implementation = slot_code(cache, at);
                let stub = slot_code(cache, at + 8);
                let argc = cache.u32_va(at + 16);
                if implementation.is_none() || stub.is_none() || argc.is_none_or(|argc| argc > 64) {
                    valid = false;
                    break;
                }
                (implementation.unwrap(), stub.unwrap())
            } else {
                let stub = slot_code(cache, at);
                let reply = cache.u32_va(at + 8);
                if stub.is_none()
                    || reply.is_none_or(|reply| reply > 0x10_0000)
                    || cache.u32_va(at + 12).is_none_or(|pad| pad != 0)
                {
                    valid = false;
                    break;
                }
                (None, stub.unwrap())
            };
            if implementation.is_some() || stub.is_some() {
                present += 1;
            }
            routines.push(MigRoutine {
                id,
                name: xnu_tables::mig_routine_name(start, id).map(str::to_owned),
                stub,
                implementation,
            });
        }
        if valid && present * 2 >= count as usize && present >= 1 {
            return Some(MigSubsystem {
                address: slot,
                name: known.map(str::to_owned),
                server,
                start,
                end,
                max_size,
                layout: layout.to_owned(),
                routines,
                image: None,
            });
        }
    }
    None
}

/// `Some(None)` for a null slot, `Some(Some(target))` for a code pointer,
/// `None` for anything else.
fn slot_code(cache: &Kernelcache, address: u64) -> Option<Option<u64>> {
    let raw = cache.u64_va(address)?;
    if raw == 0 {
        return Some(None);
    }
    cache.code_pointer(address).map(Some)
}

type VtableEntries = Vec<(u64, u64, Option<u16>)>;

/// The vtable containing `slot`: a run of code-pointer slots preceded by two
/// zero words (offset-to-top and the absent RTTI pointer).
fn vtable_around(cache: &Kernelcache, slot: u64) -> Option<(u64, VtableEntries)> {
    let mut start = slot;
    for _ in 0..MAX_VTABLE_SLOTS {
        let previous = start.checked_sub(8)?;
        if cache.code_pointer(previous).is_some() {
            start = previous;
        } else {
            break;
        }
    }
    if cache.u64_va(start.checked_sub(8)?)? != 0 || cache.u64_va(start.checked_sub(16)?)? != 0 {
        return None;
    }
    let mut entries = Vec::new();
    let mut at = start;
    while entries.len() < MAX_VTABLE_SLOTS {
        let Some(read) = cache.read_pointer(at) else {
            break;
        };
        let Some(target) = cache.code_pointer(at) else {
            break;
        };
        entries.push((at, target, read.auth.map(|auth| auth.diversity)));
        at += 8;
    }
    Some((start, entries))
}

/// Prefix maxima give bounded range checks even with overlapping sections.
/// Endpoints are exclusive. An empty or overflowing mapping gives no storage.
struct IokitSpans(Vec<(u64, u64)>);

impl IokitSpans {
    fn new(spans: impl Iterator<Item = (u64, u64)>) -> Self {
        let mut spans: Vec<_> = spans.filter(|&(start, end)| start < end).collect();
        spans.sort_unstable();
        let mut high = 0;
        for (_, end) in &mut spans {
            high = high.max(*end);
            *end = high;
        }
        Self(spans)
    }

    fn end_at(&self, address: u64) -> u64 {
        let next = self.0.partition_point(|&(start, _)| start <= address);
        self.0[..next].last().map_or(0, |&(_, end)| end)
    }
}

/// Some prelinked kernels map their literal pool read-execute. Validate the
/// top-level declaration once, never once per candidate constructor call.
fn executable_class_literals(cache: &Kernelcache) -> Option<std::ops::Range<u64>> {
    let text = cache.top.segment("__TEXT")?;
    let strings = text.sections.iter().find(|s| s.name == "__cstring")?;
    if cache.top.file_type != crate::kernelcache::MH_EXECUTE
        || text.initial_protection != 5 // VM_PROT_READ | VM_PROT_EXECUTE
        || text.flags & 1 != 0 // SG_HIGHVM places padding before the file bytes
        || strings.segment != text.name
        || strings.flags != crate::dyld_macho::S_CSTRING_LITERALS
        || strings.size == 0
    {
        return None;
    }
    let start = strings.address;
    let end = start.checked_add(strings.size)?;
    let offset = u64::from(strings.file_offset);
    let file_end = offset.checked_add(strings.size)?;
    if text.file_offset.checked_add(start.checked_sub(text.vmaddr)?)? != offset
        || end > text.vmaddr.checked_add(text.vmsize)?
        || file_end > text.file_offset.checked_add(text.file_size)?
        || file_end > cache.source.size
        // Skip the Mach-O header and its sizeofcmds bytes of load commands.
        || offset < 32 + u64::from(cache.source.u32_at(20).ok()?)
    {
        return None;
    }

    // A matching offset at both ends can hide another mapping in the middle.
    // Reject conflicting section types and aliases of the same file bytes too.
    let overlaps = |address: u64, size: u64, lo: u64, hi: u64| {
        size != 0 && address < hi && address.saturating_add(size) > lo
    };
    for segment in &cache.top.segments {
        if !std::ptr::eq(segment, text)
            && (segment.name == "__TEXT"
                || overlaps(segment.vmaddr, segment.vmsize, start, end)
                || overlaps(segment.file_offset, segment.file_size, offset, file_end))
        {
            return None;
        }
        for other in &segment.sections {
            if !std::ptr::eq(other, strings)
                && ((other.segment == "__TEXT" && other.name == "__cstring")
                    || overlaps(other.address, other.size, start, end)
                    || (!matches!(other.flags & 0xff, 1 | 0xc | 0x12) // zero-fill types
                        && overlaps(u64::from(other.file_offset), other.size, offset, file_end)))
            {
                return None;
            }
        }
    }
    Some(start..end)
}

fn is_class_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn is_function_name(text: &str) -> bool {
    is_class_name(text) && text.len() >= 4 && text.bytes().any(|b| b.is_ascii_lowercase())
}

/// Declaring class, Itanium name (without the Mach-O prefix), display label.
type KnownMethod = (&'static str, &'static str, &'static str);
/// Known diversity to its single slot number, or None on disagreement.
type SlotPositions = HashMap<u16, Option<usize>>;

fn label_slots(
    methods: &mut [VirtualMethod],
    class: &str,
    classes: &[IokitClass],
    chain: &[usize],
    known: &HashMap<u16, Option<KnownMethod>>,
    slots: &mut SlotPositions,
) {
    // One position per key throughout the lineage. Repetitions at the
    // same position are ordinary overrides. A move makes both ambiguous.
    for method in methods.iter() {
        if let Some(key) = method.pac_diversity
            && known.contains_key(&key)
        {
            let position = slots.entry(key).or_insert(Some(method.slot));
            if *position != Some(method.slot) {
                *position = None;
            }
        }
    }
    for method in methods {
        // The return of a known metaclass instance is independent evidence.
        if method.name == "getMetaClass" {
            continue;
        }
        let parent = chain
            .first()
            .and_then(|&i| classes[i].methods.get(method.slot));
        // A plain slot may have borrowed a label through several plain
        // overrides. Check its original key before compacting it, too.
        if !slots.is_empty() {
            let source_key = method.pac_diversity.or_else(|| {
                chain
                    .iter()
                    .find_map(|&i| classes[i].methods.get(method.slot)?.pac_diversity)
            });
            if source_key.is_some_and(|key| slots.get(&key) == Some(&None)) {
                continue;
            }
        }
        if let Some(parent) = parent
            && parent.target == method.target
            && parent.pac_diversity == method.pac_diversity
        {
            // The parent already resolved this exact entry, including
            // any reason to keep it unnamed.
            method.inherited = true;
            method.name.clone_from(&parent.name);
            method
                .discriminator_match
                .clone_from(&parent.discriminator_match);
            continue;
        }
        if let Some(key) = method.pac_diversity
            && let Some(candidate) = known.get(&key)
        {
            let Some(&(declaring, mangled, label)) = candidate.as_ref() else {
                continue;
            };
            if class != declaring && !chain.iter().any(|&i| classes[i].name == declaring) {
                continue;
            }
            // When the declaration is visible, its slot must agree. A
            // different known declaration on the same slot also rules it out.
            if chain.iter().any(|&i| {
                let ancestor = &classes[i];
                let Some(slot) = ancestor.methods.get(method.slot) else {
                    return ancestor.name == declaring && !ancestor.methods.is_empty();
                };
                if ancestor.get_meta_class == Some(slot.target) && label != "getMetaClass" {
                    return true;
                }
                slot.pac_diversity.is_some_and(|other| {
                    if other == key {
                        slot.discriminator_match.is_none()
                    } else {
                        ancestor.name == declaring || known.contains_key(&other)
                    }
                })
            }) {
                continue;
            }
            method.discriminator_match = Some(mangled.to_owned());
            method.name = label.to_owned();
        }
        // A plain override may borrow a structural label. Never let an
        // unknown diversity silently acquire an ancestor's conflicting name
        // through an intermediate entry with no diversity.
        if let Some(parent) = parent
            && method.pac_diversity.is_none()
            && parent.name != "getMetaClass"
        {
            method.name.clone_from(&parent.name);
        }
    }
}

/// A short discriminator is not unique. Keep a collision unresolved
/// regardless of declaration order or the number of colliding entries.
fn unique_discriminators(
    entries: impl IntoIterator<Item = (u16, KnownMethod)>,
) -> HashMap<u16, Option<KnownMethod>> {
    let mut known = HashMap::new();
    for (key, method) in entries {
        known
            .entry(key)
            .and_modify(|entry| *entry = None)
            .or_insert(Some(method));
    }
    known
}

fn known_discriminators() -> HashMap<u16, Option<KnownMethod>> {
    const METHODS: &[KnownMethod] = &[
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase12getMetaClassEv",
            "getMetaClass",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase6retainEv",
            "retain",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase7releaseEv",
            "release",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase7releaseEi",
            "release(int)",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase14getRetainCountEv",
            "getRetainCount",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase9serializeEP11OSSerialize",
            "serialize",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase9isEqualToEPKS_",
            "isEqualTo",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase12taggedRetainEPKv",
            "taggedRetain",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase13taggedReleaseEPKv",
            "taggedRelease",
        ),
        (
            "OSMetaClassBase",
            "_ZNK15OSMetaClassBase13taggedReleaseEPKvi",
            "taggedRelease(int)",
        ),
        ("OSObject", "_ZN8OSObject4initEv", "init"),
        ("OSObject", "_ZN8OSObject4freeEv", "free"),
        // Apple's XNU iokit/IOKit/IORegistryEntry.h. IOService overrides
        // these initializers, but the slots originate in IORegistryEntry.
        (
            "IORegistryEntry",
            "_ZN15IORegistryEntry4initEP12OSDictionary",
            "init(OSDictionary*)",
        ),
        (
            "IORegistryEntry",
            "_ZN15IORegistryEntry4initEPS_PK15IORegistryPlane",
            "init(IORegistryEntry*,const IORegistryPlane*)",
        ),
        (
            "IORegistryEntry",
            "_ZN15IORegistryEntry13setPropertiesEP8OSObject",
            "setProperties",
        ),
        (
            "IORegistryEntry",
            "_ZNK15IORegistryEntry19serializePropertiesEP11OSSerialize",
            "serializeProperties",
        ),
        (
            "IORegistryEntry",
            "_ZNK15IORegistryEntry11compareNameEP8OSStringPS1_",
            "compareName",
        ),
        (
            "IORegistryEntry",
            "_ZNK15IORegistryEntry12compareNamesEP8OSObjectPP8OSString",
            "compareNames",
        ),
        // XNU iokit/IOKit/IOService.h. Keep overloads distinct and
        // include the const qualifier on the member function in its name.
        ("IOService", "_ZNK9IOService8getStateEv", "getState"),
        (
            "IOService",
            "_ZN9IOService15registerServiceEj",
            "registerService",
        ),
        ("IOService", "_ZN9IOService5probeEPS_Pi", "probe"),
        ("IOService", "_ZN9IOService5startEPS_", "start"),
        ("IOService", "_ZN9IOService4stopEPS_", "stop"),
        ("IOService", "_ZN9IOService4openEPS_jPv", "open"),
        ("IOService", "_ZN9IOService5closeEPS_j", "close"),
        ("IOService", "_ZNK9IOService6isOpenEPKS_", "isOpen"),
        (
            "IOService",
            "_ZN9IOService10handleOpenEPS_jPv",
            "handleOpen",
        ),
        (
            "IOService",
            "_ZN9IOService11handleCloseEPS_j",
            "handleClose",
        ),
        (
            "IOService",
            "_ZNK9IOService12handleIsOpenEPKS_",
            "handleIsOpen",
        ),
        ("IOService", "_ZN9IOService9terminateEj", "terminate"),
        ("IOService", "_ZN9IOService8finalizeEj", "finalize"),
        (
            "IOService",
            "_ZN9IOService16requestTerminateEPS_j",
            "requestTerminate",
        ),
        (
            "IOService",
            "_ZN9IOService13willTerminateEPS_j",
            "willTerminate",
        ),
        (
            "IOService",
            "_ZN9IOService12didTerminateEPS_jPb",
            "didTerminate",
        ),
        (
            "IOService",
            "_ZN9IOService18systemWillShutdownEj",
            "systemWillShutdown",
        ),
        (
            "IOService",
            "_ZN9IOService18matchPropertyTableEP12OSDictionaryPi",
            "matchPropertyTable(OSDictionary*,SInt32*)",
        ),
        (
            "IOService",
            "_ZN9IOService18matchPropertyTableEP12OSDictionary",
            "matchPropertyTable(OSDictionary*)",
        ),
        (
            "IOService",
            "_ZN9IOService13matchLocationEPS_",
            "matchLocation",
        ),
        ("IOService", "_ZN9IOService6attachEPS_", "attach"),
        ("IOService", "_ZN9IOService6detachEPS_", "detach"),
        ("IOService", "_ZNK9IOService11getProviderEv", "getProvider"),
        ("IOService", "_ZNK9IOService11getWorkLoopEv", "getWorkLoop"),
        ("IOService", "_ZNK9IOService9getClientEv", "getClient"),
        ("IOService", "_ZN9IOService12getResourcesEv", "getResources"),
        ("IOService", "_ZN9IOService12requestProbeEj", "requestProbe"),
        ("IOService", "_ZN9IOService7messageEjPS_Pv", "message"),
        (
            "IOService",
            "_ZN9IOService13setPowerStateEmPS_",
            "setPowerState",
        ),
        (
            "IOService",
            "_ZN9IOService22powerStateWillChangeToEmmPS_",
            "powerStateWillChangeTo",
        ),
        (
            "IOService",
            "_ZN9IOService21powerStateDidChangeToEmmPS_",
            "powerStateDidChangeTo",
        ),
        (
            "IOService",
            "_ZN9IOService31initialPowerStateForDomainStateEm",
            "initialPowerStateForDomainState",
        ),
        (
            "IOService",
            "_ZN9IOService27maxCapabilityForDomainStateEm",
            "maxCapabilityForDomainState",
        ),
        (
            "IOService",
            "_ZN9IOService24powerStateForDomainStateEm",
            "powerStateForDomainState",
        ),
        (
            "IOService",
            "_ZN9IOService13newUserClientEP4taskPvjPP12IOUserClient",
            "newUserClient",
        ),
        (
            "IOService",
            "_ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient",
            "newUserClient(properties)",
        ),
        (
            "IOUserClient",
            "_ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv",
            "externalMethod",
        ),
        (
            "IOUserClient",
            "_ZN12IOUserClient26getTargetAndMethodForIndexEPP9IOServicej",
            "getTargetAndMethodForIndex",
        ),
        (
            "IOUserClient",
            "_ZN12IOUserClient11clientCloseEv",
            "clientClose",
        ),
        (
            "IOUserClient",
            "_ZN12IOUserClient10clientDiedEv",
            "clientDied",
        ),
    ];
    unique_discriminators(
        METHODS
            .iter()
            .map(|&entry| (xnu_tables::ptrauth_string_discriminator(entry.1), entry)),
    )
}

/// Run every analysis over an open kernelcache.
pub fn analyze(cache: &Kernelcache) -> KernelAnalysis {
    let started = std::time::Instant::now();
    let mut analyzer = Analyzer {
        cache,
        names: Vec::new(),
        warnings: Vec::new(),
        parts: Vec::new(),
        stats: ScanStats::default(),
        stub_memo: HashMap::new(),
    };
    let symbol_count = analyzer.symbol_tables();
    analyzer.parts.push(Part {
        name: "symbol_tables".into(),
        status: Status::Complete,
        detail: Some(format!("{symbol_count} defined symbols")),
    });
    let (kexts, incomplete) = analyzer.kmod_entries();
    let mut detail = format!("{} kmod_info records", kexts.len());
    let status = if incomplete == 0 {
        Status::Complete
    } else {
        detail.push_str(&format!(", {incomplete} incomplete module entries"));
        Status::Partial
    };
    analyzer.parts.push(Part {
        name: "kmod_info".into(),
        status,
        detail: Some(detail),
    });
    let syscalls = analyzer.find_sysent();
    analyzer.parts.push(Part {
        name: "sysent".into(),
        status: syscalls
            .as_ref()
            .map_or(Status::Failed, |table| table.status),
        detail: Some(match &syscalls {
            Some(table) => format!("{} entries at 0x{:x}", table.count, table.address),
            None => "no table matched the system call probes".into(),
        }),
    });
    let mach_traps = analyzer.find_mach_traps();
    analyzer.parts.push(Part {
        name: "mach_trap_table".into(),
        status: mach_traps
            .as_ref()
            .map_or(Status::Failed, |table| table.status),
        detail: Some(match &mach_traps {
            Some(table) => format!("{} entries at 0x{:x}", table.count, table.address),
            None => "no table matched the Mach trap probes".into(),
        }),
    });
    let mig = analyzer.find_mig();
    analyzer.parts.push(Part {
        name: "mig_subsystems".into(),
        status: if mig.is_empty() {
            Status::Failed
        } else {
            Status::Complete
        },
        detail: Some(format!("{} subsystems", mig.len())),
    });
    let (metaclass_constructor, classes) = if cache.top.cpu_type == CPU_TYPE_ARM64 {
        let (ctor_sites, panic_sites, getmeta) = analyzer.scan_code();
        let (constructor, classes) = analyzer.iokit_classes(&ctor_sites, &getmeta);
        analyzer.parts.push(Part {
            name: "iokit_classes".into(),
            status: if classes.is_empty() {
                Status::Failed
            } else {
                Status::Complete
            },
            detail: Some(format!(
                "{} classes, {} with vtables",
                classes.len(),
                classes
                    .iter()
                    .filter(|class| class.vtable.is_some())
                    .count()
            )),
        });
        let (panic_count, panic_shared) = analyzer.panic_names(&panic_sites);
        analyzer.parts.push(Part {
            name: "panic_strings".into(),
            status: Status::Complete,
            detail: Some(format!(
                "{panic_count} low-confidence names; {panic_shared} names left out because several functions print them"
            )),
        });
        let stub_count = analyzer.stub_names();
        analyzer.parts.push(Part {
            name: "call_stubs".into(),
            status: Status::Complete,
            detail: Some(format!(
                "{stub_count} stubs named after their named targets"
            )),
        });
        (constructor, classes)
    } else {
        analyzer.parts.push(Part {
            name: "iokit_classes".into(),
            status: Status::Unsupported,
            detail: Some("code patterns are scanned for arm64 and arm64e only".into()),
        });
        (None, Vec::new())
    };
    analyzer.stats.elapsed_ms = started.elapsed().as_millis() as u64;
    let mut names = analyzer.names;
    names.sort_by(|a, b| {
        (a.address, a.confidence, a.name.as_str()).cmp(&(b.address, b.confidence, b.name.as_str()))
    });
    names.dedup_by(|a, b| a.address == b.address && a.name == b.name);
    let status = if cache.status == Status::Complete
        && analyzer
            .parts
            .iter()
            .all(|part| part.status == Status::Complete)
    {
        Status::Complete
    } else {
        Status::Partial
    };
    KernelAnalysis {
        version: ANALYSIS_VERSION,
        status,
        architecture: cache.architecture().to_owned(),
        parts: analyzer.parts,
        names,
        syscalls,
        mach_traps,
        mig,
        classes,
        metaclass_constructor,
        kexts,
        stats: analyzer.stats,
        warnings: analyzer.warnings,
    }
}

/// Direct calls and branches to `target` anywhere in the collection, also
/// through call stubs that resolve to it: (site, is_call, via stub).
pub fn callers(cache: &Kernelcache, target: u64, limit: usize) -> Vec<(u64, bool, Option<u64>)> {
    let mut analyzer = Analyzer {
        cache,
        names: Vec::new(),
        warnings: Vec::new(),
        parts: Vec::new(),
        stats: ScanStats::default(),
        stub_memo: HashMap::new(),
    };
    let mut rows = Vec::new();
    let mut buffer = vec![0u8; SCAN_CHUNK];
    let mut unbacked = 0u64;
    'ranges: for &(start, end) in cache.executable_ranges() {
        let mut chunk_start = start & !3;
        while chunk_start < end && rows.len() < limit {
            let length = ((end - chunk_start) as usize).min(SCAN_CHUNK) & !3;
            if length == 0 {
                break;
            }
            if !cache.read_scan_chunk(chunk_start, &mut buffer[..length]) {
                unbacked += 1;
                let next = chunk_start
                    .checked_add(0x1000)
                    .filter(|_| unbacked <= MAX_UNBACKED_PAGES);
                let Some(next) = next else {
                    break 'ranges;
                };
                chunk_start = next;
                continue;
            }
            for (index, word) in buffer[..length].chunks_exact(4).enumerate() {
                let insn = u32::from_le_bytes(word.try_into().unwrap());
                let pc = chunk_start + index as u64 * 4;
                let (destination, call) = match (bl_target(insn, pc), b_target(insn, pc)) {
                    (Some(destination), _) => (destination, true),
                    (_, Some(destination)) => (destination, false),
                    _ => continue,
                };
                if destination == target {
                    rows.push((pc, call, None));
                } else if analyzer.stub_target(destination) == Some(target) {
                    rows.push((pc, call, Some(destination)));
                }
                if rows.len() >= limit {
                    break;
                }
            }
            chunk_start += length as u64;
        }
    }
    rows
}

// ---------------------------------------------------------------------------
// Persistent cache.

/// Key by analysis version and the SHA-256 of the entire admitted collection.
/// The store's object directory supplies only a candidate digest. Reuse it
/// only if its authenticated verification record matches this open handle.
pub fn file_key(cache: &Kernelcache) -> Result<String> {
    use crate::{snapshot_verify, store};

    let size = cache.source.size;
    let mut file = cache.source.locked_file();
    let before = snapshot_verify::stamp(&file).ok();
    let digest = if before.is_some()
        && let Some(id) = cache
            .path
            .parent()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str())
        && store::validate_binary_id(id).is_ok()
        && snapshot_verify::vouched_open_file(&cache.path, &mut file, id, size)
    {
        id.to_owned()
    } else {
        cache.source.hash_checking_pages(&mut file)?
    };
    anyhow::ensure!(
        file.metadata()?.len() == size
            && before.is_none_or(|stamp| {
                snapshot_verify::stamp(&file).is_ok_and(|after| stamp == after)
            }),
        "kernel collection changed while computing the analysis key"
    );
    // Keep old edge-sampled keys out of this namespace, even for small files.
    let mut hasher = Sha256::new();
    hasher.update(b"zword.kernel-analysis.sha256\0");
    hasher.update(ANALYSIS_VERSION.to_le_bytes());
    hasher.update(digest.as_bytes());
    // Empty reservations no longer force a partial header scan. The second
    // revision can also recover page-ending pointers used to infer names.
    if cache.reserved_prelink {
        hasher.update(b"\0empty-prelink/v2");
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn cache_path(root: &Path, key: &str) -> PathBuf {
    root.join("kernel-analysis-v1").join(format!("{key}.json"))
}

/// Load a saved analysis or run and save one.
pub fn analyze_cached(root: &Path, cache: &Kernelcache) -> Result<(KernelAnalysis, bool)> {
    let key = file_key(cache)?;
    cache.source.check_unchanged()?;
    let path = cache_path(root, &key);
    if let Ok(bytes) = std::fs::read(&path)
        && let Ok(analysis) = serde_json::from_slice::<KernelAnalysis>(&bytes)
        && analysis.version == ANALYSIS_VERSION
    {
        return Ok((analysis, true));
    }
    let analysis = analyze(cache);
    cache.source.check_unchanged()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        // Unique per writer: concurrent MCP requests in one process must
        // not interleave into one temporary file.
        static WRITER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temporary = path.with_extension(format!(
            "{}.{}.tmp",
            std::process::id(),
            WRITER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        {
            // Stream to disk: the analysis is never held twice.
            let file = std::fs::File::create(&temporary)
                .with_context(|| format!("creating {}", temporary.display()))?;
            let mut writer = std::io::BufWriter::new(file);
            serde_json::to_writer(&mut writer, &analysis)?;
            std::io::Write::flush(&mut writer)?;
        }
        if std::fs::rename(&temporary, &path).is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
    }
    Ok((analysis, false))
}

/// Names inside the address ranges of one image of a collection at `path`, for the function
/// index: (address, name, detail). Fails soft: a collection that is not a
/// kernelcache yields no names.
pub fn index_names(
    root: &Path,
    path: &Path,
    ranges: &[(u64, u64)],
) -> Result<Vec<(u64, String, String, bool)>> {
    let cache = Kernelcache::open_for_index(path)?;
    let (analysis, _) = analyze_cached(root, &cache)?;
    let mut seen = BTreeMap::new();
    // The image's own segments: kernel and kext segments interleave in a
    // collection, so a min..max span would take other images' names.
    let names = ranges
        .iter()
        .flat_map(|&(start, end)| analysis.names_in(start, end));
    for name in names {
        seen.entry((name.address, name.name.clone()))
            .or_insert_with(|| {
                (
                    format!(
                        "{}; {}",
                        serde_json::to_value(name.confidence)
                            .ok()
                            .and_then(|value| value.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                        serde_json::to_value(name.source)
                            .ok()
                            .and_then(|value| value.as_str().map(str::to_owned))
                            .unwrap_or_default()
                    ),
                    name.kind == NameKind::Function,
                )
            });
    }
    Ok(seen
        .into_iter()
        .map(|((address, name), (detail, function))| (address, name, detail, function))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(index: usize, diversity: u16) -> VirtualMethod {
        VirtualMethod {
            slot: index,
            slot_address: 0,
            target: 0,
            name: format!("vmethod_{index}"),
            inherited: false,
            pac_diversity: Some(diversity),
            discriminator_match: None,
        }
    }

    fn label_root(
        methods: &mut [VirtualMethod],
        class: &str,
        known: &HashMap<u16, Option<KnownMethod>>,
    ) {
        label_slots(methods, class, &[], &[], known, &mut SlotPositions::new());
    }

    #[test]
    fn method_labels_require_the_declaring_class_and_keep_overloads_distinct() {
        let known = known_discriminators();
        assert!(known.values().all(Option::is_some));
        let cases = [
            ("_ZNK9IOService11getWorkLoopEv", "getWorkLoop"),
            (
                "_ZN9IOService18matchPropertyTableEP12OSDictionaryPi",
                "matchPropertyTable(OSDictionary*,SInt32*)",
            ),
            (
                "_ZN9IOService18matchPropertyTableEP12OSDictionary",
                "matchPropertyTable(OSDictionary*)",
            ),
        ];
        let mut slots: Vec<_> = cases
            .iter()
            .enumerate()
            .map(|(i, &(name, _))| slot(i, xnu_tables::ptrauth_string_discriminator(name)))
            .collect();
        label_root(&mut slots, "OSObject", &known);
        assert!(slots.iter().all(|slot| slot.discriminator_match.is_none()));
        label_root(&mut slots, "IOService", &known);
        for (method, (mangled, label)) in slots.iter().zip(cases) {
            assert_eq!(method.name, label);
            assert_eq!(method.discriminator_match.as_deref(), Some(mangled));
        }
    }

    #[test]
    fn ambiguous_method_keys_leave_structural_slot_names() {
        let service = ("IOService", "_ZN9IOService6attachEPS_", "attach");
        let other = ("IOService", "_ZN9IOService6detachEPS_", "detach");
        // Synthetic keys stand for colliding declarations (including a
        // third insertion), and a unique key repeated in two vtable slots.
        let known = unique_discriminators([(1, service), (1, other), (1, service), (2, other)]);
        let mut slots = [slot(0, 1), slot(1, 2), slot(2, 2)];
        label_root(&mut slots, "IOService", &known);
        for method in slots {
            assert_eq!(method.name, format!("vmethod_{}", method.slot));
            assert!(method.discriminator_match.is_none());
        }
        // Independent getMetaClass evidence outranks a different label.
        let mut getter = [slot(0, 2)];
        getter[0].name = "getMetaClass".to_owned();
        label_root(&mut getter, "IOService", &known);
        assert_eq!(getter[0].name, "getMetaClass");
        assert!(getter[0].discriminator_match.is_none());
    }

    #[test]
    fn only_empty_prelink_reservations_get_a_new_analysis_key() -> Result<()> {
        use crate::kernelcache::Layout;
        use crate::strings::fixtures::{Scratch, macho64, write};

        let scratch = Scratch::new("kernel-reservations");
        let root = &scratch.0;
        let open = |bytes: &[u8]| Kernelcache::open(&write(root, bytes));
        let key = |bytes: &[u8], suffix: &[u8]| {
            let mut hash = Sha256::new();
            hash.update(b"zword.kernel-analysis.sha256\0");
            hash.update(ANALYSIS_VERSION.to_le_bytes());
            hash.update(format!("{:x}", Sha256::digest(bytes)));
            hash.update(suffix);
            format!("{:x}", hash.finalize())
        };
        let mut bytes = macho64();
        assert_eq!(file_key(&open(&bytes)?)?, key(&bytes, b""));

        // Append two sectionless LC_SEGMENT_64 commands in the header padding.
        bytes[16..20].copy_from_slice(&8u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&(488u32 + 2 * 72).to_le_bytes());
        let start = 32 + 488;
        for (i, name) in [b"__PRELINK_TEXT", b"__PRELINK_INFO"].iter().enumerate() {
            let at = start + 72 * i;
            bytes[at..at + 4].copy_from_slice(&0x19u32.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&72u32.to_le_bytes());
            bytes[at + 8..at + 8 + name.len()].copy_from_slice(*name);
        }
        let cache = open(&bytes)?;
        assert_eq!(cache.layout, Layout::Standalone);
        assert_eq!(cache.status, Status::Complete);
        let old_key = key(&bytes, b"");
        let preview_key = key(&bytes, b"\0empty-prelink/v1");
        let public_key = key(&bytes, b"\0empty-prelink/v2");
        assert_eq!(file_key(&cache)?, public_key);
        assert_ne!(file_key(&cache)?, old_key);

        // Build the actual legacy result first. The function index still
        // uses this interpretation even with a newer public analysis saved.
        let legacy = Kernelcache::open_for_index(&cache.path)?;
        assert_eq!(legacy.layout, Layout::Prelinked);
        assert_eq!(legacy.status, Status::Partial);
        assert_eq!(file_key(&legacy)?, old_key);
        let main = 0x1_0000_0300;
        let names = |store: &Path| index_names(store, &cache.path, &[(main, main + 1)]);
        let indexed = names(root)?;
        assert_eq!(
            indexed,
            [(
                main,
                "_main".to_owned(),
                "observed; symbol_table".to_owned(),
                true
            )]
        );
        let old_path = cache_path(root, &old_key);
        let saved = std::fs::read(&old_path)?;
        let (old, reused) = analyze_cached(root, &legacy)?;
        assert!(reused);
        assert_eq!(old.name_at(main).unwrap().name, "_main");
        assert_eq!(serde_json::to_vec(&old)?, saved);
        assert!(!cache_path(root, &public_key).exists());

        let preview_path = cache_path(root, &preview_key);
        let mut preview = analyze(&cache);
        preview.warnings.push("previous analysis".into());
        let preview_bytes = serde_json::to_vec(&preview)?;
        std::fs::write(&preview_path, &preview_bytes)?;

        let (cold, reused) = analyze_cached(root, &cache)?;
        assert!(!reused);
        assert_ne!(cold.warnings, preview.warnings);
        assert_eq!(cold.name_at(main).unwrap().name, "_main");
        // Unsupported x86-64 code patterns still make the analysis partial.
        assert_eq!(cold.status, Status::Partial);
        let (warm, reused) = analyze_cached(root, &open(&bytes)?)?;
        assert!(reused);
        assert_eq!(serde_json::to_vec(&cold)?, serde_json::to_vec(&warm)?);
        assert_eq!(names(root)?, indexed);
        assert_eq!(std::fs::read(old_path)?, saved);
        assert_eq!(std::fs::read(preview_path)?, preview_bytes);

        // Reverse the order in a clean store. The public entry alone must
        // never satisfy even the first function-index request.
        let other = root.join("public-first");
        let (_, reused) = analyze_cached(&other, &cache)?;
        assert!(!reused);
        assert!(!cache_path(&other, &old_key).exists());
        assert_eq!(names(&other)?, indexed);
        assert!(cache_path(&other, &old_key).exists());

        bytes[start + 32] = 1; // A declared virtual extent, even without file bytes.
        let nonempty = open(&bytes)?;
        assert_eq!(nonempty.layout, Layout::Prelinked);
        assert_eq!(file_key(&nonempty)?, key(&bytes, b""));
        Ok(())
    }

    #[test]
    fn cached_analysis_tracks_symbol_edits_between_identical_edges() -> Result<()> {
        use crate::strings::fixtures::{Scratch, macho64};

        let scratch = Scratch::new("kernel-middle");
        let path = scratch.0.join("kernel");
        let mut bytes = macho64();
        // Move the fixture's LC_SYMTAB string table into the middle MiB.
        let middle = 0x18_0000;
        bytes.resize(3 << 20, 0);
        bytes.copy_within(0x440..0x480, middle);
        bytes[0x160..0x164].copy_from_slice(&(middle as u32).to_le_bytes());
        std::fs::write(&path, &bytes)?;
        let lookup = || -> Result<(String, bool)> {
            let (analysis, reused) = analyze_cached(&scratch.0, &Kernelcache::open(&path)?)?;
            Ok((
                analysis.name_at(0x1_0000_0300).unwrap().name.clone(),
                reused,
            ))
        };
        assert_eq!(lookup()?, ("_main".to_owned(), false));
        assert_eq!(lookup()?, ("_main".to_owned(), true));

        // Backdate this private fixture so even a coarse clock sees the edit.
        crate::snapshot_verify::seal_private_path(&path)?;
        let earlier = Kernelcache::open(&path)?;
        assert_eq!(
            analyze(&earlier).name_at(0x1_0000_0300).unwrap().name,
            "_main"
        );
        // A single byte changes, preserving both MiB sampled by the old key.
        bytes[middle + 16] = b'p';
        std::fs::write(&path, &bytes)?;
        // The raw hash must catch stale resident bytes independently of
        // the admission stamp checked later by analyze_cached.
        assert!(
            file_key(&earlier)
                .unwrap_err()
                .to_string()
                .contains("cached page")
        );
        assert!(analyze_cached(&scratch.0, &earlier).is_err());
        assert_eq!(lookup()?, ("_pain".to_owned(), false));
        assert_eq!(lookup()?, ("_pain".to_owned(), true));
        Ok(())
    }

    #[test]
    fn a_verified_snapshot_cannot_rekey_an_earlier_handle_after_a_path_swap() -> Result<()> {
        use crate::strings::fixtures::{Scratch, macho64, write};
        use crate::{snapshot_verify, store};

        let scratch = Scratch::new("kernel-swap");
        let root = scratch.0.join("store");
        let mut bytes = macho64();
        let raw = write(&scratch.0, &bytes);
        let id = store::hash_file(&raw)?;
        let path = store::object_directory(&root, &id, true)?.join("input.bin");
        bytes[0x450] = b'M'; // Same size, different symbol name.
        std::fs::write(&path, &bytes)?;
        let earlier = Kernelcache::open(&path)?;
        let old_key = file_key(&earlier)?;

        // Publish the genuine snapshot and its authenticated record at the
        // earlier pathname. They must only vouch for the new file object.
        std::fs::rename(&path, scratch.0.join("earlier"))?;
        let snapshot = store::snapshot_input(&raw, &root, 4096)?;
        assert_eq!(snapshot.path, path);
        let current = Kernelcache::open(&path)?;
        let verified = |cache: &Kernelcache| {
            snapshot_verify::vouched_open_file(
                &path,
                &mut cache.source.locked_file(),
                &id,
                cache.source.size,
            )
        };
        let force_full = std::env::var_os("ZWORD_FULL_VERIFY").is_some_and(|value| value == "1");
        assert_eq!(verified(&current), !force_full);
        assert!(!verified(&earlier));
        assert_eq!(file_key(&earlier)?, old_key);
        let raw_key = file_key(&Kernelcache::open(&raw)?)?;
        assert_ne!(raw_key, old_key);
        assert_eq!(file_key(&current)?, raw_key);
        Ok(())
    }

    #[test]
    fn the_code_scan_stops_over_unbacked_address_space() {
        let start = 0xffff_fff0_0700_0000u64;
        let mut input = vec![0u8; 32 + 72];
        input[0..4].copy_from_slice(&crate::kernelcache::MH_MAGIC_64.to_le_bytes());
        input[4..8].copy_from_slice(&crate::kernelcache::CPU_TYPE_ARM64.to_le_bytes());
        input[12..16].copy_from_slice(&crate::kernelcache::MH_EXECUTE.to_le_bytes());
        input[16..20].copy_from_slice(&1u32.to_le_bytes());
        input[20..24].copy_from_slice(&72u32.to_le_bytes());
        input[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        input[36..40].copy_from_slice(&72u32.to_le_bytes());
        input[40..46].copy_from_slice(b"__TEXT");
        input[56..64].copy_from_slice(&start.to_le_bytes());
        input[64..72].copy_from_slice(&u64::MAX.to_le_bytes());
        input[92..96].copy_from_slice(&5u32.to_le_bytes());
        let path = std::env::temp_dir().join(format!(
            "zword-kernel-symbols-unbacked-{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, &input).unwrap();
        let cache = Kernelcache::open(&path).expect("authored kernel image opens");
        assert_eq!(cache.executable_ranges(), &[(start, u64::MAX)]);
        let started = std::time::Instant::now();
        let analysis = analyze(&cache);
        let calls = callers(&cache, start, 16);
        assert!(calls.is_empty());
        assert!(
            analysis
                .warnings
                .iter()
                .any(|warning| warning.contains("the code scan stopped"))
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn decodes_adrp_add_ldr_bl_by_hand() {
        // adrp x0, 0x1000 pages ahead at pc 0x4000: immlo=1, immhi=0.
        let insn = 0x9000_0000 | (1 << 29);
        assert_eq!(adrp(insn, 0x4abc), Some((0, 0x5000)));
        // add x1, x2, #0x10
        assert_eq!(add_imm64(0x9100_4041), Some((1, 2, 0x10)));
        // ldr x16, [x16, #0x18]
        assert_eq!(ldr_imm64(0xf940_0e10), Some((16, 16, 0x18)));
        // bl -4
        assert_eq!(bl_target(0x97ff_ffff, 0x1000), Some(0xffc));
        assert!(is_store(0xf900_0000)); // str x0, [x0]
        assert!(!is_store(0xf940_0000)); // ldr x0, [x0]
        assert!(is_indirect_branch(0xd61f_0200));
        assert!(is_indirect_branch(BRAA_X16_X17));
        assert!(!is_indirect_branch(0xd63f_0200)); // blr x16
    }

    fn writes(insn: u32) -> Vec<usize> {
        let mut registers: Vec<usize> = load_store_writes(insn)
            .expect("a load/store encoding")
            .into_iter()
            .flatten()
            .collect();
        registers.sort_unstable();
        registers.dedup();
        registers
    }

    /// Encodings assembled by hand from the Arm ARM (C6.2): every general
    /// register a load, atomic, exclusive or writeback form changes is
    /// forgotten, and plain stores keep their registers.
    #[test]
    fn load_store_writes_cover_sign_extending_atomic_exclusive_and_writeback() {
        // LDRSW x3, [x1, #8]: size 10, opc 10, imm12 2. A single L-bit test
        // (bit 22 = 0) took it for a store.
        assert_eq!(writes(0xb980_0823), [3]);
        assert!(!is_store(0xb980_0823));
        // LDRSB x3, [x1]: size 00, opc 10.
        assert_eq!(writes(0x3980_0023), [3]);
        // LDADD x2, x3, [x4]: atomic, the old value goes to Rt.
        assert_eq!(writes(0xf822_0083), [3]);
        // SWP x2, x3, [x4] (o3 = 1, opc = 000).
        assert_eq!(writes(0xf822_8083), [3]);
        // STXR w5, x6, [x7]: the status register Rs is written.
        assert!(writes(0xc805_7ce6).contains(&5));
        // STR x1, [x2], #8 (post-index) writes back x2, keeps x1.
        assert_eq!(writes(0xf800_8441), [2]);
        // STR x1, [x2, #8]! (pre-index).
        assert_eq!(writes(0xf800_8c41), [2]);
        // STUR x1, [x2, #8] does not write back.
        assert!(writes(0xf800_8041).is_empty());
        // STR x1, [x2, #8] and PRFM PLDL1KEEP, [x0] write nothing.
        assert!(writes(0xf900_0441).is_empty());
        assert!(writes(0xf980_0000).is_empty());
        // LDP x1, x2, [sp], #16: both registers and the base.
        assert_eq!(writes(0xa8c1_0be1), [1, 2, 31]);
        // STP x29, x30, [sp, #-16]! writes back SP only.
        assert_eq!(writes(0xa9bf_7bfd), [31]);
        // LDR q0, [x1], #16: no general register but the base.
        assert_eq!(writes(0x3cc1_0420), [1]);
        // LDRAA x0, [x1, #8]! writes x0 and x1.
        // (1111 1000 M=0 S=0 1 imm9=1 W=1 1 Rn Rt).
        assert_eq!(writes(0xf820_1c20), [0, 1]);
        // Not a load or store: ADD x0, x0, #1.
        assert!(load_store_writes(0x9100_0400).is_none());
    }
}
