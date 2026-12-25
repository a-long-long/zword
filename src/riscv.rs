//! RISC-V instruction decoding: RV32I and RV64I with the M, A, F, D and C
//! extensions, Zicsr and Zifencei, as the RISC-V Unprivileged ISA
//! (version 20191213) and Privileged Architecture (version 20211203)
//! specifications encode them, plus the privileged trap-return, WFI and
//! SFENCE.VMA instructions.
//!
//! The decoder reads little-endian 16-bit parcels. A compressed (16-bit)
//! instruction is described by the 32-bit instruction it expands to, so the
//! lifter sees one form; its text keeps the `c.` mnemonic.
//!
//! Canonical text follows `llvm-objdump -M no-aliases` (register ABI names,
//! hexadecimal immediates, absolute branch targets) so the two can be compared
//! instruction by instruction. Display text uses the common assembler aliases
//! (`li`, `mv`, `ret`, `j`, `beqz`, ...), as `llvm-objdump` does by default.
//!
//! Everything else (vector, bit manipulation, hypervisor and vendor
//! extensions, 48-bit and longer encodings) is not decoded: those words are
//! reported as unrecognized, never guessed.

use iced_x86::FlowControl;
use std::fmt::Write as _;

pub(crate) const RV64_ARCHITECTURE: &str = "riscv64";
pub(crate) const RV32_ARCHITECTURE: &str = "riscv32";
/// ELF `e_machine` value of RISC-V.
pub(crate) const EM_RISCV: u16 = 243;
/// `EF_RISCV_RVC`: the image may contain compressed instructions.
#[allow(dead_code)]
pub(crate) const EF_RISCV_RVC: u32 = 0x1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Xlen {
    Rv32,
    Rv64,
}

impl Xlen {
    pub(crate) fn for_architecture(architecture: &str) -> Option<Self> {
        match architecture {
            RV64_ARCHITECTURE => Some(Self::Rv64),
            RV32_ARCHITECTURE => Some(Self::Rv32),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn bits(self) -> u16 {
        match self {
            Self::Rv32 => 32,
            Self::Rv64 => 64,
        }
    }

    pub(crate) const fn architecture(self) -> &'static str {
        match self {
            Self::Rv32 => RV32_ARCHITECTURE,
            Self::Rv64 => RV64_ARCHITECTURE,
        }
    }

    /// One past the highest address.
    pub(crate) const fn address_space_end(self) -> u64 {
        match self {
            Self::Rv32 => 1 << 32,
            Self::Rv64 => u64::MAX,
        }
    }

    fn wrap(self, address: u64) -> u64 {
        match self {
            Self::Rv32 => address & 0xffff_ffff,
            Self::Rv64 => address,
        }
    }
}

/// Register number of the first floating-point register in [`Instruction`]
/// register fields: `0..32` are `x0..x31`, `32..64` are `f0..f31`.
pub(crate) const FP: u8 = 32;
pub(crate) const ZERO: u8 = 0;
pub(crate) const RA: u8 = 1;
pub(crate) const SP: u8 = 2;

pub(crate) const INTEGER_NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];
pub(crate) const FLOAT_NAMES: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

/// ABI name of register field `register` (see [`FP`]).
pub(crate) fn register_name(register: u8) -> &'static str {
    if register < FP {
        INTEGER_NAMES[usize::from(register & 31)]
    } else {
        FLOAT_NAMES[usize::from(register & 31)]
    }
}

const ROUNDING_MODES: [&str; 8] = ["rne", "rtz", "rdn", "rup", "rmm", "", "", "dyn"];
const DYNAMIC_ROUNDING: u8 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    None,
    Register(u8),
    Signed(i64),
    Unsigned(u64),
    Target(u64),
    Memory {
        base: u8,
        offset: i64,
    },
    /// `(rs1)` of an atomic memory operation.
    AtomicAddress(u8),
    /// A CSR number and whether the instruction is RV32 code, where the
    /// upper halves of 64-bit CSRs have names of their own.
    Csr(u16, bool),
    Rounding(u8),
    FenceSet(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Instruction {
    /// Mnemonic of the 32-bit instruction (the expansion of a compressed one).
    pub mnemonic: &'static str,
    /// The `c.` mnemonic of a compressed instruction.
    pub compressed: Option<&'static str>,
    pub len: u8,
    pub rd: u8,
    pub rs1: u8,
    pub rs2: u8,
    pub rs3: u8,
    /// Sign-extended immediate of the expanded instruction. For LUI and
    /// AUIPC this is the shifted value (`imm20 << 12`, sign-extended).
    pub imm: i64,
    /// Rounding mode, fence predecessor/successor sets (`pred << 4 | succ`),
    /// or the `aq` (bit 1) and `rl` (bit 0) bits of an atomic.
    pub aux: u8,
    pub csr: u16,
    pub flow: FlowControl,
    pub rv32: bool,
    /// A transfer target known from this instruction alone, or from an
    /// immediately preceding AUIPC that set the JALR base (see [`Pairing`]).
    pub target: Option<u64>,
    /// Address of the AUIPC that supplied [`Self::target`] of a JALR.
    pub paired_auipc: Option<u64>,
    operands: [Operand; 5],
}

impl Instruction {
    fn new(mnemonic: &'static str, len: u8) -> Self {
        Self {
            mnemonic,
            compressed: None,
            len,
            rd: 0,
            rs1: 0,
            rs2: 0,
            rs3: 0,
            imm: 0,
            aux: 0,
            csr: 0,
            flow: FlowControl::Next,
            rv32: false,
            target: None,
            paired_auipc: None,
            operands: [Operand::None; 5],
        }
    }

    fn ops(mut self, operands: &[Operand]) -> Self {
        for (slot, operand) in self.operands.iter_mut().zip(operands) {
            *slot = *operand;
        }
        self
    }

    fn regs(mut self, rd: u8, rs1: u8, rs2: u8) -> Self {
        self.rd = rd;
        self.rs1 = rs1;
        self.rs2 = rs2;
        self
    }

    fn imm(mut self, imm: i64) -> Self {
        self.imm = imm;
        self
    }

    fn flow(mut self, flow: FlowControl, target: Option<u64>) -> Self {
        self.flow = flow;
        self.target = target;
        self
    }

    #[cfg(test)]
    pub(crate) fn operands(&self) -> impl Iterator<Item = &Operand> {
        self.operands
            .iter()
            .take_while(|operand| **operand != Operand::None)
    }

    pub(crate) fn is_compressed(&self) -> bool {
        self.len == 2
    }

    /// Text as `llvm-objdump -M no-aliases` prints it, without the symbol
    /// suffix of a branch target.
    #[cfg(test)]
    pub(crate) fn canonical_text(&self) -> String {
        let mut text = String::with_capacity(32);
        text.push_str(self.compressed.unwrap_or(self.mnemonic));
        for (index, operand) in self.operands().enumerate() {
            text.push_str(if index == 0 { "\t" } else { ", " });
            write_operand(&mut text, operand);
        }
        text
    }

    /// Text with the common assembler aliases, as `llvm-objdump` prints it
    /// by default, and the target of an AUIPC-paired JALR.
    pub(crate) fn text(&self) -> String {
        let mut text = self.alias_text().unwrap_or_else(|| {
            let mut text = String::with_capacity(32);
            text.push_str(self.mnemonic);
            let operands = self.expanded_operands();
            for (index, operand) in operands
                .iter()
                .take_while(|operand| **operand != Operand::None)
                .enumerate()
            {
                text.push_str(if index == 0 { " " } else { ", " });
                write_operand(&mut text, operand);
            }
            text
        });
        if let (Some(target), Some(_)) = (self.target, self.paired_auipc) {
            let _ = write!(text, " # 0x{target:x}");
        }
        text
    }

    /// Operands of the 32-bit form, for the display of a compressed
    /// instruction without its `c.` mnemonic.
    fn expanded_operands(&self) -> [Operand; 5] {
        if !self.is_compressed() {
            return self.operands;
        }
        let r = Operand::Register;
        let memory = Operand::Memory {
            base: self.rs1,
            offset: self.imm,
        };
        match self.mnemonic {
            "lb" | "lh" | "lw" | "ld" | "lbu" | "lhu" | "lwu" | "flw" | "fld" => [
                r(self.rd),
                memory,
                Operand::None,
                Operand::None,
                Operand::None,
            ],
            "sb" | "sh" | "sw" | "sd" | "fsw" | "fsd" => [
                r(self.rs2),
                memory,
                Operand::None,
                Operand::None,
                Operand::None,
            ],
            "jal" => [
                r(self.rd),
                Operand::Target(self.target.unwrap_or_default()),
                Operand::None,
                Operand::None,
                Operand::None,
            ],
            "jalr" => [
                r(self.rd),
                memory,
                Operand::None,
                Operand::None,
                Operand::None,
            ],
            "beq" | "bne" => [
                r(self.rs1),
                r(self.rs2),
                Operand::Target(self.target.unwrap_or_default()),
                Operand::None,
                Operand::None,
            ],
            "lui" => [
                r(self.rd),
                Operand::Unsigned(((self.imm >> 12) as u64) & 0xf_ffff),
                Operand::None,
                Operand::None,
                Operand::None,
            ],
            "add" | "sub" | "xor" | "or" | "and" | "subw" | "addw" => [
                r(self.rd),
                r(self.rs1),
                r(self.rs2),
                Operand::None,
                Operand::None,
            ],
            "slli" | "srli" | "srai" => [
                r(self.rd),
                r(self.rs1),
                Operand::Unsigned(self.imm as u64),
                Operand::None,
                Operand::None,
            ],
            "addi" | "addiw" | "andi" => [
                r(self.rd),
                r(self.rs1),
                Operand::Signed(self.imm),
                Operand::None,
                Operand::None,
            ],
            _ => [Operand::None; 5],
        }
    }

    fn alias_text(&self) -> Option<String> {
        let rd = register_name(self.rd);
        let rs1 = register_name(self.rs1);
        let rs2 = register_name(self.rs2);
        let target = |text: &mut String| {
            let _ = write!(text, "0x{:x}", self.target.unwrap_or_default());
        };
        let mut text = String::with_capacity(32);
        match (self.mnemonic, self.rd, self.rs1, self.rs2, self.imm) {
            ("addi", ZERO, ZERO, _, 0) => text.push_str("nop"),
            ("addi", _, ZERO, _, imm) => {
                let _ = write!(text, "li {rd}, {}", signed(imm));
            }
            ("addi", _, _, _, 0) => {
                let _ = write!(text, "mv {rd}, {rs1}");
            }
            ("addiw", _, _, _, 0) => {
                let _ = write!(text, "sext.w {rd}, {rs1}");
            }
            ("xori", _, _, _, -1) => {
                let _ = write!(text, "not {rd}, {rs1}");
            }
            ("sltiu", _, _, _, 1) => {
                let _ = write!(text, "seqz {rd}, {rs1}");
            }
            ("sub", _, ZERO, _, _) => {
                let _ = write!(text, "neg {rd}, {rs2}");
            }
            ("subw", _, ZERO, _, _) => {
                let _ = write!(text, "negw {rd}, {rs2}");
            }
            ("sltu", _, ZERO, _, _) => {
                let _ = write!(text, "snez {rd}, {rs2}");
            }
            ("jal", ZERO, ..) => {
                text.push_str("j ");
                target(&mut text);
            }
            ("jal", RA, ..) => {
                text.push_str("jal ");
                target(&mut text);
            }
            ("jalr", ZERO, RA, _, 0) => text.push_str("ret"),
            ("jalr", ZERO, _, _, 0) => {
                let _ = write!(text, "jr {rs1}");
            }
            ("jalr", RA, _, _, 0) => {
                let _ = write!(text, "jalr {rs1}");
            }
            ("beq" | "bne" | "blt" | "bge", _, _, ZERO, _) => {
                let _ = write!(
                    text,
                    "{} {rs1}, ",
                    match self.mnemonic {
                        "beq" => "beqz",
                        "bne" => "bnez",
                        "blt" => "bltz",
                        _ => "bgez",
                    }
                );
                target(&mut text);
            }
            ("blt" | "bge", _, ZERO, _, _) => {
                let alias = if self.mnemonic == "blt" {
                    "bgtz"
                } else {
                    "blez"
                };
                let _ = write!(text, "{alias} {rs2}, ");
                target(&mut text);
            }
            ("csrrs", _, ZERO, ..) => {
                let _ = write!(text, "csrr {rd}, ");
                write_operand(&mut text, &Operand::Csr(self.csr, self.rv32));
            }
            ("csrrw", ZERO, ..) => {
                text.push_str("csrw ");
                write_operand(&mut text, &Operand::Csr(self.csr, self.rv32));
                let _ = write!(text, ", {rs1}");
            }
            _ => return None,
        }
        Some(text)
    }
}

fn signed(value: i64) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("0x{value:x}")
    }
}

fn write_operand(text: &mut String, operand: &Operand) {
    let _ = match *operand {
        Operand::None => Ok(()),
        Operand::Register(register) => {
            text.push_str(register_name(register));
            Ok(())
        }
        Operand::Signed(value) => {
            text.push_str(&signed(value));
            Ok(())
        }
        Operand::Unsigned(value) | Operand::Target(value) => write!(text, "0x{value:x}"),
        Operand::Memory { base, offset } => {
            write!(text, "{}({})", signed(offset), register_name(base))
        }
        Operand::AtomicAddress(base) => write!(text, "({})", register_name(base)),
        Operand::Csr(csr, rv32) => match csr_name(csr, rv32) {
            Some(name) => {
                text.push_str(name);
                Ok(())
            }
            None => write!(text, "0x{csr:x}"),
        },
        Operand::Rounding(mode) => {
            text.push_str(ROUNDING_MODES[usize::from(mode & 7)]);
            Ok(())
        }
        Operand::FenceSet(set) => {
            if set == 0 {
                text.push('0');
            } else {
                for (bit, letter) in [(8, 'i'), (4, 'o'), (2, 'r'), (1, 'w')] {
                    if set & bit != 0 {
                        text.push(letter);
                    }
                }
            }
            Ok(())
        }
    };
}

/// Standard names of the CSRs that `llvm-objdump` (LLVM 18) prints by
/// name: the unprivileged, supervisor, hypervisor, machine and debug CSRs,
/// with the AIA, state-enable and counter-configuration extensions. The
/// upper-half CSRs of RV32 exist only there.
fn csr_name(csr: u16, rv32: bool) -> Option<&'static str> {
    if rv32 && let Some(name) = rv32_csr_name(csr) {
        return Some(name);
    }
    Some(match csr {
        0x001 => "fflags",
        0x002 => "frm",
        0x003 => "fcsr",
        0x008 => "vstart",
        0x009 => "vxsat",
        0x00a => "vxrm",
        0x00f => "vcsr",
        0x015 => "seed",
        0x017 => "jvt",
        0xc00 => "cycle",
        0xc01 => "time",
        0xc02 => "instret",
        0xc20 => "vl",
        0xc21 => "vtype",
        0xc22 => "vlenb",
        0x100 => "sstatus",
        0x104 => "sie",
        0x105 => "stvec",
        0x106 => "scounteren",
        0x10a => "senvcfg",
        0x10c => "sstateen0",
        0x10d => "sstateen1",
        0x10e => "sstateen2",
        0x10f => "sstateen3",
        0x140 => "sscratch",
        0x141 => "sepc",
        0x142 => "scause",
        0x143 => "stval",
        0x144 => "sip",
        0x14d => "stimecmp",
        0x150 => "siselect",
        0x151 => "sireg",
        0x15c => "stopei",
        0x180 => "satp",
        0x5a8 => "scontext",
        0xda0 => "scountovf",
        0xdb0 => "stopi",
        0x200 => "vsstatus",
        0x204 => "vsie",
        0x205 => "vstvec",
        0x240 => "vsscratch",
        0x241 => "vsepc",
        0x242 => "vscause",
        0x243 => "vstval",
        0x244 => "vsip",
        0x24d => "vstimecmp",
        0x250 => "vsiselect",
        0x251 => "vsireg",
        0x25c => "vstopei",
        0x280 => "vsatp",
        0xeb0 => "vstopi",
        0x600 => "hstatus",
        0x602 => "hedeleg",
        0x603 => "hideleg",
        0x604 => "hie",
        0x605 => "htimedelta",
        0x606 => "hcounteren",
        0x607 => "hgeie",
        0x608 => "hvien",
        0x609 => "hvictl",
        0x60a => "henvcfg",
        0x60c => "hstateen0",
        0x60d => "hstateen1",
        0x60e => "hstateen2",
        0x60f => "hstateen3",
        0x643 => "htval",
        0x644 => "hip",
        0x645 => "hvip",
        0x646 => "hviprio1",
        0x647 => "hviprio2",
        0x64a => "htinst",
        0x680 => "hgatp",
        0x6a8 => "hcontext",
        0xe12 => "hgeip",
        0xf11 => "mvendorid",
        0xf12 => "marchid",
        0xf13 => "mimpid",
        0xf14 => "mhartid",
        0xf15 => "mconfigptr",
        0x300 => "mstatus",
        0x301 => "misa",
        0x302 => "medeleg",
        0x303 => "mideleg",
        0x304 => "mie",
        0x305 => "mtvec",
        0x306 => "mcounteren",
        0x308 => "mvien",
        0x309 => "mvip",
        0x30a => "menvcfg",
        0x30c => "mstateen0",
        0x30d => "mstateen1",
        0x30e => "mstateen2",
        0x30f => "mstateen3",
        0x320 => "mcountinhibit",
        0x340 => "mscratch",
        0x341 => "mepc",
        0x342 => "mcause",
        0x343 => "mtval",
        0x344 => "mip",
        0x34a => "mtinst",
        0x34b => "mtval2",
        0x350 => "miselect",
        0x351 => "mireg",
        0x35c => "mtopei",
        0xfb0 => "mtopi",
        0x747 => "mseccfg",
        0xb00 => "mcycle",
        0xb02 => "minstret",
        0x7a0 => "tselect",
        0x7a1 => "tdata1",
        0x7a2 => "tdata2",
        0x7a3 => "tdata3",
        0x7a8 => "mcontext",
        0x7b0 => "dcsr",
        0x7b1 => "dpc",
        0x7b2 => "dscratch0",
        0x7b3 => "dscratch1",
        0xc03..=0xc1f => HPM_COUNTER[usize::from(csr - 0xc03)],
        0xb03..=0xb1f => MHPM_COUNTER[usize::from(csr - 0xb03)],
        0x323..=0x33f => MHPM_EVENT[usize::from(csr - 0x323)],
        0x3a0..=0x3af if csr % 2 == 0 => PMPCFG[usize::from(csr - 0x3a0)],
        0x3b0..=0x3ef => PMPADDR[usize::from(csr - 0x3b0)],
        _ => return None,
    })
}

fn rv32_csr_name(csr: u16) -> Option<&'static str> {
    Some(match csr {
        0xc80 => "cycleh",
        0xc81 => "timeh",
        0xc82 => "instreth",
        0xc83..=0xc9f => HPM_COUNTER_HIGH[usize::from(csr - 0xc83)],
        0xb80 => "mcycleh",
        0xb82 => "minstreth",
        0xb83..=0xb9f => MHPM_COUNTER_HIGH[usize::from(csr - 0xb83)],
        0x723..=0x73f => MHPM_EVENT_HIGH[usize::from(csr - 0x723)],
        0x3a0..=0x3af => PMPCFG[usize::from(csr - 0x3a0)],
        0x114 => "sieh",
        0x154 => "siph",
        0x15d => "stimecmph",
        0x214 => "vsieh",
        0x254 => "vsiph",
        0x25d => "vstimecmph",
        0x613 => "hidelegh",
        0x615 => "htimedeltah",
        0x618 => "hvienh",
        0x61a => "henvcfgh",
        0x61c => "hstateen0h",
        0x61d => "hstateen1h",
        0x61e => "hstateen2h",
        0x61f => "hstateen3h",
        0x655 => "hviph",
        0x656 => "hviprio1h",
        0x657 => "hviprio2h",
        0x310 => "mstatush",
        0x313 => "midelegh",
        0x314 => "mieh",
        0x318 => "mvienh",
        0x319 => "mviph",
        0x31a => "menvcfgh",
        0x31c => "mstateen0h",
        0x31d => "mstateen1h",
        0x31e => "mstateen2h",
        0x31f => "mstateen3h",
        0x354 => "miph",
        0x757 => "mseccfgh",
        _ => return None,
    })
}

macro_rules! numbered_high {
    ($name:ident, $prefix:literal, $($n:literal)*) => {
        const $name: &[&str] = &[$(concat!($prefix, $n, "h")),*];
    };
}
macro_rules! numbered {
    ($name:ident, $prefix:literal, $($n:literal)*) => {
        const $name: &[&str] = &[$(concat!($prefix, $n)),*];
    };
}
numbered!(HPM_COUNTER, "hpmcounter", 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
numbered!(MHPM_COUNTER, "mhpmcounter", 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
numbered!(MHPM_EVENT, "mhpmevent", 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
numbered_high!(HPM_COUNTER_HIGH, "hpmcounter", 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
numbered_high!(MHPM_COUNTER_HIGH, "mhpmcounter", 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
numbered_high!(MHPM_EVENT_HIGH, "mhpmevent", 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
numbered!(PMPCFG, "pmpcfg", 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
numbered!(PMPADDR, "pmpaddr", 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63);

/// Byte length of the instruction whose first parcel is `parcel`, or `None`
/// for the 48-bit and longer encodings, which this decoder does not read.
pub(crate) fn length(parcel: u16) -> Option<usize> {
    if parcel & 3 != 3 {
        Some(2)
    } else if parcel & 0x1c != 0x1c {
        Some(4)
    } else {
        None
    }
}

/// Decode one instruction at `address`. Returns the instruction, or `None`
/// with the byte length the bytes claim (0 when not even one parcel is
/// available, 2 for an unsupported long encoding).
pub(crate) fn decode(xlen: Xlen, address: u64, bytes: &[u8]) -> (Option<Instruction>, usize) {
    let Some(first) = bytes.get(..2) else {
        return (None, bytes.len());
    };
    let parcel = u16::from_le_bytes([first[0], first[1]]);
    let (mut instruction, len) = match length(parcel) {
        Some(2) => (decode_compressed(xlen, address, parcel), 2),
        Some(_) => match bytes.get(..4) {
            Some(word) => (
                decode_word(
                    xlen,
                    address,
                    u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
                ),
                4,
            ),
            None => (None, bytes.len()),
        },
        None => (None, 2),
    };
    if let Some(instruction) = &mut instruction
        && xlen == Xlen::Rv32
    {
        instruction.rv32 = true;
        for operand in &mut instruction.operands {
            if let Operand::Csr(_, rv32) = operand {
                *rv32 = true;
            }
        }
    }
    (instruction, len)
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(value) << shift) as i64) >> shift
}

fn bit(word: u32, index: u32) -> u32 {
    (word >> index) & 1
}

fn bits(word: u32, high: u32, low: u32) -> u32 {
    (word >> low) & ((1 << (high - low + 1)) - 1)
}

fn target(xlen: Xlen, address: u64, offset: i64) -> u64 {
    xlen.wrap(address.wrapping_add_signed(offset))
}

const LOADS: [Option<&str>; 8] = [
    Some("lb"),
    Some("lh"),
    Some("lw"),
    Some("ld"),
    Some("lbu"),
    Some("lhu"),
    Some("lwu"),
    None,
];
const STORES: [Option<&str>; 8] = [
    Some("sb"),
    Some("sh"),
    Some("sw"),
    Some("sd"),
    None,
    None,
    None,
    None,
];
const BRANCHES: [Option<&str>; 8] = [
    Some("beq"),
    Some("bne"),
    None,
    None,
    Some("blt"),
    Some("bge"),
    Some("bltu"),
    Some("bgeu"),
];

fn decode_word(xlen: Xlen, address: u64, word: u32) -> Option<Instruction> {
    let rv64 = xlen == Xlen::Rv64;
    let opcode = word & 0x7f;
    let rd = bits(word, 11, 7) as u8;
    let funct3 = bits(word, 14, 12);
    let rs1 = bits(word, 19, 15) as u8;
    let rs2 = bits(word, 24, 20) as u8;
    let funct7 = bits(word, 31, 25);
    let i_imm = sign_extend(word >> 20, 12);
    let s_imm = sign_extend((bits(word, 31, 25) << 5) | bits(word, 11, 7), 12);
    let r = Operand::Register;
    let new = |mnemonic| Instruction::new(mnemonic, 4);
    match opcode {
        0x03 => {
            let mnemonic = LOADS[funct3 as usize]?;
            if !rv64 && matches!(mnemonic, "ld" | "lwu") {
                return None;
            }
            Some(new(mnemonic).regs(rd, rs1, 0).imm(i_imm).ops(&[
                r(rd),
                Operand::Memory {
                    base: rs1,
                    offset: i_imm,
                },
            ]))
        }
        0x07 | 0x27 => {
            let (mnemonic, load) = match (opcode, funct3) {
                (0x07, 2) => ("flw", true),
                (0x07, 3) => ("fld", true),
                (0x27, 2) => ("fsw", false),
                (0x27, 3) => ("fsd", false),
                _ => return None,
            };
            if load {
                Some(new(mnemonic).regs(FP + rd, rs1, 0).imm(i_imm).ops(&[
                    r(FP + rd),
                    Operand::Memory {
                        base: rs1,
                        offset: i_imm,
                    },
                ]))
            } else {
                Some(new(mnemonic).regs(0, rs1, FP + rs2).imm(s_imm).ops(&[
                    r(FP + rs2),
                    Operand::Memory {
                        base: rs1,
                        offset: s_imm,
                    },
                ]))
            }
        }
        0x0f => match funct3 {
            0 => {
                let fm = bits(word, 31, 28);
                let pred = bits(word, 27, 24) as u8;
                let succ = bits(word, 23, 20) as u8;
                if word == 0x8330_000f {
                    let mut instruction = new("fence.tso").regs(rd, rs1, 0);
                    instruction.aux = (pred << 4) | succ;
                    return Some(instruction);
                }
                // llvm-objdump decodes FENCE only with zero reserved fields.
                if fm != 0 || rd != 0 || rs1 != 0 {
                    return None;
                }
                let mut instruction = new("fence")
                    .regs(rd, rs1, 0)
                    .ops(&[Operand::FenceSet(pred), Operand::FenceSet(succ)]);
                instruction.aux = (pred << 4) | succ;
                Some(instruction)
            }
            // The reserved fields of FENCE.I must be zero.
            1 => (word == 0x0000_100f).then(|| new("fence.i")),
            _ => None,
        },
        0x13 | 0x1b => {
            let word_op = opcode == 0x1b;
            if word_op && !rv64 {
                return None;
            }
            let shamt_bits = if word_op || !rv64 { 5 } else { 6 };
            let shift = |mnemonic: &'static str| {
                let high = bits(word, 31, 20) >> shamt_bits;
                let expected = if mnemonic.starts_with("srai") {
                    0x400 >> shamt_bits
                } else {
                    0
                };
                (high == expected).then(|| {
                    let shamt = i64::from(bits(word, 20 + shamt_bits - 1, 20));
                    new(mnemonic).regs(rd, rs1, 0).imm(shamt).ops(&[
                        r(rd),
                        r(rs1),
                        Operand::Unsigned(shamt as u64),
                    ])
                })
            };
            let immediate = |mnemonic| {
                new(mnemonic).regs(rd, rs1, 0).imm(i_imm).ops(&[
                    r(rd),
                    r(rs1),
                    Operand::Signed(i_imm),
                ])
            };
            match (word_op, funct3) {
                (false, 0) => Some(immediate("addi")),
                (false, 2) => Some(immediate("slti")),
                (false, 3) => Some(immediate("sltiu")),
                (false, 4) => Some(immediate("xori")),
                (false, 6) => Some(immediate("ori")),
                (false, 7) => Some(immediate("andi")),
                (false, 1) => shift("slli"),
                (false, 5) if bit(word, 30) == 0 => shift("srli"),
                (false, 5) => shift("srai"),
                (true, 0) => Some(immediate("addiw")),
                (true, 1) => shift("slliw"),
                (true, 5) if bit(word, 30) == 0 => shift("srliw"),
                (true, 5) => shift("sraiw"),
                _ => None,
            }
        }
        0x17 | 0x37 => {
            let imm = sign_extend(word & 0xffff_f000, 32);
            let imm = if rv64 { imm } else { imm & 0xffff_ffff };
            let mnemonic = if opcode == 0x17 { "auipc" } else { "lui" };
            Some(
                new(mnemonic)
                    .regs(rd, 0, 0)
                    .imm(imm)
                    .ops(&[r(rd), Operand::Unsigned(u64::from(word >> 12))]),
            )
        }
        0x23 => {
            let mnemonic = STORES[funct3 as usize]?;
            if !rv64 && mnemonic == "sd" {
                return None;
            }
            Some(new(mnemonic).regs(0, rs1, rs2).imm(s_imm).ops(&[
                r(rs2),
                Operand::Memory {
                    base: rs1,
                    offset: s_imm,
                },
            ]))
        }
        0x2f => decode_atomic(rv64, word, rd, funct3, rs1, rs2),
        0x33 | 0x3b => {
            let word_op = opcode == 0x3b;
            if word_op && !rv64 {
                return None;
            }
            let mnemonic = match (word_op, funct7, funct3) {
                (false, 0, 0) => "add",
                (false, 0x20, 0) => "sub",
                (false, 0, 1) => "sll",
                (false, 0, 2) => "slt",
                (false, 0, 3) => "sltu",
                (false, 0, 4) => "xor",
                (false, 0, 5) => "srl",
                (false, 0x20, 5) => "sra",
                (false, 0, 6) => "or",
                (false, 0, 7) => "and",
                (false, 1, 0) => "mul",
                (false, 1, 1) => "mulh",
                (false, 1, 2) => "mulhsu",
                (false, 1, 3) => "mulhu",
                (false, 1, 4) => "div",
                (false, 1, 5) => "divu",
                (false, 1, 6) => "rem",
                (false, 1, 7) => "remu",
                (true, 0, 0) => "addw",
                (true, 0x20, 0) => "subw",
                (true, 0, 1) => "sllw",
                (true, 0, 5) => "srlw",
                (true, 0x20, 5) => "sraw",
                (true, 1, 0) => "mulw",
                (true, 1, 4) => "divw",
                (true, 1, 5) => "divuw",
                (true, 1, 6) => "remw",
                (true, 1, 7) => "remuw",
                _ => return None,
            };
            Some(
                new(mnemonic)
                    .regs(rd, rs1, rs2)
                    .ops(&[r(rd), r(rs1), r(rs2)]),
            )
        }
        0x43 | 0x47 | 0x4b | 0x4f => {
            let format = bits(word, 26, 25);
            let mnemonic = match (opcode, format) {
                (0x43, 0) => "fmadd.s",
                (0x47, 0) => "fmsub.s",
                (0x4b, 0) => "fnmsub.s",
                (0x4f, 0) => "fnmadd.s",
                (0x43, 1) => "fmadd.d",
                (0x47, 1) => "fmsub.d",
                (0x4b, 1) => "fnmsub.d",
                (0x4f, 1) => "fnmadd.d",
                _ => return None,
            };
            let rounding = rounding(funct3)?;
            let rs3 = bits(word, 31, 27) as u8;
            let mut instruction = new(mnemonic).regs(FP + rd, FP + rs1, FP + rs2).ops(&[
                r(FP + rd),
                r(FP + rs1),
                r(FP + rs2),
                r(FP + rs3),
                Operand::Rounding(rounding),
            ]);
            instruction.rs3 = FP + rs3;
            instruction.aux = rounding;
            Some(instruction)
        }
        0x53 => decode_float(rv64, rd, funct3, rs1, rs2, funct7),
        0x63 => {
            let mnemonic = BRANCHES[funct3 as usize]?;
            let offset = sign_extend(
                (bit(word, 31) << 12)
                    | (bit(word, 7) << 11)
                    | (bits(word, 30, 25) << 5)
                    | (bits(word, 11, 8) << 1),
                13,
            );
            let destination = target(xlen, address, offset);
            Some(
                new(mnemonic)
                    .regs(0, rs1, rs2)
                    .imm(offset)
                    .flow(FlowControl::ConditionalBranch, Some(destination))
                    .ops(&[r(rs1), r(rs2), Operand::Target(destination)]),
            )
        }
        0x67 if funct3 == 0 => {
            let flow = match (rd, rs1, i_imm) {
                (ZERO, RA, 0) => FlowControl::Return,
                (ZERO, ..) => FlowControl::IndirectBranch,
                _ => FlowControl::IndirectCall,
            };
            Some(
                new("jalr")
                    .regs(rd, rs1, 0)
                    .imm(i_imm)
                    .flow(flow, None)
                    .ops(&[
                        r(rd),
                        Operand::Memory {
                            base: rs1,
                            offset: i_imm,
                        },
                    ]),
            )
        }
        0x6f => {
            let offset = sign_extend(
                (bit(word, 31) << 20)
                    | (bits(word, 19, 12) << 12)
                    | (bit(word, 20) << 11)
                    | (bits(word, 30, 21) << 1),
                21,
            );
            let destination = target(xlen, address, offset);
            let flow = if rd == ZERO {
                FlowControl::UnconditionalBranch
            } else {
                FlowControl::Call
            };
            Some(
                new("jal")
                    .regs(rd, 0, 0)
                    .imm(offset)
                    .flow(flow, Some(destination))
                    .ops(&[r(rd), Operand::Target(destination)]),
            )
        }
        0x73 => decode_system(word, rd, funct3, rs1, rs2, funct7),
        _ => None,
    }
}

fn rounding(field: u32) -> Option<u8> {
    (!matches!(field, 5 | 6)).then_some(field as u8)
}

fn decode_atomic(
    rv64: bool,
    word: u32,
    rd: u8,
    funct3: u32,
    rs1: u8,
    rs2: u8,
) -> Option<Instruction> {
    let width = match funct3 {
        2 => "w",
        3 if rv64 => "d",
        _ => return None,
    };
    let funct5 = bits(word, 31, 27);
    let ordering = bits(word, 26, 25) as u8;
    let base = match funct5 {
        0b00010 if rs2 == 0 => "lr",
        0b00011 => "sc",
        0b00001 => "amoswap",
        0b00000 => "amoadd",
        0b00100 => "amoxor",
        0b01100 => "amoand",
        0b01000 => "amoor",
        0b10000 => "amomin",
        0b10100 => "amomax",
        0b11000 => "amominu",
        0b11100 => "amomaxu",
        _ => return None,
    };
    let suffix = ["", ".rl", ".aq", ".aqrl"][usize::from(ordering)];
    let mnemonic = atomic_mnemonic(base, width, suffix)?;
    let r = Operand::Register;
    let mut instruction = Instruction::new(mnemonic, 4).regs(rd, rs1, rs2);
    instruction.aux = ordering;
    Some(if base == "lr" {
        instruction.ops(&[r(rd), Operand::AtomicAddress(rs1)])
    } else {
        instruction.ops(&[r(rd), r(rs2), Operand::AtomicAddress(rs1)])
    })
}

macro_rules! atomic_names {
    ($base:literal) => {
        [
            concat!($base, ".w"),
            concat!($base, ".w.aq"),
            concat!($base, ".w.rl"),
            concat!($base, ".w.aqrl"),
            concat!($base, ".d"),
            concat!($base, ".d.aq"),
            concat!($base, ".d.rl"),
            concat!($base, ".d.aqrl"),
        ]
    };
}

/// The static mnemonic of an atomic: base, width and ordering suffix.
fn atomic_mnemonic(base: &str, width: &str, suffix: &str) -> Option<&'static str> {
    const BASES: [&str; 11] = [
        "lr", "sc", "amoswap", "amoadd", "amoxor", "amoand", "amoor", "amomin", "amomax",
        "amominu", "amomaxu",
    ];
    const NAMES: [[&str; 8]; 11] = [
        atomic_names!("lr"),
        atomic_names!("sc"),
        atomic_names!("amoswap"),
        atomic_names!("amoadd"),
        atomic_names!("amoxor"),
        atomic_names!("amoand"),
        atomic_names!("amoor"),
        atomic_names!("amomin"),
        atomic_names!("amomax"),
        atomic_names!("amominu"),
        atomic_names!("amomaxu"),
    ];
    let row = BASES.iter().position(|candidate| *candidate == base)?;
    let column = match width {
        "w" => 0,
        "d" => 4,
        _ => return None,
    } + match suffix {
        "" => 0,
        ".aq" => 1,
        ".rl" => 2,
        ".aqrl" => 3,
        _ => return None,
    };
    Some(NAMES[row][column])
}

fn decode_float(
    rv64: bool,
    rd: u8,
    funct3: u32,
    rs1: u8,
    rs2: u8,
    funct7: u32,
) -> Option<Instruction> {
    let r = Operand::Register;
    let double = match funct7 & 3 {
        0 => false,
        1 => true,
        _ => return None,
    };
    let pick = |single: &'static str, double_name: &'static str| {
        if double { double_name } else { single }
    };
    // (mnemonic, rd is fp, rs1 is fp, uses rs2, rs2 is fp, rounding)
    let (mnemonic, rd_fp, rs1_fp, two, with_rounding) = match funct7 >> 2 {
        0b00000 => (pick("fadd.s", "fadd.d"), true, true, true, true),
        0b00001 => (pick("fsub.s", "fsub.d"), true, true, true, true),
        0b00010 => (pick("fmul.s", "fmul.d"), true, true, true, true),
        0b00011 => (pick("fdiv.s", "fdiv.d"), true, true, true, true),
        0b01011 if rs2 == 0 => (pick("fsqrt.s", "fsqrt.d"), true, true, false, true),
        0b00100 => (
            match funct3 {
                0 => pick("fsgnj.s", "fsgnj.d"),
                1 => pick("fsgnjn.s", "fsgnjn.d"),
                2 => pick("fsgnjx.s", "fsgnjx.d"),
                _ => return None,
            },
            true,
            true,
            true,
            false,
        ),
        0b00101 => (
            match funct3 {
                0 => pick("fmin.s", "fmin.d"),
                1 => pick("fmax.s", "fmax.d"),
                _ => return None,
            },
            true,
            true,
            true,
            false,
        ),
        0b01000 => match (double, rs2) {
            (false, 1) => ("fcvt.s.d", true, true, false, true),
            (true, 0) => ("fcvt.d.s", true, true, false, true),
            _ => return None,
        },
        0b10100 => (
            match funct3 {
                0 => pick("fle.s", "fle.d"),
                1 => pick("flt.s", "flt.d"),
                2 => pick("feq.s", "feq.d"),
                _ => return None,
            },
            false,
            true,
            true,
            false,
        ),
        0b11000 => (
            match (double, rs2) {
                (false, 0) => "fcvt.w.s",
                (false, 1) => "fcvt.wu.s",
                (false, 2) if rv64 => "fcvt.l.s",
                (false, 3) if rv64 => "fcvt.lu.s",
                (true, 0) => "fcvt.w.d",
                (true, 1) => "fcvt.wu.d",
                (true, 2) if rv64 => "fcvt.l.d",
                (true, 3) if rv64 => "fcvt.lu.d",
                _ => return None,
            },
            false,
            true,
            false,
            true,
        ),
        0b11010 => (
            match (double, rs2) {
                (false, 0) => "fcvt.s.w",
                (false, 1) => "fcvt.s.wu",
                (false, 2) if rv64 => "fcvt.s.l",
                (false, 3) if rv64 => "fcvt.s.lu",
                (true, 0) => "fcvt.d.w",
                (true, 1) => "fcvt.d.wu",
                (true, 2) if rv64 => "fcvt.d.l",
                (true, 3) if rv64 => "fcvt.d.lu",
                _ => return None,
            },
            true,
            false,
            false,
            true,
        ),
        0b11100 if rs2 == 0 => (
            match (double, funct3) {
                (false, 0) => "fmv.x.w",
                (true, 0) if rv64 => "fmv.x.d",
                (_, 1) => pick("fclass.s", "fclass.d"),
                _ => return None,
            },
            false,
            true,
            false,
            false,
        ),
        0b11110 if rs2 == 0 && funct3 == 0 => match double {
            false => ("fmv.w.x", true, false, false, false),
            true if rv64 => ("fmv.d.x", true, false, false, false),
            true => return None,
        },
        _ => return None,
    };
    let rounding = if with_rounding {
        Some(rounding(funct3)?)
    } else {
        None
    };
    let rd = if rd_fp { FP + rd } else { rd };
    let rs1 = if rs1_fp { FP + rs1 } else { rs1 };
    let rs2 = if two { FP + rs2 } else { 0 };
    let mut operands = vec![r(rd), r(rs1)];
    if two {
        operands.push(r(rs2));
    }
    // Exact conversions keep a rounding field that llvm-objdump prints only
    // when it is not the default RNE.
    let legacy = matches!(mnemonic, "fcvt.d.w" | "fcvt.d.wu" | "fcvt.d.s");
    if let Some(mode) = rounding
        && !(legacy && mode == 0)
    {
        operands.push(Operand::Rounding(mode));
    }
    let mut instruction = Instruction::new(mnemonic, 4)
        .regs(rd, rs1, rs2)
        .ops(&operands);
    instruction.aux = rounding.unwrap_or(DYNAMIC_ROUNDING);
    Some(instruction)
}

fn decode_system(
    word: u32,
    rd: u8,
    funct3: u32,
    rs1: u8,
    rs2: u8,
    funct7: u32,
) -> Option<Instruction> {
    let r = Operand::Register;
    let new = |mnemonic| Instruction::new(mnemonic, 4);
    if funct3 == 0 {
        if funct7 == 0b000_1001 && rd == 0 {
            return Some(new("sfence.vma").regs(0, rs1, rs2).ops(&[r(rs1), r(rs2)]));
        }
        return match word {
            0x0000_0073 => Some(new("ecall")),
            0x0010_0073 => Some(new("ebreak").flow(FlowControl::Exception, None)),
            0x1020_0073 => Some(new("sret").flow(FlowControl::IndirectBranch, None)),
            0x3020_0073 => Some(new("mret").flow(FlowControl::IndirectBranch, None)),
            0x7b20_0073 => Some(new("dret").flow(FlowControl::IndirectBranch, None)),
            0x1050_0073 => Some(new("wfi")),
            _ => None,
        };
    }
    let csr = (word >> 20) as u16;
    let mnemonic = match funct3 {
        1 => "csrrw",
        2 => "csrrs",
        3 => "csrrc",
        5 => "csrrwi",
        6 => "csrrsi",
        7 => "csrrci",
        _ => return None,
    };
    // `unimp` is the read-only CYCLE written with zero: illegal by design.
    let trap = word == 0xc000_1073;
    let mut instruction = new(mnemonic).regs(rd, if funct3 >= 5 { 0 } else { rs1 }, 0);
    instruction.csr = csr;
    if funct3 >= 5 {
        instruction.imm = i64::from(rs1);
        instruction = instruction.ops(&[
            r(rd),
            Operand::Csr(csr, false),
            Operand::Unsigned(u64::from(rs1)),
        ]);
    } else {
        instruction = instruction.ops(&[r(rd), Operand::Csr(csr, false), r(rs1)]);
    }
    if trap {
        instruction.flow = FlowControl::Exception;
    }
    Some(instruction)
}

fn decode_compressed(xlen: Xlen, address: u64, parcel: u16) -> Option<Instruction> {
    let rv64 = xlen == Xlen::Rv64;
    let word = u32::from(parcel);
    let quadrant = word & 3;
    let funct3 = bits(word, 15, 13);
    let r = Operand::Register;
    // The popular registers x8..x15 of the three-bit fields.
    let rd_p = (bits(word, 4, 2) + 8) as u8;
    let rs1_p = (bits(word, 9, 7) + 8) as u8;
    let rd = bits(word, 11, 7) as u8;
    let rs2 = bits(word, 6, 2) as u8;
    let ci_imm = sign_extend((bit(word, 12) << 5) | bits(word, 6, 2), 6);
    let c = |compressed: &'static str, mnemonic: &'static str| {
        let mut instruction = Instruction::new(mnemonic, 2);
        instruction.compressed = Some(compressed);
        instruction
    };
    let memory = |base, offset| Operand::Memory { base, offset };
    // CL/CS offsets: word (bits 5, 12:10, 6) and doubleword (7:6, 12:10).
    let word_offset =
        i64::from((bits(word, 12, 10) << 3) | (bit(word, 6) << 2) | (bit(word, 5) << 6));
    let double_offset = i64::from((bits(word, 12, 10) << 3) | (bits(word, 6, 5) << 6));
    match (quadrant, funct3) {
        (0, 0) => {
            if word == 0 {
                return Some(c("c.unimp", "unimp").flow(FlowControl::Exception, None));
            }
            let imm = i64::from(
                (bits(word, 10, 7) << 6)
                    | (bits(word, 12, 11) << 4)
                    | (bit(word, 5) << 3)
                    | (bit(word, 6) << 2),
            );
            if imm == 0 {
                return None;
            }
            Some(c("c.addi4spn", "addi").regs(rd_p, SP, 0).imm(imm).ops(&[
                r(rd_p),
                r(SP),
                Operand::Unsigned(imm as u64),
            ]))
        }
        (0, 1) => Some(
            c("c.fld", "fld")
                .regs(FP + rd_p, rs1_p, 0)
                .imm(double_offset)
                .ops(&[r(FP + rd_p), memory(rs1_p, double_offset)]),
        ),
        (0, 2) => Some(
            c("c.lw", "lw")
                .regs(rd_p, rs1_p, 0)
                .imm(word_offset)
                .ops(&[r(rd_p), memory(rs1_p, word_offset)]),
        ),
        (0, 3) if rv64 => Some(
            c("c.ld", "ld")
                .regs(rd_p, rs1_p, 0)
                .imm(double_offset)
                .ops(&[r(rd_p), memory(rs1_p, double_offset)]),
        ),
        (0, 3) => Some(
            c("c.flw", "flw")
                .regs(FP + rd_p, rs1_p, 0)
                .imm(word_offset)
                .ops(&[r(FP + rd_p), memory(rs1_p, word_offset)]),
        ),
        (0, 5) => Some(
            c("c.fsd", "fsd")
                .regs(0, rs1_p, FP + rd_p)
                .imm(double_offset)
                .ops(&[r(FP + rd_p), memory(rs1_p, double_offset)]),
        ),
        (0, 6) => Some(
            c("c.sw", "sw")
                .regs(0, rs1_p, rd_p)
                .imm(word_offset)
                .ops(&[r(rd_p), memory(rs1_p, word_offset)]),
        ),
        (0, 7) if rv64 => Some(
            c("c.sd", "sd")
                .regs(0, rs1_p, rd_p)
                .imm(double_offset)
                .ops(&[r(rd_p), memory(rs1_p, double_offset)]),
        ),
        (0, 7) => Some(
            c("c.fsw", "fsw")
                .regs(0, rs1_p, FP + rd_p)
                .imm(word_offset)
                .ops(&[r(FP + rd_p), memory(rs1_p, word_offset)]),
        ),
        (1, 0) => {
            if rd == 0 {
                // C.NOP; a non-zero immediate is a HINT.
                let nop = c("c.nop", "addi");
                return Some(if ci_imm == 0 {
                    nop
                } else {
                    nop.ops(&[Operand::Signed(ci_imm)])
                });
            }
            // A zero immediate is a HINT (no effect).
            Some(
                c("c.addi", "addi")
                    .regs(rd, rd, 0)
                    .imm(ci_imm)
                    .ops(&[r(rd), Operand::Signed(ci_imm)]),
            )
        }
        (1, 1) if rv64 => (rd != 0).then(|| {
            c("c.addiw", "addiw")
                .regs(rd, rd, 0)
                .imm(ci_imm)
                .ops(&[r(rd), Operand::Signed(ci_imm)])
        }),
        (1, 1) | (1, 5) => {
            let offset = sign_extend(
                (bit(word, 12) << 11)
                    | (bit(word, 8) << 10)
                    | (bits(word, 10, 9) << 8)
                    | (bit(word, 6) << 7)
                    | (bit(word, 7) << 6)
                    | (bit(word, 2) << 5)
                    | (bit(word, 11) << 4)
                    | (bits(word, 5, 3) << 1),
                12,
            );
            let destination = target(xlen, address, offset);
            let (compressed, link, flow) = if funct3 == 1 {
                ("c.jal", RA, FlowControl::Call)
            } else {
                ("c.j", ZERO, FlowControl::UnconditionalBranch)
            };
            Some(
                c(compressed, "jal")
                    .regs(link, 0, 0)
                    .imm(offset)
                    .flow(flow, Some(destination))
                    .ops(&[Operand::Target(destination)]),
            )
        }
        // `rd == x0` is a HINT (no effect).
        (1, 2) => Some(
            c("c.li", "addi")
                .regs(rd, ZERO, 0)
                .imm(ci_imm)
                .ops(&[r(rd), Operand::Signed(ci_imm)]),
        ),
        (1, 3) if rd == SP => {
            let imm = sign_extend(
                (bit(word, 12) << 9)
                    | (bits(word, 4, 3) << 7)
                    | (bit(word, 5) << 6)
                    | (bit(word, 2) << 5)
                    | (bit(word, 6) << 4),
                10,
            );
            (imm != 0).then(|| {
                c("c.addi16sp", "addi")
                    .regs(SP, SP, 0)
                    .imm(imm)
                    .ops(&[r(SP), Operand::Signed(imm)])
            })
        }
        (1, 3) => {
            // `rd == x0` is a HINT; a zero immediate is reserved otherwise.
            if rd != 0 && ci_imm == 0 {
                return None;
            }
            let value = ci_imm << 12;
            let value = if rv64 { value } else { value & 0xffff_ffff };
            // llvm-objdump prints the immediate of the `rd == x0` HINT signed.
            let shown = if rd == 0 {
                Operand::Signed(ci_imm)
            } else {
                Operand::Unsigned((ci_imm as u64) & 0xf_ffff)
            };
            Some(
                c("c.lui", "lui")
                    .regs(rd, 0, 0)
                    .imm(value)
                    .ops(&[r(rd), shown]),
            )
        }
        (1, 4) => {
            let shamt = (bit(word, 12) << 5) | bits(word, 6, 2);
            match bits(word, 11, 10) {
                kind @ (0 | 1) => {
                    if !rv64 && bit(word, 12) != 0 {
                        return None;
                    }
                    let (compressed, mnemonic) = if kind == 0 {
                        ("c.srli", "srli")
                    } else {
                        ("c.srai", "srai")
                    };
                    if shamt == 0 {
                        // C.SRLI64 and C.SRAI64: HINTs (no effect).
                        let hint = if kind == 0 { "c.srli64" } else { "c.srai64" };
                        return Some(c(hint, mnemonic).regs(rs1_p, rs1_p, 0).ops(&[r(rs1_p)]));
                    }
                    Some(
                        c(compressed, mnemonic)
                            .regs(rs1_p, rs1_p, 0)
                            .imm(i64::from(shamt))
                            .ops(&[r(rs1_p), Operand::Unsigned(u64::from(shamt))]),
                    )
                }
                2 => Some(
                    c("c.andi", "andi")
                        .regs(rs1_p, rs1_p, 0)
                        .imm(ci_imm)
                        .ops(&[r(rs1_p), Operand::Signed(ci_imm)]),
                ),
                _ => {
                    let (compressed, mnemonic) = match (bit(word, 12), bits(word, 6, 5)) {
                        (0, 0) => ("c.sub", "sub"),
                        (0, 1) => ("c.xor", "xor"),
                        (0, 2) => ("c.or", "or"),
                        (0, 3) => ("c.and", "and"),
                        (1, 0) if rv64 => ("c.subw", "subw"),
                        (1, 1) if rv64 => ("c.addw", "addw"),
                        _ => return None,
                    };
                    Some(
                        c(compressed, mnemonic)
                            .regs(rs1_p, rs1_p, rd_p)
                            .ops(&[r(rs1_p), r(rd_p)]),
                    )
                }
            }
        }
        (1, 6) | (1, 7) => {
            let offset = sign_extend(
                (bit(word, 12) << 8)
                    | (bits(word, 6, 5) << 6)
                    | (bit(word, 2) << 5)
                    | (bits(word, 11, 10) << 3)
                    | (bits(word, 4, 3) << 1),
                9,
            );
            let destination = target(xlen, address, offset);
            let (compressed, mnemonic) = if funct3 == 6 {
                ("c.beqz", "beq")
            } else {
                ("c.bnez", "bne")
            };
            Some(
                c(compressed, mnemonic)
                    .regs(0, rs1_p, ZERO)
                    .imm(offset)
                    .flow(FlowControl::ConditionalBranch, Some(destination))
                    .ops(&[r(rs1_p), Operand::Target(destination)]),
            )
        }
        (2, 0) => {
            let shamt = (bit(word, 12) << 5) | bits(word, 6, 2);
            if !rv64 && bit(word, 12) != 0 {
                return None;
            }
            if shamt == 0 {
                // C.SLLI64: a HINT (no effect).
                return Some(c("c.slli64", "slli").regs(rd, rd, 0).ops(&[r(rd)]));
            }
            // `rd == x0` is a HINT.
            Some(
                c("c.slli", "slli")
                    .regs(rd, rd, 0)
                    .imm(i64::from(shamt))
                    .ops(&[r(rd), Operand::Unsigned(u64::from(shamt))]),
            )
        }
        (2, 1) | (2, 3) | (2, 2) => {
            let double_sp =
                i64::from((bit(word, 12) << 5) | (bits(word, 6, 5) << 3) | (bits(word, 4, 2) << 6));
            let word_sp =
                i64::from((bit(word, 12) << 5) | (bits(word, 6, 4) << 2) | (bits(word, 3, 2) << 6));
            let (compressed, mnemonic, register, offset) = match funct3 {
                1 => ("c.fldsp", "fld", FP + rd, double_sp),
                2 => ("c.lwsp", "lw", rd, word_sp),
                _ if rv64 => ("c.ldsp", "ld", rd, double_sp),
                _ => ("c.flwsp", "flw", FP + rd, word_sp),
            };
            if register == ZERO {
                return None;
            }
            Some(
                c(compressed, mnemonic)
                    .regs(register, SP, 0)
                    .imm(offset)
                    .ops(&[r(register), memory(SP, offset)]),
            )
        }
        (2, 4) => match (bit(word, 12), rd, rs2) {
            (0, 0, 0) => None,
            (0, _, 0) => Some(
                c("c.jr", "jalr")
                    .regs(ZERO, rd, 0)
                    .flow(
                        if rd == RA {
                            FlowControl::Return
                        } else {
                            FlowControl::IndirectBranch
                        },
                        None,
                    )
                    .ops(&[r(rd)]),
            ),
            // `rd == x0` is a HINT.
            (0, _, _) => Some(c("c.mv", "add").regs(rd, ZERO, rs2).ops(&[r(rd), r(rs2)])),
            (_, 0, 0) => Some(c("c.ebreak", "ebreak").flow(FlowControl::Exception, None)),
            (_, _, 0) => Some(
                c("c.jalr", "jalr")
                    .regs(RA, rd, 0)
                    .flow(FlowControl::IndirectCall, None)
                    .ops(&[r(rd)]),
            ),
            // `rd == x0` is a HINT.
            _ => Some(c("c.add", "add").regs(rd, rd, rs2).ops(&[r(rd), r(rs2)])),
        },
        (2, 5) | (2, 6) | (2, 7) => {
            let double_sp = i64::from((bits(word, 12, 10) << 3) | (bits(word, 9, 7) << 6));
            let word_sp = i64::from((bits(word, 12, 9) << 2) | (bits(word, 8, 7) << 6));
            let (compressed, mnemonic, register, offset) = match funct3 {
                5 => ("c.fsdsp", "fsd", FP + rs2, double_sp),
                6 => ("c.swsp", "sw", rs2, word_sp),
                _ if rv64 => ("c.sdsp", "sd", rs2, double_sp),
                _ => ("c.fswsp", "fsw", FP + rs2, word_sp),
            };
            Some(
                c(compressed, mnemonic)
                    .regs(0, SP, register)
                    .imm(offset)
                    .ops(&[r(register), memory(SP, offset)]),
            )
        }
        _ => None,
    }
}

/// The GOT slot a PLT entry at `address` jumps through: `auipc t3, hi`, `ld
/// t3, lo(t3)` (`lw` on RV32), `jalr t1, t3` (any registers, as long as the
/// three agree), as GNU ld and lld emit it.
pub(crate) fn plt_entry_slot(xlen: Xlen, address: u64, bytes: &[u8]) -> Option<u64> {
    let (Some(auipc), 4) = decode(xlen, address, bytes) else {
        return None;
    };
    let (Some(load), 4) = decode(xlen, address.wrapping_add(4), bytes.get(4..)?) else {
        return None;
    };
    let (Some(jump), _) = decode(xlen, address.wrapping_add(8), bytes.get(8..)?) else {
        return None;
    };
    let base = auipc.rd;
    (auipc.mnemonic == "auipc"
        && base != ZERO
        && load.mnemonic
            == match xlen {
                Xlen::Rv64 => "ld",
                Xlen::Rv32 => "lw",
            }
        && load.rs1 == base
        && load.rd != ZERO
        && jump.mnemonic == "jalr"
        && jump.rs1 == load.rd
        && jump.imm == 0)
        .then(|| {
            let slot = address
                .wrapping_add_signed(auipc.imm)
                .wrapping_add_signed(load.imm);
            match xlen {
                Xlen::Rv64 => slot,
                Xlen::Rv32 => u64::from(slot as u32),
            }
        })
}

/// What the analysis keeps of one decode: the raw encoding and the facts the
/// traversal reads. Small and `Copy`, so the shared decode result of every
/// instruction set does not grow; [`Compact::text`] decodes `raw` again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Compact {
    pub address: u64,
    pub raw: u32,
    pub len: u8,
    pub xlen: Xlen,
    /// The bytes held the whole encoding the first parcel announces.
    pub complete: bool,
    pub decoded: bool,
    flow: FlowControl,
    pub target: Option<u64>,
    pub paired_auipc: Option<u64>,
}

impl Compact {
    /// Decode at `address` and link a JALR to an AUIPC through `pairing`.
    /// `bytes` must not be empty.
    pub(crate) fn decode(xlen: Xlen, address: u64, bytes: &[u8], pairing: &mut Pairing) -> Self {
        let (mut decoded, len) = decode(xlen, address, bytes);
        let complete = bytes.len() >= 2
            && length(u16::from_le_bytes([bytes[0], bytes[1]]))
                .is_none_or(|expected| expected <= bytes.len());
        let len = len.clamp(1, bytes.len().max(1));
        match &mut decoded {
            Some(instruction) => pairing.observe(xlen, address, instruction),
            None => *pairing = Pairing::default().with_plt_jumps(pairing.plt_jumps),
        }
        let mut raw = [0; 4];
        let kept = len.min(4).min(bytes.len());
        raw[..kept].copy_from_slice(&bytes[..kept]);
        Self {
            address,
            raw: u32::from_le_bytes(raw),
            len: len as u8,
            xlen,
            complete,
            decoded: decoded.is_some(),
            flow: decoded.map_or(FlowControl::Next, |instruction| instruction.flow),
            target: decoded.and_then(|instruction| instruction.target),
            paired_auipc: decoded.and_then(|instruction| instruction.paired_auipc),
        }
    }

    pub(crate) fn flow(&self) -> Option<FlowControl> {
        self.decoded.then_some(self.flow)
    }

    pub(crate) fn unknown_flow(&self) -> bool {
        !self.decoded && self.complete
    }

    pub(crate) fn next_ip(&self, address: u64) -> u64 {
        self.xlen.wrap(address.wrapping_add(u64::from(self.len)))
    }

    pub(crate) fn instruction(&self) -> Option<Instruction> {
        let bytes = self.raw.to_le_bytes();
        let (decoded, _) = decode(
            self.xlen,
            self.address,
            &bytes[..usize::from(self.len).min(4)],
        );
        decoded.map(|mut instruction| {
            instruction.flow = self.flow;
            instruction.target = self.target;
            instruction.paired_auipc = self.paired_auipc;
            instruction
        })
    }

    pub(crate) fn text(&self) -> String {
        match self.instruction() {
            Some(instruction) if self.decoded => instruction.text(),
            _ if self.complete => format!("unrecognized {} encoding", self.xlen.architecture()),
            _ => format!("truncated {} encoding", self.xlen.architecture()),
        }
    }
}

/// Links a JALR to the AUIPC immediately before it in one linear decode:
/// `auipc rX, hi` followed by `jalr rd, lo(rX)` transfers to
/// `pc_of_auipc + hi + lo`. This is how `call` and `tail` are encoded when
/// the linker has not relaxed them to JAL. The target is inferred from the
/// two instructions' bytes and their adjacency; a branch that enters the
/// JALR from elsewhere would see another base, which a linear decode cannot
/// rule out.
///
/// The JALR of a PLT entry (`auipc t3, hi`; `ld t3, lo(t3)`; `jalr t1, t3`,
/// `lw` on RV32) is a jump if `plt_jumps` is set: `t1` tells the lazy
/// resolver which entry was used, and the function it reaches returns to
/// the caller of the entry. No compiler links a call with `t1`. Without it
/// the entry seems to continue in the one behind it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Pairing {
    auipc: Option<(u8, u64, u64)>,
    /// The address behind the load of a PLT entry.
    plt_load: Option<u64>,
    plt_jumps: bool,
}

/// The register a PLT entry links, and the one it loads its target into.
const PLT_LINK: u8 = 6;
const PLT_TARGET: u8 = 28;

impl Pairing {
    pub(crate) fn with_plt_jumps(self, plt_jumps: bool) -> Self {
        Self { plt_jumps, ..self }
    }

    pub(crate) fn observe(&mut self, xlen: Xlen, address: u64, instruction: &mut Instruction) {
        let previous = self.auipc.take();
        let plt_load = self.plt_load.take();
        match instruction.mnemonic {
            "auipc" if instruction.rd != ZERO => {
                let value = xlen.wrap(address.wrapping_add_signed(instruction.imm));
                let next = xlen.wrap(address.wrapping_add(u64::from(instruction.len)));
                self.auipc = Some((instruction.rd, value, next));
            }
            "ld" | "lw"
                if self.plt_jumps
                    && (instruction.mnemonic == "ld") == (xlen == Xlen::Rv64)
                    && (instruction.rd, instruction.rs1) == (PLT_TARGET, PLT_TARGET)
                    && previous.is_some_and(|(register, _, next)| {
                        (register, next) == (PLT_TARGET, address)
                    }) =>
            {
                self.plt_load = Some(xlen.wrap(address.wrapping_add(u64::from(instruction.len))));
            }
            "jalr"
                if plt_load == Some(address)
                    && (instruction.rd, instruction.rs1, instruction.imm)
                        == (PLT_LINK, PLT_TARGET, 0) =>
            {
                instruction.flow = FlowControl::IndirectBranch;
            }
            "jalr" => {
                if let Some((register, value, next)) = previous
                    && next == address
                    && register == instruction.rs1
                {
                    let destination = xlen.wrap(value.wrapping_add_signed(instruction.imm)) & !1;
                    instruction.target = Some(destination);
                    instruction.paired_auipc = Some(xlen.wrap(address.wrapping_sub(4)));
                    instruction.flow = if instruction.rd == ZERO {
                        FlowControl::UnconditionalBranch
                    } else {
                        FlowControl::Call
                    };
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(xlen: Xlen, address: u64, value: u32) -> Instruction {
        let (instruction, len) = decode(xlen, address, &value.to_le_bytes());
        assert_eq!(len, 4);
        instruction.unwrap_or_else(|| panic!("{value:08x} decodes"))
    }

    fn half(xlen: Xlen, address: u64, value: u16) -> Instruction {
        let (instruction, len) = decode(xlen, address, &value.to_le_bytes());
        assert_eq!(len, 2);
        instruction.unwrap_or_else(|| panic!("{value:04x} decodes"))
    }

    #[test]
    fn decodes_base_integer_forms_like_llvm_objdump() {
        let x = Xlen::Rv64;
        for (address, value, text) in [
            (0x112b2, 0x00b5_0633, "add\ta2, a0, a1"),
            (0x112b6, 0x0006_4603, "lbu\ta2, 0x0(a2)"),
            (0x112be, 0xfff5_8513, "addi\ta0, a1, -0x1"),
            (0x112da, 0xfec7_98e3, "bne\ta5, a2, 0x112ca"),
            (0x11316, 0xfe9f_f0ef, "jal\tra, 0x112fe"),
            (0x11338, 0x02b5_75b3, "remu\ta1, a0, a1"),
            (0x1136a, 0x0055_569b, "srliw\ta3, a0, 0x5"),
            (0x113aa, 0xfef7_3c23, "sd\ta5, -0x8(a4)"),
            (0x1970, 0x0000_2397, "auipc\tt2, 0x2"),
            (0x1998, 0x000e_0367, "jalr\tt1, 0x0(t3)"),
            (0x1182e, 0x06b5_352f, "amoadd.d.aqrl\ta0, a1, (a0)"),
            (0x11854, 0x1406_b52f, "lr.d.aq\ta0, (a3)"),
            (0x11860, 0x1ae6_b62f, "sc.d.rl\ta2, a4, (a3)"),
            (0x118a2, 0x0230_000f, "fence\tr, rw"),
            (0x118da, 0x6ae7_f7c3, "fmadd.d\tfa5, fa5, fa4, fa3, dyn"),
            (0x1195c, 0xd225_77d3, "fcvt.d.l\tfa5, a0, dyn"),
            (0x1198c, 0xa2e7_9553, "flt.d\ta0, fa5, fa4"),
            (0x119c6, 0xc010_2573, "csrrs\ta0, time, zero"),
            (0x119e2, 0x0000_100f, "fence.i"),
            (0, 0x0000_0073, "ecall"),
        ] {
            assert_eq!(
                word(x, address, value).canonical_text(),
                text,
                "{value:08x}"
            );
        }
    }

    #[test]
    fn decodes_compressed_forms_and_their_expansion() {
        let x = Xlen::Rv64;
        for (address, value, text, expanded) in [
            (0x112b0, 0x4581, "c.li\ta1, 0x0", "li a1, 0x0"),
            (0x112ba, 0x0585, "c.addi\ta1, 0x1", "addi a1, a1, 0x1"),
            (0x112bc, 0xfa7d, "c.bnez\ta2, 0x112b2", "bnez a2, 0x112b2"),
            (0x112c2, 0x8082, "c.jr\tra", "ret"),
            (0x112c8, 0x86aa, "c.mv\ta3, a0", "add a3, zero, a0"),
            (0x112fe, 0x1101, "c.addi\tsp, -0x20", "addi sp, sp, -0x20"),
            (0x11300, 0xec06, "c.sdsp\tra, 0x18(sp)", "sd ra, 0x18(sp)"),
            (0x11328, 0x60e2, "c.ldsp\tra, 0x18(sp)", "ld ra, 0x18(sp)"),
            (0x11330, 0x6105, "c.addi16sp\tsp, 0x20", "addi sp, sp, 0x20"),
            (0x11374, 0x9e15, "c.subw\ta2, a3", "subw a2, a2, a3"),
            (0x1138a, 0xa021, "c.j\t0x11392", "j 0x11392"),
            (0x1139a, 0x6110, "c.ld\ta2, 0x0(a0)", "ld a2, 0x0(a0)"),
            (0x113ae, 0xe310, "c.sd\ta2, 0x0(a4)", "sd a2, 0x0(a4)"),
        ] {
            let instruction = half(x, address, value);
            assert_eq!(instruction.canonical_text(), text, "{value:04x}");
            assert_eq!(instruction.text(), expanded, "{value:04x}");
        }
    }

    #[test]
    fn classifies_control_flow() {
        let x = Xlen::Rv64;
        assert_eq!(half(x, 0, 0x8082).flow, FlowControl::Return);
        assert_eq!(word(x, 0x100, 0xfe9f_f0ef).flow, FlowControl::Call);
        assert_eq!(word(x, 0, 0x000e_0367).flow, FlowControl::IndirectCall);
        assert_eq!(word(x, 0, 0x000e_0067).flow, FlowControl::IndirectBranch);
        assert_eq!(half(x, 0, 0x9002).flow, FlowControl::Exception);
        assert_eq!(half(x, 0, 0x0000).flow, FlowControl::Exception);
        assert_eq!(word(x, 0, 0x0010_0073).flow, FlowControl::Exception);
        assert_eq!(word(x, 0, 0x0000_0073).flow, FlowControl::Next);
    }

    #[test]
    fn pairs_auipc_with_the_following_jalr() {
        let x = Xlen::Rv64;
        let mut pairing = Pairing::default();
        // auipc ra, 0x1 ; jalr ra, -0x10(ra)
        let mut auipc = word(x, 0x1000, 0x0000_1097);
        pairing.observe(x, 0x1000, &mut auipc);
        let mut jalr = word(x, 0x1004, 0xff00_80e7);
        pairing.observe(x, 0x1004, &mut jalr);
        assert_eq!(jalr.target, Some(0x1ff0));
        assert_eq!(jalr.flow, FlowControl::Call);
        assert_eq!(jalr.paired_auipc, Some(0x1000));
        // A different base register does not pair.
        let mut pairing = Pairing::default();
        pairing.observe(x, 0x1000, &mut auipc);
        let mut other = word(x, 0x1004, 0x0003_00e7); // jalr ra, 0(t1)
        pairing.observe(x, 0x1004, &mut other);
        assert_eq!(other.target, None);
        assert_eq!(other.flow, FlowControl::IndirectCall);
    }

    #[test]
    fn a_plt_entry_ends_in_a_jump() {
        let last = |xlen: Xlen, plt_jumps: bool, words: &[u32]| {
            let mut pairing = Pairing::default().with_plt_jumps(plt_jumps);
            let mut flow = None;
            for (index, &value) in words.iter().enumerate() {
                let address = 0x1000 + 4 * index as u64;
                let mut instruction = word(xlen, address, value);
                pairing.observe(xlen, address, &mut instruction);
                flow = Some(instruction.flow);
            }
            flow.unwrap()
        };
        // auipc t3, 0x2; ld t3, 0x178(t3) or lw; jalr t1, t3
        let (auipc, ld, lw, jalr) = (0x0000_2e17, 0x178e_3e03, 0x178e_2e03, 0x000e_0367);
        let (x32, x64) = (Xlen::Rv32, Xlen::Rv64);
        let (jump, call) = (FlowControl::IndirectBranch, FlowControl::IndirectCall);
        assert_eq!(last(x64, true, &[auipc, ld, jalr]), jump);
        assert_eq!(last(x32, true, &[auipc, lw, jalr]), jump);
        assert_eq!(last(x64, false, &[auipc, ld, jalr]), call);
        for other in [
            // `lw` loads no address on RV64.
            &[auipc, lw, jalr][..],
            &[ld, jalr],
            // A nop between them; lpad does not come there.
            &[auipc, 0x13, ld, jalr],
            &[auipc, ld, 0x13, jalr],
            // jalr ra, t3; jalr t1, 8(t3); jalr t1, t2
            &[auipc, ld, 0x000e_00e7],
            &[auipc, ld, 0x008e_0367],
            &[auipc, ld, 0x0003_8367],
            // ld t2, 0x178(t3); ld t3, 0x178(t2)
            &[auipc, 0x178e_3383, jalr],
            &[auipc, 0x1783_be03, jalr],
        ] {
            assert_eq!(last(x64, true, other), call, "{other:x?}");
        }
    }

    #[test]
    fn rejects_encodings_outside_the_profile_and_truncated_input() {
        let x = Xlen::Rv64;
        assert_eq!(decode(x, 0, &[]).1, 0);
        assert_eq!(decode(x, 0, &[0x13]).1, 1);
        assert!(decode(x, 0, &[0x13, 0x00]).0.is_none());
        assert_eq!(decode(x, 0, &[0x13, 0x00, 0x00]).1, 3);
        // 48-bit encoding prefix.
        assert_eq!(decode(x, 0, &[0x1f, 0, 0, 0, 0, 0]), (None, 2));
        // Vector add (OP-V) is outside the profile.
        assert!(decode(x, 0, &0x0200_0057_u32.to_le_bytes()).0.is_none());
        // RV64-only forms on RV32.
        assert!(
            decode(Xlen::Rv32, 0, &0x0005_3503_u32.to_le_bytes())
                .0
                .is_none()
        );
        assert!(
            decode(Xlen::Rv32, 0, &0x0000_051b_u32.to_le_bytes())
                .0
                .is_none()
        );
        // RV32 reads C.JAL where RV64 reads C.ADDIW.
        assert_eq!(
            half(Xlen::Rv32, 0x100, 0x2001).canonical_text(),
            "c.jal\t0x100"
        );
        assert_eq!(half(x, 0x100, 0x2505).canonical_text(), "c.addiw\ta0, 0x1");
        // A reserved rounding mode.
        assert!(decode(x, 0, &0x00b5_5553_u32.to_le_bytes()).0.is_none());
        // Every 16-bit parcel and a sweep of 32-bit words decode without panic.
        for parcel in 0..=u16::MAX {
            let _ = decode(Xlen::Rv64, 0xffff_ffff_ffff_fffe, &parcel.to_le_bytes());
            let _ = decode(Xlen::Rv32, 0xffff_fffe, &parcel.to_le_bytes());
        }
        let mut value = 0x1234_5677_u32;
        for _ in 0..200_000 {
            value ^= value << 13;
            value ^= value >> 17;
            value ^= value << 5;
            for xlen in [Xlen::Rv32, Xlen::Rv64] {
                if let (Some(instruction), _) =
                    decode(xlen, 0x8000_0000, &(value | 3).to_le_bytes())
                {
                    let _ = instruction.text();
                    let _ = instruction.canonical_text();
                }
            }
        }
    }

    /// Writes the canonical text of every instruction listed in
    /// `ZWORD_RISCV_IN` (lines `xlen<TAB>address<TAB>bytes`, hexadecimal) to
    /// `ZWORD_RISCV_OUT` (lines `address<TAB>text`, `<unknown>` when the
    /// decoder rejects the bytes), for comparison with `llvm-objdump`.
    #[test]
    #[ignore = "reads ZWORD_RISCV_IN and writes ZWORD_RISCV_OUT"]
    fn riscv_canonical_text_of_listed_instructions() {
        let input = std::fs::read_to_string(std::env::var("ZWORD_RISCV_IN").unwrap()).unwrap();
        let mut output = String::new();
        for line in input.lines() {
            let mut fields = line.split('\t');
            let (Some(xlen), Some(address), Some(bytes)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let xlen = if xlen == "32" { Xlen::Rv32 } else { Xlen::Rv64 };
            let address = u64::from_str_radix(address, 16).unwrap();
            let bytes = (0..bytes.len() / 2)
                .map(|index| u8::from_str_radix(&bytes[index * 2..index * 2 + 2], 16).unwrap())
                .collect::<Vec<_>>();
            let text = match decode(xlen, address, &bytes) {
                (Some(instruction), len) if len == bytes.len() => instruction.canonical_text(),
                _ => "<unknown>".to_owned(),
            };
            output.push_str(&format!("{address:x}\t{text}\n"));
        }
        std::fs::write(std::env::var("ZWORD_RISCV_OUT").unwrap(), output).unwrap();
    }

    #[test]
    fn wraps_rv32_targets() {
        let instruction = word(Xlen::Rv32, 0xffff_fff0, 0x0200_006f); // jal zero, +0x20
        assert_eq!(instruction.target, Some(0x10));
    }
}
