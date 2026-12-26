//! VFP instructions other than `VPUSH` and `VPOP` (the floating-point
//! extension of Armv7: VFPv2 to VFPv4, and FPv4/FPv5 of Armv7-M), from IR
//! schema 61. Earlier schemas leave them opaque.
//!
//! - `VLDR` and `VSTR` of one S or D register with an immediate offset,
//!   including the PC-relative (literal) `VLDR`.
//! - `VLDM` and `VSTM` (increment after, decrement before, with and
//!   without write-back) of a list of S or D registers.
//! - `VMOV` between core and extension registers: `VMOV Sn, Rt`,
//!   `VMOV Rt, Sn`, `VMOV Dm, Rt, Rt2`, `VMOV Rt, Rt2, Dm`,
//!   `VMOV Sm, Sm1, Rt, Rt2` and `VMOV Rt, Rt2, Sm, Sm1`.
//! - `VMOV.F32`/`VMOV.F64` of a register and of an immediate.
//! - `VMRS Rt, FPSCR` and `VMSR FPSCR, Rt`.
//! - `VNEG` and `VABS`, which change the sign bit alone (`FPNeg`, `FPAbs`
//!   in the Arm ARM: no rounding, no exception, no FPSCR access).
//! - The operations that round, compare or convert, as
//!   `Effect::Arm32Float` (`Arm32FloatOp`): `VADD`, `VSUB`, `VMUL`,
//!   `VDIV`, `VNMUL`, `VMLA`, `VMLS`, `VNMLA`, `VNMLS`, `VFMA`, `VFMS`,
//!   `VFNMA`, `VFNMS`, `VSQRT`, `VCMP`, `VCMPE`, the `VCVT` and `VCVTR`
//!   forms between F32, F64, 32-bit integers and 16/32-bit fixed point,
//!   and `VMRS APSR_nzcv, FPSCR`.
//!
//! Under a condition (A32, or a Thumb IT block) a register transfer keeps
//! the old value when the condition fails; a load, store or
//! floating-point operation stays partial, bounded to the state it may
//! change.
//!
//! Registers follow the Arm ARM's view of the extension register bank
//! (A2.6, "Advanced SIMD and Floating-point Extension registers"): D<n> is
//! the 64-bit root `arm_d{n}`, and S<n> the 32-bit slice of `arm_d{n/2}`
//! at bit `32 * (n % 2)`. Memory is little-endian, and a D register moves
//! as two word accesses, the low word at the lower address, as `VLDR` and
//! `VSTR` perform them (`MemA[address, 4]` twice).
//!
//! FPSCR is three 32-bit pseudo-registers, so that an arithmetic
//! instruction reads the controls and adds to the cumulative flags alone,
//! and a comparison writes NZCV alone: `arm_fpscr`, whose bits outside
//! [`FPSCR_NZCV`] and [`FPSCR_STATUS`] are FPSCR's control fields
//! (rounding mode, flush to zero, default NaN, the trap enables, Len and
//! Stride); `arm_fpscr_nzcv`, whose bits in [`FPSCR_NZCV`] are FPSCR.NZCV;
//! and `arm_fpscr_status`, whose bits in [`FPSCR_STATUS`] are QC and the
//! cumulative exception flags. FPSCR reads as those bits of each, ORed.
//!
//! The data-processing forms (`VMOV` register and immediate, `VNEG`,
//! `VABS`) are their scalar operation: FPSCR.Len and Stride zero, which is
//! the only mode Armv7-M has and the one AAPCS32 requires at every public
//! interface (short vectors are a VFPv2/VFPv3 feature of Armv7-A).
//!
//! Every other floating-point and Advanced SIMD instruction in this space
//! stays an explicit unsupported effect.

use super::{
    BinaryOp, Effect, EffectiveAddress, LiftStatus, Lifted, Location, RegisterSlice,
    SelectCondition, Value, binary, read, read_location, register, transfers,
};
use crate::arm32::ArmMode;
use crate::ir::{ARM32_FPSCR, ARM32_FPSCR_NZCV, ARM32_FPSCR_STATUS, Arm32FloatOp};
use crate::thumb_it::ThumbItSlot;

/// FPSCR.NZCV, bits 31:28.
pub(crate) const FPSCR_NZCV: u32 = 0xf000_0000;
/// FPSCR's cumulative status bits: QC (27), IDC (7) and the cumulative
/// exception flags IXC, UFC, OFC, DZC and IOC (4:0).
pub(crate) const FPSCR_STATUS: u32 = 0x0800_009f;
/// FPSCR's control fields and reserved bits: everything else.
pub(crate) const FPSCR_CONTROL: u32 = !(FPSCR_NZCV | FPSCR_STATUS);

const AL: u8 = 14;
const PREDICATED_MEMORY: &str = "NZCV-predicated ARM32 VFP loads and stores are unsupported";
const PREDICATED_FLOAT: &str =
    "NZCV-predicated ARM32 VFP arithmetic, comparisons and conversions are unsupported";
const SP: u32 = 13;
const PC: u32 = 15;

/// Whether `word` (the A32 word, or a T32 one with its first halfword
/// high) is a VFP instruction this module lifts to exact effects. The
/// current ARM32 ELF analysis (`DecodeProfile::System`) gives exactly
/// these a fall-through flow where the instruction decoder has none.
pub(super) fn modeled(mode: ArmMode, word: u32) -> bool {
    let condition = word >> 28;
    let encoding = match mode {
        ArmMode::Arm => condition != 15,
        ArmMode::Thumb => condition == 0xe,
    };
    encoding
        && is_vfp(word)
        && Vfp {
            word,
            thumb: mode == ArmMode::Thumb,
            pc: 0,
        }
        .lift()
        .is_some()
}

/// The lift of a coprocessor 10 or 11 (VFP) word that the graph recorded
/// as continuing to the next instruction; `None` for any other word.
pub(super) fn lift(
    mode: ArmMode,
    bytes: &[u8],
    address: u64,
    slot: Option<ThumbItSlot>,
) -> Option<Lifted> {
    let (word, condition) = match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => {
            let word = u32::from_le_bytes([b0, b1, b2, b3]);
            // Condition 1111 is the unconditional space (Armv8 VSEL,
            // VMAXNM, VRINT and the directed conversions).
            let condition = (word >> 28) as u8;
            if condition == 15 {
                return None;
            }
            (word, condition)
        }
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => {
            let first = u16::from_le_bytes([b0, b1]);
            let second = u16::from_le_bytes([b2, b3]);
            // T32 VFP encodings are the A32 ones with condition 1110; the
            // 1111 forms are the unconditional ones.
            if first >> 12 != 0xe {
                return None;
            }
            let word = u32::from(first) << 16 | u32::from(second);
            (word, slot.map_or(AL, |slot| slot.condition))
        }
        _ => return None,
    };
    if !is_vfp(word) {
        return None;
    }
    let instruction = Vfp {
        word,
        thumb: mode == ArmMode::Thumb,
        pc: (address as u32).wrapping_add(if mode == ArmMode::Thumb { 4 } else { 8 }),
    };
    Some(match instruction.lift() {
        Some(effects) => predicate(effects, condition),
        None => unsupported("ARM32 VFP instruction is unsupported"),
    })
}

/// The effects a VFP instruction has without its condition.
pub(super) fn unconditional(mode: ArmMode, bytes: &[u8], address: u64) -> Option<Vec<Effect>> {
    let mut bytes: [u8; 4] = bytes.try_into().ok()?;
    if mode == ArmMode::Arm {
        if bytes[3] >> 4 == 15 {
            return None;
        }
        bytes[3] = bytes[3] & 0x0f | AL << 4;
    }
    match lift(mode, &bytes, address, None)? {
        (LiftStatus::Exact, effects) => Some(effects),
        _ => None,
    }
}

/// Coprocessor 10 or 11 in the extension register load/store and 64-bit
/// transfer space (`cond 110x`) or the data-processing and 8, 16 and
/// 32-bit transfer space (`cond 1110`). `VPUSH` and `VPOP` are lifted
/// before this one is asked.
fn is_vfp(word: u32) -> bool {
    word & 0x0e00 == 0x0a00
        && (word & 0x0e00_0000 == 0x0c00_0000 || word & 0x0f00_0000 == 0x0e00_0000)
}

/// The effects of `effects` under condition `condition`: as they are for
/// AL, and register writes that keep the old value when the condition
/// fails. A memory access stays unmodeled, since a selected value would
/// still read memory when the condition fails, and so does a predicated
/// floating-point operation; both are bounded to the state the
/// instruction may change (`bounded`).
fn predicate(effects: Vec<Effect>, condition: u8) -> Lifted {
    if condition == AL {
        return (LiftStatus::Exact, effects);
    }
    let selectable = effects.iter().all(|effect| {
        matches!(effect, Effect::Write {
            destination: Location::Register { .. },
            value,
            zero_extend_upper: false,
        } if !reads_memory(value))
    });
    if !selectable {
        return bounded(&effects);
    }
    let mut guarded = Vec::with_capacity(effects.len());
    for effect in effects {
        let Effect::Write {
            destination: Location::Register { slice },
            value,
            ..
        } = effect
        else {
            unreachable!("only register writes are selected");
        };
        let bits = u16::from(slice.bits);
        guarded.push(Effect::Write {
            destination: Location::Register {
                slice: slice.clone(),
            },
            value: Value::Select {
                condition: SelectCondition::Arm32 { code: condition },
                when_true: Box::new(value),
                when_false: Box::new(read_location(Location::Register { slice })),
                bits,
            },
            zero_extend_upper: false,
        });
    }
    (LiftStatus::Exact, guarded)
}

/// A predicated instruction whose effects cannot be selected: a partial
/// effect that may change the register roots `effects` write, FPSCR's
/// status where a floating-point operation updates it, and memory where
/// one stores. `VMRS APSR_nzcv` under a condition changes APSR, which a
/// bounded effect does not name, so it stays fully opaque.
fn bounded(effects: &[Effect]) -> Lifted {
    let mut registers: Vec<String> = Vec::new();
    let mut memory = false;
    let mut add = |root: &str| {
        if !registers.iter().any(|known| known == root) {
            registers.push(root.to_owned());
        }
    };
    for effect in effects {
        match effect {
            Effect::Write {
                destination: Location::Register { slice },
                ..
            } => add(&slice.root),
            Effect::Write {
                destination: Location::Memory { .. },
                ..
            }
            | Effect::StorePair { .. }
            | Effect::StoreWords32 { .. } => memory = true,
            Effect::Arm32Float {
                op: Arm32FloatOp::TransferFlags,
                ..
            } => return partial(PREDICATED_FLOAT),
            Effect::Arm32Float { destination, .. } => {
                add(destination
                    .as_ref()
                    .map_or(ARM32_FPSCR_NZCV, |slice| &slice.root));
                add(ARM32_FPSCR_STATUS);
            }
            _ => return partial(PREDICATED_MEMORY),
        }
    }
    let reason = if effects
        .iter()
        .any(|effect| matches!(effect, Effect::Arm32Float { .. }))
    {
        PREDICATED_FLOAT
    } else {
        PREDICATED_MEMORY
    };
    (
        LiftStatus::Partial,
        vec![Effect::BoundedOpaque {
            reason: reason.to_owned(),
            registers,
            segment_bases: Vec::new(),
            flags: false,
            direction_flag: false,
            memory,
        }],
    )
}

fn reads_memory(value: &Value) -> bool {
    match value {
        Value::Read { location } => matches!(location.as_ref(), Location::Memory { .. }),
        Value::Binary { left, right, .. } => reads_memory(left) || reads_memory(right),
        Value::Extend { value, .. } => reads_memory(value),
        Value::Constant { .. } => false,
        _ => true,
    }
}

fn unsupported(reason: &str) -> Lifted {
    (
        LiftStatus::Opaque,
        vec![Effect::Opaque {
            reason: reason.to_owned(),
        }],
    )
}

fn partial(reason: &str) -> Lifted {
    (
        LiftStatus::Partial,
        vec![Effect::Opaque {
            reason: reason.to_owned(),
        }],
    )
}

/// One VFP word in A32 layout (a T32 word with its first halfword high).
struct Vfp {
    word: u32,
    thumb: bool,
    /// The PC as the instruction reads it: its address plus 8 (A32) or 4
    /// (T32).
    pc: u32,
}

impl Vfp {
    fn bits(&self, shift: u32, width: u32) -> u32 {
        (self.word >> shift) & ((1 << width) - 1)
    }

    /// `sz`: a double-precision (D register) operation.
    fn double(&self) -> bool {
        self.word & 0x100 != 0
    }

    /// The destination: D:Vd for a D register, Vd:D for an S register.
    fn d(&self, double: bool) -> RegisterSlice {
        extension(self.bits(12, 4), self.bits(22, 1), double)
    }

    /// The first operand: N:Vn or Vn:N.
    fn n(&self, double: bool) -> RegisterSlice {
        extension(self.bits(16, 4), self.bits(7, 1), double)
    }

    /// The second operand: M:Vm or Vm:M.
    fn m(&self, double: bool) -> RegisterSlice {
        extension(self.bits(0, 4), self.bits(5, 1), double)
    }

    /// A core register operand that is neither the PC nor, in T32, SP
    /// (UNPREDICTABLE in every form lifted here).
    fn core(&self, shift: u32) -> Option<u32> {
        let rt = self.bits(shift, 4);
        (rt != PC && (rt != SP || !self.thumb)).then_some(rt)
    }

    fn lift(&self) -> Option<Vec<Effect>> {
        let word = self.word;
        if word & 0x0e00_0000 == 0x0c00_0000 {
            // cond 1100 010x: 64-bit transfers; cond 1101 xx0x: VLDR, VSTR.
            if word & 0x0fe0_0000 == 0x0c40_0000 {
                return self.transfer64();
            }
            if word & 0x0f20_0000 == 0x0d00_0000 {
                return self.load_store();
            }
            return self.load_store_multiple();
        }
        if word & 0x10 != 0 {
            return self.transfer32();
        }
        self.data_processing()
    }

    /// VLDM and VSTM (A1/A2, T1/T2): `cond 110P UDWL Rn Vd 101 sz imm8`
    /// with P:U:W 010 (increment after), 011 (the same, Rn written back)
    /// or 101 (decrement before, written back): `imm8` consecutive words
    /// from Rn, or from Rn - imm8 * 4, the S registers Vd:D onwards or the
    /// D registers D:Vd onwards in ascending order, each D register low
    /// word first. Rn = PC, an odd word count of D registers (FLDMX and
    /// FSTMX), no register and a list past the last register stay
    /// unmodeled. `VPUSH` and `VPOP` are lifted before this one is asked.
    fn load_store_multiple(&self) -> Option<Vec<Effect>> {
        let word = self.word;
        let (decrement, writeback) = match (word >> 23) & 3 | (word >> 19) & 4 {
            // Bits P (24), U (23) and W (21) as P:U, then W in bit 2.
            0b001 => (false, false),
            0b101 => (false, true),
            0b110 => (true, true),
            _ => return None,
        };
        let rn = self.bits(16, 4);
        let words = self.bits(0, 8);
        let first = if self.double() {
            if words % 2 != 0 {
                return None;
            }
            (self.bits(22, 1) << 4 | self.bits(12, 4)) * 2
        } else {
            self.bits(12, 4) << 1 | self.bits(22, 1)
        };
        let limit = if self.double() { 64 } else { 32 };
        if rn == PC || words == 0 || words > 32 || first + words > limit {
            return None;
        }
        let bytes = i64::from(words * 4);
        let start = if decrement { -bytes } else { 0 };
        let mut effects = if word & 0x0010_0000 != 0 {
            load_words(rn, start, first, words)
        } else {
            vec![Effect::StoreWords32 {
                address: transfers::address(Some(rn), None, start, None),
                values: (first..first + words)
                    .map(|index| read_slice(single(index)))
                    .collect(),
            }]
        };
        if writeback {
            let op = if decrement {
                BinaryOp::Subtract
            } else {
                BinaryOp::Add
            };
            effects.push(write(
                register(rn),
                binary(op, read(rn), constant(bytes as u64, 32), 32),
            ));
        }
        Some(effects)
    }

    /// VLDR and VSTR (A1/A2, T1/T2): `cond 1101 UD0L Rn Vd 101 sz imm8`,
    /// the address `Rn ± imm8 * 4` (the word-aligned PC for Rn = PC).
    fn load_store(&self) -> Option<Vec<Effect>> {
        let load = self.word & 0x0010_0000 != 0;
        let double = self.double();
        let offset = i64::from(self.bits(0, 8) * 4);
        let offset = if self.word & 0x0080_0000 != 0 {
            offset
        } else {
            -offset
        };
        let rn = self.bits(16, 4);
        let address = |extra: i64| -> EffectiveAddress {
            if rn == PC {
                let base = self.pc & !3;
                let target = base.wrapping_add((offset + extra) as u32);
                transfers::address(None, None, 0, Some(u64::from(target)))
            } else {
                transfers::address(Some(rn), None, offset + extra, None)
            }
        };
        // VSTR with Rn = PC is UNPREDICTABLE in T32 and deprecated in A32.
        if rn == PC && !load {
            return None;
        }
        let word_at = |extra: i64| Location::Memory {
            address: address(extra),
            bits: 32,
        };
        let register = self.d(double);
        if load {
            let value = if double {
                pair(read_location(word_at(0)), read_location(word_at(4)))
            } else {
                read_location(word_at(0))
            };
            return Some(vec![write(register, value)]);
        }
        if double {
            let (low, high) = halves(&register);
            return Some(vec![Effect::StorePair {
                address: address(0),
                element_bits: 32,
                first: read_slice(low),
                second: Box::new(read_slice(high)),
            }]);
        }
        Some(vec![Effect::Write {
            destination: word_at(0),
            value: read_slice(register),
            zero_extend_upper: false,
        }])
    }

    /// VMOV between two core registers and a D register or two
    /// consecutive S registers (A1/T1, A2/T2): `cond 1100 010 op Rt2 Rt
    /// 101 C 00 M 1 Vm`. To the core registers the two must differ, and
    /// the pair of S registers must not start at S31.
    fn transfer64(&self) -> Option<Vec<Effect>> {
        if self.word & 0xd0 != 0x10 {
            return None;
        }
        let to_core = self.word & 0x0010_0000 != 0;
        let rt = self.core(12)?;
        let rt2 = self.core(16)?;
        let (low, high) = if self.double() {
            halves(&self.m(true))
        } else {
            let m = self.bits(0, 4) << 1 | self.bits(5, 1);
            if m == 31 {
                return None;
            }
            (single(m), single(m + 1))
        };
        if to_core {
            if rt == rt2 {
                return None;
            }
            return Some(vec![
                write(register(rt), read_slice(low)),
                write(register(rt2), read_slice(high)),
            ]);
        }
        if low.root == high.root {
            // One 64-bit write of the D register (or of the pair of S
            // registers that is one), Rt2:Rt: an instruction writes each
            // register root once.
            let whole = RegisterSlice {
                root: low.root,
                low_bit: 0,
                bits: 64,
            };
            return Some(vec![write(whole, pair(read(rt), read(rt2)))]);
        }
        Some(vec![write(low, read(rt)), write(high, read(rt2))])
    }

    /// VMOV between a core register and an S register (A1/T1):
    /// `cond 1110 000 op Vn Rt 1010 N 00 1 0000`; VMRS and VMSR of FPSCR
    /// (A1/T1): `cond 1110 1111 0001 Rt 1010 0001 0000` and `cond 1110
    /// 1110 0001 Rt 1010 0001 0000`.
    fn transfer32(&self) -> Option<Vec<Effect>> {
        let word = self.word;
        if word & 0x0fe0_0f7f == 0x0e00_0a10 {
            let rt = self.core(12)?;
            let sn = self.n(false);
            return Some(vec![if word & 0x0010_0000 != 0 {
                write(register(rt), read_slice(sn))
            } else {
                write(sn, read(rt))
            }]);
        }
        match word & 0x0fff_0fff {
            // VMRS APSR_nzcv, FPSCR (Rt = 15): APSR.NZCV = FPSCR.NZCV.
            0x0ef1_0a10 if self.bits(12, 4) == PC => {
                Some(float(Arm32FloatOp::TransferFlags, 32, Vec::new(), None))
            }
            0x0ef1_0a10 => {
                let rt = self.core(12)?;
                let value = FPSCR_PARTS
                    .into_iter()
                    .map(|(root, mask)| masked(read_slice(fpscr(root)), mask))
                    .reduce(|left, right| binary(BinaryOp::Or, left, right, 32))?;
                Some(vec![write(register(rt), value)])
            }
            0x0ee1_0a10 => {
                let rt = self.core(12)?;
                Some(
                    FPSCR_PARTS
                        .into_iter()
                        .map(|(root, mask)| write(fpscr(root), masked(read(rt), mask)))
                        .collect(),
                )
            }
            _ => None,
        }
    }

    /// Floating-point data processing: `cond 1110 opc1 opc2 Vd 101 sz opc3
    /// M 0 Vm`.
    fn data_processing(&self) -> Option<Vec<Effect>> {
        let word = self.word;
        let double = self.double();
        let bits = if double { 64 } else { 32 };
        let sign = if double { 1 << 63 } else { 1 << 31 };
        // VMOV (immediate), A2/T2: `cond 1110 1D11 imm4H Vd 101 sz 0000
        // imm4L`.
        if word & 0x0fb0_0ef0 == 0x0eb0_0a00 {
            let imm8 = self.bits(16, 4) << 4 | self.bits(0, 4);
            return Some(vec![write(
                self.d(double),
                Value::Constant {
                    value: expand_immediate(imm8, double),
                    bits,
                },
            )]);
        }
        let m = read_slice(self.m(double));
        let value = match word & 0x0fbf_0ed0 {
            // VMOV (register): `cond 1110 1D11 0000 Vd 101 sz 01 M 0 Vm`.
            0x0eb0_0a40 => m,
            // VABS: `... 0000 Vd 101 sz 11 M 0 Vm`, the sign bit cleared.
            0x0eb0_0ac0 => binary(BinaryOp::And, m, constant(!sign & mask(bits), bits), bits),
            // VNEG: `... 0001 Vd 101 sz 01 M 0 Vm`, the sign bit inverted.
            0x0eb1_0a40 => binary(BinaryOp::Xor, m, constant(sign, bits), bits),
            _ => return self.arithmetic(),
        };
        Some(vec![write(self.d(double), value)])
    }

    /// The operations that round, compare or convert (`Effect::Arm32Float`):
    /// `cond 1110 opc1 Vn Vd 101 sz N op M 0 Vm` for the two- and
    /// three-register forms, `cond 1110 1D11 opc2 Vd 101 sz opc3 M 0 Vm`
    /// for the others (Arm ARM A7.5, "Floating-point data-processing
    /// instructions").
    fn arithmetic(&self) -> Option<Vec<Effect>> {
        use Arm32FloatOp as F;
        let word = self.word;
        let double = self.double();
        let bits = if double { 64 } else { 32 };
        let op = word & 0x40 != 0;
        let (d, n, m) = (self.d(double), self.n(double), self.m(double));
        let accumulate = |operation| {
            let operands = vec![
                read_slice(d.clone()),
                read_slice(n.clone()),
                read_slice(m.clone()),
            ];
            Some(float(operation, bits, operands, Some(d.clone())))
        };
        let binary_operation = |operation| {
            let operands = vec![read_slice(n.clone()), read_slice(m.clone())];
            Some(float(operation, bits, operands, Some(d.clone())))
        };
        // opc1: bits 23, 21 and 20 (bit 22 is D).
        match (word >> 20) & 0xb {
            0x0 => accumulate(if op {
                F::MultiplySubtract
            } else {
                F::MultiplyAccumulate
            }),
            0x1 => accumulate(if op {
                F::NegatedMultiplyAccumulate
            } else {
                F::NegatedMultiplySubtract
            }),
            0x2 => binary_operation(if op { F::NegatedMultiply } else { F::Multiply }),
            0x3 => binary_operation(if op { F::Subtract } else { F::Add }),
            0x8 if !op => binary_operation(F::Divide),
            0x9 => accumulate(if op {
                F::FusedNegatedMultiplyAdd
            } else {
                F::FusedNegatedMultiplySubtract
            }),
            0xa => accumulate(if op {
                F::FusedMultiplySubtract
            } else {
                F::FusedMultiplyAdd
            }),
            0xb if op => self.other(),
            _ => None,
        }
    }

    /// `cond 1110 1D11 opc2 Vd 101 sz opc3 M 0 Vm` with opc3 = x1: square
    /// root, comparisons and conversions.
    fn other(&self) -> Option<Vec<Effect>> {
        use Arm32FloatOp as F;
        let word = self.word;
        let double = self.double();
        let bits = if double { 64 } else { 32 };
        // opc3<1>: VCMPE, a signed conversion from an integer, or a
        // conversion to an integer that rounds toward zero.
        let high = word & 0x80 != 0;
        let one = |operation, operand: RegisterSlice, destination, bits| {
            Some(float(
                operation,
                bits,
                vec![read_slice(operand)],
                Some(destination),
            ))
        };
        match self.bits(16, 4) {
            // VSQRT: `... 0001 Vd 101 sz 11 M 0 Vm`.
            0b0001 if high => one(F::SquareRoot, self.m(double), self.d(double), bits),
            // VCMP{E}: `... 0100 Vd 101 sz E1 M 0 Vm`, and `... 0101 Vd
            // 101 sz E1 (0) 0 (0000)` against +0.0.
            0b0100 | 0b0101 => {
                let against_zero = self.bits(16, 1) == 1;
                let right = if against_zero {
                    if word & 0x2f != 0 {
                        return None;
                    }
                    constant(0, bits)
                } else {
                    read_slice(self.m(double))
                };
                let operation = if high {
                    F::CompareSignaling
                } else {
                    F::Compare
                };
                Some(float(
                    operation,
                    bits,
                    vec![read_slice(self.d(double)), right],
                    None,
                ))
            }
            // VCVT between double and single precision: `... 0111 Vd 101
            // sz 11 M 0 Vm`, Sd and Dm (sz = 1) or Dd and Sm (sz = 0).
            0b0111 if high => {
                let result = if double { 32 } else { 64 };
                one(F::Convert, self.m(double), self.d(!double), result)
            }
            // VCVT from a 32-bit integer in Sm: `... 1000 Vd 101 sz op 1 M
            // 0 Vm`, op = 1 for a signed one.
            0b1000 => {
                let operation = if high { F::FromSigned } else { F::FromUnsigned };
                one(operation, self.m(false), self.d(double), bits)
            }
            // VCVT{R} to a 32-bit integer in Sd: `... 110 U Vd 101 sz op 1
            // M 0 Vm`, U = 1 for a signed one, op = 1 to round toward zero.
            0b1100 | 0b1101 => {
                let operation = match (self.bits(16, 1) == 1, high) {
                    (true, true) => F::ToSigned,
                    (true, false) => F::ToSignedRounded,
                    (false, true) => F::ToUnsigned,
                    (false, false) => F::ToUnsignedRounded,
                };
                one(operation, self.m(double), self.d(false), bits)
            }
            // VCVT between floating point and fixed point, in place in Vd:
            // `... 1 op 1 U Vd 101 sf sx 1 i 0 imm4`; the fixed-point size
            // is 32 (sx = 1) or 16, the fraction size minus imm4:i.
            0b1010 | 0b1011 | 0b1110 | 0b1111 => {
                let size: u32 = if high { 32 } else { 16 };
                let fraction = size.checked_sub(self.bits(0, 4) << 1 | self.bits(5, 1))?;
                let operation = match (self.bits(18, 1) == 1, self.bits(16, 1) == 1) {
                    (false, false) => F::FromSignedFixed,
                    (false, true) => F::FromUnsignedFixed,
                    (true, false) => F::ToSignedFixed,
                    (true, true) => F::ToUnsignedFixed,
                };
                let register = self.d(double);
                Some(vec![Effect::Arm32Float {
                    op: operation,
                    bits,
                    fixed_bits: Some(size as u8),
                    fraction_bits: Some(fraction as u8),
                    operands: vec![read_slice(register.clone())],
                    destination: Some(register),
                }])
            }
            _ => None,
        }
    }
}

/// One `Effect::Arm32Float` that is not a fixed-point conversion.
fn float(
    op: Arm32FloatOp,
    bits: u16,
    operands: Vec<Value>,
    destination: Option<RegisterSlice>,
) -> Vec<Effect> {
    vec![Effect::Arm32Float {
        op,
        bits,
        fixed_bits: None,
        fraction_bits: None,
        operands,
        destination,
    }]
}

/// The extension register `vreg` with its extra bit `high`: D(high:vreg)
/// or S(vreg:high).
fn extension(vreg: u32, high: u32, double: bool) -> RegisterSlice {
    if double {
        RegisterSlice {
            root: format!("arm_d{}", high << 4 | vreg).into(),
            low_bit: 0,
            bits: 64,
        }
    } else {
        single(vreg << 1 | high)
    }
}

/// S<n>: bits `32 * (n % 2)` of D<n / 2>.
fn single(n: u32) -> RegisterSlice {
    RegisterSlice {
        root: format!("arm_d{}", n / 2).into(),
        low_bit: (n % 2 * 32) as u8,
        bits: 32,
    }
}

/// The low and high words of a D register.
fn halves(double: &RegisterSlice) -> (RegisterSlice, RegisterSlice) {
    let half = |low_bit| RegisterSlice {
        root: double.root.clone(),
        low_bit,
        bits: 32,
    };
    (half(0), half(32))
}

/// The pseudo-registers of FPSCR, each with the bits of FPSCR it holds.
const FPSCR_PARTS: [(&str, u32); 3] = [
    (ARM32_FPSCR, FPSCR_CONTROL),
    (ARM32_FPSCR_NZCV, FPSCR_NZCV),
    (ARM32_FPSCR_STATUS, FPSCR_STATUS),
];

fn fpscr(root: &str) -> RegisterSlice {
    RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits: 32,
    }
}

fn read_slice(slice: RegisterSlice) -> Value {
    read_location(Location::Register { slice })
}

fn write(slice: RegisterSlice, value: Value) -> Effect {
    Effect::Write {
        destination: Location::Register { slice },
        value,
        zero_extend_upper: false,
    }
}

fn masked(value: Value, mask: u32) -> Value {
    binary(BinaryOp::And, value, constant(u64::from(mask), 32), 32)
}

/// The loads of `words` consecutive words at Rn + `start` onwards into the
/// S-register words `first` onwards: the whole D register where both of
/// its words load, so that each register root is written once, and the
/// one word otherwise.
fn load_words(rn: u32, start: i64, first: u32, words: u32) -> Vec<Effect> {
    let word_at = |index: u32| {
        read_location(Location::Memory {
            address: transfers::address(Some(rn), None, start + i64::from(index - first) * 4, None),
            bits: 32,
        })
    };
    let end = first + words;
    let mut effects = Vec::new();
    let mut index = first;
    while index < end {
        if index % 2 == 0 && index + 1 < end {
            let whole = RegisterSlice {
                root: format!("arm_d{}", index / 2).into(),
                low_bit: 0,
                bits: 64,
            };
            effects.push(write(whole, pair(word_at(index), word_at(index + 1))));
            index += 2;
        } else {
            effects.push(write(single(index), word_at(index)));
            index += 1;
        }
    }
    effects
}

/// The 64-bit value whose low word is `low` and high word `high`.
fn pair(low: Value, high: Value) -> Value {
    let wide = |value| Value::Extend {
        value: Box::new(value),
        bits: 64,
        signed: false,
    };
    binary(
        BinaryOp::Or,
        wide(low),
        binary(BinaryOp::ShiftLeft, wide(high), constant(32, 64), 64),
        64,
    )
}

fn constant(value: u64, bits: u16) -> Value {
    Value::Constant { value, bits }
}

fn mask(bits: u16) -> u64 {
    if bits == 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

/// VFPExpandImm (Arm ARM A7.5.1): the sign `imm8<7>`, the exponent
/// `NOT(imm8<6>) : Replicate(imm8<6>, E - 3) : imm8<5:4>` and the
/// fraction `imm8<3:0>` followed by zeros, for E = 8 (single) or 11
/// (double) exponent bits.
fn expand_immediate(imm8: u32, double: bool) -> u64 {
    let (exponent_bits, fraction_bits) = if double { (11, 52) } else { (8, 23) };
    let sign = u64::from(imm8 >> 7);
    let b6 = u64::from((imm8 >> 6) & 1);
    let replicated = if b6 == 1 {
        (1 << (exponent_bits - 3)) - 1
    } else {
        0
    };
    let exponent = (b6 ^ 1) << (exponent_bits - 1) | replicated << 2 | u64::from((imm8 >> 4) & 3);
    let fraction = u64::from(imm8 & 0xf) << (fraction_bits - 4);
    sign << (exponent_bits + fraction_bits) | exponent << fraction_bits | fraction
}

#[cfg(test)]
mod tests {
    use super::super::{ARM32_INDIRECT_IR_SCHEMA_VERSION as SCHEMA, lift_record};
    use super::*;
    use crate::analysis::InstructionRecord;

    /// The lift of `hex` (the instruction's bytes in memory order) at
    /// 0x1000 under `schema`, recorded as continuing to the next
    /// instruction, in an IT block slot of `condition` for Thumb.
    fn lifted_in(
        mode: ArmMode,
        hex: &str,
        schema: u32,
        condition: Option<u8>,
    ) -> (LiftStatus, Vec<Effect>) {
        let record = InstructionRecord {
            address: 0x1000,
            size: 4,
            bytes: crate::analysis::RecordBytes::from_hex(hex).unwrap(),
            text: String::new(),
            flow: "next".into(),
            successors: smallvec::smallvec![0x1004],
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
            thumb_it: condition.map(|condition| ThumbItSlot {
                origin: 0xffe,
                condition,
                last: true,
            }),
        };
        let lifted = lift_record(&record, mode, schema);
        (lifted.status, lifted.effects)
    }

    /// Both encodings of the A32 word `word` (condition AL): the A32
    /// bytes and the T32 bytes of the same instruction.
    fn both(word: u32) -> [(ArmMode, String); 2] {
        let thumb = (word >> 16) as u16;
        let second = word as u16;
        [
            (
                ArmMode::Arm,
                word.to_le_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            ),
            (
                ArmMode::Thumb,
                [thumb.to_le_bytes(), second.to_le_bytes()]
                    .concat()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            ),
        ]
    }

    /// The exact effects of `word` in both encodings from schema 61, which
    /// the previous schema does not give.
    fn exact(word: u32) -> Vec<Effect> {
        let mut result = None;
        for (mode, hex) in both(word) {
            let (status, effects) = lifted_in(mode, &hex, SCHEMA, None);
            assert_eq!(
                status,
                LiftStatus::Exact,
                "{word:08x} {mode:?}: {effects:?}"
            );
            // The previous schema leaves it unmodeled (or, for some T32
            // words, reads it as an integer instruction).
            let (_, earlier) = lifted_in(mode, &hex, SCHEMA - 1, None);
            assert_ne!(earlier, effects, "{word:08x} {mode:?}");
            if let Some(first) = &result {
                assert_eq!(first, &effects, "{word:08x}: A32 and T32 differ");
            }
            result = Some(effects);
        }
        result.unwrap()
    }

    fn s(n: u32) -> RegisterSlice {
        single(n)
    }

    fn d(n: u32) -> RegisterSlice {
        extension(n & 15, n >> 4, true)
    }

    fn memory(base: u32, displacement: i64) -> Location {
        Location::Memory {
            address: transfers::address(Some(base), None, displacement, None),
            bits: 32,
        }
    }

    /// `vldr s0, [r0, #12]` and `vldr s15, [r0, #4]` (`load_float` in
    /// the GCC fixtures: ed90 0a03, edd0 7a01), `vldr d8, [sp, #-8]`.
    #[test]
    fn vldr_loads_one_register_from_its_immediate_address() {
        assert_eq!(
            exact(0xed90_0a03),
            [write(s(0), read_location(memory(0, 12)))]
        );
        assert_eq!(
            exact(0xedd0_7a01),
            [write(s(15), read_location(memory(0, 4)))]
        );
        // vldr d8, [sp, #-8]: cond 1101 U=0 D=0 01 1101 1000 1011 0000 0010.
        assert_eq!(
            exact(0xed1d_8b02),
            [write(
                d(8),
                pair(read_location(memory(13, -8)), read_location(memory(13, -4)))
            )]
        );
        // vldr d17, [r1]: D = 1.
        assert_eq!(
            exact(0xedd1_1b00),
            [write(
                d(17),
                pair(read_location(memory(1, 0)), read_location(memory(1, 4)))
            )]
        );
    }

    /// A literal `VLDR` reads at the word-aligned PC (the address plus 8
    /// in A32, plus 4 in T32) plus the offset.
    #[test]
    fn vldr_of_the_pc_reads_its_literal() {
        // vldr s0, [pc, #8]: A32 at 0x1000 reads 0x1010, T32 0x100c.
        for ((mode, hex), target) in both(0xed9f_0a02).into_iter().zip([0x1010, 0x100c]) {
            let (status, effects) = lifted_in(mode, &hex, SCHEMA, None);
            assert_eq!(status, LiftStatus::Exact);
            assert_eq!(
                effects,
                [write(
                    s(0),
                    read_location(Location::Memory {
                        address: transfers::address(None, None, 0, Some(target)),
                        bits: 32,
                    })
                )]
            );
        }
        // vldr d0, [pc, #-4] in T32 at 0x1002: Align(0x1006, 4) - 4.
        let record = InstructionRecord {
            address: 0x1002,
            size: 4,
            bytes: crate::analysis::RecordBytes::from_hex("1fed010b").unwrap(),
            text: String::new(),
            flow: "next".into(),
            successors: smallvec::smallvec![0x1006],
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
            thumb_it: None,
        };
        let lifted = lift_record(&record, ArmMode::Thumb, SCHEMA);
        let literal = |target| {
            read_location(Location::Memory {
                address: transfers::address(None, None, 0, Some(target)),
                bits: 32,
            })
        };
        assert_eq!(
            lifted.effects,
            [write(d(0), pair(literal(0x1000), literal(0x1004)))]
        );
    }

    /// `vstr s0, [r0, #8]` (`store_float`: ed80 0a02), `vstr s0, [sp,
    /// #4]` (`float_bits`: ed8d 0a01) and `vstr d7, [sp, #8]`.
    #[test]
    fn vstr_stores_one_register() {
        assert_eq!(
            exact(0xed80_0a02),
            [Effect::Write {
                destination: memory(0, 8),
                value: read_slice(s(0)),
                zero_extend_upper: false,
            }]
        );
        assert_eq!(
            exact(0xed8d_0a01),
            [Effect::Write {
                destination: memory(13, 4),
                value: read_slice(s(0)),
                zero_extend_upper: false,
            }]
        );
        let (low, high) = halves(&d(7));
        assert_eq!(
            exact(0xed8d_7b02),
            [Effect::StorePair {
                address: transfers::address(Some(13), None, 8, None),
                element_bits: 32,
                first: read_slice(low),
                second: Box::new(read_slice(high)),
            }]
        );
    }

    /// `vmov s0, r0` (`from_int`: ee00 0a10), `vmov r0, s15` (`to_int`:
    /// ee17 0a90), `vmov r0, s0` (`widen`: ee10 0a10).
    #[test]
    fn vmov_moves_a_word_between_core_and_s_registers() {
        assert_eq!(exact(0xee00_0a10), [write(s(0), read(0))]);
        assert_eq!(exact(0xee17_0a90), [write(register(0), read_slice(s(15)))]);
        assert_eq!(exact(0xee10_0a10), [write(register(0), read_slice(s(0)))]);
    }

    /// `vmov r6, r7, d0` and `vmov d0, r0, r1` (`dmix`: ec57 6b10, ec41
    /// 0b10); `vmov s2, s3, r4, r5` and `vmov r4, r5, s2, s3`.
    #[test]
    fn vmov_moves_two_words_between_core_and_extension_registers() {
        let (low, high) = halves(&d(0));
        assert_eq!(
            exact(0xec57_6b10),
            [
                write(register(6), read_slice(low)),
                write(register(7), read_slice(high))
            ]
        );
        assert_eq!(exact(0xec41_0b10), [write(d(0), pair(read(0), read(1)))]);
        // cond 1100 010 op=0 Rt2=5 Rt=4 1010 00 M=0 1 Vm=1: s2 and s3,
        // both words of d1, written once as r5:r4.
        assert_eq!(exact(0xec45_4a11), [write(d(1), pair(read(4), read(5)))]);
        // M=1 Vm=1: s3 and s4, words of d1 and d2.
        assert_eq!(
            exact(0xec45_4a31),
            [write(s(3), read(4)), write(s(4), read(5))]
        );
        assert_eq!(
            exact(0xec55_4a11),
            [
                write(register(4), read_slice(s(2))),
                write(register(5), read_slice(s(3)))
            ]
        );
    }

    /// `vldmia r0, {s0-s3}`, `vldmia r3!, {s15-s16}`, `vstmdb r1!,
    /// {d8-d9}` and `vstmia r0, {d8}` (Arm ARM VLDM, VSTM): consecutive
    /// words from the base (less the list's size for DB), the base written
    /// back with `!`.
    #[test]
    fn vldm_and_vstm_move_consecutive_words() {
        let word = |base: u32, displacement| read_location(memory(base, displacement));
        assert_eq!(
            exact(0xec90_0a04),
            [
                write(d(0), pair(word(0, 0), word(0, 4))),
                write(d(1), pair(word(0, 8), word(0, 12))),
            ]
        );
        assert_eq!(
            exact(0xecf3_7a02),
            [
                write(s(15), word(3, 0)),
                write(s(16), word(3, 4)),
                write(
                    register(3),
                    binary(BinaryOp::Add, read(3), constant(8, 32), 32)
                ),
            ]
        );
        let words = |registers: &[u32]| -> Vec<Value> {
            registers
                .iter()
                .flat_map(|&n| {
                    let (low, high) = halves(&d(n));
                    [read_slice(low), read_slice(high)]
                })
                .collect()
        };
        assert_eq!(
            exact(0xed21_8b04),
            [
                Effect::StoreWords32 {
                    address: transfers::address(Some(1), None, -16, None),
                    values: words(&[8, 9]),
                },
                write(
                    register(1),
                    binary(BinaryOp::Subtract, read(1), constant(16, 32), 32)
                ),
            ]
        );
        assert_eq!(
            exact(0xec80_8b02),
            [Effect::StoreWords32 {
                address: transfers::address(Some(0), None, 0, None),
                values: words(&[8]),
            }]
        );
        // FSTMX (an odd word count of D registers), P:U:W = 111 and a PC
        // base stay unmodeled.
        for word in [0xec80_8b03, 0xeda0_0a02, 0xec9f_0a02] {
            assert!(!modeled(ArmMode::Thumb, word), "{word:08x}");
        }
    }

    /// `vmov.f32 s15, s0` (`fmix`: eef0 7a40), `vmov.f64 d8, d0`, and the
    /// immediates `vmov.f32 s15, #1.0` (`store_float`: eef7 7a00,
    /// 0x3f800000 in GCC's listing), `vmov.f64 d8, #1.0` and `vmov.f32
    /// s31, #-3.5`.
    #[test]
    fn vmov_copies_a_register_or_writes_an_expanded_immediate() {
        assert_eq!(exact(0xeef0_7a40), [write(s(15), read_slice(s(0)))]);
        assert_eq!(exact(0xeeb0_8b40), [write(d(8), read_slice(d(0)))]);
        assert_eq!(
            exact(0xeef7_7a00),
            [write(s(15), constant(0x3f80_0000, 32))]
        );
        assert_eq!(
            exact(0xeeb7_8b00),
            [write(d(8), constant(0x3ff0_0000_0000_0000, 64))]
        );
        // -3.5 = -1.75 * 2^1: 0xc0600000.
        assert_eq!(
            exact(0xeef8_fa0c),
            [write(s(31), constant(0xc060_0000, 32))]
        );
        // #0.125 = 1.0 * 2^-3 (imm8 0x40) and #31.0 (imm8 0x3f).
        assert_eq!(expand_immediate(0x40, false), 0x3e00_0000);
        assert_eq!(expand_immediate(0x3f, false), 0x41f8_0000);
        assert_eq!(expand_immediate(0x3f, true), 0x403f_0000_0000_0000);
    }

    /// `vneg.f32 s0, s1`, `vabs.f32 s0, s1` and `vabs.f64 d1, d2`:
    /// FPNeg and FPAbs change the sign bit alone.
    #[test]
    fn vneg_and_vabs_change_the_sign_bit() {
        assert_eq!(
            exact(0xeeb1_0a60),
            [write(
                s(0),
                binary(
                    BinaryOp::Xor,
                    read_slice(s(1)),
                    constant(0x8000_0000, 32),
                    32
                )
            )]
        );
        assert_eq!(
            exact(0xeeb0_0ae0),
            [write(
                s(0),
                binary(
                    BinaryOp::And,
                    read_slice(s(1)),
                    constant(0x7fff_ffff, 32),
                    32
                )
            )]
        );
        assert_eq!(
            exact(0xeeb0_1bc2),
            [write(
                d(1),
                binary(
                    BinaryOp::And,
                    read_slice(d(2)),
                    constant(0x7fff_ffff_ffff_ffff, 64),
                    64
                )
            )]
        );
    }

    /// `vmrs r0, fpscr` and `vmsr fpscr, r1`: FPSCR is the control bits of
    /// `arm_fpscr`, the NZCV bits of `arm_fpscr_nzcv` and the cumulative
    /// bits of `arm_fpscr_status`.
    #[test]
    fn vmrs_and_vmsr_move_fpscr() {
        // The Arm ARM's FPSCR layout: N Z C V (31:28), QC (27), AHP, DN,
        // FZ, RMode, Stride, Len, the trap enables, IDC (7) and IXC to
        // IOC (4:0).
        assert_eq!(FPSCR_CONTROL, 0x07ff_ff60);
        let part = |root, mask| masked(read_slice(fpscr(root)), mask);
        assert_eq!(
            exact(0xeef1_0a10),
            [write(
                register(0),
                binary(
                    BinaryOp::Or,
                    binary(
                        BinaryOp::Or,
                        part(ARM32_FPSCR, 0x07ff_ff60),
                        part(ARM32_FPSCR_NZCV, 0xf000_0000),
                        32
                    ),
                    part(ARM32_FPSCR_STATUS, 0x0800_009f),
                    32
                )
            )]
        );
        assert_eq!(
            exact(0xeee1_1a10),
            [
                write(fpscr(ARM32_FPSCR), masked(read(1), 0x07ff_ff60)),
                write(fpscr(ARM32_FPSCR_NZCV), masked(read(1), 0xf000_0000)),
                write(fpscr(ARM32_FPSCR_STATUS), masked(read(1), 0x0800_009f)),
            ]
        );
    }

    /// A predicated register transfer keeps the old value when its
    /// condition fails; a predicated load or store stays unmodeled, bounded
    /// to the register it loads or to memory.
    #[test]
    fn predicated_transfers_select_or_stay_partial() {
        // vmovne s0, r0 (A32) and the same in an IT NE slot (T32).
        let selected = [write(
            s(0),
            Value::Select {
                condition: SelectCondition::Arm32 { code: 1 },
                when_true: Box::new(read(0)),
                when_false: Box::new(read_slice(s(0))),
                bits: 32,
            },
        )];
        assert_eq!(
            lifted_in(ArmMode::Arm, "100a001e", SCHEMA, None),
            (LiftStatus::Exact, selected.to_vec())
        );
        assert_eq!(
            lifted_in(ArmMode::Thumb, "00ee100a", SCHEMA, Some(1)),
            (LiftStatus::Exact, selected.to_vec())
        );
        // vldrne s0, [r0] and vstr s0, [r0] in an IT EQ slot.
        for (mode, hex, condition, registers, memory) in [
            (
                ArmMode::Arm,
                "000a901d",
                None,
                vec!["arm_d0".to_owned()],
                false,
            ),
            (ArmMode::Thumb, "80ed000a", Some(0), Vec::new(), true),
        ] {
            let (status, effects) = lifted_in(mode, hex, SCHEMA, condition);
            assert_eq!(status, LiftStatus::Partial, "{hex}");
            assert_eq!(
                effects,
                [Effect::BoundedOpaque {
                    reason: PREDICATED_MEMORY.to_owned(),
                    registers,
                    segment_bases: Vec::new(),
                    flags: false,
                    direction_flag: false,
                    memory,
                }],
                "{hex}"
            );
        }
    }

    fn operation(
        op: Arm32FloatOp,
        bits: u16,
        operands: Vec<Value>,
        destination: Option<RegisterSlice>,
    ) -> Vec<Effect> {
        float(op, bits, operands, destination)
    }

    /// The GCC fixtures' arithmetic (`fmix`, `store_float`, `load_float`
    /// of m4-hard-O2 and `dmix`, `widen` of m7-hard-O2), with the operand
    /// order of the Arm ARM's pseudocode.
    #[test]
    fn arithmetic_names_its_operation_and_operands() {
        use Arm32FloatOp as F;
        let r = |slice| read_slice(slice);
        for (word, op, bits, operands, destination) in [
            // vdiv.f32 s0, s15, s1
            (0xee87_0aa0, F::Divide, 32, vec![r(s(15)), r(s(1))], s(0)),
            // vadd.f32 s15, s15, s1
            (0xee77_7aa0, F::Add, 32, vec![r(s(15)), r(s(1))], s(15)),
            // vfnms.f32 s0, s15, s2: FPMulAdd(FPNeg(s0), s15, s2)
            (
                0xee97_0a81,
                F::FusedNegatedMultiplySubtract,
                32,
                vec![r(s(0)), r(s(15)), r(s(2))],
                s(0),
            ),
            // vsub.f32 s0, s0, s15
            (0xee30_0a67, F::Subtract, 32, vec![r(s(0)), r(s(15))], s(0)),
            // vdiv.f64 d7, d0, d1; vfma.f64 d7, d0, d1; vsub.f64 d0, d7, d1
            (0xee80_7b01, F::Divide, 64, vec![r(d(0)), r(d(1))], d(7)),
            (
                0xeea0_7b01,
                F::FusedMultiplyAdd,
                64,
                vec![r(d(7)), r(d(0)), r(d(1))],
                d(7),
            ),
            (0xee37_0b41, F::Subtract, 64, vec![r(d(7)), r(d(1))], d(0)),
            // vadd.f64 d0, d0, d0
            (0xee30_0b00, F::Add, 64, vec![r(d(0)), r(d(0))], d(0)),
            // vmul.f32 s0, s1, s2 and vnmul.f32 s0, s1, s2
            (0xee20_0a81, F::Multiply, 32, vec![r(s(1)), r(s(2))], s(0)),
            (
                0xee20_0ac1,
                F::NegatedMultiply,
                32,
                vec![r(s(1)), r(s(2))],
                s(0),
            ),
            // vmla.f32 s0, s1, s2; vmls.f32; vnmla.f32; vnmls.f32
            (
                0xee00_0a81,
                F::MultiplyAccumulate,
                32,
                vec![r(s(0)), r(s(1)), r(s(2))],
                s(0),
            ),
            (
                0xee00_0ac1,
                F::MultiplySubtract,
                32,
                vec![r(s(0)), r(s(1)), r(s(2))],
                s(0),
            ),
            (
                0xee10_0ac1,
                F::NegatedMultiplyAccumulate,
                32,
                vec![r(s(0)), r(s(1)), r(s(2))],
                s(0),
            ),
            (
                0xee10_0a81,
                F::NegatedMultiplySubtract,
                32,
                vec![r(s(0)), r(s(1)), r(s(2))],
                s(0),
            ),
            // vfms.f32 s0, s1, s2 and vfnma.f32 s0, s1, s2
            (
                0xeea0_0ac1,
                F::FusedMultiplySubtract,
                32,
                vec![r(s(0)), r(s(1)), r(s(2))],
                s(0),
            ),
            (
                0xee90_0ac1,
                F::FusedNegatedMultiplyAdd,
                32,
                vec![r(s(0)), r(s(1)), r(s(2))],
                s(0),
            ),
            // vsqrt.f64 d16, d17 (D32 registers)
            (0xeef1_0be1, F::SquareRoot, 64, vec![r(d(17))], d(16)),
        ] {
            assert_eq!(
                exact(word),
                operation(op, bits, operands, Some(destination)),
                "{word:08x}"
            );
        }
    }

    /// `vcmpe.f32 s0, s1` and `vmrs APSR_nzcv, fpscr` (`fless`: eeb4 0ae0,
    /// eef1 fa10), `vcmpe.f64 d0, d1` (`dless` of m7-hard-O2: eeb4 0bc1),
    /// and `vcmp.f32 s2, #0.0`.
    #[test]
    fn comparisons_write_fpscr_nzcv_and_vmrs_copies_it() {
        use Arm32FloatOp as F;
        assert_eq!(
            exact(0xeeb4_0ae0),
            operation(
                F::CompareSignaling,
                32,
                vec![read_slice(s(0)), read_slice(s(1))],
                None
            )
        );
        assert_eq!(
            exact(0xeeb4_0bc1),
            operation(
                F::CompareSignaling,
                64,
                vec![read_slice(d(0)), read_slice(d(1))],
                None
            )
        );
        assert_eq!(
            exact(0xeeb5_1a40),
            operation(
                F::Compare,
                32,
                vec![read_slice(s(2)), constant(0, 32)],
                None
            )
        );
        assert_eq!(
            exact(0xeef1_fa10),
            operation(F::TransferFlags, 32, Vec::new(), None)
        );
        // vcmp.f32 s2, #0.0 with a nonzero Vm field is UNPREDICTABLE.
        for (mode, hex) in both(0xeeb5_1a41) {
            assert_ne!(lifted_in(mode, &hex, SCHEMA, None).0, LiftStatus::Exact);
        }
    }

    /// The GCC fixtures' conversions: `vcvt.f32.s32 s0, s0, #1`
    /// (`from_int`: eeba 0aef), `vcvt.s32.f32 s15, s0` and `vcvt.u32.f32
    /// s15, s0` (`to_int`, `to_uint`: eefd 7ac0, eefc 7ac0), `vcvt.f64.f32
    /// d0, s0` and `vcvt.f32.f64 s0, d0` (`widen`, `narrow` of m7-hard-O2:
    /// eeb7 0ac0, eeb7 0bc0); `vcvt.f64.u32 d6, s15` and `vcvtr.s32.f64 s0,
    /// d1`.
    #[test]
    fn conversions_name_their_rounding_and_widths() {
        use Arm32FloatOp as F;
        let r = |slice| read_slice(slice);
        assert_eq!(
            exact(0xeeba_0aef),
            [Effect::Arm32Float {
                op: F::FromSignedFixed,
                bits: 32,
                fixed_bits: Some(32),
                fraction_bits: Some(1),
                operands: vec![r(s(0))],
                destination: Some(s(0)),
            }]
        );
        for (word, op, bits, operand, destination) in [
            (0xeefd_7ac0, F::ToSigned, 32, s(0), s(15)),
            (0xeefc_7ac0, F::ToUnsigned, 32, s(0), s(15)),
            (0xeeb7_0ac0, F::Convert, 64, s(0), d(0)),
            (0xeeb7_0bc0, F::Convert, 32, d(0), s(0)),
            (0xeeb8_6b67, F::FromUnsigned, 64, s(15), d(6)),
            (0xeebd_0b41, F::ToSignedRounded, 64, d(1), s(0)),
        ] {
            assert_eq!(
                exact(word),
                operation(op, bits, vec![r(operand)], Some(destination)),
                "{word:08x}"
            );
        }
        // vcvt.u16.f64 d2, d2, #16: to a 16-bit fixed-point number with 16
        // fraction bits (imm4:i = 0).
        assert_eq!(
            exact(0xeebf_2b40),
            [Effect::Arm32Float {
                op: F::ToUnsignedFixed,
                bits: 64,
                fixed_bits: Some(16),
                fraction_bits: Some(16),
                operands: vec![r(d(2))],
                destination: Some(d(2)),
            }]
        );
    }

    /// Every effect the lifter builds has the shape `arm32_float_valid`
    /// accepts, and the current ARM32 ELF decode gives these words, which
    /// the instruction decoder rejects, a fall-through flow.
    #[test]
    fn lifted_operations_are_well_formed_and_continue_under_the_system_profile() {
        let words = [
            0xee87_0aa0u32,
            0xee97_0a81,
            0xeea0_7b01,
            0xeeb4_0ae0,
            0xeeb5_1a40,
            0xeef1_fa10,
            0xeeba_0aef,
            0xeebf_2b40,
            0xeefd_7ac0,
            0xeeb7_0bc0,
            0xeeb8_6b67,
            0xeef1_0be1,
        ];
        for word in words {
            for (mode, hex) in both(word) {
                let (_, effects) = lifted_in(mode, &hex, SCHEMA, None);
                for effect in &effects {
                    if let Effect::Arm32Float {
                        op,
                        bits,
                        fixed_bits,
                        fraction_bits,
                        operands,
                        destination,
                    } = effect
                    {
                        assert!(
                            crate::ir::arm32_float_valid(
                                *op,
                                *bits,
                                *fixed_bits,
                                *fraction_bits,
                                operands,
                                destination.as_ref()
                            ),
                            "{word:08x}: {effect:?}"
                        );
                    }
                }
            }
        }
        continue_under_the_system_profile(&words);
    }

    /// The current ARM32 ELF decode (`DecodeProfile::System`) gives each
    /// of `words` a fall-through flow in both instruction sets.
    fn continue_under_the_system_profile(words: &[u32]) {
        use crate::arm32::{DecodeProfile, decode_with_profile};
        use iced_x86::FlowControl;
        for &word in words {
            for (mode, hex) in both(word) {
                let bytes = word_bytes(&hex);
                let decoded = decode_with_profile(mode, &bytes, 0x1000, DecodeProfile::System);
                assert_eq!(
                    decoded.flow(),
                    Some(FlowControl::Next),
                    "{word:08x} {mode:?}"
                );
                assert!(modeled(mode, word), "{word:08x} {mode:?}");
            }
        }
    }

    /// The register transfers the instruction decoder rejects continue
    /// under the current ARM32 ELF decode: `vneg.f32 s0, s1`, `vabs.f32 s0,
    /// s1`, `vmsr fpscr, r1`, `vmov d0, r0, r1`, `vmov r6, r7, d0` and the
    /// VLDM and VSTM forms. A
    /// word that is not lifted, `vcvtb.f32.f16 s0, s1` (half precision),
    /// keeps the flow the instruction decoder gives it, and the earlier
    /// decode profiles keep theirs.
    #[test]
    fn transfers_continue_under_the_system_profile() {
        use crate::arm32::{DecodeProfile, decode_with_profile};
        continue_under_the_system_profile(&[
            0xeeb1_0a60,
            0xeeb0_0ae0,
            0xeee1_1a10,
            0xec41_0b10,
            0xec57_6b10,
            0xec90_0a04,
            0xecf3_7a02,
            0xed21_8b04,
        ]);
        assert!(!modeled(ArmMode::Thumb, 0xeeb2_0a60));
        let vcvtb = [0xb2, 0xee, 0x60, 0x0a];
        let parallel = decode_with_profile(ArmMode::Thumb, &vcvtb, 0x1000, DecodeProfile::Parallel);
        let system = decode_with_profile(ArmMode::Thumb, &vcvtb, 0x1000, DecodeProfile::System);
        assert_eq!(system.flow(), parallel.flow());
        // vneg.f32 s0, s1 under the earlier profiles: as the instruction
        // decoder alone (`Legacy`) reads it.
        let vneg = [0xb1, 0xee, 0x60, 0x0a];
        let legacy = decode_with_profile(ArmMode::Thumb, &vneg, 0x1000, DecodeProfile::Legacy);
        for profile in [DecodeProfile::Transfers, DecodeProfile::Parallel] {
            let decoded = decode_with_profile(ArmMode::Thumb, &vneg, 0x1000, profile);
            assert_eq!(decoded.flow(), legacy.flow(), "{profile:?}");
        }
    }

    /// The current ARM32 ELF decode names the words it lets continue as GNU
    /// objdump does (the GCC fixtures' listings).
    #[test]
    fn continued_words_have_their_assembler_text() {
        use crate::arm32::{DecodeProfile, decode_with_profile};
        for (word, text) in [
            (0xee87_0aa0u32, "vdiv.f32 s0, s15, s1"),
            (0xee97_0a81, "vfnms.f32 s0, s15, s2"),
            (0xeea0_7b01, "vfma.f64 d7, d0, d1"),
            (0xee37_0b41, "vsub.f64 d0, d7, d1"),
            (0xeeba_0aef, "vcvt.f32.s32 s0, s0, #1"),
            (0xeefd_7ac0, "vcvt.s32.f32 s15, s0"),
            (0xeefc_7ac0, "vcvt.u32.f32 s15, s0"),
            (0xeeb7_0ac0, "vcvt.f64.f32 d0, s0"),
            (0xeeb7_0bc0, "vcvt.f32.f64 s0, d0"),
            (0xec57_6b10, "vmov r6, r7, d0"),
            (0xec41_0b10, "vmov d0, r0, r1"),
            (0xecf3_7a02, "vldmia r3!, {s15-s16}"),
            (0xed21_8b04, "vstmdb r1!, {d8-d9}"),
            (0xec80_8b02, "vstmia r0, {d8}"),
        ] {
            let bytes = word_bytes(&both(word)[1].1);
            let decoded =
                decode_with_profile(ArmMode::Thumb, &bytes, 0x1000, DecodeProfile::System);
            assert_eq!(decoded.text(), text, "{word:08x}");
        }
    }

    /// A predicated floating-point operation stays partial, bounded to its
    /// destination's register and FPSCR's cumulative flags; a predicated
    /// `VMRS APSR_nzcv` stays opaque.
    #[test]
    fn predicated_arithmetic_stays_partial() {
        // vaddne.f32 s0, s0, s1 (A32) and vadd.f32 in an IT NE slot.
        for (mode, hex, condition) in [
            (ArmMode::Arm, "200a301e", None),
            (ArmMode::Thumb, "30ee200a", Some(1)),
        ] {
            let (status, effects) = lifted_in(mode, hex, SCHEMA, condition);
            assert_eq!(status, LiftStatus::Partial, "{hex}");
            assert_eq!(
                effects,
                [Effect::BoundedOpaque {
                    reason: PREDICATED_FLOAT.to_owned(),
                    registers: vec!["arm_d0".to_owned(), ARM32_FPSCR_STATUS.to_owned()],
                    segment_bases: Vec::new(),
                    flags: false,
                    direction_flag: false,
                    memory: false,
                }],
                "{hex}"
            );
        }
        // vmrsne APSR_nzcv, fpscr.
        let (status, effects) = lifted_in(ArmMode::Arm, "10faf11e", SCHEMA, None);
        assert_eq!(status, LiftStatus::Partial);
        assert!(matches!(effects.as_slice(), [Effect::Opaque { .. }]));
    }

    /// UNPREDICTABLE register choices, the unmodeled forms and the
    /// remaining VFP words stay explicit unsupported effects from schema
    /// 61, never an integer instruction.
    #[test]
    fn other_vfp_words_stay_unsupported() {
        for word in [
            0xec50_0b10, // vmov r0, r0, d0: the same core register twice
            0xec5f_0a1f, // vmov r0, pc, s30, s31: Rt2 = PC
            0xec41_0a3f, // vmov s31, s32, r0, r1: M:Vm = 31
            0xeef0_0a10, // vmrs r0, fpsid
            0xee10_fa10, // vmov pc, s0 (no flow: the decoder rejects it)
            0xed8f_0a00, // vstr s0, [pc] (likewise)
        ] {
            for (mode, hex) in both(word) {
                let (status, effects) = lifted_in(mode, &hex, SCHEMA, None);
                assert_eq!(status, LiftStatus::Opaque, "{word:08x} {mode:?}");
                assert!(
                    matches!(effects.as_slice(), [Effect::Opaque { .. }]),
                    "{word:08x} {mode:?}: {effects:?}"
                );
            }
        }
        // A word the decoder lets continue gets the VFP reason.
        for word in [0xec50_0b10, 0xec41_0a3f, 0xeef0_0a10] {
            for (mode, hex) in both(word) {
                let record = InstructionRecord {
                    address: 0x1000,
                    size: 4,
                    bytes: crate::analysis::RecordBytes::from_hex(&hex).unwrap(),
                    text: String::new(),
                    flow: "next".into(),
                    successors: smallvec::smallvec![0x1004],
                    jump_table: None,
                    go_call: None,
                    pe_import: None,
                    xbe_kernel_import: None,
                    thumb_it: None,
                };
                let bytes = word_bytes(&hex);
                let decoded = crate::arm32::decode_with_profile(
                    mode,
                    &bytes,
                    0x1000,
                    crate::arm32::DecodeProfile::System,
                );
                if decoded.flow() != Some(iced_x86::FlowControl::Next) {
                    continue;
                }
                assert_eq!(
                    lift_record(&record, mode, SCHEMA).effects,
                    [Effect::Opaque {
                        reason: "ARM32 VFP instruction is unsupported".to_owned()
                    }],
                    "{word:08x} {mode:?}"
                );
            }
        }
    }

    fn word_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
            .collect()
    }
}
