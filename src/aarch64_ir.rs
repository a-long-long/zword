//! A64 semantics derived from the Arm A-profile A64 ISA encodings.
//! Exact effects describe successful execution of the modeled instructions.
//! Fault behavior and optional state such as memory tags and the guarded control
//! stack are outside this IR.

use crate::aarch64::INSTRUCTION_BYTES;

use super::{
    AARCH64_AES_IR_SCHEMA_VERSION, AARCH64_ARITHMETIC_IR_SCHEMA_VERSION,
    AARCH64_MULTI_VECTOR_IR_SCHEMA_VERSION, AARCH64_PACKED_FP_IR_SCHEMA_VERSION,
    AARCH64_ROUNDING_IR_SCHEMA_VERSION, AARCH64_SCALAR_FP_IR_SCHEMA_VERSION,
    AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION, AARCH64_VECTOR_IR_SCHEMA_VERSION,
    Aarch64BtiTarget, Aarch64Condition, Aarch64PacKey, Aarch64PacOp, Aarch64TrapKind,
    Aarch64VectorFloatOp, BITFIELD_IR_SCHEMA_VERSION, BinaryOp, ControlTarget, Effect,
    EffectiveAddress, EffectiveAddressParts, FlagRule, InstructionIr, InstructionRecord,
    LiftStatus, Location, NATIVE_COVERAGE_IR_SCHEMA_VERSION, PACKED_INTEGER_IR_SCHEMA_VERSION,
    RegisterSlice, SelectCondition, Value, decode_hex_into, opaque, unsupported,
};

#[path = "aarch64_fp_ir.rs"]
mod aarch64_fp_ir;
#[path = "aarch64_vector.rs"]
mod aarch64_vector;
#[path = "aarch64_vector_fp.rs"]
mod aarch64_vector_fp;
#[path = "aarch64_vector_memory.rs"]
mod aarch64_vector_memory;
#[path = "aarch64_vector_pair.rs"]
mod aarch64_vector_pair;
#[path = "aarch64_vector_structure.rs"]
mod aarch64_vector_structure;
#[path = "aarch64_coverage.rs"]
mod coverage;
#[path = "aarch64_gap_ir.rs"]
mod gaps;
#[path = "aarch64_multilimb.rs"]
mod multilimb;
#[path = "aarch64_pe_gaps_ir.rs"]
mod pe_gaps;
#[path = "aarch64_simd_ir.rs"]
mod simd;

/// IR schema 47: the integer and Advanced SIMD instructions earlier schemas
/// leave opaque.
pub(super) fn lift_gaps(word: u32, pc: u64) -> Option<(LiftStatus, Vec<Effect>)> {
    gaps::lift(word, pc).or_else(|| simd::lift(word))
}

/// Semantic profile bit 63: the arm64e.x1 words of `crate::aarch64_ext`
/// (FEAT_CSSC, FEAT_CPA, FEAT_CMPBR) and the FEAT_PAuth_LR forms IR schema
/// 34 leaves opaque, in graphs whose traversal decoded them
/// (`crate::analysis::DecodedInstruction::Aarch64Ext`).
///
/// ADDPT, SUBPT, MADDPT and MSUBPT are lifted as the addition or
/// subtraction they compute when the top byte of the result equals that
/// of the base operand (Rn, or Ra for MADDPT and MSUBPT). When it differs,
/// a processor with checked pointer arithmetic enabled alters the result
/// so that it is not a canonical address; that case, like a fault, is
/// outside this IR.
pub(super) fn lift_arm64e_x1(word: u32, pc: u64) -> Option<(LiftStatus, Vec<Effect>)> {
    use crate::aarch64_ext::{
        CompareCondition, CompareOperand, CountOp, Ext, MinMax, MinMaxOperand,
    };
    use crate::ir::{Aarch64IntrinsicOp, MipsPredicate};

    if let Some(lifted) = coverage::pointer_auth_lr_x1(word, pc) {
        return Some(lifted);
    }
    let intrinsic =
        |op: Aarch64IntrinsicOp, operands: Vec<Value>| Value::Aarch64Intrinsic { op, operands };
    let (rd, bits, use_sp, value) = match crate::aarch64_ext::decode(word)? {
        Ext::MinMax {
            op,
            wide,
            rd,
            rn,
            operand,
        } => {
            let bits = if wide { 64 } else { 32 };
            let right = match operand {
                MinMaxOperand::Register(rm) => read(rm.into(), bits, false),
                MinMaxOperand::Immediate(value) => constant(value as u64 & mask(bits), bits),
            };
            let signed = op.signed();
            let op = match op {
                MinMax::SignedMax | MinMax::UnsignedMax => {
                    Aarch64IntrinsicOp::Maximum { signed, bits }
                }
                MinMax::SignedMin | MinMax::UnsignedMin => {
                    Aarch64IntrinsicOp::Minimum { signed, bits }
                }
            };
            let value = intrinsic(op, vec![read(rn.into(), bits, false), right]);
            (rd, bits, false, value)
        }
        Ext::Count { op, wide, rd, rn } => {
            let bits = if wide { 64 } else { 32 };
            let op = match op {
                CountOp::Absolute => Aarch64IntrinsicOp::Absolute { bits },
                CountOp::CountOnes => Aarch64IntrinsicOp::CountOnes { bits },
                CountOp::CountTrailingZeros => Aarch64IntrinsicOp::CountTrailingZeros { bits },
            };
            (
                rd,
                bits,
                false,
                intrinsic(op, vec![read(rn.into(), bits, false)]),
            )
        }
        Ext::PointerAdd {
            subtract,
            rd,
            rn,
            rm,
            shift,
        } => {
            let op = if subtract {
                BinaryOp::Subtract
            } else {
                BinaryOp::Add
            };
            let offset = shifted(read(rm.into(), 64, false), 0, shift, 64);
            (
                rd,
                64,
                true,
                binary(op, read(rn.into(), 64, true), offset, 64),
            )
        }
        Ext::PointerMultiplyAdd {
            subtract,
            rd,
            rn,
            rm,
            ra,
        } => {
            let op = if subtract {
                BinaryOp::Subtract
            } else {
                BinaryOp::Add
            };
            let product = binary(
                BinaryOp::Multiply,
                read(rn.into(), 64, false),
                read(rm.into(), 64, false),
                64,
            );
            (
                rd,
                64,
                false,
                binary(op, read(ra.into(), 64, false), product, 64),
            )
        }
        Ext::TindexChange { .. } => return None,
        Ext::CompareBranch {
            condition,
            width,
            rt,
            operand,
            offset,
        } => {
            let bits = width.bits();
            let left = read(rt.into(), bits, false);
            let right = match operand {
                CompareOperand::Register(rm) => read(rm.into(), bits, false),
                CompareOperand::Immediate(value) => constant(value.into(), bits),
            };
            // `left > right` unsigned is `right < left`.
            let (predicate, left, right) = match condition {
                CompareCondition::Gt => (MipsPredicate::Gt, left, right),
                CompareCondition::Ge => (MipsPredicate::Ge, left, right),
                CompareCondition::Lt => (MipsPredicate::Lt, left, right),
                CompareCondition::Hi => (MipsPredicate::Ltu, right, left),
                CompareCondition::Hs => (MipsPredicate::Geu, left, right),
                CompareCondition::Lo => (MipsPredicate::Ltu, left, right),
                CompareCondition::Eq => (MipsPredicate::Eq, left, right),
                CompareCondition::Ne => (MipsPredicate::Ne, left, right),
            };
            return Some((
                LiftStatus::Exact,
                vec![Effect::RiscvBranch {
                    target: pc.wrapping_add_signed(offset),
                    predicate,
                    left,
                    right: Box::new(right),
                }],
            ));
        }
    };
    Some(exact_write(rd.into(), bits, use_sp, value))
}

/// IR schema 60: what schema 47 leaves opaque in Windows ARM64 code.
/// FCCMP and FCCMPE (semantic profile bit 69,
/// [`aarch64_fp_ir::lift_conditional_compare`]).
pub(super) fn lift_conditional_compare(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    aarch64_fp_ir::lift_conditional_compare(word)
}

/// Whether `word` is a single- or double-precision FCCMP or FCCMPE.
pub(super) fn is_conditional_compare(word: u32) -> bool {
    aarch64_fp_ir::is_conditional_compare(word)
}

/// The SIMD scalar and vector SCVTF, UCVTF, FCVTZS and FCVTZU (vector,
/// integer) and FABD of semantic profile bit 74
/// ([`aarch64_fp_ir::lift_simd_scalar`], `aarch64_vector_fp::
/// lift_conversions`).
pub(super) fn lift_simd_conversion(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    aarch64_fp_ir::lift_simd_scalar(word).or_else(|| aarch64_vector_fp::lift_conversions(word))
}

pub(super) fn lift_pe_gaps(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    pe_gaps::lift(word)
}

pub(super) use pe_gaps::candidate as is_pe_gaps_candidate;

pub(crate) use aarch64_vector::is_integer_compare_add_or_umov;
pub(crate) use coverage::is_dit_word;

pub(crate) fn is_aes_record(record: &InstructionRecord) -> bool {
    if !aes_record_shape(record) {
        return false;
    }
    let mut bytes = [0; INSTRUCTION_BYTES];
    decode_hex_into(&record.bytes, &mut bytes) == Some(INSTRUCTION_BYTES)
        && aarch64_vector::decode_aes(u32::from_le_bytes(bytes)).is_some()
}

fn aes_record_shape(record: &InstructionRecord) -> bool {
    record.size as usize == INSTRUCTION_BYTES
        && record.address.is_multiple_of(INSTRUCTION_BYTES as u64)
        && record.flow == "next"
        && record
            .bytes
            .as_str()
            .as_bytes()
            .get(4..)
            .is_some_and(|hi| hi.eq_ignore_ascii_case(b"284e"))
}

pub(super) fn lift_record(
    record: &InstructionRecord,
    register_offset_loads: bool,
    literal_loads: bool,
    ir_schema_version: u32,
) -> InstructionIr {
    let mut bytes = [0; INSTRUCTION_BYTES];
    if decode_hex_into(&record.bytes, &mut bytes) != Some(INSTRUCTION_BYTES) {
        return opaque(record, "invalid AArch64 instruction bytes");
    }
    if record.size as usize != INSTRUCTION_BYTES
        || !record.address.is_multiple_of(INSTRUCTION_BYTES as u64)
        || record.flow == "invalid"
    {
        return opaque(record, "invalid AArch64 instruction record");
    }
    let word = u32::from_le_bytes(bytes);
    let scalar_bitfields = ir_schema_version >= BITFIELD_IR_SCHEMA_VERSION;
    let adv_simd = ir_schema_version >= AARCH64_VECTOR_IR_SCHEMA_VERSION;
    let arithmetic = ir_schema_version >= AARCH64_ARITHMETIC_IR_SCHEMA_VERSION;
    let packed_fp = ir_schema_version >= AARCH64_PACKED_FP_IR_SCHEMA_VERSION;
    if ir_schema_version >= NATIVE_COVERAGE_IR_SCHEMA_VERSION
        && let Some((status, effects)) = coverage::lift(word, record.address, ir_schema_version)
    {
        return InstructionIr {
            address: record.address,
            size: record.size,
            bytes: record.bytes.as_str().into(),
            status,
            effects,
            pe_import: None,
        };
    }
    let vector = if adv_simd && word & (1 << 26) != 0 {
        let multi = if ir_schema_version >= AARCH64_MULTI_VECTOR_IR_SCHEMA_VERSION {
            aarch64_vector_pair::lift(word).or_else(|| aarch64_vector_structure::lift(word))
        } else {
            None
        };
        multi
            .or_else(|| {
                if ir_schema_version >= AARCH64_AES_IR_SCHEMA_VERSION && record.flow == "next" {
                    aarch64_vector::lift_aes(word)
                } else {
                    None
                }
            })
            .or_else(|| aarch64_vector::lift_logic(word))
            .or_else(|| {
                if ir_schema_version >= AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION {
                    aarch64_vector::lift_umov(word)
                        .or_else(|| aarch64_vector::lift_integer_compare_add(word))
                } else {
                    None
                }
            })
            .or_else(|| aarch64_vector_memory::lift(word, record.address))
            .or_else(|| {
                if ir_schema_version >= PACKED_INTEGER_IR_SCHEMA_VERSION {
                    aarch64_vector::lift_integer_arithmetic(word)
                } else {
                    None
                }
            })
    } else {
        None
    };
    let scalar_fp_or_bti = if ir_schema_version >= AARCH64_SCALAR_FP_IR_SCHEMA_VERSION {
        aarch64_fp_ir::lift(word)
            .or_else(|| {
                if packed_fp {
                    aarch64_fp_ir::lift_extrema(word)
                } else {
                    None
                }
            })
            .or_else(|| lift_bti(word))
    } else {
        None
    };
    let scalar_rounding = if ir_schema_version >= AARCH64_ROUNDING_IR_SCHEMA_VERSION {
        aarch64_fp_ir::lift_rounding_and_conversion(word)
    } else {
        None
    };
    let extended = vector.or(scalar_fp_or_bti).or(scalar_rounding).or_else(|| {
        if !arithmetic {
            None
        } else if word & (1 << 26) != 0 {
            aarch64_vector::lift_lane_arithmetic(word).or_else(|| {
                if packed_fp {
                    aarch64_vector_fp::lift(word)
                } else {
                    None
                }
            })
        } else {
            multilimb::lift(word)
        }
    });
    let (status, effects) = if let Some(lifted) = extended {
        lifted
    } else if literal_loads && word & 0x3f00_0000 == 0x1800_0000 {
        literal_load(word, record.address)
    } else if register_offset_loads {
        match word & 0xffe0_0c00 {
            0x3860_0800 => register_offset_load(word, 8, 32, false, adv_simd), // LDRB
            0x7860_0800 => register_offset_load(word, 16, 32, false, adv_simd), // LDRH
            0xb8a0_0800 => register_offset_load(word, 32, 64, true, adv_simd), // LDRSW
            0xb860_0800 if arithmetic => register_offset_load(word, 32, 32, false, adv_simd),
            0xf860_0800 if arithmetic => register_offset_load(word, 64, 64, false, adv_simd),
            _ => lift_word(word, record.address, scalar_bitfields),
        }
    } else {
        lift_word(word, record.address, scalar_bitfields)
    };
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn lift_bti(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    // Arm DDI 0602, BTI (System): only op2[2:1] varies.
    let target = match word {
        0xd503_241f => Aarch64BtiTarget::None,
        0xd503_245f => Aarch64BtiTarget::Call,
        0xd503_249f => Aarch64BtiTarget::Jump,
        0xd503_24df => Aarch64BtiTarget::CallOrJump,
        _ => return None,
    };
    Some((LiftStatus::Exact, vec![Effect::Aarch64Bti { target }]))
}

fn lift_word(word: u32, pc: u64, scalar_bitfields: bool) -> (LiftStatus, Vec<Effect>) {
    let bits = if word >> 31 == 0 { 32 } else { 64 };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;

    if word == 0xd503_201f {
        return (LiftStatus::Exact, vec![Effect::Nop]);
    }
    if word & 0x3f00_0000 == 0x3900_0000 || word & 0x3f20_0000 == 0x3800_0000 {
        return scalar_memory(word, rn, rd);
    }
    if word & 0x3e00_0000 == 0x2800_0000 {
        return pair_memory(word, rn, rd);
    }
    match word & 0xffff_fc1f {
        0xd65f_0000 => {
            return (
                LiftStatus::Exact,
                vec![Effect::RegisterReturn {
                    target: read(rn, 64, false),
                }],
            );
        }
        0xd61f_0000 => {
            return branch(ControlTarget::Indirect {
                value: read(rn, 64, false),
            });
        }
        0xd63f_0000 => {
            return call(
                ControlTarget::Indirect {
                    value: read(rn, 64, false),
                },
                pc,
            );
        }
        _ => {}
    }
    if word & 0x7c00_0000 == 0x1400_0000 {
        let address = relative(pc, word & 0x03ff_ffff, 26, 2);
        let target = ControlTarget::Direct { address };
        return if word >> 31 == 0 {
            branch(target)
        } else {
            call(target, pc)
        };
    }
    if word & 0xff00_0010 == 0x5400_0000 {
        let code = (word & 15) as u8;
        let target = relative(pc, (word >> 5) & 0x7ffff, 19, 2);
        return if code < 14 {
            conditional(target, Aarch64Condition::Nzcv { code })
        } else {
            branch(ControlTarget::Direct { address: target })
        };
    }
    if word & 0x7e00_0000 == 0x3400_0000 {
        let target = relative(pc, (word >> 5) & 0x7ffff, 19, 2);
        return conditional(
            target,
            Aarch64Condition::Zero {
                value: read(rd, bits, false),
                negate: word & (1 << 24) != 0,
            },
        );
    }
    if word & 0x7e00_0000 == 0x3600_0000 {
        let target = relative(pc, (word >> 5) & 0x3fff, 14, 2);
        return conditional(
            target,
            Aarch64Condition::Bit {
                value: read(rd, bits, false),
                bit: (((word >> 26) & 32) | ((word >> 19) & 31)) as u8,
                set: word & (1 << 24) != 0,
            },
        );
    }
    if word & 0x1f00_0000 == 0x1000_0000 {
        let imm = (((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3);
        let address = if word >> 31 != 0 {
            relative(pc & !0xfff, imm, 21, 12)
        } else {
            relative(pc, imm, 21, 0)
        };
        return exact_write(rd, 64, false, constant(address, 64));
    }
    if word & 0x1f80_0000 == 0x1280_0000 {
        return move_wide(word, rd, bits);
    }
    if word & 0x7fe0_f000 == 0x1ac0_2000 {
        let op = match (word >> 10) & 3 {
            0 => BinaryOp::ShiftLeft,
            1 => BinaryOp::ShiftRight,
            2 => BinaryOp::ShiftArithmeticRight,
            _ => BinaryOp::RotateRight,
        };
        let count = binary(
            BinaryOp::And,
            read(rm, bits, false),
            constant(u64::from(bits) - 1, bits),
            bits,
        );
        return exact_write(
            rd,
            bits,
            false,
            binary(op, read(rn, bits, false), count, bits),
        );
    }
    if word & 0x7fe0_0000 == 0x1b00_0000 {
        let ra = (word >> 10) & 31;
        let product = binary(
            BinaryOp::Multiply,
            read(rn, bits, false),
            read(rm, bits, false),
            bits,
        );
        let value = if word & (1 << 15) != 0 {
            binary(BinaryOp::Subtract, read(ra, bits, false), product, bits)
        } else if ra == 31 {
            product
        } else {
            binary(BinaryOp::Add, read(ra, bits, false), product, bits)
        };
        return exact_write(rd, bits, false, value);
    }
    if word & 0x3fe0_0800 == 0x1a80_0000 {
        let code = ((word >> 12) & 15) as u8;
        let when_true = read(rn, bits, false);
        let value = if code >= 14 {
            // ConditionHolds always accepts AL and NV.
            when_true
        } else {
            let alternative = read(rm, bits, false);
            let when_false = match word & 0x4000_0400 {
                0x0000_0400 => binary(BinaryOp::Add, alternative, constant(1, bits), bits),
                0x4000_0000 => binary(BinaryOp::Xor, alternative, constant(mask(bits), bits), bits),
                0x4000_0400 => binary(BinaryOp::Subtract, constant(0, bits), alternative, bits),
                _ => alternative,
            };
            Value::Select {
                condition: SelectCondition::Aarch64 { code },
                when_true: Box::new(when_true),
                when_false: Box::new(when_false),
                bits: bits.into(),
            }
        };
        return exact_write(rd, bits, false, value);
    }
    if scalar_bitfields {
        if word & 0x1f80_0000 == 0x1300_0000 {
            return bitfield_move(word, rd, rn, bits);
        }
        if word & 0x7fa0_0000 == 0x1380_0000 {
            return extract_register(word, rd, rn, rm, bits);
        }
        if word & 0x7fff_f000 == 0x5ac0_0000 {
            let lane_bits = 8 << ((word >> 10) & 3);
            if lane_bits > bits {
                return unsupported("reserved AArch64 byte reversal encoding");
            }
            if lane_bits > 8 {
                return exact_write(
                    rd,
                    bits,
                    false,
                    Value::ByteSwap {
                        value: Box::new(read(rn, bits, false)),
                        bits: bits.into(),
                        lane_bits: lane_bits.into(),
                    },
                );
            }
        }
    }
    if word & 0x7f80_0000 == 0x5300_0000 {
        let immr = ((word >> 16) & 63) as u8;
        let imms = ((word >> 10) & 63) as u8;
        let n = (word >> 22) & 1;
        if n != word >> 31 || immr >= bits || imms >= bits {
            return unsupported("reserved AArch64 unsigned bitfield encoding");
        }
        if imms == bits - 1 {
            return exact_write(
                rd,
                bits,
                false,
                shifted(read(rn, bits, false), 1, immr, bits),
            );
        }
    }
    if word & 0x1f80_0000 == 0x1200_0000 {
        let Some(immediate) = logical_immediate(word, bits) else {
            return unsupported("reserved AArch64 logical immediate");
        };
        let opcode = (word >> 29) & 3;
        return arithmetic(
            rd,
            bits,
            opcode != 3,
            logical_operation(opcode),
            read(rn, bits, false),
            constant(immediate, bits),
            (opcode == 3).then_some(FlagRule::Aarch64Logic),
        );
    }
    if word & 0x1f80_0000 == 0x1100_0000 {
        let shift = if word & (1 << 22) != 0 { 12 } else { 0 };
        let right = constant(u64::from((word >> 10) & 0xfff) << shift, bits);
        return add_sub(word, rd, read(rn, bits, true), right, bits, true);
    }
    if word & 0x1f20_0000 == 0x0b00_0000 {
        let shift = (word >> 22) & 3;
        let amount = ((word >> 10) & 63) as u8;
        if shift == 3 || amount >= bits {
            return unsupported("reserved AArch64 add/subtract shift");
        }
        let right = shifted(read(rm, bits, false), shift, amount, bits);
        return add_sub(word, rd, read(rn, bits, false), right, bits, false);
    }
    if word & 0x1fe0_0000 == 0x0b20_0000 {
        let amount = ((word >> 10) & 7) as u8;
        if amount > 4 {
            return unsupported("reserved AArch64 add/subtract extension shift");
        }
        let option = (word >> 13) & 7;
        let source_bits = (8_u8 << (option & 3)).min(bits);
        let mut right = read(rm, source_bits, false);
        if source_bits != bits {
            right = Value::Extend {
                value: Box::new(right),
                bits: bits.into(),
                signed: option & 4 != 0,
            };
        }
        return add_sub(
            word,
            rd,
            read(rn, bits, true),
            shifted(right, 0, amount, bits),
            bits,
            true,
        );
    }
    if word & 0x1f00_0000 == 0x0a00_0000 {
        let shift = (word >> 22) & 3;
        let amount = ((word >> 10) & 63) as u8;
        if amount >= bits {
            return unsupported("reserved AArch64 logical shift count");
        }
        let right = shifted(read(rm, bits, false), shift, amount, bits);
        let right = if word & (1 << 21) != 0 {
            binary(BinaryOp::Xor, right, constant(mask(bits), bits), bits)
        } else {
            right
        };
        let opcode = (word >> 29) & 3;
        return arithmetic(
            rd,
            bits,
            false,
            logical_operation(opcode),
            read(rn, bits, false),
            right,
            (opcode == 3).then_some(FlagRule::Aarch64Logic),
        );
    }

    unsupported("AArch64 instruction semantics are not modeled")
}

fn logical_operation(opcode: u32) -> BinaryOp {
    match opcode {
        1 => BinaryOp::Or,
        2 => BinaryOp::Xor,
        _ => BinaryOp::And,
    }
}

fn logical_immediate(word: u32, bits: u8) -> Option<u64> {
    let n = (word >> 22) & 1;
    let immr = (word >> 16) & 63;
    let imms = (word >> 10) & 63;
    // DecodeBitMasks encodes the element size in the highest set bit of
    // N:NOT(imms). The mask is a rotated run of ones replicated to fill Rd.
    let selector = (n << 6) | (!imms & 63);
    let element_bits = 1_u8 << selector.checked_ilog2()?;
    if element_bits < 2 || element_bits > bits {
        return None;
    }
    let levels = u32::from(element_bits - 1);
    let run = imms & levels;
    if run == levels {
        return None;
    }
    let rotate = immr & levels;
    let ones = (1_u64 << (run + 1)) - 1;
    let element = if rotate == 0 {
        ones
    } else {
        ((ones >> rotate) | (ones << (u32::from(element_bits) - rotate))) & mask(element_bits)
    };
    Some(
        (0..bits)
            .step_by(element_bits.into())
            .fold(0, |value, shift| value | (element << shift)),
    )
}

fn relative(pc: u64, immediate: u32, field_bits: u32, shift: u32) -> u64 {
    pc.wrapping_add_signed(signed_field(immediate, field_bits) << shift)
}

fn signed_field(immediate: u32, field_bits: u32) -> i64 {
    let sign_shift = 32 - field_bits;
    i64::from(((immediate << sign_shift) as i32) >> sign_shift)
}

fn literal_load(word: u32, pc: u64) -> (LiftStatus, Vec<Effect>) {
    let (memory_bits, target_bits, signed) = match word >> 30 {
        0 => (32, 32, false), // LDR Wt
        1 => (64, 64, false), // LDR Xt
        2 => (32, 64, true),  // LDRSW
        _ => return unsupported("AArch64 literal prefetch is not modeled"),
    };
    (
        LiftStatus::Exact,
        vec![load_register(
            literal_address(word, pc),
            memory_bits,
            word & 31,
            target_bits,
            signed,
        )],
    )
}

fn literal_address(word: u32, pc: u64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base: None,
        index: None,
        index_signed: false,
        scale: 1,
        displacement: 0,
        address_bits: 64,
        absolute: Some(relative(pc, (word >> 5) & 0x7ffff, 19, 2)),
    })
}

fn register_offset_load(
    word: u32,
    memory_bits: u8,
    target_bits: u8,
    signed: bool,
    signed_index: bool,
) -> (LiftStatus, Vec<Effect>) {
    let address = match register_offset_address(word, memory_bits, signed_index) {
        Ok(address) => address,
        Err(reason) => return unsupported(reason),
    };
    (
        LiftStatus::Exact,
        vec![load_register(
            address,
            memory_bits,
            word & 31,
            target_bits,
            signed,
        )],
    )
}

fn register_offset_address(
    word: u32,
    memory_bits: u8,
    signed_index: bool,
) -> Result<EffectiveAddress, &'static str> {
    let (index_bits, sign_extend) = match (word >> 13) & 7 {
        2 => (32, false),     // UXTW
        3 | 7 => (64, false), // LSL or SXTX at the address width
        6 if signed_index => (32, true),
        6 => return Err("AArch64 SXTW memory index is not modeled"),
        _ => return Err("reserved AArch64 register-offset load encoding"),
    };
    let mut address = memory_address((word >> 5) & 31, 0);
    if let Some(Location::Register { slice }) = register((word >> 16) & 31, index_bits, false) {
        address.index = Some(slice);
        address.index_signed = sign_extend;
        if word & (1 << 12) != 0 {
            address.scale = u32::from(memory_bits / 8);
        }
    }
    Ok(address)
}

fn scalar_memory(word: u32, base: u32, transfer: u32) -> (LiftStatus, Vec<Effect>) {
    let size = word >> 30;
    let bits = 8 << size;
    let opcode = (word >> 22) & 3;
    let target_bits = match opcode {
        0 => bits,
        1 => bits.max(32),
        2 if size < 3 => 64,
        3 if size < 2 => 32,
        _ => return unsupported("unmodeled AArch64 load/store opcode"),
    };
    let (offset, post_index, writeback) = if word & (1 << 24) != 0 {
        (i64::from((word >> 10) & 0xfff) << size, false, false)
    } else {
        let offset = signed_field((word >> 12) & 0x1ff, 9);
        match (word >> 10) & 3 {
            0 => (offset, false, false),
            1 => (offset, true, true),
            3 => (offset, false, true),
            _ => return unsupported("AArch64 unprivileged load/store is not modeled"),
        }
    };
    if writeback && base != 31 && base == transfer {
        return unsupported("constrained unpredictable AArch64 scalar writeback overlap");
    }
    let address = memory_address(base, if post_index { 0 } else { offset });
    let transfer = if opcode == 0 {
        Effect::Write {
            destination: Location::Memory {
                address,
                bits: bits.into(),
            },
            value: read(transfer, bits, false),
            zero_extend_upper: false,
        }
    } else {
        load_register(address, bits, transfer, target_bits, opcode >= 2)
    };
    let mut effects = vec![transfer];
    if writeback {
        effects.push(memory_writeback(base, offset));
    }
    (LiftStatus::Exact, effects)
}

fn pair_memory(word: u32, base: u32, first: u32) -> (LiftStatus, Vec<Effect>) {
    let bits = match word >> 30 {
        0 => 32,
        2 => 64,
        _ => return unsupported("unmodeled AArch64 load/store pair opcode"),
    };
    let mode = (word >> 23) & 3;
    if mode == 0 {
        return unsupported("AArch64 non-temporal pairs are not modeled");
    }
    let stride = i64::from(bits / 8);
    let offset = signed_field((word >> 15) & 0x7f, 7) * stride;
    let second = (word >> 10) & 31;
    let load = word & (1 << 22) != 0;
    let writeback = mode != 2;
    if load && first == second {
        return unsupported("constrained unpredictable AArch64 pair load destination overlap");
    }
    if writeback && base != 31 && (base == first || base == second) {
        return unsupported("constrained unpredictable AArch64 pair writeback overlap");
    }
    let displacement = if mode == 1 { 0 } else { offset };
    let address = memory_address(base, displacement);
    let mut effects = if load {
        vec![
            load_register(address, bits, first, bits, false),
            load_register(
                memory_address(base, displacement + stride),
                bits,
                second,
                bits,
                false,
            ),
        ]
    } else {
        vec![Effect::StorePair {
            address,
            element_bits: bits.into(),
            first: read(first, bits, false),
            second: Box::new(read(second, bits, false)),
        }]
    };
    if writeback {
        effects.push(memory_writeback(base, offset));
    }
    (LiftStatus::Exact, effects)
}

fn load_register(
    address: EffectiveAddress,
    memory_bits: u8,
    target: u32,
    target_bits: u8,
    signed: bool,
) -> Effect {
    let bits = memory_bits.into();
    if target == 31 {
        return Effect::DiscardLoad { address, bits };
    }
    let mut value = Value::Read {
        location: Box::new(Location::Memory { address, bits }),
    };
    if memory_bits != target_bits {
        value = Value::Extend {
            value: Box::new(value),
            bits: target_bits.into(),
            signed,
        };
    }
    write(target, target_bits, false, value).expect("non-zero register is writable")
}

fn memory_address(base: u32, displacement: i64) -> EffectiveAddress {
    let Some(Location::Register { slice }) = register(base, 64, true) else {
        unreachable!("memory base is always a register or SP")
    };
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base: Some(slice),
        index: None,
        index_signed: false,
        scale: 1,
        displacement,
        address_bits: 64,
        absolute: None,
    })
}

fn memory_writeback(base: u32, displacement: i64) -> Effect {
    let value = Value::Address {
        address: memory_address(base, displacement),
        bits: 64,
    };
    write(base, 64, true, value).expect("memory base is writable")
}

fn conditional(target: u64, condition: Aarch64Condition) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Exact,
        vec![Effect::Aarch64Branch { target, condition }],
    )
}

fn branch(target: ControlTarget) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Exact,
        vec![Effect::Branch {
            target,
            condition: None,
        }],
    )
}

fn call(target: ControlTarget, pc: u64) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Partial,
        vec![
            Effect::Call { target },
            write(30, 64, false, constant(pc.wrapping_add(4), 64)).expect("x30 is writable"),
            Effect::Opaque {
                reason: "ABI-dependent call side effects are not modeled".to_owned(),
            },
        ],
    )
}

fn move_wide(word: u32, rd: u32, bits: u8) -> (LiftStatus, Vec<Effect>) {
    let shift = ((word >> 21) & 3) * 16;
    let immediate = u64::from((word >> 5) & 0xffff) << shift;
    if shift >= u32::from(bits) {
        return unsupported("reserved AArch64 move-wide shift");
    }
    let value = match (word >> 29) & 3 {
        0 => constant(!immediate & mask(bits), bits),
        2 => constant(immediate, bits),
        3 => binary(
            BinaryOp::Or,
            binary(
                BinaryOp::And,
                read(rd, bits, false),
                constant(mask(bits) & !(0xffff << shift), bits),
                bits,
            ),
            constant(immediate, bits),
            bits,
        ),
        _ => return unsupported("reserved AArch64 move-wide opcode"),
    };
    exact_write(rd, bits, false, value)
}

fn add_sub(
    word: u32,
    rd: u32,
    left: Value,
    right: Value,
    bits: u8,
    use_sp: bool,
) -> (LiftStatus, Vec<Effect>) {
    let (op, rule) = if word & (1 << 30) == 0 {
        (BinaryOp::Add, FlagRule::Aarch64Add)
    } else {
        (BinaryOp::Subtract, FlagRule::Aarch64Subtract)
    };
    let flags = (word & (1 << 29) != 0).then_some(rule);
    arithmetic(rd, bits, use_sp && flags.is_none(), op, left, right, flags)
}

fn arithmetic(
    rd: u32,
    bits: u8,
    use_sp: bool,
    op: BinaryOp,
    left: Value,
    right: Value,
    flags: Option<FlagRule>,
) -> (LiftStatus, Vec<Effect>) {
    let value = binary(op, left.clone(), right.clone(), bits);
    let (_, mut effects) = exact_write(rd, bits, use_sp, value);
    if let Some(rule) = flags {
        if matches!(effects.as_slice(), [Effect::Nop]) {
            effects.clear();
        }
        effects.push(Effect::Flags {
            op,
            rule,
            left,
            right,
            bits: bits.into(),
        });
    }
    (LiftStatus::Exact, effects)
}

fn bitfield_move(word: u32, rd: u32, rn: u32, bits: u8) -> (LiftStatus, Vec<Effect>) {
    let opcode = (word >> 29) & 3;
    let immr = ((word >> 16) & 63) as u8;
    let imms = ((word >> 10) & 63) as u8;
    if opcode == 3 || (word >> 22) & 1 != word >> 31 || immr >= bits || imms >= bits {
        return unsupported("reserved AArch64 bitfield encoding");
    }

    // Wrapped encodings insert the low source field above bit zero. Other
    // encodings extract a source field to bit zero.
    let (source_bit, target_bit, width) = if imms < immr {
        (0, bits - immr, imms + 1)
    } else {
        (immr, 0, imms - immr + 1)
    };
    let source = read(rn, bits, false);
    if opcode == 0 {
        // Move the source sign bit to the top, then propagate it down to the
        // end of the destination field. Any bits below a wrapped field are zero.
        let signed = shifted(source, 0, bits - width - source_bit, bits);
        let field = shifted(signed, 2, bits - width - target_bit, bits);
        return exact_write(rd, bits, false, field);
    }

    let extracted = shifted(source, 1, source_bit, bits);
    let field = if source_bit + width == bits || target_bit + width == bits {
        extracted
    } else {
        binary(BinaryOp::And, extracted, constant(mask(width), bits), bits)
    };
    let field = shifted(field, 0, target_bit, bits);
    let result = if opcode == 1 && width != bits {
        let preserve = mask(bits) ^ (mask(width) << target_bit);
        let destination = binary(
            BinaryOp::And,
            read(rd, bits, false),
            constant(preserve, bits),
            bits,
        );
        binary(BinaryOp::Or, destination, field, bits)
    } else {
        field
    };
    exact_write(rd, bits, false, result)
}

fn extract_register(word: u32, rd: u32, rn: u32, rm: u32, bits: u8) -> (LiftStatus, Vec<Effect>) {
    let lsb = ((word >> 10) & 63) as u8;
    if (word >> 22) & 1 != word >> 31 || lsb >= bits {
        return unsupported("reserved AArch64 extract register encoding");
    }
    let low = read(rm, bits, false);
    let value = if lsb == 0 {
        low
    } else if rn == rm {
        shifted(low, 3, lsb, bits)
    } else {
        let high = shifted(read(rn, bits, false), 0, bits - lsb, bits);
        binary(BinaryOp::Or, high, shifted(low, 1, lsb, bits), bits)
    };
    exact_write(rd, bits, false, value)
}

fn exact_write(rd: u32, bits: u8, use_sp: bool, value: Value) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Exact,
        vec![write(rd, bits, use_sp, value).unwrap_or(Effect::Nop)],
    )
}

fn write(rd: u32, bits: u8, use_sp: bool, value: Value) -> Option<Effect> {
    register(rd, bits, use_sp).map(|destination| Effect::Write {
        destination,
        value,
        zero_extend_upper: bits == 32,
    })
}

fn register(number: u32, bits: u8, use_sp: bool) -> Option<Location> {
    let root = match number {
        31 if use_sp => crate::ir::aarch64_sp(),
        31 => return None,
        _ => crate::ir::aarch64_x(number),
    };
    Some(Location::Register {
        slice: RegisterSlice {
            root,
            bits,
            low_bit: 0,
        },
    })
}

fn read(number: u32, bits: u8, use_sp: bool) -> Value {
    register(number, bits, use_sp).map_or_else(
        || constant(0, bits),
        |location| Value::Read {
            location: Box::new(location),
        },
    )
}

fn constant(value: u64, bits: u8) -> Value {
    Value::Constant {
        value,
        bits: bits.into(),
    }
}

fn binary(op: BinaryOp, left: Value, right: Value, bits: u8) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits: bits.into(),
    }
}

fn mask(bits: u8) -> u64 {
    u64::MAX >> (64 - bits)
}

fn shifted(value: Value, shift: u32, amount: u8, bits: u8) -> Value {
    if amount == 0 {
        return value;
    }
    let op = match shift {
        0 => BinaryOp::ShiftLeft,
        1 => BinaryOp::ShiftRight,
        2 => BinaryOp::ShiftArithmeticRight,
        _ => BinaryOp::RotateRight,
    };
    binary(op, value, constant(amount.into(), bits), bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::LEGACY_IR_SCHEMA_VERSION;

    fn lift_word(word: u32, pc: u64) -> (LiftStatus, Vec<Effect>) {
        super::lift_word(word, pc, false)
    }

    #[test]
    fn aarch64_aes_lift_is_width_exact_and_schema_isolated() {
        use crate::ir::Aarch64AesOp;
        let cases = [
            (
                0x4e28_4840,
                Aarch64AesOp::EncryptRound,
                "v0",
                "v0",
                Some("v2"),
            ),
            (
                0x4e28_5be5,
                Aarch64AesOp::DecryptRound,
                "v5",
                "v5",
                Some("v31"),
            ),
            (0x4e28_6862, Aarch64AesOp::MixColumns, "v2", "v3", None),
            (
                0x4e28_7bff,
                Aarch64AesOp::InverseMixColumns,
                "v31",
                "v31",
                None,
            ),
            (
                0x4e28_48a5,
                Aarch64AesOp::EncryptRound,
                "v5",
                "v5",
                Some("v5"),
            ),
        ];
        for (word, opcode, dest, data, key) in cases {
            let mut record = instruction_record(word, 0x1000);
            record.flow = "next".into();
            record.text = "unrelated disassembly".to_owned();
            assert!(is_aes_record(&record));
            let old = lift_record(
                &record,
                true,
                true,
                AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION,
            );
            assert_eq!(old.status, LiftStatus::Opaque);
            let lifted = lift_record(&record, true, true, AARCH64_AES_IR_SCHEMA_VERSION);
            assert_eq!(lifted.status, LiftStatus::Exact);
            assert_eq!(
                (lifted.address, lifted.size, lifted.bytes.as_str()),
                (record.address, record.size, &*record.bytes.as_str())
            );
            let [
                Effect::Write {
                    destination: Location::Register { slice: destination },
                    value:
                        Value::Aarch64Aes {
                            op,
                            state,
                            round_key,
                        },
                    zero_extend_upper: false,
                },
            ] = lifted.effects.as_slice()
            else {
                panic!("expected exactly one full vector write");
            };
            assert_eq!(*op, opcode);
            assert_eq!(destination.root, dest);
            assert_eq!(state.root, data);
            assert_eq!(round_key.as_ref().map(|slice| slice.root.as_str()), key);
            assert_eq!((destination.low_bit, destination.bits), (0, 128));
            assert!(op.valid_inputs(state, round_key.as_deref()));
        }
    }

    #[test]
    fn aarch64_aes_match_rejects_other_words_and_bad_records() {
        for word in [0x0e28_4840, 0x4e68_4840, 0x5e28_0840, 0xce28_4840] {
            let mut record = instruction_record(word, 0x1000);
            record.flow = "next".into();
            assert!(!is_aes_record(&record), "{word:08x}");
            let lifted = lift_record(&record, true, true, AARCH64_AES_IR_SCHEMA_VERSION);
            assert!(!lifted.effects.iter().any(|effect| matches!(
                effect,
                Effect::Write {
                    value: Value::Aarch64Aes { .. },
                    ..
                }
            )));
        }
        for (address, size, flow, bytes) in [
            (0x1001, 4, "next", "4048284e"),
            (0x1000, 2, "next", "4048284e"),
            (0x1000, 4, "call", "4048284e"),
            (0x1000, 4, "invalid", "4048284e"),
            (0x1000, 4, "next", "40484e"),
        ] {
            let mut record = instruction_record(0x4e28_4840, address);
            record.size = size;
            record.flow = flow.to_owned().into();
            record.bytes = crate::analysis::RecordBytes::from_hex(bytes).unwrap();
            assert!(!is_aes_record(&record), "{bytes}");
        }
    }

    #[test]
    fn vector_compare_add_and_move_require_the_new_schema() {
        assert!(is_integer_compare_add_or_umov(0x4e08_3cc6));
        let record = instruction_record(0x4e08_3cc6, 0x1942c);
        for schema in [
            crate::ir::MIPS_O32_IR_SCHEMA_VERSION,
            crate::ir::R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION,
        ] {
            assert_eq!(
                lift_record(&record, true, true, schema).status,
                LiftStatus::Opaque
            );
        }
        let lifted = lift_record(
            &record,
            true,
            true,
            AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION,
        );
        assert_eq!(lifted.address, 0x1942c);
        assert_eq!(lifted.bytes, "c63c084e");
        assert_eq!(lifted.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Register { slice: destination },
                value: Value::Read { location },
                zero_extend_upper: false,
            },
        ] = lifted.effects.as_slice()
        else {
            panic!("expected the exact GPR write");
        };
        let Location::Register { slice: source } = location.as_ref() else {
            panic!("expected the exact vector element read");
        };
        assert_eq!(
            (
                destination.root.as_str(),
                destination.low_bit,
                destination.bits
            ),
            ("x6", 0, 64)
        );
        assert_eq!(
            (source.root.as_str(), source.low_bit, source.bits),
            ("v6", 0, 64)
        );
        use crate::ir::PackedBinaryOp;
        for (word, expected_op) in [
            (0x6e20_8c23, PackedBinaryOp::CompareEqual),
            (0x4e24_bc66, PackedBinaryOp::AddPairs),
            (0x4ee6_bcc6, PackedBinaryOp::AddPairs),
        ] {
            let record = instruction_record(word, 0x1000);
            assert_eq!(
                lift_record(
                    &record,
                    true,
                    true,
                    crate::ir::R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION
                )
                .status,
                LiftStatus::Opaque,
                "{word:08x}",
            );
            let current = lift_record(
                &record,
                true,
                true,
                AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION,
            );
            assert_eq!(current.status, LiftStatus::Exact, "{word:08x}");
            assert!(
                matches!(current.effects.as_slice(), [Effect::Write {
                    value: Value::PackedBinary { op, bits: 128, .. }, ..
                }] if *op == expected_op),
                "{word:08x} {:?}",
                current.effects,
            );
        }
        for unmodeled in [0x4e20_9823, 0x5ef1_b8c6, 0x2ee7_8cc5, 0x0ee9_bfff] {
            let record = instruction_record(unmodeled, 0x1000);
            assert_eq!(
                lift_record(
                    &record,
                    true,
                    true,
                    AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION
                )
                .status,
                LiftStatus::Opaque,
                "{unmodeled:08x}",
            );
        }
    }

    #[test]
    fn register_shifts_mask_the_count_and_write_the_selected_width() {
        for (word, operator, width, destination, count_register) in [
            (0x1ac1_2000, BinaryOp::ShiftLeft, 32, "x0", "x1"),
            (0x9ac4_2462, BinaryOp::ShiftRight, 64, "x2", "x4"),
            (0x1ac7_28c5, BinaryOp::ShiftArithmeticRight, 32, "x5", "x7"),
            (0x9aca_2d28, BinaryOp::RotateRight, 64, "x8", "x10"),
        ] {
            let (status, effects) = lift_word(word, 0x1000);
            assert_eq!(status, LiftStatus::Exact);
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value:
                        Value::Binary {
                            op, right, bits, ..
                        },
                    zero_extend_upper,
                },
            ] = effects.as_slice()
            else {
                panic!("expected one register write for {word:#x}");
            };
            assert_eq!((*op, *bits), (operator, width));
            assert_eq!((&*slice.root, u16::from(slice.bits)), (destination, width));
            assert_eq!(*zero_extend_upper, width == 32);
            let Value::Binary {
                op: BinaryOp::And,
                left,
                right,
                bits,
            } = right.as_ref()
            else {
                panic!("expected a width mask for {word:#x}");
            };
            assert_eq!(*bits, width);
            assert_eq!(**right, constant(u64::from(width) - 1, width as u8));
            assert!(matches!(left.as_ref(), Value::Read { location }
                if matches!(location.as_ref(), Location::Register { slice }
                    if slice.root == count_register && u16::from(slice.bits) == width)));
        }
        assert_eq!(
            lift_word(0x1ac1_201f, 0x1000),
            (LiftStatus::Exact, vec![Effect::Nop])
        );
    }

    #[test]
    fn scalar_unsigned_corpus_operations_have_width_limited_results() {
        assert_eq!(
            lift_word(0x1b08_7c00, 0x1000), // mul w0,w0,w8
            exact_write(
                0,
                32,
                false,
                binary(
                    BinaryOp::Multiply,
                    read(0, 32, false),
                    read(8, 32, false),
                    32
                )
            )
        );
        assert_eq!(
            lift_word(0x5301_7c00, 0x1000), // lsr w0,w0,#1
            exact_write(
                0,
                32,
                false,
                binary(
                    BinaryOp::ShiftRight,
                    read(0, 32, false),
                    constant(1, 32),
                    32
                )
            )
        );
        assert_eq!(
            lift_word(0x5200_1400, 0x1000), // eor w0,w0,#0x3f
            exact_write(
                0,
                32,
                false,
                binary(BinaryOp::Xor, read(0, 32, false), constant(0x3f, 32), 32)
            )
        );
        assert_eq!(
            lift_word(0x1a80_3020, 0x1000), // csel w0,w1,w0,lo
            exact_write(
                0,
                32,
                false,
                Value::Select {
                    condition: SelectCondition::Aarch64 { code: 3 },
                    when_true: Box::new(read(1, 32, false)),
                    when_false: Box::new(read(0, 32, false)),
                    bits: 32,
                }
            )
        );
    }

    #[test]
    fn lsr_alias_excludes_reserved_and_other_bitfield_forms() {
        let (status, effects) = lift_word(0xd37f_fca4, 0x1000); // lsr x4,x5,#63
        assert_eq!(status, LiftStatus::Exact);
        assert!(matches!(effects.as_slice(), [Effect::Write {
            value: Value::Binary { op: BinaryOp::ShiftRight, right, bits: 64, .. },
            zero_extend_upper: false,
            ..
        }] if **right == constant(63, 64)));
        assert_eq!(lift_word(0x5321_7c00, 0x1000).0, LiftStatus::Opaque); // reserved immr
        assert_eq!(lift_word(0x5301_7800, 0x1000).0, LiftStatus::Opaque); // ubfx w0,w0,#1,#30
    }

    #[test]
    fn multiply_subtract_and_select_respect_operation_and_source_order() {
        assert_eq!(lift_word(0xbb00_0000, 0).0, LiftStatus::Opaque);
        assert_eq!(
            lift_word(0x9b07_a0c5, 0x1000), // msub x5,x6,x7,x8
            exact_write(
                5,
                64,
                false,
                binary(
                    BinaryOp::Subtract,
                    read(8, 64, false),
                    binary(
                        BinaryOp::Multiply,
                        read(6, 64, false),
                        read(7, 64, false),
                        64
                    ),
                    64
                ),
            )
        );
        assert_eq!(
            lift_word(0x9a8c_f16a, 0x1000), // csel x10,x11,x12,nv
            exact_write(10, 64, false, read(11, 64, false))
        );
    }

    #[test]
    fn conditional_select_transforms_only_the_false_operand() {
        for (word, code, bits, when_true, when_false) in [
            // CSET w0,lt encodes CSINC w0,wzr,wzr,ge.
            (
                0x1a9f_a7e0,
                10,
                32,
                constant(0, 32),
                binary(BinaryOp::Add, constant(0, 32), constant(1, 32), 32),
            ),
            // CSINV w0,w1,w2,eq
            (
                0x5a82_0020,
                0,
                32,
                read(1, 32, false),
                binary(
                    BinaryOp::Xor,
                    read(2, 32, false),
                    constant(u32::MAX.into(), 32),
                    32,
                ),
            ),
            // CSNEG x0,x1,x2,mi
            (
                0xda82_4420,
                4,
                64,
                read(1, 64, false),
                binary(BinaryOp::Subtract, constant(0, 64), read(2, 64, false), 64),
            ),
        ] {
            assert_eq!(
                lift_word(word, 0x1000),
                exact_write(
                    0,
                    bits,
                    false,
                    Value::Select {
                        condition: SelectCondition::Aarch64 { code },
                        when_true: Box::new(when_true),
                        when_false: Box::new(when_false),
                        bits: bits.into(),
                    }
                )
            );
        }
        for (word, bits) in [(0xda82_f020, 64), (0x5a82_e420, 32)] {
            // CSINV x0,x1,x2,nv and CSNEG w0,w1,w2,al always take Rn.
            assert_eq!(
                lift_word(word, 0x1000),
                exact_write(0, bits, false, read(1, bits, false))
            );
        }
        assert_eq!(
            lift_word(0xda82_443f, 0x1000), // CSNEG xzr,x1,x2,mi
            (LiftStatus::Exact, vec![Effect::Nop])
        );
        for word in [0xda82_4c20, 0xfa82_4420] {
            assert_eq!(lift_word(word, 0x1000).0, LiftStatus::Opaque, "{word:08x}");
        }
    }

    #[test]
    fn logical_immediate_rotates_replicates_and_distinguishes_sp_from_zr() {
        assert_eq!(
            lift_word(0xd201_87e9, 0x1000), // eor x9,xzr,#0x8001800180018001
            exact_write(
                9,
                64,
                false,
                binary(
                    BinaryOp::Xor,
                    constant(0, 64),
                    constant(0x8001_8001_8001_8001, 64),
                    64,
                )
            )
        );
        assert_eq!(
            lift_word(0x5200_17ff, 0x1000), // eor wsp,wzr,#0x3f
            exact_write(
                31,
                32,
                true,
                binary(BinaryOp::Xor, constant(0, 32), constant(0x3f, 32), 32,)
            )
        );
        assert!(matches!(
            lift_word(0x7200_141f, 0x1000).1.as_slice(), // tst w0,#0x3f
            [Effect::Flags {
                rule: FlagRule::Aarch64Logic,
                bits: 32,
                ..
            }]
        ));
        assert_eq!(lift_word(0x5240_1400, 0x1000).0, LiftStatus::Opaque); // W form with N=1
        assert_eq!(lift_word(0x5200_7c00, 0x1000).0, LiftStatus::Opaque); // all-ones immediate
    }

    #[test]
    fn immediate_arithmetic_uses_sp_but_shifted_arithmetic_discards_xzr() {
        let (status, effects) = lift_word(0x1100_43ff, 0x1000); // add wsp,wsp,#16
        assert_eq!(status, LiftStatus::Exact);
        assert!(matches!(
            effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                zero_extend_upper: true,
                value: Value::Binary { left, .. },
            }] if slice.root == "sp" && slice.bits == 32 && **left == read(31, 32, true)
        ));
        let (status, effects) = lift_word(0x8b01_001f, 0x1000); // add xzr,x0,x1
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(effects, [Effect::Nop]);
        let (_, effects) = lift_word(0xf100_43ff, 0x1000); // cmp sp,#16
        assert!(matches!(
            effects.as_slice(),
            [Effect::Flags { rule: FlagRule::Aarch64Subtract, left, .. }]
                if *left == read(31, 64, true)
        ));
    }

    #[test]
    fn extended_arithmetic_scales_signed_and_unsigned_indices() {
        for (word, signed) in [(0x8b21_cc00, true), (0x8b21_4c00, false)] {
            // add x0,x0,w1,{sxtw,uxtw} #3
            let index = Value::Extend {
                value: Box::new(read(1, 32, false)),
                bits: 64,
                signed,
            };
            assert_eq!(
                lift_word(word, 0x1000),
                exact_write(
                    0,
                    64,
                    false,
                    binary(
                        BinaryOp::Add,
                        read(0, 64, false),
                        binary(BinaryOp::ShiftLeft, index, constant(3, 64), 64),
                        64,
                    ),
                )
            );
        }
        // add w1,w2,w3,sxtx #4 uses the low 32 bits for the shift.
        assert_eq!(
            lift_word(0x0b23_f041, 0x1000),
            exact_write(
                1,
                32,
                false,
                binary(
                    BinaryOp::Add,
                    read(2, 32, false),
                    binary(BinaryOp::ShiftLeft, read(3, 32, false), constant(4, 32), 32),
                    32,
                ),
            )
        );
    }

    #[test]
    fn extended_arithmetic_uses_sp_and_updates_flags_for_s_forms() {
        assert_eq!(
            lift_word(0x8b22_73ff, 0x1000), // add sp,sp,x2,lsl #4
            exact_write(
                31,
                64,
                true,
                binary(
                    BinaryOp::Add,
                    read(31, 64, true),
                    binary(BinaryOp::ShiftLeft, read(2, 64, false), constant(4, 64), 64),
                    64,
                ),
            )
        );
        let (status, effects) = lift_word(0xeb24_47ff, 0x1000); // cmp sp,w4,uxtw #1
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(
            effects,
            [Effect::Flags {
                op: BinaryOp::Subtract,
                rule: FlagRule::Aarch64Subtract,
                left: read(31, 64, true),
                right: binary(
                    BinaryOp::ShiftLeft,
                    Value::Extend {
                        value: Box::new(read(4, 32, false)),
                        bits: 64,
                        signed: false,
                    },
                    constant(1, 64),
                    64,
                ),
                bits: 64,
            }]
        );
        let (status, effects) = lift_word(0x2b26_93e5, 0x1000); // adds w5,wsp,w6,sxtb #4
        assert_eq!(status, LiftStatus::Exact);
        assert!(matches!(
            effects.as_slice(),
            [
                Effect::Write { zero_extend_upper: true, .. },
                Effect::Flags { rule: FlagRule::Aarch64Add, left, right, bits: 32, .. }
            ] if *left == read(31, 32, true) && *right == binary(
                BinaryOp::ShiftLeft,
                Value::Extend {
                    value: Box::new(read(6, 8, false)),
                    bits: 32,
                    signed: true,
                },
                constant(4, 32),
                32,
            )
        ));
        let (status, effects) = lift_word(0x4b3f_27ff, 0x1000); // sub wsp,wsp,wzr,uxth #1
        assert_eq!(status, LiftStatus::Exact);
        assert!(matches!(
            effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                zero_extend_upper: true,
                value: Value::Binary { op: BinaryOp::Subtract, left, right, bits: 32 },
            }] if slice.root == "sp" && slice.bits == 32 && **left == read(31, 32, true)
                && **right == binary(
                    BinaryOp::ShiftLeft,
                    Value::Extend { value: Box::new(constant(0, 16)), bits: 32, signed: false },
                    constant(1, 32),
                    32,
                )
        ));
        for word in [0x8b22_77ff, 0x8b22_7bff, 0x8b22_7fff, 0x8b62_73ff] {
            assert_eq!(lift_word(word, 0x1000).0, LiftStatus::Opaque, "{word:08x}");
        }
    }

    #[test]
    fn branch_offsets_sign_extend_and_calls_record_the_link_register() {
        let (_, effects) = lift_word(0x17ff_ffff, 0x1000); // b 0xffc
        assert_eq!(
            effects,
            [Effect::Branch {
                target: ControlTarget::Direct { address: 0xffc },
                condition: None,
            }]
        );
        let (status, effects) = lift_word(0x9400_0002, 0x1000); // bl 0x1008
        assert_eq!(status, LiftStatus::Partial);
        assert_eq!(
            effects[0],
            Effect::Call {
                target: ControlTarget::Direct { address: 0x1008 },
            }
        );
        assert_eq!(
            effects[1],
            write(30, 64, false, constant(0x1004, 64)).unwrap()
        );
    }

    #[test]
    fn reserved_and_constrained_unpredictable_memory_encodings_are_opaque() {
        assert_eq!(lift_word(0x52c0_0020, 0x1000).0, LiftStatus::Opaque); // 32-bit MOVZ shift 32
        for word in [
            0xf840_8400, // ldr x0,[x0],#8: scalar destination/base overlap
            0xf800_8c00, // str x0,[x0,#8]!: scalar source/base overlap
            0xa9bf_0400, // stp x0,x1,[x0,#-16]!: pair source/base overlap
            0xa8c1_0400, // ldp x0,x1,[x0],#16: pair destination/base overlap
            0xa940_0080, // ldp x0,x0,[x4]: duplicate load destinations
            0xa940_7c9f, // ldp xzr,xzr,[x4]: duplicate load destinations
            0xadbf_07e0, // stp q0,q1,[sp,#-32]!: SIMD pair
            0xf862_6820, // ldr x0,[x1,x2]: register offset
            0xf840_0820, // ldtr x0,[x1]: unprivileged
            0xf980_0020, // prfm pldl1keep,[x1]
        ] {
            assert_eq!(lift_word(word, 0x1000).0, LiftStatus::Opaque, "{word:08x}");
        }
    }

    #[test]
    fn register_offset_table_loads_are_exact_only_with_the_new_profile() {
        let lift = |word: u32, register_offset_loads| {
            lift_record(
                &instruction_record(word, 0x1000),
                register_offset_loads,
                false,
                LEGACY_IR_SCHEMA_VERSION,
            )
        };
        for (word, memory_bits, base, index, index_bits, scale, target, target_bits, signed) in [
            (0x3868_692b, 8, 9, 8, 64, 1, 11, 32, false), // ldrb w11,[x9,x8]
            (0x7868_792b, 16, 9, 8, 64, 2, 11, 32, false), // ldrh w11,[x9,x8,lsl #1]
            (0x7862_5be0, 16, 31, 2, 32, 2, 0, 32, false), // ldrh w0,[sp,w2,uxtw #1]
            (0x787f_fbff, 16, 31, 31, 64, 1, 31, 32, false), // ldrh wzr,[sp,xzr,sxtx #1]
            (0xb8a8_792b, 32, 9, 8, 64, 4, 11, 64, true), // ldrsw x11,[x9,x8,lsl #2]
        ] {
            let legacy = lift(word, false);
            assert_eq!(legacy.status, LiftStatus::Opaque);
            let current = lift(word, true);
            let mut address = memory_address(base, 0);
            if index != 31 {
                address.index = Some(RegisterSlice {
                    root: format!("x{index}").into(),
                    low_bit: 0,
                    bits: index_bits,
                });
            }
            address.scale = scale;
            assert_eq!(current.status, LiftStatus::Exact, "{word:08x}");
            let expected = if target == 31 {
                Effect::DiscardLoad {
                    address,
                    bits: memory_bits,
                }
            } else {
                write(
                    target,
                    target_bits,
                    false,
                    Value::Extend {
                        value: Box::new(Value::Read {
                            location: Box::new(Location::Memory {
                                address,
                                bits: memory_bits,
                            }),
                        }),
                        bits: target_bits.into(),
                        signed,
                    },
                )
                .unwrap()
            };
            assert_eq!(current.effects, [expected], "{word:08x}");
        }
        for word in [
            0x7862_1be0, // reserved sub-word index extension
            0x7862_dbe0, // ldrh w0,[sp,w2,sxtw #1]
            0xf862_6820, // ldr x0,[x1,x2]
        ] {
            assert_eq!(lift(word, true).status, LiftStatus::Opaque, "{word:08x}");
        }
    }

    fn instruction_record(word: u32, address: u64) -> InstructionRecord {
        InstructionRecord {
            address,
            size: INSTRUCTION_BYTES as u32,
            bytes: crate::analysis::RecordBytes::from_hex(&format!("{:08x}", word.swap_bytes()))
                .unwrap(),
            text: String::new(),
            flow: Default::default(),
            successors: smallvec::SmallVec::new(),
            jump_table: None,
            go_call: None,
            thumb_it: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    #[test]
    fn scalar_fp_and_branch_target_markers_require_the_new_schema() {
        let lift =
            |word, schema| super::lift_record(&instruction_record(word, 0), true, true, schema);
        let schema = super::AARCH64_SCALAR_FP_IR_SCHEMA_VERSION;
        assert!(matches!(
            lift(0x1e62_2820, schema).effects.as_slice(),
            [Effect::Aarch64Float { bits: 64, .. }]
        ));
        assert_eq!(lift(0x1e62_2820, schema - 1).status, LiftStatus::Opaque);
        for (word, target) in [
            (0xd503_241f, super::Aarch64BtiTarget::None),
            (0xd503_245f, super::Aarch64BtiTarget::Call),
            (0xd503_249f, super::Aarch64BtiTarget::Jump),
            (0xd503_24df, super::Aarch64BtiTarget::CallOrJump),
        ] {
            assert_eq!(lift(word, schema).effects, [Effect::Aarch64Bti { target }]);
            assert_eq!(lift(word, schema - 1).status, LiftStatus::Opaque);
        }
        assert_eq!(lift(0xd503_243f, schema).status, LiftStatus::Opaque);
    }

    #[test]
    fn vector_fp_and_scalar_extrema_are_gated_by_the_packed_fp_schema() {
        for word in [0x4e62_d402, 0x0e61_6800, 0x1e67_4863, 0x1e21_6800] {
            let record = instruction_record(word, 0);
            assert_eq!(
                lift_record(&record, true, true, AARCH64_ARITHMETIC_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque,
            );
            let current = lift_record(&record, true, true, AARCH64_PACKED_FP_IR_SCHEMA_VERSION);
            assert_eq!(current.status, LiftStatus::Exact);
            assert_eq!(current.bytes.as_str(), &*record.bytes.as_str());
        }
    }

    #[test]
    fn scalar_bitfields_preserve_legacy_lsr_and_reject_reserved_encodings() {
        let lift = |word, enabled| {
            let version = if enabled {
                BITFIELD_IR_SCHEMA_VERSION
            } else {
                LEGACY_IR_SCHEMA_VERSION
            };
            lift_record(&instruction_record(word, 0), true, true, version)
        };
        for word in [0x5301_7c00, 0xd37f_fca4] {
            let legacy = lift(word, false);
            assert_eq!(legacy.status, LiftStatus::Exact);
            assert_eq!(lift(word, true).effects, legacy.effects);
        }
        for word in [
            0x5301_7800, // ubfx w0,w0,#1,#30
            0x937c_0c20, // sbfiz x0,x1,#4,#4
            0xb37c_0c20, // bfi x0,x1,#4,#4
            0x93c2_fc20, // extr x0,x1,x2,#63
            0x5ac0_0420, // rev16 w0,w1
            0xdac0_0820, // rev32 x0,x1
            0xdac0_0c20, // rev x0,x1
        ] {
            assert_eq!(lift(word, false).status, LiftStatus::Opaque, "{word:08x}");
            assert_eq!(lift(word, true).status, LiftStatus::Exact, "{word:08x}");
        }
        for word in [
            0x5321_7c00, // W form with immr above 31
            0x9301_0020, // X form with N=0
            0x33c1_0020, // W form with N=1
            0x7301_0020, // reserved bitfield opcode
            0x1382_8020, // W EXTR with lsb above 31
            0x5ac0_0c20, // W form with 64-bit lane
            0xdac0_0020, // RBIT is still opaque
        ] {
            assert_eq!(lift(word, true).status, LiftStatus::Opaque, "{word:08x}");
        }
    }

    #[test]
    fn integer_literal_loads_use_signed_pc_offsets_and_exact_widths() {
        let pc = 0x200004;
        for (word, absolute, destination, memory_bits, register_bits) in [
            (0x18ff_ffe1, 0x200000, 1, 32, 32),  // ldr w1, #-4
            (0x58ff_ffe2, 0x200000, 2, 64, 64),  // ldr x2, #-4
            (0x9880_0003, 0x100004, 3, 32, 64),  // ldrsw x3, #-0x100000
            (0x18ff_ff9f, 0x1ffff4, 31, 32, 32), // ldr wzr, #-16
            (0x5800_0064, 0x200010, 4, 64, 64),  // ldr x4, #12
        ] {
            let record = instruction_record(word, pc);
            let legacy = lift_record(&record, true, false, LEGACY_IR_SCHEMA_VERSION);
            assert_eq!(legacy.status, LiftStatus::Opaque, "{word:08x}");
            assert_eq!(
                lift_record(&record, false, false, LEGACY_IR_SCHEMA_VERSION).effects,
                legacy.effects
            );

            let current = lift_record(&record, false, true, LEGACY_IR_SCHEMA_VERSION);
            assert_eq!(current.status, LiftStatus::Exact, "{word:08x}");
            let address = EffectiveAddress::from(EffectiveAddressParts {
                segment: None,
                linear_bits: None,
                base: None,
                index: None,
                index_signed: false,
                scale: 1,
                displacement: 0,
                address_bits: 64,
                absolute: Some(absolute),
            });
            let expected = if destination == 31 {
                Effect::DiscardLoad {
                    address,
                    bits: memory_bits,
                }
            } else {
                let mut value = Value::Read {
                    location: Box::new(Location::Memory {
                        address,
                        bits: memory_bits,
                    }),
                };
                if memory_bits != register_bits {
                    value = Value::Extend {
                        value: Box::new(value),
                        bits: register_bits,
                        signed: true,
                    };
                }
                write(destination, register_bits as u8, false, value).unwrap()
            };
            assert_eq!(current.effects, [expected], "{word:08x}");
        }

        let prefetch = lift_record(
            &instruction_record(0xd800_0000, pc),
            true,
            true,
            LEGACY_IR_SCHEMA_VERSION,
        );
        assert_eq!(prefetch.status, LiftStatus::Opaque);
        assert!(
            matches!(prefetch.effects.as_slice(), [Effect::Opaque { reason }]
            if reason.contains("literal prefetch"))
        );
        let floating_point = instruction_record(0x1c00_0000, pc);
        assert_eq!(
            lift_record(&floating_point, true, true, LEGACY_IR_SCHEMA_VERSION).effects,
            lift_record(&floating_point, true, false, LEGACY_IR_SCHEMA_VERSION).effects
        );
    }

    #[test]
    fn scalar_memory_obeys_access_width_and_register_extension() {
        for (word, width, target_width, signed, offset) in [
            (0x3940_43e1, 8, 32, false, 16),  // ldrb w1,[sp,#16]
            (0x7940_27e1, 16, 32, false, 18), // ldrh w1,[sp,#18]
            (0xb940_13e1, 32, 32, false, 16), // ldr w1,[sp,#16]
            (0xf940_0be1, 64, 64, false, 16), // ldr x1,[sp,#16]
            (0x7980_27e1, 16, 64, true, 18),  // ldrsh x1,[sp,#18]
            (0x38df_f3e1, 8, 32, true, -1),   // ldursb w1,[sp,#-1]
            (0xb89f_c3e1, 32, 64, true, -4),  // ldursw x1,[sp,#-4]
        ] {
            let (status, effects) = lift_word(word, 0x1000);
            assert_eq!(status, LiftStatus::Exact, "{word:08x}");
            let mut value = Value::Read {
                location: Box::new(Location::Memory {
                    address: memory_address(31, offset),
                    bits: width,
                }),
            };
            if width != target_width {
                value = Value::Extend {
                    value: Box::new(value),
                    bits: target_width,
                    signed,
                };
            }
            assert_eq!(
                effects,
                [write(1, target_width as u8, false, value).unwrap()]
            );
        }
        assert_eq!(
            lift_word(0x3900_43ff, 0x1000).1, // strb wzr,[sp,#16]
            [Effect::Write {
                destination: Location::Memory {
                    address: memory_address(31, 16),
                    bits: 8
                },
                value: constant(0, 8),
                zero_extend_upper: false,
            }]
        );
        assert_eq!(
            lift_word(0xf840_87ff, 0x1000).1, // ldr xzr,[sp],#8
            [
                Effect::DiscardLoad {
                    address: memory_address(31, 0),
                    bits: 64
                },
                memory_writeback(31, 8)
            ]
        );
        let (_, effects) = lift_word(0xf85f_8c62, 0x1000); // ldr x2,[x3,#-8]!
        assert_eq!(
            effects,
            [
                load_register(memory_address(3, -8), 64, 2, 64, false),
                memory_writeback(3, -8)
            ]
        );
    }
}
