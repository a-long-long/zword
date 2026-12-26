//! RV64 semantics for zword IR, from the RISC-V Unprivileged ISA.
//!
//! Exact effects describe successful execution of the modelled integer,
//! load/store, LUI/AUIPC, branch and jump instructions, and of the
//! floating-point loads, stores and bit moves. Calls through `jal ra` or
//! `jalr ra` are summarized under the LP64D convention (an assumption about
//! the callee, so the instruction is `partial`). Everything else (division,
//! atomics, floating-point arithmetic, CSR access, fences, environment calls)
//! is an explicit opaque effect whose reason names the instruction.
//!
//! RV32 code is decoded and analyzed, but not lifted: its instructions are
//! opaque with the reason "RV32 lifting is not modelled".

use crate::analysis::{Block, InstructionRecord};
use crate::ir::{
    BinaryOp, CallConvention, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts,
    InstructionIr, LiftStatus, Location, MipsPredicate, RegisterSlice, SelectCondition, Value,
    decode_hex_into, opaque,
};
use crate::riscv::{self, Instruction, Pairing, RA, Xlen, ZERO};

/// Lift every record of a block in order. A JALR whose base register the
/// immediately preceding AUIPC of the same block set gets the direct target
/// the analysis gave it.
pub(crate) fn lift_block(block: &Block, xlen: Xlen) -> Vec<InstructionIr> {
    let mut pairing = Pairing::default();
    let mut previous_end = None;
    block
        .instructions
        .iter()
        .map(|record| {
            if previous_end != Some(record.address) {
                pairing = Pairing::default();
            }
            previous_end = record.address.checked_add(u64::from(record.size));
            match decode(record, xlen) {
                Some(mut instruction) => {
                    pairing.observe(xlen, record.address, &mut instruction);
                    lift(record, &instruction, xlen)
                }
                None => {
                    pairing = Pairing::default();
                    opaque(record, "invalid or unrecognized RISC-V instruction bytes")
                }
            }
        })
        .collect()
}

fn decode(record: &InstructionRecord, xlen: Xlen) -> Option<Instruction> {
    let mut bytes = [0; 4];
    let length = decode_hex_into(&record.bytes, &mut bytes)?;
    if length != record.size as usize
        || !matches!(length, 2 | 4)
        || !record.address.is_multiple_of(2)
        || record.flow == "invalid"
    {
        return None;
    }
    match riscv::decode(xlen, record.address, &bytes[..length]) {
        (Some(instruction), len) if len == length => Some(instruction),
        _ => None,
    }
}

fn lift(record: &InstructionRecord, instruction: &Instruction, xlen: Xlen) -> InstructionIr {
    if xlen == Xlen::Rv32 {
        return opaque(record, "RV32 lifting is not modelled");
    }
    let (status, effects) = match lift_rv64(record, instruction) {
        Some(lifted) => lifted,
        None => (
            LiftStatus::Opaque,
            vec![Effect::Opaque {
                reason: format!(
                    "RISC-V {} is not modelled",
                    instruction.compressed.unwrap_or(instruction.mnemonic)
                ),
            }],
        ),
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

fn slice(register: u8, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: riscv::register_name(register).into(),
        low_bit: 0,
        bits,
    }
}

fn location(register: u8, bits: u8) -> Location {
    Location::Register {
        slice: slice(register, bits),
    }
}

fn constant(value: u64, bits: u16) -> Value {
    Value::Constant { value, bits }
}

/// The value of a register; `x0` reads as zero.
fn read(register: u8, bits: u8) -> Value {
    if register == ZERO {
        return constant(0, bits.into());
    }
    Value::Read {
        location: Box::new(location(register, bits)),
    }
}

fn binary(op: BinaryOp, left: Value, right: Value, bits: u16) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits,
    }
}

fn sign_extend_word(value: Value) -> Value {
    Value::Extend {
        value: Box::new(value),
        bits: 64,
        signed: true,
    }
}

/// A write of a 64-bit register; a write of `x0` has no effect.
fn write(register: u8, value: Value) -> Effect {
    if register == ZERO {
        return Effect::Nop;
    }
    Effect::Write {
        destination: location(register, 64),
        value,
        zero_extend_upper: false,
    }
}

fn address(base: u8, displacement: i64) -> EffectiveAddress {
    let (base, absolute) = if base == ZERO {
        (None, Some(displacement as u64))
    } else {
        (Some(slice(base, 64)), None)
    };
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base,
        index: None,
        index_signed: false,
        scale: 1,
        displacement: if absolute.is_some() { 0 } else { displacement },
        address_bits: 64,
        absolute,
    })
}

fn memory(base: u8, displacement: i64, bits: u16) -> Value {
    Value::Read {
        location: Box::new(Location::Memory {
            address: address(base, displacement),
            bits,
        }),
    }
}

fn exact(effects: Vec<Effect>) -> Option<(LiftStatus, Vec<Effect>)> {
    Some((LiftStatus::Exact, effects))
}

fn compare(predicate: MipsPredicate, left: Value, right: Value) -> Value {
    Value::Select {
        condition: SelectCondition::Compare {
            predicate,
            operands: Box::new([left, right]),
        },
        when_true: Box::new(constant(1, 64)),
        when_false: Box::new(constant(0, 64)),
        bits: 64,
    }
}

/// The upper 32 bits of a NaN-boxed single-precision value.
const NAN_BOX: u64 = 0xffff_ffff_0000_0000;

fn lift_rv64(
    record: &InstructionRecord,
    instruction: &Instruction,
) -> Option<(LiftStatus, Vec<Effect>)> {
    let Instruction {
        rd, rs1, rs2, imm, ..
    } = *instruction;
    let pc = record.address;
    let next = pc.wrapping_add(u64::from(instruction.len));
    let immediate = constant(imm as u64, 64);
    let shift = |op| binary(op, read(rs1, 64), constant(imm as u64 & 63, 64), 64);
    let shift_word =
        |op| sign_extend_word(binary(op, read(rs1, 32), constant(imm as u64 & 31, 32), 32));
    let register_shift = |op| {
        binary(
            op,
            read(rs1, 64),
            binary(BinaryOp::And, read(rs2, 64), constant(63, 64), 64),
            64,
        )
    };
    let register_shift_word = |op| {
        sign_extend_word(binary(
            op,
            read(rs1, 32),
            binary(BinaryOp::And, read(rs2, 32), constant(31, 32), 32),
            32,
        ))
    };
    let alu = |op| binary(op, read(rs1, 64), read(rs2, 64), 64);
    let alu_word = |op| sign_extend_word(binary(op, read(rs1, 32), read(rs2, 32), 32));
    let load = |bits: u16, signed: bool| {
        if rd == ZERO {
            return Effect::DiscardLoad {
                address: address(rs1, imm),
                bits,
            };
        }
        let value = memory(rs1, imm, bits);
        write(
            rd,
            if bits == 64 {
                value
            } else {
                Value::Extend {
                    value: Box::new(value),
                    bits: 64,
                    signed,
                }
            },
        )
    };
    let store = |bits: u8| Effect::Write {
        destination: Location::Memory {
            address: address(rs1, imm),
            bits: bits.into(),
        },
        value: read(rs2, bits),
        zero_extend_upper: false,
    };
    let branch = |predicate| {
        exact(vec![Effect::RiscvBranch {
            target: instruction.target?,
            predicate,
            left: read(rs1, 64),
            right: Box::new(read(rs2, 64)),
        }])
    };
    match instruction.mnemonic {
        "lui" => exact(vec![write(rd, immediate)]),
        "auipc" => exact(vec![write(rd, constant(pc.wrapping_add_signed(imm), 64))]),
        "addi" => exact(vec![write(
            rd,
            binary(BinaryOp::Add, read(rs1, 64), immediate, 64),
        )]),
        "xori" => exact(vec![write(
            rd,
            binary(BinaryOp::Xor, read(rs1, 64), immediate, 64),
        )]),
        "ori" => exact(vec![write(
            rd,
            binary(BinaryOp::Or, read(rs1, 64), immediate, 64),
        )]),
        "andi" => exact(vec![write(
            rd,
            binary(BinaryOp::And, read(rs1, 64), immediate, 64),
        )]),
        "slti" => exact(vec![write(
            rd,
            compare(MipsPredicate::Lt, read(rs1, 64), immediate),
        )]),
        "sltiu" => exact(vec![write(
            rd,
            compare(MipsPredicate::Ltu, read(rs1, 64), immediate),
        )]),
        "slli" => exact(vec![write(rd, shift(BinaryOp::ShiftLeft))]),
        "srli" => exact(vec![write(rd, shift(BinaryOp::ShiftRight))]),
        "srai" => exact(vec![write(rd, shift(BinaryOp::ShiftArithmeticRight))]),
        "addiw" => exact(vec![write(
            rd,
            sign_extend_word(binary(
                BinaryOp::Add,
                read(rs1, 32),
                constant(imm as u64 & 0xffff_ffff, 32),
                32,
            )),
        )]),
        "slliw" => exact(vec![write(rd, shift_word(BinaryOp::ShiftLeft))]),
        "srliw" => exact(vec![write(rd, shift_word(BinaryOp::ShiftRight))]),
        "sraiw" => exact(vec![write(rd, shift_word(BinaryOp::ShiftArithmeticRight))]),
        "add" => exact(vec![write(rd, alu(BinaryOp::Add))]),
        "sub" => exact(vec![write(rd, alu(BinaryOp::Subtract))]),
        "xor" => exact(vec![write(rd, alu(BinaryOp::Xor))]),
        "or" => exact(vec![write(rd, alu(BinaryOp::Or))]),
        "and" => exact(vec![write(rd, alu(BinaryOp::And))]),
        "mul" => exact(vec![write(rd, alu(BinaryOp::Multiply))]),
        "mulh" | "mulhu" => exact(vec![write(
            rd,
            Value::MultiplyHigh {
                left: Box::new(read(rs1, 64)),
                right: Box::new(read(rs2, 64)),
                signed: instruction.mnemonic == "mulh",
            },
        )]),
        "sll" => exact(vec![write(rd, register_shift(BinaryOp::ShiftLeft))]),
        "srl" => exact(vec![write(rd, register_shift(BinaryOp::ShiftRight))]),
        "sra" => exact(vec![write(
            rd,
            register_shift(BinaryOp::ShiftArithmeticRight),
        )]),
        "slt" => exact(vec![write(
            rd,
            compare(MipsPredicate::Lt, read(rs1, 64), read(rs2, 64)),
        )]),
        "sltu" => exact(vec![write(
            rd,
            compare(MipsPredicate::Ltu, read(rs1, 64), read(rs2, 64)),
        )]),
        "addw" => exact(vec![write(rd, alu_word(BinaryOp::Add))]),
        "subw" => exact(vec![write(rd, alu_word(BinaryOp::Subtract))]),
        "mulw" => exact(vec![write(rd, alu_word(BinaryOp::Multiply))]),
        "sllw" => exact(vec![write(rd, register_shift_word(BinaryOp::ShiftLeft))]),
        "srlw" => exact(vec![write(rd, register_shift_word(BinaryOp::ShiftRight))]),
        "sraw" => exact(vec![write(
            rd,
            register_shift_word(BinaryOp::ShiftArithmeticRight),
        )]),
        "lb" => exact(vec![load(8, true)]),
        "lh" => exact(vec![load(16, true)]),
        "lw" => exact(vec![load(32, true)]),
        "ld" => exact(vec![load(64, false)]),
        "lbu" => exact(vec![load(8, false)]),
        "lhu" => exact(vec![load(16, false)]),
        "lwu" => exact(vec![load(32, false)]),
        "sb" => exact(vec![store(8)]),
        "sh" => exact(vec![store(16)]),
        "sw" => exact(vec![store(32)]),
        "sd" => exact(vec![store(64)]),
        "fld" => exact(vec![Effect::Write {
            destination: location(rd, 64),
            value: memory(rs1, imm, 64),
            zero_extend_upper: false,
        }]),
        "flw" => exact(vec![Effect::Write {
            destination: location(rd, 64),
            value: binary(
                BinaryOp::Or,
                Value::Extend {
                    value: Box::new(memory(rs1, imm, 32)),
                    bits: 64,
                    signed: false,
                },
                constant(NAN_BOX, 64),
                64,
            ),
            zero_extend_upper: false,
        }]),
        "fsd" => exact(vec![Effect::Write {
            destination: Location::Memory {
                address: address(rs1, imm),
                bits: 64,
            },
            value: read(rs2, 64),
            zero_extend_upper: false,
        }]),
        "fsw" => exact(vec![Effect::Write {
            destination: Location::Memory {
                address: address(rs1, imm),
                bits: 32,
            },
            value: read(rs2, 32),
            zero_extend_upper: false,
        }]),
        "fmv.x.d" => exact(vec![write(rd, read(rs1, 64))]),
        "fmv.d.x" => exact(vec![Effect::Write {
            destination: location(rd, 64),
            value: read(rs1, 64),
            zero_extend_upper: false,
        }]),
        "fmv.x.w" => exact(vec![write(rd, sign_extend_word(read(rs1, 32)))]),
        "fmv.w.x" => exact(vec![Effect::Write {
            destination: location(rd, 64),
            value: binary(
                BinaryOp::Or,
                Value::Extend {
                    value: Box::new(read(rs1, 32)),
                    bits: 64,
                    signed: false,
                },
                constant(NAN_BOX, 64),
                64,
            ),
            zero_extend_upper: false,
        }]),
        // FMV.D: a sign injection from the register itself copies it.
        "fsgnj.d" if rs1 == rs2 => exact(vec![Effect::Write {
            destination: location(rd, 64),
            value: read(rs1, 64),
            zero_extend_upper: false,
        }]),
        "beq" => branch(MipsPredicate::Eq),
        "bne" => branch(MipsPredicate::Ne),
        "blt" => branch(MipsPredicate::Lt),
        "bge" => branch(MipsPredicate::Ge),
        "bltu" => branch(MipsPredicate::Ltu),
        "bgeu" => branch(MipsPredicate::Geu),
        "jal" => transfer(
            instruction,
            ControlTarget::Direct {
                address: instruction.target?,
            },
            next,
        ),
        "jalr" => {
            if rd == ZERO && rs1 == RA && imm == 0 {
                return exact(vec![Effect::RegisterReturn {
                    target: read(RA, 64),
                }]);
            }
            let target = match instruction.target {
                Some(address) => ControlTarget::Direct { address },
                // An unpaired tail jump the analysis resolved keeps its one
                // recorded successor.
                None if rd == ZERO && record.flow == "branch" && record.successors.len() == 1 => {
                    ControlTarget::Direct {
                        address: record.successors[0],
                    }
                }
                None => ControlTarget::Indirect {
                    value: binary(
                        BinaryOp::And,
                        binary(BinaryOp::Add, read(rs1, 64), immediate, 64),
                        constant(!1, 64),
                        64,
                    ),
                },
            };
            // The jump of a PLT entry, which links `t1` for the lazy resolver
            // ([`riscv::Pairing`]).
            if rd != ZERO && record.flow == "indirect_branch" {
                return exact(vec![
                    write(rd, constant(next, 64)),
                    Effect::Branch {
                        target,
                        condition: None,
                    },
                ]);
            }
            transfer(instruction, target, next)
        }
        _ => None,
    }
    .map(|(status, effects)| {
        // Every write of x0 is a HINT without effect.
        let effects: Vec<Effect> = effects
            .into_iter()
            .filter(|effect| !matches!(effect, Effect::Nop))
            .collect();
        if effects.is_empty() {
            (status, vec![Effect::Nop])
        } else {
            (status, effects)
        }
    })
}

/// JAL and JALR: a jump without a link, a call with `ra` as the link
/// (summarized under LP64D), or a call that links another register, whose
/// callee convention is not assumed.
fn transfer(
    instruction: &Instruction,
    target: ControlTarget,
    next: u64,
) -> Option<(LiftStatus, Vec<Effect>)> {
    match instruction.rd {
        ZERO => exact(vec![Effect::Branch {
            target,
            condition: None,
        }]),
        RA => Some((
            LiftStatus::Partial,
            vec![Effect::AbiCall {
                target,
                convention: CallConvention::RiscvLp64,
                link_address: Some(next),
                go_evidence: None,
            }],
        )),
        link => Some((
            LiftStatus::Partial,
            vec![
                write(link, constant(next, 64)),
                Effect::Call { target },
                Effect::Opaque {
                    reason: format!(
                        "call linking {} does not follow the LP64D convention",
                        riscv::register_name(link)
                    ),
                },
            ],
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(address: u64, bytes: &[u8], flow: &str) -> InstructionRecord {
        InstructionRecord {
            address,
            size: bytes.len() as u32,
            bytes: crate::analysis::RecordBytes::new(&bytes),
            text: String::new(),
            flow: flow.to_owned().into(),
            successors: smallvec::SmallVec::new(),
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    fn lift_one(address: u64, bytes: &[u8], flow: &str) -> InstructionIr {
        let block = Block {
            start: address,
            instructions: vec![record(address, bytes, flow)],
            successors: smallvec::SmallVec::new(),
        };
        lift_block(&block, Xlen::Rv64).remove(0)
    }

    #[test]
    fn lifts_integer_forms_exactly() {
        // addi a0, a1, -1
        let lifted = lift_one(0x1000, &0xfff5_8513_u32.to_le_bytes(), "next");
        assert_eq!(lifted.status, LiftStatus::Exact);
        assert_eq!(
            lifted.effects,
            [write(
                10,
                binary(BinaryOp::Add, read(11, 64), constant(u64::MAX, 64), 64)
            )]
        );
        // c.li a1, 0 expands to addi a1, zero, 0.
        let lifted = lift_one(0x1000, &0x4581_u16.to_le_bytes(), "next");
        assert_eq!(
            lifted.effects,
            [write(
                11,
                binary(BinaryOp::Add, constant(0, 64), constant(0, 64), 64)
            )]
        );
        // srliw a3, a0, 5 sign-extends its 32-bit result.
        let lifted = lift_one(0x1000, &0x0055_569b_u32.to_le_bytes(), "next");
        assert_eq!(
            lifted.effects,
            [write(
                13,
                sign_extend_word(binary(
                    BinaryOp::ShiftRight,
                    read(10, 32),
                    constant(5, 32),
                    32
                ))
            )]
        );
        // c.nop and HINTs that write x0 have no effect.
        assert_eq!(
            lift_one(0x1000, &0x0001_u16.to_le_bytes(), "next").effects,
            [Effect::Nop]
        );
    }

    #[test]
    fn lifts_memory_branches_calls_and_returns() {
        // lbu a2, 0(a2)
        let lifted = lift_one(0x1000, &0x0006_4603_u32.to_le_bytes(), "next");
        assert_eq!(
            lifted.effects,
            [write(
                12,
                Value::Extend {
                    value: Box::new(memory(12, 0, 8)),
                    bits: 64,
                    signed: false,
                }
            )]
        );
        // bne a5, a2, -16
        let lifted = lift_one(
            0x112da,
            &0xfec7_98e3_u32.to_le_bytes(),
            "conditional_branch",
        );
        assert_eq!(
            lifted.effects,
            [Effect::RiscvBranch {
                target: 0x112ca,
                predicate: MipsPredicate::Ne,
                left: read(15, 64),
                right: Box::new(read(12, 64)),
            }]
        );
        // jal ra, fib
        let lifted = lift_one(0x11316, &0xfe9f_f0ef_u32.to_le_bytes(), "call");
        assert_eq!(lifted.status, LiftStatus::Partial);
        assert_eq!(
            lifted.effects,
            [Effect::AbiCall {
                target: ControlTarget::Direct { address: 0x112fe },
                convention: CallConvention::RiscvLp64,
                link_address: Some(0x1131a),
                go_evidence: None,
            }]
        );
        // c.jr ra
        assert_eq!(
            lift_one(0x1000, &0x8082_u16.to_le_bytes(), "return").effects,
            [Effect::RegisterReturn {
                target: read(RA, 64)
            }]
        );
        // auipc ra, 1 ; jalr ra, -16(ra) is a direct call.
        let block = Block {
            start: 0x1000,
            instructions: vec![
                record(0x1000, &0x0000_1097_u32.to_le_bytes(), "next"),
                record(0x1004, &0xff00_80e7_u32.to_le_bytes(), "call"),
            ],
            successors: smallvec::SmallVec::new(),
        };
        let lifted = lift_block(&block, Xlen::Rv64);
        assert!(matches!(
            &lifted[1].effects[..],
            [Effect::AbiCall {
                target: ControlTarget::Direct { address: 0x1ff0 },
                ..
            }]
        ));
    }

    #[test]
    fn names_what_it_does_not_model() {
        for (bytes, name) in [
            (0x02b5_75b3_u32.to_le_bytes().to_vec(), "remu"),
            (0x06b5_352f_u32.to_le_bytes().to_vec(), "amoadd.d.aqrl"),
            (0xc010_2573_u32.to_le_bytes().to_vec(), "csrrs"),
            (0x0000_0073_u32.to_le_bytes().to_vec(), "ecall"),
            (0x0230_000f_u32.to_le_bytes().to_vec(), "fence"),
        ] {
            let lifted = lift_one(0x1000, &bytes, "next");
            assert_eq!(lifted.status, LiftStatus::Opaque);
            assert_eq!(
                lifted.effects,
                [Effect::Opaque {
                    reason: format!("RISC-V {name} is not modelled")
                }]
            );
        }
        let block = Block {
            start: 0x1000,
            instructions: vec![record(0x1000, &0x0000_0513_u32.to_le_bytes(), "next")],
            successors: smallvec::SmallVec::new(),
        };
        assert_eq!(lift_block(&block, Xlen::Rv32)[0].status, LiftStatus::Opaque);
        // Bytes that do not match the record are opaque, not guessed.
        let mut bad = record(0x1000, &[0x13, 0x05], "next");
        bad.size = 4;
        let block = Block {
            start: 0x1000,
            instructions: vec![bad],
            successors: smallvec::SmallVec::new(),
        };
        assert_eq!(lift_block(&block, Xlen::Rv64)[0].status, LiftStatus::Opaque);
    }
}
