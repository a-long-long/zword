//! Lifts of Game Boy Advance code that depend on the platform or on a
//! sequence the control-flow graph recognized (`crate::gba_flow`). The ARM32
//! lifter reads every other instruction.
//!
//! - `SWI` calls the BIOS. The function number is the 8-bit immediate in
//!   Thumb state and the top 8 of the 24 bits in ARM state. The BIOS reads
//!   arguments in R0 to R3, leaves results or garbage in R0, R1 and R3,
//!   keeps every other register and returns to the next instruction (GBATEK,
//!   "BIOS Functions"). Which function a number is, and how many arguments
//!   it takes, comes from that platform definition (`crate::gba`), not from
//!   the ROM.
//! - `BX Rn` the graph recorded as a return (the register was just popped)
//!   or as a call (`MOV LR, PC` precedes it), and that `MOV LR, PC`; `BX LR`
//!   it recorded as a jump, because the code added to LR.
//! - `BL` to a routine that is only `BX Rn`, a call through Rn, and `BL` to
//!   a label of the same function, a jump that writes LR. `BX PC` in the
//!   linker's veneer from Thumb to ARM code, a jump to the ARM function,
//!   and `ADR Rn, label + 1` with `BX Rn`, one from ARM to Thumb code.
//! - The jumps of a recovered Thumb `switch`: `MOV PC, Rn`, and the call to
//!   a libgcc routine that jumps through the table after it.

use crate::{
    analysis::InstructionRecord,
    arm32::ArmMode,
    gba,
    gba_flow::{self, CaseHelper},
    ir::{
        Arm32SystemOp, BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts,
        InstructionIr, LiftStatus, Location, RegisterSlice, Value, decode_hex_into,
    },
};

/// Why a call through a register is partial: as `BL` and `BLX` in the ARM32
/// lifter.
const CALL_REASON: &str = "ARM32 link register, execution mode and ABI effects are unsupported";

type Lifted = (LiftStatus, Vec<Effect>);

/// The effects of `record` when a rule of this module reads it.
/// `register_calls` holds the graph's `BL`s to a `BX Rn` routine.
pub(crate) fn lift(
    record: &InstructionRecord,
    mode: ArmMode,
    register_calls: &[(u64, u8)],
) -> Option<InstructionIr> {
    if record.thumb_it.is_some() {
        return None;
    }
    let mut bytes = [0; 4];
    let length = decode_hex_into(&record.bytes, &mut bytes)?;
    if length != record.size as usize {
        return None;
    }
    let next = (record.address as u32).wrapping_add(record.size);
    let falls_through = record.successors[..] == [u64::from(next)];
    // SoftReset or HardReset, after which the graph ends the path.
    let resets =
        record.flow == "trap" && record.successors.is_empty() && gba::is_reset(&bytes[..length]);
    let (status, effects) = match (mode, &bytes[..length]) {
        (ArmMode::Thumb, &[a, b]) => {
            let half = u16::from_le_bytes([a, b]);
            let register = u32::from(half >> 3 & 15);
            if half >> 8 == 0xdf && (record.flow == "next" && falls_through || resets) {
                bios_call(gba::bios_number(false, u32::from(a)))
            } else if half & 0xff87 == 0x4700 && record.flow == "return" && register < 8 {
                (
                    LiftStatus::Exact,
                    vec![Effect::Arm32Return {
                        target: read(register),
                    }],
                )
            } else if half == 0x4770 && record.flow == "indirect_branch" {
                // LR was moved on (`gba_flow::refine`): no return.
                (LiftStatus::Exact, vec![jump(read(14))])
            } else if half == 0x4778
                && record.flow == "branch"
                && let &[target] = &record.successors[..]
            {
                // The linker's veneer to ARM code.
                (
                    LiftStatus::Exact,
                    vec![Effect::Branch {
                        target: ControlTarget::Direct { address: target },
                        condition: None,
                    }],
                )
            } else if half & 0xff87 == 0x4687 && record.jump_table.is_some() {
                (LiftStatus::Exact, vec![jump(read(register))])
            } else {
                return None;
            }
        }
        (ArmMode::Thumb, _) if record.flow == "indirect_call" && falls_through => {
            let &(_, register) = register_calls
                .iter()
                .find(|(address, _)| *address == record.address)?;
            indirect_call(read(register.into()))
        }
        (ArmMode::Thumb, _) if record.flow == "branch" => {
            let &[target] = &record.successors[..] else {
                return None;
            };
            (
                LiftStatus::Exact,
                vec![
                    write(14, constant(next | 1)),
                    Effect::Branch {
                        target: ControlTarget::Direct { address: target },
                        condition: None,
                    },
                ],
            )
        }
        (ArmMode::Thumb, _) => {
            let helper = CaseHelper::of_encoding(&record.jump_table.as_ref()?.encoding)?;
            case_jump(helper, next)
        }
        (ArmMode::Arm, &[a, b, c, d]) => {
            let word = u32::from_le_bytes([a, b, c, d]);
            if d == 0xef && (record.flow == "next" && falls_through || resets) {
                bios_call(gba::bios_number(true, word & 0x00ff_ffff))
            } else if gba_flow::sets_link(word) && record.flow == "next" && falls_through {
                // PC reads as the instruction's address plus 8.
                (
                    LiftStatus::Exact,
                    vec![write(14, constant(next.wrapping_add(4)))],
                )
            } else if (word & 0xffff_fff0 == 0xe12f_ff10 || word == gba_flow::LONG_VENEER)
                && record.flow == "branch"
                && let &[target] = &record.successors[..]
            {
                // Into Thumb code, at an address the instruction before it
                // computed from PC, or to the address in the next word.
                (
                    LiftStatus::Exact,
                    vec![Effect::Branch {
                        target: ControlTarget::Direct { address: target },
                        condition: None,
                    }],
                )
            } else if record.flow == "indirect_call" && falls_through {
                pointer_call(word)?
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some(InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    })
}

/// The effects of a BIOS call, or of a call through a pointer and the `MOV
/// LR, PC` before it, that run only under their condition, as if they
/// always ran: the caller puts them behind a branch on the condition
/// (`arm32_ir::predicated::split_block`). None of them writes the flags
/// before the call is over.
pub(crate) fn lift_guarded(record: &InstructionRecord, mode: ArmMode) -> Option<InstructionIr> {
    let mut bytes = [0; 4];
    if mode != ArmMode::Arm
        || record.successors[..] != [u64::from((record.address as u32).wrapping_add(4))]
        || decode_hex_into(&record.bytes, &mut bytes) != Some(4)
        || bytes[3] >> 4 >= 14
    {
        return None;
    }
    let word = u32::from_le_bytes(bytes);
    let (status, effects) = match record.flow.as_str() {
        "next" if gba::is_conditional_swi(&bytes) => {
            bios_call(gba::bios_number(true, word & 0x00ff_ffff))
        }
        // PC reads as the instruction's address plus 8.
        "next" if gba_flow::link_condition(word).is_some() => (
            LiftStatus::Exact,
            vec![write(14, constant((record.address as u32).wrapping_add(8)))],
        ),
        "indirect_call" => pointer_call(word & 0x0fff_ffff | 0xe000_0000)?,
        _ => return None,
    };
    Some(InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    })
}

fn bios_call(number: u8) -> Lifted {
    (
        LiftStatus::Exact,
        vec![Effect::Arm32System {
            op: Arm32SystemOp::SupervisorCall,
            name: gba::bios_effect_name(number),
            immediate: Some(u16::from(number)),
            source: None,
            destination: None,
        }],
    )
}

/// `BX Rn`, `MOV PC, Rn` or `LDR PC, [Rn, #imm]` after `MOV LR, PC`.
fn pointer_call(word: u32) -> Option<Lifted> {
    let value = if word & 0xffff_fff0 == 0xe12f_ff10 || word & 0xffff_fff0 == 0xe1a0_f000 {
        read(word & 15)
    } else if word & 0xff70_f000 == 0xe510_f000 && word >> 16 & 15 != 15 {
        let offset = i64::from(word & 0xfff);
        load(
            Some(word >> 16 & 15),
            None,
            1,
            if word & 0x0080_0000 != 0 {
                offset
            } else {
                -offset
            },
            32,
        )
    } else {
        return None;
    };
    Some(indirect_call(value))
}

fn indirect_call(value: Value) -> Lifted {
    (
        LiftStatus::Partial,
        vec![
            Effect::Call {
                target: ControlTarget::Indirect { value },
            },
            Effect::Opaque {
                reason: CALL_REASON.to_owned(),
            },
        ],
    )
}

/// The jump a libgcc case routine makes for the case in R0: from the row of
/// the table after the call, relative to the table. The routine keeps R0 and
/// R1; LR it leaves pointing at the case.
fn case_jump(helper: CaseHelper, next: u32) -> Lifted {
    let table = helper.table(next);
    let width = helper.width();
    let row = load(None, Some(0), width, i64::from(table), width as u16 * 8);
    let offset = if width == 4 {
        row
    } else {
        binary(
            BinaryOp::ShiftLeft,
            Value::Extend {
                value: Box::new(row),
                bits: 32,
                signed: helper.signed(),
            },
            constant(1),
        )
    };
    let target = binary(BinaryOp::Add, constant(table), offset);
    (
        LiftStatus::Exact,
        vec![
            write(14, binary(BinaryOp::Or, target.clone(), constant(1))),
            jump(target),
        ],
    )
}

fn jump(value: Value) -> Effect {
    Effect::Branch {
        target: ControlTarget::Indirect { value },
        condition: None,
    }
}

fn register(number: u32) -> RegisterSlice {
    RegisterSlice {
        root: format!("arm_r{number}").into(),
        low_bit: 0,
        bits: 32,
    }
}

fn read(number: u32) -> Value {
    Value::Read {
        location: Box::new(Location::Register {
            slice: register(number),
        }),
    }
}

fn write(number: u32, value: Value) -> Effect {
    Effect::Write {
        destination: Location::Register {
            slice: register(number),
        },
        value,
        zero_extend_upper: false,
    }
}

fn constant(value: u32) -> Value {
    Value::Constant {
        value: u64::from(value),
        bits: 32,
    }
}

fn binary(op: BinaryOp, left: Value, right: Value) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits: 32,
    }
}

fn load(base: Option<u32>, index: Option<u32>, scale: u32, displacement: i64, bits: u16) -> Value {
    Value::Read {
        location: Box::new(Location::Memory {
            address: EffectiveAddress::from(EffectiveAddressParts {
                segment: None,
                linear_bits: None,
                base: base.map(register),
                index: index.map(register),
                index_signed: false,
                scale,
                displacement,
                address_bits: 32,
                absolute: None,
            }),
            bits,
        }),
    }
}
