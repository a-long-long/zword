//! Register-indirect calls and branches and Thumb table branches, from IR
//! schema 61 (`ARM32_INDIRECT_IR_SCHEMA_VERSION`). Earlier schemas leave
//! these transfers opaque.
//!
//! - `BLX Rm` is a call through a register: `Effect::Call` with an indirect
//!   target and the same unmodeled link register, execution mode and ABI
//!   effects as a direct `BL`.
//! - `BX Rm` with Rm other than LR (LR is a return) is a branch through a
//!   register. Bit 0 of Rm selects the execution mode and is cleared in the
//!   resumed PC, which `Effect::Branch` does not express, so the branch is
//!   partial.
//! - `TBB [Rn, Rm]` and `TBH [Rn, Rm, LSL #1]` branch forward by twice the
//!   unsigned byte or halfword the table holds at the index, in Thumb state:
//!   `PC + 2 * ZeroExtend(table[Rm])`, where PC reads as the instruction's
//!   address plus 4. The target is exact.
//! - `LDR PC, [Rn, Rm, LSL #n]` and `LDR PC, [Rn, #imm]` (T32, and the
//!   unconditional A32 register form) are branches through the loaded word,
//!   as compilers emit them for a jump table of addresses. The load is
//!   exact; the branch interworks like `BX`, so it is partial for the same
//!   reason.
//! - `ADR Rd, label` (16-bit Thumb), the base address of such a table: the
//!   word-aligned PC (the instruction's address plus 4) plus the offset.
//!   Exact.
//!
//! Each transfer is lifted only where the graph recorded the same transfer,
//! so the effects never contradict the graph's flow.

use iced_x86::FlowControl;

use super::{
    ArmMode, BinaryOp, ControlTarget, Decoded, Effect, InstructionRecord, LiftStatus, Location,
    Value, binary, constant, partial, read, read_location, transfers, write,
};

const SP: u32 = 13;
const LR: u32 = 14;
const PC: u32 = 15;

/// The reason a register call is partial: as for a direct `BL`.
pub(super) const CALL_REASON: &str =
    "ARM32 link register, execution mode and ABI effects are unsupported";
/// The reason a register branch is partial.
pub(super) const BRANCH_REASON: &str =
    "ARM32 interworking branch target alignment and execution mode are unsupported";

enum Transfer {
    Call(u32),
    Branch(u32),
    Table {
        rn: u32,
        rm: u32,
        halfword: bool,
    },
    /// A load of PC from `[base + index << shift + displacement]`; a base
    /// of PC reads as `displacement` alone.
    Load {
        base: u32,
        index: Option<(u32, u32)>,
        displacement: i64,
    },
    Adr {
        rd: u32,
        offset: u32,
    },
}

pub(super) fn lift(
    mode: ArmMode,
    bytes: &[u8],
    record: &InstructionRecord,
    decoded: &Decoded,
) -> Option<(LiftStatus, Vec<Effect>)> {
    let transfer = match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => decode_a32(u32::from_le_bytes([b0, b1, b2, b3])),
        (ArmMode::Thumb, &[lo, hi]) => decode_t16(u16::from_le_bytes([lo, hi])),
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => {
            decode_t32(u16::from_le_bytes([b0, b1]), u16::from_le_bytes([b2, b3]))
        }
        _ => None,
    }?;
    let next = u64::from((record.address as u32).wrapping_add(record.size));
    match transfer {
        Transfer::Adr { rd, offset } => {
            if decoded.flow() != Some(FlowControl::Next)
                || record.flow != "next"
                || record.successors[..] != [next]
            {
                return None;
            }
            let pc = (record.address as u32).wrapping_add(4) & !3;
            write(rd, constant(pc.wrapping_add(offset)), false)
        }
        Transfer::Load {
            base,
            index,
            displacement,
        } => {
            if !indirect_branch(record, decoded) {
                return None;
            }
            let (base, displacement) = if base == PC {
                // A32 reads PC as the instruction's address plus 8.
                let pc = (record.address as u32).wrapping_add(8);
                (None, i64::from(pc) + displacement)
            } else {
                (Some(base), displacement)
            };
            let mut address = transfers::address(base, index.map(|(rm, _)| rm), displacement, None);
            if let Some((_, shift)) = index {
                address.scale = 1 << shift;
            }
            Some(partial(
                Effect::Branch {
                    target: ControlTarget::Indirect {
                        value: read_location(Location::Memory { address, bits: 32 }),
                    },
                    condition: None,
                },
                BRANCH_REASON,
            ))
        }
        Transfer::Call(rm) => {
            // Nothing follows a call at the end of its function, as far as the
            // graph knows (`analysis::function_end_calls`).
            if decoded.flow() != Some(FlowControl::IndirectCall)
                || record.flow != "indirect_call"
                || !matches!(record.successors[..], [] | [_])
                || record.successors.iter().any(|&after| after != next)
            {
                return None;
            }
            Some(partial(
                Effect::Call {
                    target: ControlTarget::Indirect { value: read(rm) },
                },
                CALL_REASON,
            ))
        }
        Transfer::Branch(rm) => {
            if !indirect_branch(record, decoded) {
                return None;
            }
            Some(partial(
                Effect::Branch {
                    target: ControlTarget::Indirect { value: read(rm) },
                    condition: None,
                },
                BRANCH_REASON,
            ))
        }
        Transfer::Table { rn, rm, halfword } => {
            if !indirect_branch(record, decoded) {
                return None;
            }
            let pc = (record.address as u32).wrapping_add(4);
            let (base, displacement) = if rn == PC {
                (None, i64::from(pc))
            } else {
                (Some(rn), 0)
            };
            let mut address = transfers::address(base, Some(rm), displacement, None);
            if halfword {
                address.scale = 2;
            }
            let entry = Value::Extend {
                value: Box::new(read_location(Location::Memory {
                    address,
                    bits: if halfword { 16 } else { 8 },
                })),
                bits: 32,
                signed: false,
            };
            let target = binary(
                BinaryOp::Add,
                constant(pc),
                binary(BinaryOp::ShiftLeft, entry, constant(1), 32),
                32,
            );
            Some((
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target: ControlTarget::Indirect { value: target },
                    condition: None,
                }],
            ))
        }
    }
}

/// An unconditional register branch the graph recorded as one, with no
/// successor other than what a table may have resolved.
fn indirect_branch(record: &InstructionRecord, decoded: &Decoded) -> bool {
    decoded.flow() == Some(FlowControl::IndirectBranch) && record.flow == "indirect_branch"
}

fn decode_a32(word: u32) -> Option<Transfer> {
    // Only the unconditional forms: a predicated BX or BLX is a transfer
    // that may fall through, which these effects do not express.
    let rm = word & 0xf;
    match word & 0xffff_fff0 {
        0xe12f_ff30 if rm != PC => Some(Transfer::Call(rm)),
        0xe12f_ff10 if rm != LR && rm != PC => Some(Transfer::Branch(rm)),
        // LDR PC, [Rn, Rm, LSL #0..3]: offset addressing, no writeback.
        _ if word & 0xfff0_f070 == 0xe790_f000 && (word >> 7) & 0x1f <= 3 && rm != PC => {
            Some(Transfer::Load {
                base: (word >> 16) & 0xf,
                index: Some((rm, (word >> 7) & 0x1f)),
                displacement: 0,
            })
        }
        _ => None,
    }
}

fn decode_t16(halfword: u16) -> Option<Transfer> {
    // ADR: 1010 0 Rd(3) imm8, a word offset from the aligned PC.
    if halfword & 0xf800 == 0xa000 {
        return Some(Transfer::Adr {
            rd: u32::from((halfword >> 8) & 7),
            offset: u32::from(halfword & 0xff) * 4,
        });
    }
    // BX and BLX (register): 0100 0111 L Rm(4) 000.
    if halfword & 0xff07 != 0x4700 {
        return None;
    }
    let rm = u32::from((halfword >> 3) & 0xf);
    if halfword & 0x80 != 0 {
        (rm != PC).then_some(Transfer::Call(rm))
    } else {
        (rm != LR && rm != PC).then_some(Transfer::Branch(rm))
    }
}

fn decode_t32(first: u16, second: u16) -> Option<Transfer> {
    let rn = u32::from(first & 0xf);
    let rm = u32::from(second & 0xf);
    // LDR PC (register): 1111 1000 0101 Rn | 1111 0000 00 imm2 Rm. Rn = PC
    // is the literal form.
    if first & 0xfff0 == 0xf850 && second & 0xffc0 == 0xf000 {
        return (rn != PC && rm != SP && rm != PC).then_some(Transfer::Load {
            base: rn,
            index: Some((rm, u32::from((second >> 4) & 3))),
            displacement: 0,
        });
    }
    // LDR PC (immediate, 12 bits): 1111 1000 1101 Rn | 1111 imm12.
    if first & 0xfff0 == 0xf8d0 && second & 0xf000 == 0xf000 {
        return (rn != PC).then_some(Transfer::Load {
            base: rn,
            index: None,
            displacement: i64::from(second & 0xfff),
        });
    }
    // TBB and TBH: 1110 1000 1101 Rn | 1111 0000 000H Rm.
    if first & 0xfff0 != 0xe8d0 || second & 0xffe0 != 0xf000 {
        return None;
    }
    if rn == SP || rm == SP || rm == PC {
        return None;
    }
    Some(Transfer::Table {
        rn,
        rm,
        halfword: second & 0x10 != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{ARM32_INDIRECT_IR_SCHEMA_VERSION, lift_record, register};
    use super::*;
    use crate::analysis::InstructionRecord;
    use crate::arm32;
    use crate::ir::EffectiveAddressParts;

    const ADDRESS: u64 = 0x0800_0110;

    fn record(hex: &str, flow: &str, successors: Vec<u64>) -> InstructionRecord {
        InstructionRecord {
            address: ADDRESS,
            size: (hex.len() / 2) as u32,
            bytes: crate::analysis::RecordBytes::from_hex(&hex.to_owned()).unwrap(),
            text: String::new(),
            flow: flow.to_owned().into(),
            successors: successors.into(),
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
            thumb_it: None,
        }
    }

    fn lift_at(
        mode: ArmMode,
        record: &InstructionRecord,
        schema: u32,
    ) -> (LiftStatus, Vec<Effect>) {
        let lifted = lift_record(record, mode, schema);
        (lifted.status, lifted.effects)
    }

    fn table_address(base: Option<u32>, index: u32, displacement: i64, scale: u32) -> Location {
        Location::Memory {
            address: EffectiveAddressParts {
                segment: None,
                linear_bits: None,
                base: base.map(register),
                index: Some(register(index)),
                index_signed: false,
                scale,
                displacement,
                address_bits: 32,
                absolute: None,
            }
            .into(),
            bits: if scale == 2 { 16 } else { 8 },
        }
    }

    fn table_target(location: Location) -> Value {
        binary(
            BinaryOp::Add,
            constant(ADDRESS as u32 + 4),
            binary(
                BinaryOp::ShiftLeft,
                Value::Extend {
                    value: Box::new(read_location(location)),
                    bits: 32,
                    signed: false,
                },
                constant(1),
                32,
            ),
            32,
        )
    }

    #[test]
    fn register_calls_are_indirect_calls_with_the_direct_call_caveat() {
        let next = ADDRESS + 2;
        // blx r1 (Thumb) and blx r3 (A32).
        for (mode, hex, rm, size) in [
            (ArmMode::Thumb, "8847", 1, 2),
            (ArmMode::Arm, "33ff2fe1", 3, 4),
        ] {
            let call = record(hex, "indirect_call", vec![ADDRESS + size]);
            // The last one of a function has nothing behind it.
            for call in [&call, &record(hex, "indirect_call", Vec::new())] {
                assert_eq!(
                    lift_at(mode, call, ARM32_INDIRECT_IR_SCHEMA_VERSION),
                    partial(
                        Effect::Call {
                            target: ControlTarget::Indirect { value: read(rm) }
                        },
                        CALL_REASON
                    )
                );
            }
            // Schema 60 and earlier keep it opaque.
            let (status, _) = lift_at(mode, &call, ARM32_INDIRECT_IR_SCHEMA_VERSION - 1);
            assert_eq!(status, LiftStatus::Opaque);
        }
        // A graph that disagrees about the flow keeps the opaque effect.
        let stray = record("8847", "indirect_branch", vec![next]);
        let (status, _) = lift_at(ArmMode::Thumb, &stray, ARM32_INDIRECT_IR_SCHEMA_VERSION);
        assert_eq!(status, LiftStatus::Opaque);
        // A conditional A32 BLX may fall through: not modeled.
        let conditional = record("33ff2f01", "indirect_call", vec![ADDRESS + 4]);
        let (status, _) = lift_at(ArmMode::Arm, &conditional, ARM32_INDIRECT_IR_SCHEMA_VERSION);
        assert_eq!(status, LiftStatus::Opaque);
    }

    #[test]
    fn register_branches_other_than_lr_are_partial_indirect_branches() {
        // bx r1 (Thumb) and bx r2 (A32).
        for (mode, hex, rm) in [(ArmMode::Thumb, "0847", 1), (ArmMode::Arm, "12ff2fe1", 2)] {
            let branch = record(hex, "indirect_branch", Vec::new());
            assert_eq!(
                lift_at(mode, &branch, ARM32_INDIRECT_IR_SCHEMA_VERSION),
                partial(
                    Effect::Branch {
                        target: ControlTarget::Indirect { value: read(rm) },
                        condition: None,
                    },
                    BRANCH_REASON
                )
            );
            let (status, _) = lift_at(mode, &branch, ARM32_INDIRECT_IR_SCHEMA_VERSION - 1);
            assert_eq!(status, LiftStatus::Opaque);
        }
        // bx lr stays the exact return it was.
        let ret = record("7047", "return", Vec::new());
        let (status, effects) = lift_at(ArmMode::Thumb, &ret, ARM32_INDIRECT_IR_SCHEMA_VERSION);
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(effects, [Effect::Arm32Return { target: read(LR) }]);
        // bx pc is not modeled.
        assert!(decode_t16(0x4778).is_none());
    }

    #[test]
    fn table_branches_add_twice_the_zero_extended_entry_to_pc() {
        // tbb [pc, r1], as clang emits it for a switch.
        let tbb = record("dfe801f0", "indirect_branch", Vec::new());
        assert_eq!(
            lift_at(ArmMode::Thumb, &tbb, ARM32_INDIRECT_IR_SCHEMA_VERSION),
            (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target: ControlTarget::Indirect {
                        value: table_target(table_address(
                            None,
                            1,
                            i64::from(ADDRESS as u32 + 4),
                            1
                        ))
                    },
                    condition: None,
                }]
            )
        );
        // tbh [r2, r3, lsl #1].
        let tbh = record("d2e813f0", "indirect_branch", Vec::new());
        assert_eq!(
            lift_at(ArmMode::Thumb, &tbh, ARM32_INDIRECT_IR_SCHEMA_VERSION),
            (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target: ControlTarget::Indirect {
                        value: table_target(table_address(Some(2), 3, 0, 2))
                    },
                    condition: None,
                }]
            )
        );
        let (status, _) = lift_at(ArmMode::Thumb, &tbb, ARM32_INDIRECT_IR_SCHEMA_VERSION - 1);
        assert_eq!(status, LiftStatus::Opaque);
        // SP as the base or index and PC as the index are unpredictable.
        for (first, second) in [(0xe8dd, 0xf001), (0xe8d0, 0xf00d), (0xe8d0, 0xf00f)] {
            assert!(decode_t32(first, second).is_none());
            let bytes = [first.to_le_bytes(), second.to_le_bytes()].concat();
            let decoded = arm32::decode(ArmMode::Thumb, &bytes, ADDRESS);
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(
                lift(
                    ArmMode::Thumb,
                    &bytes,
                    &record(&hex, "indirect_branch", Vec::new()),
                    &decoded
                )
                .is_none()
            );
        }
    }

    fn effective(base: Option<u32>, index: Option<u32>, scale: u32, displacement: i64) -> Location {
        Location::Memory {
            address: EffectiveAddressParts {
                segment: None,
                linear_bits: None,
                base: base.map(register),
                index: index.map(register),
                index_signed: false,
                scale,
                displacement,
                address_bits: 32,
                absolute: None,
            }
            .into(),
            bits: 32,
        }
    }

    fn loaded_branch(location: Location) -> (LiftStatus, Vec<Effect>) {
        partial(
            Effect::Branch {
                target: ControlTarget::Indirect {
                    value: read_location(location),
                },
                condition: None,
            },
            BRANCH_REASON,
        )
    }

    #[test]
    fn jump_table_loads_of_pc_and_their_adr_base() {
        // adr r2, #4 at a halfword address: Align(PC, 4) + 4.
        let mut adr = record("01a2", "next", vec![ADDRESS + 4]);
        adr.address = ADDRESS + 2;
        assert_eq!(
            lift_at(ArmMode::Thumb, &adr, ARM32_INDIRECT_IR_SCHEMA_VERSION),
            (
                LiftStatus::Exact,
                vec![Effect::Write {
                    destination: Location::Register { slice: register(2) },
                    value: constant(0x0800_0118),
                    zero_extend_upper: false,
                }]
            )
        );
        let (status, _) = lift_at(ArmMode::Thumb, &adr, ARM32_INDIRECT_IR_SCHEMA_VERSION - 1);
        assert_eq!(status, LiftStatus::Opaque);
        // ldr.w pc, [r2, r3, lsl #2], as GCC emits it after that ADR.
        let indexed = record("52f823f0", "indirect_branch", Vec::new());
        assert_eq!(
            lift_at(ArmMode::Thumb, &indexed, ARM32_INDIRECT_IR_SCHEMA_VERSION),
            loaded_branch(effective(Some(2), Some(3), 4, 0))
        );
        let (status, _) = lift_at(
            ArmMode::Thumb,
            &indexed,
            ARM32_INDIRECT_IR_SCHEMA_VERSION - 1,
        );
        assert_eq!(status, LiftStatus::Opaque);
        // ldr.w pc, [r0, #8].
        let immediate = record("d0f808f0", "indirect_branch", Vec::new());
        assert_eq!(
            lift_at(ArmMode::Thumb, &immediate, ARM32_INDIRECT_IR_SCHEMA_VERSION),
            loaded_branch(effective(Some(0), None, 1, 8))
        );
        // ldr pc, [pc, r0, lsl #2] (A32): PC reads as the address plus 8.
        let a32 = record("00f19fe7", "indirect_branch", Vec::new());
        assert_eq!(
            lift_at(ArmMode::Arm, &a32, ARM32_INDIRECT_IR_SCHEMA_VERSION),
            loaded_branch(effective(None, Some(0), 4, i64::from(ADDRESS as u32 + 8)))
        );
        // ldrls pc, [pc, r0, lsl #2] may fall through: not modeled.
        let conditional = record("00f19f97", "indirect_branch", Vec::new());
        let (status, _) = lift_at(ArmMode::Arm, &conditional, ARM32_INDIRECT_IR_SCHEMA_VERSION);
        assert_eq!(status, LiftStatus::Opaque);
        // pop {pc} (ldr pc, [sp], #4) stays the return it was.
        let pop = record("5df804fb", "return", Vec::new());
        let (_, effects) = lift_at(ArmMode::Thumb, &pop, ARM32_INDIRECT_IR_SCHEMA_VERSION);
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, Effect::Branch { .. }))
        );
        // A literal base, SP or PC as the index, and a writeback form are
        // other encodings.
        assert!(decode_t32(0xf85f, 0xf003).is_none());
        assert!(decode_t32(0xf852, 0xf02d).is_none());
        assert!(decode_t32(0xf852, 0xf02f).is_none());
        assert!(decode_t32(0xf8df, 0xf008).is_none());
        assert!(decode_a32(0xe79f_f200).is_none()); // LSL #4
        assert!(decode_a32(0xe7bf_f100).is_none()); // writeback
    }
}
