//! The frames of the ARM Procedure Call Standard (APCS), which GCC makes
//! under `-mapcs-frame` and the Linux kernel is built with when it keeps
//! frame pointers, and the profiling call of `-pg`. Semantic profile bit 97
//! (`PassSet::ARM32_APCS_FRAMES`), A32 code of IR schema 61 only; every
//! lift without the layer keeps its effects.
//!
//! A function opens with `MOV ip, sp; PUSH {..., fp, ip, lr, pc}; SUB fp,
//! ip, #4` and leaves through `LDM sp, {..., fp, sp, pc}` (older compilers:
//! `LDMDB fp, {..., fp, sp, pc}`), which loads the caller's FP and SP and
//! the return address from the words the push stored.
//!
//! - `PUSH` with the PC in its list: the listed registers below the PC,
//!   lowest first, to consecutive words below SP, and SP moves down by the
//!   whole list, as every other `PUSH`. The word the processor stores for
//!   the PC, the highest of the frame, is the address of the instruction
//!   plus 8 or plus 12 as the core defines: it is stored as a value the
//!   function does not know (a read of `ir::ARM32_PC_STORE`), so a load of
//!   it is an unknown and not the memory of before the push. Compiled code
//!   never reads it back (a debugger finds the function by it); the store
//!   is part of the frame as the saves are and is not printed
//!   (`emit::hide_saves`).
//! - The frame return (`arm32::a32_apcs_return`), where the graph recorded
//!   a return: each listed register but the PC from its word, SP among
//!   them, all addresses from the base as it was, then a return to the word
//!   the PC is listed for. With a condition the graph records a branch to
//!   the nearest such return, which `conditional_control` lifts.
//! - The frame restore that continues (`arm32::a32_apcs_restore` from SP,
//!   before a tail call): the same loads without the return. The form
//!   based on FP is `arm32_block_ir`'s.
//! - A call the graph names a profiling call
//!   (`analysis::PROFILING_CALL_WARNING_PREFIX`) is no AAPCS32 call:
//!   [`profiling_call`].
//!
//! Two A32 words that such code is full of and no earlier lift models are
//! lifted with the layer too, where the graph says they continue: `MOVT`
//! (the high half of an address after `MOVW`; the low half of the register
//! stays) and, from the APCS analyzer's graphs, the `NOP` hint.

use super::{
    ArmMode, BinaryOp, Effect, LiftStatus, Lifted, Location, binary, constant, memory, read,
    read_location, register,
};
use crate::analysis::{InstructionRecord, ProfilingEntry};
use crate::arm32::{self, ApcsLoad};
use crate::ir::{ARM32_PC_STORE, ARM32_PROFILING_CLOBBER, RegisterSlice, Value};

const IP: u32 = 12;
const SP: u32 = 13;
const LR: u32 = 14;
const PC: u32 = 15;

/// Whether the layer lifts the A32 word `word` otherwise than a lift
/// without it does, wherever the graph lets it.
pub(super) fn word_of_layer(word: u32) -> bool {
    push_with_pc(word).is_some()
        || arm32::a32_apcs_return(word).is_some()
        || arm32::a32_apcs_restore(word).is_some_and(|load| load.base == SP)
        || move_top(word).is_some()
        || word == arm32::A32_NOP
}

/// `MOVT Rd, #imm16` (cond 0011 0100 imm4 Rd imm12), condition always:
/// the register and the immediate. The PC as `Rd` is UNPREDICTABLE.
fn move_top(word: u32) -> Option<(u32, u32)> {
    let rd = (word >> 12) & 0xf;
    (word & 0xfff0_0000 == 0xe340_0000 && rd != PC)
        .then_some((rd, ((word >> 4) & 0xf000) | (word & 0xfff)))
}

/// `PUSH {..., pc}` (`STMDB sp!, {...}`), condition always, without SP in
/// the list (a stored base with write-back is UNKNOWN unless it is the
/// lowest register listed).
fn push_with_pc(word: u32) -> Option<u16> {
    let list = word as u16;
    (word & 0xffff_0000 == 0xe92d_0000 && list & (1 << PC) != 0 && list & (1 << SP) == 0)
        .then_some(list)
}

pub(super) fn lift(mode: ArmMode, bytes: &[u8], record: &InstructionRecord) -> Option<Lifted> {
    let (ArmMode::Arm, &[b0, b1, b2, b3]) = (mode, bytes) else {
        return None;
    };
    let word = u32::from_le_bytes([b0, b1, b2, b3]);
    let next = u64::from((record.address as u32).wrapping_add(4));
    let continues = record.flow == "next" && record.successors[..] == [next];
    if let Some(list) = push_with_pc(word) {
        return continues.then(|| push(list));
    }
    if let Some((rd, immediate)) = move_top(word) {
        return continues.then(|| {
            (
                LiftStatus::Exact,
                vec![Effect::Write {
                    destination: Location::Register {
                        slice: register(rd),
                    },
                    value: binary(
                        BinaryOp::Or,
                        binary(BinaryOp::And, read(rd), constant(0xffff), 32),
                        constant(immediate << 16),
                        32,
                    ),
                    zero_extend_upper: false,
                }],
            )
        });
    }
    if word == arm32::A32_NOP {
        return continues.then(|| (LiftStatus::Exact, Vec::new()));
    }
    if let Some(load) = arm32::a32_apcs_return(word) {
        // A conditional return is a branch of the graph to another return.
        return (load.condition == 14 && record.flow == "return" && record.successors.is_empty())
            .then(|| (LiftStatus::Exact, loads(load, true)));
    }
    let load = arm32::a32_apcs_restore(word).filter(|load| load.base == SP)?;
    continues.then(|| (LiftStatus::Exact, loads(load, false)))
}

fn push(list: u16) -> Lifted {
    let bytes = list.count_ones() * 4;
    let Location::Memory { address: start, .. } = memory(SP, -i64::from(bytes)) else {
        unreachable!("memory helper produces a memory location");
    };
    let mut values: Vec<_> = (0..PC)
        .filter(|reg| list & (1 << reg) != 0)
        .map(read)
        .collect();
    values.push(pc_word());
    (
        LiftStatus::Exact,
        vec![
            Effect::StoreWords32 {
                address: start,
                values,
            },
            Effect::Write {
                destination: Location::Register {
                    slice: register(SP),
                },
                value: binary(BinaryOp::Subtract, read(SP), constant(bytes), 32),
                zero_extend_upper: false,
            },
        ],
    )
}

/// The word a store of the PC writes: a read of `ARM32_PC_STORE`.
fn pc_word() -> Value {
    read_location(Location::Register {
        slice: RegisterSlice {
            root: ARM32_PC_STORE.into(),
            low_bit: 0,
            bits: 32,
        },
    })
}

/// What a profiling entry may change besides what [`profiling_call`]
/// writes: `registers` are unknown after the call.
fn clobbers(registers: &[u32]) -> Effect {
    Effect::BoundedOpaque {
        reason: ARM32_PROFILING_CLOBBER.to_owned(),
        registers: registers
            .iter()
            .map(|&number| register(number).root.to_string())
            .collect(),
        segment_bases: Vec::new(),
        flags: false,
        direction_flag: false,
        memory: false,
    }
}

fn loads(load: ApcsLoad, returns: bool) -> Vec<Effect> {
    let mut effects = Vec::with_capacity(load.list.count_ones() as usize);
    let mut offset = load.start();
    for reg in (0..PC).filter(|reg| load.list & (1 << reg) != 0) {
        effects.push(Effect::Write {
            destination: Location::Register {
                slice: register(reg),
            },
            value: read_location(memory(load.base, offset)),
            zero_extend_upper: false,
        });
        offset += 4;
    }
    if returns {
        effects.push(Effect::Arm32Return {
            target: read_location(memory(load.base, offset)),
        });
    }
    effects
}

/// A call to the profiling entry of code compiled with `-pg`, in either
/// instruction set. None of the entries reads or changes R0 to R3, so the
/// function's arguments pass it untouched, and none returns a value.
///
/// - `__gnu_mcount_nc` is called after `PUSH {lr}` and returns with that
///   word popped into LR: LR takes the word at SP and SP moves up by 4.
/// - `__gnu_mcount` and `mcount` are called with the frame already made
///   and leave the stack as it was. They return to the address the call
///   left in LR, and LR is theirs to change on the way: it is unknown
///   after the call.
///
/// Either may change IP, which is unknown after the call too
/// ([`clobbers`]). Compiled code reads neither register after the call
/// without writing it first.
pub(super) fn profiling_call(entry: ProfilingEntry) -> Lifted {
    let effects = match entry {
        ProfilingEntry::PopsLink => vec![
            Effect::Write {
                destination: Location::Register {
                    slice: register(LR),
                },
                value: read_location(memory(SP, 0)),
                zero_extend_upper: false,
            },
            Effect::Write {
                destination: Location::Register {
                    slice: register(SP),
                },
                value: binary(BinaryOp::Add, read(SP), constant(4), 32),
                zero_extend_upper: false,
            },
            clobbers(&[IP]),
        ],
        ProfilingEntry::Plain => vec![clobbers(&[IP, LR])],
    };
    (LiftStatus::Exact, effects)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{Flow, RecordBytes};
    use crate::ir::{ARM32_INDIRECT_IR_SCHEMA_VERSION, InstructionIr};

    const ADDRESS: u64 = 0x8000;

    fn record(word: u32, flow: &'static str, successors: &[u64]) -> InstructionRecord {
        let hex: String = word
            .to_le_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        InstructionRecord {
            address: ADDRESS,
            size: 4,
            bytes: RecordBytes::from_hex(&hex).unwrap(),
            text: String::new(),
            flow: Flow::from_static(flow),
            successors: successors.iter().copied().collect(),
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    fn lifted(word: u32, flow: &'static str, successors: &[u64], layer: bool) -> InstructionIr {
        super::super::lift_record_with(
            &record(word, flow, successors),
            ArmMode::Arm,
            ARM32_INDIRECT_IR_SCHEMA_VERSION,
            true,
            layer,
        )
    }

    /// A lift as its status and effects, to compare two lifts.
    fn parts(ir: InstructionIr) -> (LiftStatus, Vec<Effect>) {
        (ir.status, ir.effects)
    }

    fn load(rt: u32, base: u32, displacement: i64) -> Effect {
        Effect::Write {
            destination: Location::Register {
                slice: register(rt),
            },
            value: read_location(memory(base, displacement)),
            zero_extend_upper: false,
        }
    }

    #[test]
    fn push_with_the_pc_stores_every_listed_word_and_moves_sp() {
        // push {r4, r5, fp, ip, lr, pc}
        let ir = lifted(0xe92d_d830, "next", &[ADDRESS + 4], true);
        assert_eq!(ir.status, LiftStatus::Exact);
        let [Effect::StoreWords32 { address, values }, writeback] = ir.effects.as_slice() else {
            panic!("unexpected effects: {:?}", ir.effects);
        };
        assert_eq!(address.base, Some(register(SP)));
        assert_eq!(address.displacement, -24);
        // The word of the PC, at SP - 4, is a value the function does not
        // know: no constant, and no register of the core.
        assert_eq!(
            *values,
            [read(4), read(5), read(11), read(12), read(LR), pc_word()]
        );
        assert_eq!(
            pc_word(),
            read_location(Location::Register {
                slice: RegisterSlice {
                    root: "arm_pc_store".into(),
                    low_bit: 0,
                    bits: 32,
                },
            })
        );
        assert!((0..16).all(|number| read(number) != pc_word()));
        assert_eq!(
            *writeback,
            Effect::Write {
                destination: Location::Register {
                    slice: register(SP)
                },
                value: binary(BinaryOp::Subtract, read(SP), constant(24), 32),
                zero_extend_upper: false,
            }
        );
        // Without the layer the list is refused, as before.
        let before = lifted(0xe92d_d830, "next", &[ADDRESS + 4], false);
        assert_ne!(before.status, LiftStatus::Exact);
        // SP in the list, a condition, or a record that does not continue.
        for (word, flow, successors) in [
            (0xe92d_f800_u32, "next", &[ADDRESS + 4][..]),
            (0x092d_d800, "next", &[ADDRESS + 4]),
            (0xe92d_d800, "next", &[ADDRESS + 8]),
            (0xe92d_d800, "opaque", &[]),
        ] {
            assert_eq!(
                parts(lifted(word, flow, successors, true)),
                parts(lifted(word, flow, successors, false)),
                "{word:08x} {flow}"
            );
        }
    }

    #[test]
    fn frame_returns_load_from_the_base_as_it_was() {
        // ldm sp, {r4, r5, fp, sp, pc}
        let ir = lifted(0xe89d_a830, "return", &[], true);
        assert_eq!(ir.status, LiftStatus::Exact);
        assert_eq!(
            ir.effects,
            [
                load(4, SP, 0),
                load(5, SP, 4),
                load(11, SP, 8),
                load(SP, SP, 12),
                Effect::Arm32Return {
                    target: read_location(memory(SP, 16))
                },
            ]
        );
        // ldmdb fp, {r4, fp, sp, pc}
        let ir = lifted(0xe91b_a810, "return", &[], true);
        assert_eq!(ir.status, LiftStatus::Exact);
        assert_eq!(
            ir.effects,
            [
                load(4, 11, -16),
                load(11, 11, -12),
                load(SP, 11, -8),
                Effect::Arm32Return {
                    target: read_location(memory(11, -4))
                },
            ]
        );
        // The graph of an earlier analyzer records an indirect branch: the
        // layer leaves it as it was, and so does a lift without the layer.
        for word in [0xe89d_a830_u32, 0xe91b_a810] {
            assert_eq!(
                parts(lifted(word, "indirect_branch", &[], true)),
                parts(lifted(word, "indirect_branch", &[], false))
            );
            assert_ne!(lifted(word, "return", &[], false).status, LiftStatus::Exact);
        }
    }

    #[test]
    fn a_conditional_frame_return_branches_to_the_recorded_return() {
        // ldmle sp, {fp, sp, pc}; the graph's return site is 0x8020.
        let ir = lifted(
            0xd89d_a800,
            "conditional_branch",
            &[0x8020, ADDRESS + 4],
            true,
        );
        assert_eq!(ir.status, LiftStatus::Exact);
        assert_eq!(
            ir.effects,
            [Effect::Arm32Branch {
                target: 0x8020,
                condition: crate::ir::Arm32Condition::Nzcv { code: 13 },
            }]
        );
        assert_ne!(
            lifted(
                0xd89d_a800,
                "conditional_branch",
                &[0x8020, ADDRESS + 4],
                false
            )
            .status,
            LiftStatus::Exact
        );
    }

    #[test]
    fn a_frame_restore_before_a_tail_call_continues() {
        // ldm sp, {fp, sp, lr}
        let ir = lifted(0xe89d_6800, "next", &[ADDRESS + 4], true);
        assert_eq!(ir.status, LiftStatus::Exact);
        assert_eq!(
            ir.effects,
            [load(11, SP, 0), load(SP, SP, 4), load(LR, SP, 8)]
        );
        // ldmdb fp, {fp, sp, lr} is a block transfer with or without the
        // layer.
        let block = lifted(0xe91b_6800, "next", &[ADDRESS + 4], false);
        assert_eq!(block.status, LiftStatus::Exact);
        assert_eq!(
            block.effects,
            [load(11, 11, -12), load(SP, 11, -8), load(LR, 11, -4)]
        );
        assert_eq!(
            parts(lifted(0xe91b_6800, "next", &[ADDRESS + 4], true)),
            parts(block)
        );
    }

    #[test]
    fn move_top_keeps_the_low_half_and_the_hint_does_nothing() {
        // movt r3, #0xabcd
        let ir = lifted(0xe34a_3bcd, "next", &[ADDRESS + 4], true);
        assert_eq!(ir.status, LiftStatus::Exact);
        assert_eq!(
            ir.effects,
            [Effect::Write {
                destination: Location::Register { slice: register(3) },
                value: binary(
                    BinaryOp::Or,
                    binary(BinaryOp::And, read(3), constant(0xffff), 32),
                    constant(0xabcd_0000),
                    32,
                ),
                zero_extend_upper: false,
            }]
        );
        assert_ne!(
            lifted(0xe34a_3bcd, "next", &[ADDRESS + 4], false).status,
            LiftStatus::Exact
        );
        let hint = lifted(arm32::A32_NOP, "next", &[ADDRESS + 4], true);
        assert_eq!((hint.status, hint.effects), (LiftStatus::Exact, Vec::new()));
        // A condition, the PC, or a record that does not continue.
        for (word, flow, successors) in [
            (0x134a_3bcd_u32, "next", &[ADDRESS + 4][..]),
            (0xe34a_fbcd, "next", &[ADDRESS + 4]),
            (0xe34a_3bcd, "opaque", &[]),
            (0x1320_f000, "next", &[ADDRESS + 4]),
            (arm32::A32_NOP, "invalid", &[]),
        ] {
            assert_eq!(
                parts(lifted(word, flow, successors, true)),
                parts(lifted(word, flow, successors, false)),
                "{word:08x} {flow}"
            );
        }
    }

    #[test]
    fn only_frame_words_are_words_of_the_layer() {
        for word in [
            arm32::A32_NOP,
            0xe340_0000,
            0xe92d_d800_u32,
            0xe92d_dff0,
            0xe89d_a800,
            0x089d_a800,
            0xe91b_a800,
            0xd91b_aff0,
            0xe89d_6800,
        ] {
            assert!(word_of_layer(word), "{word:08x}");
        }
        for word in [
            0xe92d_4800_u32, // push {fp, lr}
            0xe8bd_8800,     // pop {fp, pc}
            0xe8bd_a800,     // ldm sp!, {fp, sp, pc}
            0xe89d_8800,     // ldm sp, {fp, pc}
            0xe89d_b800,     // ldm sp, {fp, ip, sp, pc}
            0xe89d_e800,     // ldm sp, {fp, sp, lr, pc}
            0xe8dd_a800,     // ldm sp, {fp, sp, pc}^
            0xe99d_a800,     // ldmib sp, {fp, sp, pc}
            0xe81b_a800,     // ldmda fp, {fp, sp, pc}
            0xe91b_6800,     // ldmdb fp, {fp, sp, lr}
            0xf89d_a800,     // unconditional space
            0xe894_a800,     // ldm r4, {fp, sp, pc}
            0xe300_3bcd,     // movw r3, #0xbcd
            0xe340_f000,     // movt pc, #0
            0xe320_f001,     // yield
        ] {
            assert!(!word_of_layer(word), "{word:08x}");
        }
    }

    #[test]
    fn profiling_entries_leave_the_argument_registers_alone() {
        let unknown = |registers: &[&str]| Effect::BoundedOpaque {
            reason: ARM32_PROFILING_CLOBBER.to_owned(),
            registers: registers.iter().map(|root| (*root).to_owned()).collect(),
            segment_bases: Vec::new(),
            flags: false,
            direction_flag: false,
            memory: false,
        };
        // `__gnu_mcount_nc` pops the pushed word into LR; IP is unknown.
        let (status, effects) = profiling_call(ProfilingEntry::PopsLink);
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!(
            effects,
            [
                load(LR, SP, 0),
                Effect::Write {
                    destination: Location::Register {
                        slice: register(SP)
                    },
                    value: binary(BinaryOp::Add, read(SP), constant(4), 32),
                    zero_extend_upper: false,
                },
                unknown(&["arm_r12"]),
            ]
        );
        // `mcount` leaves the stack; IP and LR are unknown, and no exact
        // value is written to either.
        assert_eq!(
            profiling_call(ProfilingEntry::Plain),
            (LiftStatus::Exact, vec![unknown(&["arm_r12", "arm_r14"])])
        );
        // Neither writes or clobbers an argument register or memory.
        for entry in [ProfilingEntry::PopsLink, ProfilingEntry::Plain] {
            for effect in profiling_call(entry).1 {
                match effect {
                    Effect::Write {
                        destination: Location::Register { slice },
                        ..
                    } => assert!(slice == register(LR) || slice == register(SP)),
                    Effect::BoundedOpaque {
                        registers, memory, ..
                    } => {
                        assert!(!memory);
                        assert!(registers.iter().all(|root| root != "arm_r0"
                            && root != "arm_r1"
                            && root != "arm_r2"
                            && root != "arm_r3"));
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
    }
}
