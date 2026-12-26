//! A32 forms that earlier releases leave partial, under the 0.2.5 output
//! generation (`PassSet::ARM32_PREDICATED_EFFECTS`), IR schema 61 only.
//!
//! - An instruction with a condition whose effects no value select can
//!   express, because it reads or writes memory, calls, or writes FPSCR
//!   state (`LDRNE`, `STRNE`, `LDMNE`, `VLDRNE`, `VSTRNE`, `BLNE`): the
//!   block is split at the instruction. A branch on the condition, read
//!   from the flags before the instruction, guards a block that holds the
//!   effects the same word has with the condition always. A failed
//!   condition so reads no memory, writes no memory and moves no base
//!   register. Consecutive instructions with this condition or its inverse
//!   share the one branch, as long as none of them writes the flags. A
//!   branch of the program right behind them that asks the same question
//!   (`VLDREQ d0, [sp]; BNE 1f`) is answered already: each side goes on
//!   where the branch leads it.
//! - A predicated data-processing instruction that sets the flags
//!   (`CMPNE`, `SUBSNE`): its result as a select and its flags as
//!   `Effect::Arm32GuardedFlags`, as a Thumb IT block has them.
//! - `BX Rm` with Rm other than LR and PC: a branch to the code pointer Rm
//!   holds. Bit 0 of the pointer selects the instruction set, as it does
//!   for `BLX Rm` and for a function pointer in C, so the pointer is the
//!   exact target. Whether the branch is a tail call is decided later.
//! - `STRD`: one store of two words, not two stores of one instruction.
//! - The data processing of `arm32_carry_ir`: `ADC`, `SBC`, `RSC`, `ORRS`,
//!   operands shifted by a register, and flags with the shifter's carry.
//!
//! A call under a condition right after `push {lr}` in a function with an
//! APCS frame, which saved LR already, stays partial: that is how the
//! profiling entry `__gnu_mcount_nc` is called, which pops the word and
//! keeps R0 to R3, so it is no call of the procedure call standard.
//!
//! Every form is the lift of the unconditional word (`lift_record_with`),
//! so a word that stays unmodeled with the condition always stays partial
//! with any other. Of Thumb code only the data processing is changed.

use super::super::{IrBlock, decode_hex_into};
use super::{
    Arm32Condition, ArmMode, ControlTarget, Effect, InstructionIr, InstructionRecord, LiftStatus,
    Location, SelectCondition, Value, carry, guard_thumb_flags, lift_record_with, read_location,
    thumb_it_register_value,
};
use crate::analysis::RecordBytes;
use crate::ir::{ARM32_INDIRECT_IR_SCHEMA_VERSION, Arm32FloatOp};

const ALWAYS: u8 = 14;
const LR: u32 = 14;
const PC: u32 = 15;

/// `push {lr}` (`str lr, [sp, #-4]!`), with nothing else.
pub(in crate::ir) fn pushes_lr(record: &InstructionRecord) -> bool {
    word_of(record) == Some(0xe52d_e004)
}

/// How the layer lifts one record.
pub(in crate::ir) struct Predicated {
    pub(in crate::ir) ir: InstructionIr,
    /// The effects are those of the word with the condition always, and
    /// must run only under the record's condition ([`split_block`]).
    pub(in crate::ir) guarded: bool,
}

fn word_of(record: &InstructionRecord) -> Option<u32> {
    let mut bytes = [0; 4];
    (record.thumb_it.is_none() && decode_hex_into(&record.bytes, &mut bytes) == Some(4))
        .then(|| u32::from_le_bytes(bytes))
}

fn condition(word: u32) -> u8 {
    (word >> 28) as u8
}

fn next_of(record: &InstructionRecord) -> u64 {
    u64::from((record.address as u32).wrapping_add(record.size))
}

/// The lift of `record` as if its condition were always, with the bytes
/// of the record itself.
fn unconditional(
    record: &InstructionRecord,
    word: u32,
    schema: u32,
    apcs_frames: bool,
) -> Option<InstructionIr> {
    let mut always = record.clone();
    let word = word & 0x0fff_ffff | u32::from(ALWAYS) << 28;
    let hex: String = word
        .to_le_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    always.bytes = RecordBytes::from_hex(&hex)?;
    let mut ir = lift_record_with(&always, ArmMode::Arm, schema, false, apcs_frames);
    if let Some(carried) = carry::lift(&always, ArmMode::Arm, &ir) {
        ir = carried;
    }
    pair_store(word, &mut ir);
    ir.bytes = record.bytes.as_str().into();
    Some(ir)
}

/// The lift of the A32 `record` under the layer, where it differs from
/// `lifted`, the lift without it. `block_successors` are those of the
/// record's block when it is the last instruction there; `after_lr_push`
/// says that [`pushes_lr`] holds for the record before it in a function
/// with an APCS frame.
pub(in crate::ir) fn lift(
    record: &InstructionRecord,
    lifted: &InstructionIr,
    block_successors: Option<&[u64]>,
    after_lr_push: bool,
    schema: u32,
    apcs_frames: bool,
) -> Option<Predicated> {
    let word = word_of(record)?;
    if schema < ARM32_INDIRECT_IR_SCHEMA_VERSION {
        return None;
    }
    let plain = |ir| Predicated { ir, guarded: false };
    if condition(word) == ALWAYS {
        if let Some(ir) = carry::lift(record, ArmMode::Arm, lifted) {
            return Some(plain(ir));
        }
        let mut ir = lifted.clone();
        return (pair_store(word, &mut ir) || register_branch(word, record, &mut ir))
            .then(|| plain(ir));
    }
    let next = [next_of(record)];
    if condition(word) > ALWAYS
        || lifted.status == LiftStatus::Exact
        || !matches!(record.flow.as_str(), "next" | "call" | "indirect_call")
        || record.successors[..] != next
        || block_successors.is_some_and(|successors| successors != next)
    {
        return None;
    }
    let mut ir = unconditional(record, word, schema, apcs_frames)?;
    if record.flow != "next" {
        // The call and the reason its link register, execution mode and ABI
        // are open, which the image's convention settles.
        let call = matches!(
            ir.effects.as_slice(),
            [Effect::Call { .. }, Effect::Opaque { .. }]
        );
        return (call && !after_lr_push).then_some(Predicated { ir, guarded: true });
    }
    if ir.status != LiftStatus::Exact {
        return None;
    }
    if ir
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::Flags { .. }))
    {
        ir.effects = ir
            .effects
            .iter()
            .map(|effect| select(effect, condition(word)))
            .collect::<Option<_>>()?;
        return Some(plain(ir));
    }
    (!ir.effects.is_empty() && ir.effects.iter().all(can_be_guarded))
        .then_some(Predicated { ir, guarded: true })
}

/// Effects whose whole state change a branch around them prevents, and
/// that leave NZCV alone.
fn can_be_guarded(effect: &Effect) -> bool {
    match effect {
        Effect::Write { .. }
        | Effect::StorePair { .. }
        | Effect::StoreWords32 { .. }
        | Effect::DiscardLoad { .. } => true,
        Effect::Arm32Float { op, .. } => *op != Arm32FloatOp::TransferFlags,
        _ => false,
    }
}

/// A register write or flag effect under a condition, as values.
fn select(effect: &Effect, code: u8) -> Option<Effect> {
    match effect {
        Effect::Write {
            destination: destination @ Location::Register { .. },
            value,
            zero_extend_upper: false,
        } if thumb_it_register_value(value) => Some(Effect::Write {
            destination: destination.clone(),
            value: Value::Select {
                condition: SelectCondition::Arm32 { code },
                when_true: Box::new(value.clone()),
                when_false: Box::new(read_location(destination.clone())),
                bits: 32,
            },
            zero_extend_upper: false,
        }),
        effect => guard_thumb_flags(effect, code),
    }
}

/// `STRD` in any addressing mode: `cond 000 P U I W 0 Rn Rt .... 1111 ....`.
fn is_pair_store(word: u32) -> bool {
    word & 0x0e10_00f0 == 0x0000_00f0
}

/// Make the two word stores of an `STRD` one effect.
fn pair_store(word: u32, ir: &mut InstructionIr) -> bool {
    if !is_pair_store(word) || ir.status != LiftStatus::Exact {
        return false;
    }
    let [
        Effect::Write {
            destination: Location::Memory { address, bits: 32 },
            value: low,
            ..
        },
        Effect::Write {
            destination: Location::Memory { bits: 32, .. },
            value: high,
            ..
        },
        rest @ ..,
    ] = ir.effects.as_slice()
    else {
        return false;
    };
    let mut effects = vec![Effect::StoreWords32 {
        address: address.clone(),
        values: vec![low.clone(), high.clone()],
    }];
    effects.extend_from_slice(rest);
    ir.effects = effects;
    true
}

/// `BX Rm`, always, with Rm other than LR (a return) and PC.
fn is_register_branch(word: u32) -> bool {
    word & 0xffff_fff0 == 0xe12f_ff10 && !matches!(word & 15, LR | PC)
}

/// Make the partial lift of a `BX Rm` exact: its target is the pointer Rm.
fn register_branch(word: u32, record: &InstructionRecord, ir: &mut InstructionIr) -> bool {
    if !is_register_branch(word) || record.flow != "indirect_branch" {
        return false;
    }
    let [
        branch @ Effect::Branch {
            target: ControlTarget::Indirect { .. },
            condition: None,
        },
        Effect::Opaque { .. },
    ] = ir.effects.as_slice()
    else {
        return false;
    };
    ir.effects = vec![branch.clone()];
    ir.status = LiftStatus::Exact;
    true
}

/// One instruction of a run that a branch on its condition can guard.
struct Member {
    condition: u8,
    /// The effects with the condition always, where `block` holds selects.
    always: Option<InstructionIr>,
    /// Nothing after it belongs to its run: a call, whose callee leaves the
    /// flags unknown, or an instruction that does not go on.
    last: bool,
}

/// Whether the instruction ends the path it runs on: a BIOS call of a Game
/// Boy Advance ROM that restarts the console.
fn ends_path(instruction: &InstructionIr) -> bool {
    matches!(
        instruction.effects.as_slice(),
        [Effect::Arm32System { name, .. }] if crate::gba::is_reset_effect(name)
    )
}

/// The branch of the program behind a run, whose way each side of the run
/// knows.
struct Decided {
    /// The side of the run on which the branch is taken.
    taken: usize,
    /// The branch as that side meets it: always.
    branch: InstructionIr,
    target: u64,
    next: u64,
}

/// The branch `record`, right behind a run on the condition `held` and its
/// inverse, where it is on one of the two as well and ends a block with the
/// `successors` it names. `lifted` is its lift.
fn decided(
    record: &InstructionRecord,
    lifted: &InstructionIr,
    successors: &[u64],
    held: u8,
) -> Option<Decided> {
    let [
        Effect::Arm32Branch {
            target,
            condition: Arm32Condition::Nzcv { code },
        },
    ] = lifted.effects.as_slice()
    else {
        return None;
    };
    let (target, next) = (*target, next_of(record));
    let ways = successors == [target, next] || successors == [next, target];
    if lifted.status != LiftStatus::Exact || code >> 1 != held >> 1 || !ways || target == next {
        return None;
    }
    let mut branch = lifted.clone();
    branch.effects = vec![Effect::Branch {
        target: ControlTarget::Direct { address: target },
        condition: None,
    }];
    Some(Decided {
        taken: usize::from(*code != held),
        branch,
        target,
        next,
    })
}

/// The address of the block that holds the effects of the predicated
/// instruction at `address`: the middle of its word, where no A32
/// instruction and so no block of the graph starts.
fn body_start(address: u64) -> u64 {
    address + 2
}

/// Split the lifted `block` at its guarded instructions (`guarded`, by
/// index): each run of them becomes a branch to one or two blocks that
/// meet again after the run, or go where a branch behind it leads them
/// ([`Decided`]). Predicated register writes of the same or the inverse
/// condition inside a run move into those blocks with them.
pub(in crate::ir) fn split_block(
    records: &[InstructionRecord],
    block: IrBlock,
    guarded: &[bool],
    schema: u32,
    apcs_frames: bool,
) -> Vec<IrBlock> {
    let member = |index: usize| -> Option<Member> {
        let record = &records[index];
        let word = word_of(record)?;
        let condition = condition(word);
        if condition >= ALWAYS {
            return None;
        }
        if guarded[index] {
            return Some(Member {
                condition,
                always: None,
                last: record.flow != "next" || ends_path(&block.instructions[index]),
            });
        }
        if record.flow != "next" || block.instructions[index].status != LiftStatus::Exact {
            return None;
        }
        let always = unconditional(record, word, schema, apcs_frames)?;
        (always.status == LiftStatus::Exact
            && !always.effects.is_empty()
            && always.effects.iter().all(can_be_guarded))
        .then_some(Member {
            condition,
            always: Some(always),
            last: false,
        })
    };
    let mut blocks = Vec::new();
    let mut start = block.start;
    let mut current = Vec::new();
    let mut index = 0;
    while index < records.len() {
        // The run that starts here: one condition and its inverse, up to its
        // last member.
        let mut run = Vec::new();
        while let Some(member) = (index + run.len() < records.len())
            .then(|| member(index + run.len()))
            .flatten()
            .filter(|member| {
                run.first()
                    .is_none_or(|first: &Member| first.condition >> 1 == member.condition >> 1)
            })
        {
            let last = member.last;
            run.push(member);
            if last {
                break;
            }
        }
        let mut end = index + run.len();
        if !guarded[index..end].contains(&true) {
            let end = end.max(index + 1);
            current.extend_from_slice(&block.instructions[index..end]);
            index = end;
            continue;
        }
        let first = &records[index];
        let join = next_of(&records[end - 1]);
        let held = run[0].condition;
        // After a call the flags are the callee's.
        let known = run.last().is_some_and(|member| !member.last);
        let decided = (known && end + 1 == records.len())
            .then(|| {
                decided(
                    &records[end],
                    &block.instructions[end],
                    &block.successors,
                    held,
                )
            })
            .flatten();
        let mut sides = [Vec::new(), Vec::new()];
        for (offset, member) in run.into_iter().enumerate() {
            let side = usize::from(member.condition != held);
            sides[side].push(
                member
                    .always
                    .unwrap_or_else(|| block.instructions[index + offset].clone()),
            );
        }
        let mut exits = [join; 2];
        if let Some(decided) = decided {
            sides[decided.taken].push(decided.branch);
            exits = [decided.next; 2];
            exits[decided.taken] = decided.target;
            end += 1;
        }
        // The branch of the program alone has its own address.
        let start_of = |instruction: &InstructionIr| {
            if instruction.address == join {
                join
            } else {
                body_start(instruction.address)
            }
        };
        let otherwise = sides[1].first().map_or(exits[1], start_of);
        current.push(InstructionIr {
            address: first.address,
            size: 2,
            bytes: first.bytes.as_str().into(),
            status: LiftStatus::Exact,
            effects: vec![Effect::Arm32Branch {
                target: otherwise,
                condition: Arm32Condition::Nzcv { code: held ^ 1 },
            }],
            pe_import: None,
        });
        blocks.push(IrBlock {
            start,
            successors: vec![body_start(first.address), otherwise],
            instructions: std::mem::take(&mut current),
        });
        for (side, exit) in sides.into_iter().zip(exits) {
            if let Some(first) = side.first() {
                let ends = side.last().is_some_and(ends_path);
                blocks.push(IrBlock {
                    start: start_of(first),
                    successors: if ends { Vec::new() } else { vec![exit] },
                    instructions: side,
                });
            }
        }
        start = join;
        index = end;
    }
    // A run at the end of the block falls through to the graph's own next
    // block.
    if !current.is_empty() || blocks.is_empty() {
        blocks.push(IrBlock {
            start,
            successors: block.successors,
            instructions: current,
        });
    }
    blocks
}
