use std::collections::BTreeMap;

use iced_x86::FlowControl;

use super::{
    CallConvention, ControlTarget, Effect, InstructionIr, LiftStatus, Location,
    MIPS_HI_LO_IR_SCHEMA_VERSION, MIPS_O32_IR_SCHEMA_VERSION, MipsPredicate, RegisterSlice, Value,
    decode_hex_into, opaque,
};
use crate::analysis::{
    Block, FunctionGraph, InstructionRecord, MIPS_BEFORE_SLOT, MIPS_LOCAL_CALL, MIPS_SLOT_END,
};
use crate::mips::{self, BranchCondition, Control, Decoded};
use crate::mips_ir::{self, constant32, read_gpr, write_gpr};

const LEFT: &str = "mips_latched_left";
const RIGHT: &str = "mips_latched_right";
const TARGET: &str = "mips_latched_target";

pub(super) fn decoded_graph(graph: &FunctionGraph) -> BTreeMap<u64, Decoded> {
    graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter_map(|record| {
            let mut raw = [0; 4];
            if record.size != 4 || decode_hex_into(&record.bytes, &mut raw) != Some(4) {
                return None;
            }
            mips::decode(record.address, &raw).map(|instruction| (record.address, instruction))
        })
        .collect()
}

pub(super) fn lift_block(
    image: &BTreeMap<u64, Decoded>,
    block: &Block,
    schema_version: u32,
) -> Vec<InstructionIr> {
    let mut lifted = Vec::with_capacity(block.instructions.len());
    let mut records = block.instructions.iter().peekable();
    while let Some(record) = records.next() {
        if matches!(record.flow.as_str(), MIPS_BEFORE_SLOT | MIPS_LOCAL_CALL)
            && let Some(slot) = records.peek()
            && slot.flow == MIPS_SLOT_END
            && record.address.checked_add(4) == Some(slot.address)
        {
            let slot = records.next().expect("peeked delay slot");
            lifted.extend(lift_transfer(record, slot, image, schema_version));
        } else {
            lifted.push(lift_scalar(
                record,
                image,
                &record.successors,
                schema_version,
            ));
        }
    }
    lifted
}

fn instruction(
    record: &InstructionRecord,
    status: LiftStatus,
    effects: Vec<Effect>,
) -> InstructionIr {
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn scratch(root: &str) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: root.into(),
            low_bit: 0,
            bits: 32,
        },
    }
}

fn latch(root: &str, register: u8) -> Effect {
    Effect::Write {
        destination: scratch(root),
        value: read_gpr(register),
        zero_extend_upper: false,
    }
}

/// Whether `effect` keeps the return address for the return behind the delay
/// slot, as `jr $ra` does.
pub(crate) fn keeps_return_address(effect: &Effect) -> bool {
    *effect == latch(TARGET, 31)
}

fn latched(root: &str) -> Value {
    Value::Read {
        location: Box::new(scratch(root)),
    }
}

fn is_scalar(instruction: &Decoded) -> bool {
    instruction.control.is_none() && instruction.flow == FlowControl::Next
}

fn lift_scalar(
    record: &InstructionRecord,
    image: &BTreeMap<u64, Decoded>,
    immediate: &[u64],
    schema_version: u32,
) -> InstructionIr {
    let Some(decoded) = image.get(&record.address) else {
        return opaque(record, "unrecognized MIPS-I instruction");
    };
    if !is_scalar(decoded) || !matches!(record.flow.as_str(), "next" | MIPS_SLOT_END) {
        return opaque(
            record,
            "MIPS-I instruction has no modeled execution context",
        );
    }
    if let Some(register) = decoded.delayed_write {
        let mask = mips::register_mask(register);
        if mask != 0
            && (immediate.is_empty()
                || immediate.iter().any(|address| {
                    image
                        .get(address)
                        .is_none_or(|next| (next.reads | next.writes) & mask != 0)
                }))
        {
            return opaque(record, "MIPS-I load-delay dependency or unknown successor");
        }
    }
    let (status, effects) = mips_ir::lift(decoded, schema_version >= MIPS_HI_LO_IR_SCHEMA_VERSION);
    instruction(record, status, effects)
}

fn lift_transfer(
    record: &InstructionRecord,
    slot: &InstructionRecord,
    image: &BTreeMap<u64, Decoded>,
    schema_version: u32,
) -> [InstructionIr; 2] {
    let incomplete = |reason| {
        [
            opaque(record, reason),
            lift_scalar(slot, image, &slot.successors, schema_version),
        ]
    };
    let Some(decoded) = image.get(&record.address) else {
        return incomplete("unrecognized MIPS-I delay transfer");
    };
    let Some(control) = decoded.control else {
        return incomplete("MIPS-I delay pair has no control instruction");
    };
    if !image.get(&slot.address).is_some_and(is_scalar) {
        return incomplete("MIPS-I delay slot does not have a normal continuation");
    }
    // A returning call's fallthrough is not the immediate destination.
    let is_call = matches!(decoded.flow, FlowControl::Call | FlowControl::IndirectCall);
    let mut after = lift_scalar(
        slot,
        image,
        if is_call { &[] } else { &slot.successors },
        schema_version,
    );
    let mut before = Vec::new();
    let (mut commit, link) = match control {
        Control::Direct { link } => {
            let Some(address) = decoded.target else {
                return incomplete("MIPS-I direct transfer target is unavailable");
            };
            let target = ControlTarget::Direct { address };
            let effect = if link.is_some() {
                Effect::Call { target }
            } else {
                Effect::Branch {
                    target,
                    condition: None,
                }
            };
            (effect, link)
        }
        Control::Indirect { register, link } => {
            before.push(latch(TARGET, register));
            let value = latched(TARGET);
            let effect = match decoded.flow {
                FlowControl::Return => Effect::MipsReturn { target: value },
                FlowControl::IndirectCall => Effect::Call {
                    target: ControlTarget::Indirect { value },
                },
                _ => Effect::Branch {
                    target: ControlTarget::Indirect { value },
                    condition: None,
                },
            };
            (effect, link)
        }
        Control::Conditional {
            condition,
            link: None,
        } => {
            let Some(target) = decoded.target else {
                return incomplete("MIPS-I conditional target is unavailable");
            };
            let (predicate, lhs, rhs) = match condition {
                BranchCondition::Equal(a, b) => (MipsPredicate::Eq, a, b),
                BranchCondition::NotEqual(a, b) => (MipsPredicate::Ne, a, b),
                BranchCondition::LessThanZero(a) => (MipsPredicate::Lt, a, 0),
                BranchCondition::GreaterEqualZero(a) => (MipsPredicate::Ge, a, 0),
                BranchCondition::LessEqualZero(a) => (MipsPredicate::Le, a, 0),
                BranchCondition::GreaterThanZero(a) => (MipsPredicate::Gt, a, 0),
            };
            before.extend([latch(LEFT, lhs), latch(RIGHT, rhs)]);
            (
                Effect::MipsBranch {
                    target,
                    predicate,
                    left: latched(LEFT),
                    right: Box::new(latched(RIGHT)),
                },
                None,
            )
        }
        Control::Coprocessor { .. } => {
            return incomplete("MIPS-I has no modeled coprocessor branch predicate");
        }
        Control::Conditional { link: Some(_), .. } => {
            return incomplete("MIPS-I conditional link and call ABI are unmodeled");
        }
    };
    if let Some(link) =
        link.and_then(|reg| write_gpr(reg, constant32((record.address as u32).wrapping_add(8))))
    {
        before.push(link);
    }
    if is_call {
        if schema_version >= MIPS_O32_IR_SCHEMA_VERSION
            && record.flow == MIPS_LOCAL_CALL
            && link == Some(31)
            && (after.status == LiftStatus::Exact || super::mips_divide_partial(&after))
            && after
                .effects
                .iter()
                .all(|effect| matches!(effect, Effect::Write { .. } | Effect::Nop))
            && image
                .get(&slot.address)
                .is_some_and(|decoded| decoded.writes & mips::register_mask(31) == 0)
            && let Effect::Call {
                target: ControlTarget::Direct { address },
            } = commit
        {
            commit = Effect::AbiCall {
                target: ControlTarget::Direct { address },
                convention: CallConvention::MipsO32,
                link_address: Some(u64::from((record.address as u32).wrapping_add(8))),
                go_evidence: None,
            };
        } else {
            after.status = LiftStatus::Partial;
            after.effects.push(Effect::Opaque {
                reason: "MIPS-I call ABI and effects after the delay slot are unmodeled".to_owned(),
            });
        }
    }
    after.effects.insert(
        0,
        Effect::MipsDelaySlot {
            transfer_address: record.address,
        },
    );
    after.effects.push(commit);
    [instruction(record, LiftStatus::Exact, before), after]
}
