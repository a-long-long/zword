//! Scalar effects for verified A32 and T32 instruction encodings.

use iced_x86::FlowControl;

use super::{
    ARM32_CONTROL_IR_SCHEMA_VERSION, ARM32_INDIRECT_IR_SCHEMA_VERSION,
    ARM32_PARALLEL_IR_SCHEMA_VERSION, ARM32_TRANSFERS_IR_SCHEMA_VERSION,
    ARM32_WIDE_IR_SCHEMA_VERSION, Arm32Condition, Arm32SystemOp, BinaryOp, ControlTarget, Effect,
    EffectiveAddress, EffectiveAddressParts, FlagRule, InstructionIr, LiftStatus, Location,
    PackedBinaryOp, RegisterSlice, SelectCondition, THUMB_IT_IR_SCHEMA_VERSION, Value, binary,
    decode_hex_into, opaque, unsupported,
};
use crate::analysis::InstructionRecord;
use crate::arm32::{self, ArmMode, DecodeProfile, Decoded};
use crate::thumb_it::{ThumbItSlot, is_thumb_it_start};

#[path = "arm32_a32_memory_ir.rs"]
mod a32_memory;
#[path = "arm32_apcs_ir.rs"]
mod apcs;
#[path = "arm32_bit_ir.rs"]
mod bit;
#[path = "arm32_bitfield_ir.rs"]
mod bitfield;
#[path = "arm32_block_ir.rs"]
mod block;
#[path = "arm32_carry_ir.rs"]
pub(super) mod carry;
#[path = "arm32_float_ir.rs"]
mod float;
#[path = "arm32_indexed_ir.rs"]
mod indexed;
#[path = "arm32_indirect_ir.rs"]
mod indirect;
#[path = "arm32_multiply_ir.rs"]
mod multiply;
#[path = "arm32_narrow_ir.rs"]
mod narrow;
#[path = "arm32_packed_ir.rs"]
mod packed;
#[path = "arm32_predicated_ir.rs"]
pub(super) mod predicated;
#[path = "arm32_stack_ir.rs"]
mod stack;
#[path = "arm32_system_ir.rs"]
mod system;
#[path = "arm32_memory_ir.rs"]
mod transfers;
#[path = "arm32_vfp_ir.rs"]
mod vfp;
#[path = "arm32_wide_alu_ir.rs"]
mod wide_alu;

/// The effects a VFP instruction has without its condition
/// (`float::unconditional`).
pub(super) fn unconditional_float(
    mode: ArmMode,
    bytes: &[u8],
    address: u64,
) -> Option<Vec<Effect>> {
    float::unconditional(mode, bytes, address)
}

/// Whether schema 61 lifts the VFP word `word` (see `float::modeled`).
pub(super) fn vfp_modeled(mode: ArmMode, word: u32) -> bool {
    float::modeled(mode, word)
}

/// As [`lift_record_with`] without the Thumb coprocessor layer.
#[cfg(test)]
pub(super) fn lift_record(
    record: &InstructionRecord,
    mode: ArmMode,
    schema_version: u32,
) -> InstructionIr {
    lift_record_with(record, mode, schema_version, false, false)
}

/// Whether the APCS frame layer (semantic profile bit 97) lifts the A32
/// word `word` otherwise than a lift without it (see `apcs::word_of_layer`).
pub(super) fn apcs_frame_word(word: u32) -> bool {
    apcs::word_of_layer(word)
}

/// Whether `record` is the A32 frame restore that continues (`LDM sp,
/// {..., fp, sp, lr}`), which the layer lifts only in a function that
/// opens with an APCS frame push.
pub(super) fn apcs_frame_restore(record: &InstructionRecord) -> bool {
    let mut bytes = [0; 4];
    super::decode_hex_into(&record.bytes, &mut bytes) == Some(4)
        && arm32::a32_apcs_restore(u32::from_le_bytes(bytes)).is_some_and(|load| load.base == 13)
}

/// The effects of a call the graph names a profiling call, under the APCS
/// frame layer (see `apcs::profiling_call`).
pub(super) fn profiling_call(entry: crate::analysis::ProfilingEntry) -> Lifted {
    apcs::profiling_call(entry)
}

/// `thumb_coprocessors` is the Thumb coprocessor layer (semantic profile
/// bit 85): a 32-bit Thumb word of the coprocessor, floating-point and
/// Advanced SIMD space (first halfword 0xEC00 to 0xEFFF) is no
/// shifted-register operation (`wide_alu::family`), and `MCR`, `MRC` and
/// `CDP` on a coprocessor other than 10 and 11 are the effects the A32
/// forms are (`system::lift_thumb_coprocessor`). Every lift without the
/// layer keeps its effects.
///
/// `apcs_frames` is the APCS frame layer (semantic profile bit 97): the
/// A32 frame words of `arm32_apcs_ir` are lifted where the graph recorded
/// them as the APCS analyzer does. Every lift without the layer, and every
/// other word, keeps its effects.
pub(super) fn lift_record_with(
    record: &InstructionRecord,
    mode: ArmMode,
    schema_version: u32,
    thumb_coprocessors: bool,
    apcs_frames: bool,
) -> InstructionIr {
    let loose_families = !thumb_coprocessors;
    let mut bytes = [0; 4];
    let Some(length @ (2 | 4)) = decode_hex_into(&record.bytes, &mut bytes) else {
        return opaque(record, "invalid ARM32 source byte encoding");
    };
    let bytes = &bytes[..length];
    let enable_transfers = schema_version >= ARM32_TRANSFERS_IR_SCHEMA_VERSION;
    let enable_wide = schema_version >= ARM32_WIDE_IR_SCHEMA_VERSION;
    let enable_parallel = schema_version >= ARM32_PARALLEL_IR_SCHEMA_VERSION;
    let enable_float = schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION;
    // Schema 61 reads an A32 coprocessor, `SVC` or media word the way the
    // current ELF analysis decoded it, where its graph says it continues,
    // a T32 `LDR PC, [SP], #imm` (`POP.W {pc}`) that its graph recorded as
    // a return (`arm32::t32_stack_return_adjustment`), and a VFP word of
    // either set that its graph says continues (`float::modeled`).
    let apcs_frames = apcs_frames
        && schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION
        && mode == ArmMode::Arm
        && length == 4;
    // The APCS analyzer's graph says a frame return returns, or with a
    // condition branches to one; an earlier graph's record is read as
    // before.
    let frame_return = apcs_frames
        && arm32::a32_apcs_return(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .is_some_and(|load| {
                record.flow
                    == if load.condition == 14 {
                        "return"
                    } else {
                        "conditional_branch"
                    }
            });
    let profile = if frame_return {
        DecodeProfile::Frames
    } else if schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION
        && match mode {
            ArmMode::Arm => matches!(record.flow.as_str(), "next" | "conditional_branch"),
            ArmMode::Thumb => matches!(record.flow.as_str(), "next" | "return"),
        }
    {
        DecodeProfile::System
    } else if enable_parallel {
        DecodeProfile::Parallel
    } else if enable_transfers {
        DecodeProfile::Transfers
    } else {
        DecodeProfile::Legacy
    };
    // An extra load or store that only the 0.2.5 decoder reads: its graph
    // says it continues, where an earlier graph recorded no flow for it.
    let extra_loads = schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION && record.flow == "next";
    let decoded = arm32::decode_with_extra_loads(mode, bytes, record.address, profile, extra_loads);
    if length != record.size as usize || decoded.len() != length {
        return opaque(record, "ARM32 source byte length or alignment mismatch");
    }
    if matches!(
        record.flow.as_str(),
        "thumb_it_invalid" | "thumb_it_conflict"
    ) {
        return opaque(record, "invalid or ambiguous Thumb IT predication");
    }
    if apcs_frames && let Some((status, effects)) = apcs::lift(mode, bytes, record) {
        return InstructionIr {
            address: record.address,
            size: record.size,
            bytes: record.bytes.as_str().into(),
            status,
            effects,
            pe_import: None,
        };
    }
    let thumb_it = (record.thumb_it.is_some() || record.flow == "thumb_it").then(|| {
        if schema_version < THUMB_IT_IR_SCHEMA_VERSION || mode != ArmMode::Thumb {
            return unsupported("Thumb IT predication is unavailable for this IR schema or mode");
        }
        lift_thumb_it(record, bytes, &decoded, schema_version, loose_families)
    });
    let extended = thumb_it.or_else(|| {
        if enable_transfers {
            lift_transfers(
                mode,
                record,
                bytes,
                &decoded,
                None,
                enable_wide,
                enable_float,
            )
        } else {
            None
        }
    });
    let upgraded = extended.or_else(|| {
        if enable_wide && is_next(record, &decoded) {
            if enable_parallel
                && let Some(lifted) =
                    packed::lift_parallel(mode, bytes, None).or_else(|| bit::lift(mode, bytes))
            {
                return Some(lifted);
            }
            packed::lift(mode, bytes)
                .or_else(|| wide_alu::lift_with(mode, bytes, record.address, false, loose_families))
        } else {
            None
        }
    });
    let upgraded = upgraded.or_else(|| {
        (schema_version >= ARM32_CONTROL_IR_SCHEMA_VERSION)
            .then(|| {
                stack::lift(mode, bytes, &decoded).or_else(|| match decoded.flow() {
                    Some(FlowControl::Next) => scalar_with_flags(mode, bytes, loose_families),
                    Some(FlowControl::ConditionalBranch) => Some(conditional_control(
                        mode,
                        bytes,
                        record.address,
                        &decoded,
                        return_site(record, &decoded),
                    )),
                    _ => None,
                })
            })
            .flatten()
    });
    // Schema 61: register calls and branches, Thumb table branches,
    // 16-bit Thumb data processing that sets flags outside an IT block,
    // integer multiplication and division (`arm32_multiply_ir`), and load
    // and store multiple with a base other than SP (`arm32_block_ir`).
    let upgraded = upgraded.or_else(|| {
        (schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION)
            .then(|| {
                indirect::lift(mode, bytes, record, &decoded)
                    .or_else(|| match (mode, bytes) {
                        (ArmMode::Thumb, &[lo, hi]) if is_next(record, &decoded) => {
                            let halfword = u16::from_le_bytes([lo, hi]);
                            narrow::lift(halfword)
                                .or_else(|| bitfield::thumb16(halfword))
                                .or_else(|| block::lift(mode, bytes))
                        }
                        (ArmMode::Thumb, &[b0, b1, b2, b3]) if is_next(record, &decoded) => {
                            bitfield::thumb32(
                                u16::from_le_bytes([b0, b1]),
                                u16::from_le_bytes([b2, b3]),
                            )
                            .or_else(|| multiply::lift(mode, bytes))
                            .or_else(|| block::lift(mode, bytes))
                        }
                        // The A32 decoder gives these encodings no flow of
                        // their own; the graph's record says they continue.
                        (ArmMode::Arm, &[b0, b1, b2, b3])
                            if record.flow == "next"
                                && record.successors[..]
                                    == [u64::from((record.address as u32).wrapping_add(4))] =>
                        {
                            let word = u32::from_le_bytes([b0, b1, b2, b3]);
                            bitfield::a32(word)
                                .or_else(|| a32_data_processing(word, record.address))
                                .or_else(|| a32_register_shift(word))
                                .or_else(|| a32_memory::lift(word, record.address))
                                .or_else(|| multiply::lift(mode, bytes))
                                .or_else(|| block::lift(mode, bytes))
                        }
                        _ => None,
                    })
                    .or_else(|| system::lift(mode, bytes, record))
                    .or_else(|| {
                        thumb_coprocessors
                            .then(|| system::lift_thumb_coprocessor(mode, bytes, record))
                            .flatten()
                    })
            })
            .flatten()
    });
    let (status, effects) = upgraded.unwrap_or_else(|| match decoded.flow() {
        Some(FlowControl::Next) => {
            scalar(mode, bytes).unwrap_or_else(|| unsupported("ARM32 scalar effect is unsupported"))
        }
        Some(FlowControl::Return) => lift_return(mode, bytes),
        Some(FlowControl::Call | FlowControl::UnconditionalBranch) => {
            direct_control(mode, bytes, record.address, &decoded)
        }
        Some(_) | None => unsupported("ARM32 control or predication effect is unsupported"),
    });
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn lift_transfers(
    mode: ArmMode,
    record: &InstructionRecord,
    bytes: &[u8],
    decoded: &Decoded,
    slot: Option<ThumbItSlot>,
    enable_wide: bool,
    enable_float: bool,
) -> Option<Lifted> {
    if !is_next(record, decoded) {
        return None;
    }
    if decoded.preload_hint().is_some() {
        return nop();
    }
    if let Some(vfp) = vfp::lift(decoded, slot) {
        return Some(vfp);
    }
    // Schema 61: every other VFP word, lifted or explicitly unsupported,
    // so that no integer lifter reads it.
    if enable_float && let Some(lifted) = float::lift(mode, bytes, record.address, slot) {
        return Some(lifted);
    }
    let transfer = transfers::lift(mode, bytes, record.address).or_else(|| {
        enable_wide
            .then(|| indexed::lift(mode, bytes, record.address))
            .flatten()
    })?;
    if slot.is_some_and(|slot| slot.condition < 14) {
        return Some(partial_thumb_it(
            "Thumb IT predicated memory effects are unsupported",
        ));
    }
    Some(transfer)
}

fn is_next(record: &InstructionRecord, decoded: &Decoded) -> bool {
    let next = u64::from((record.address as u32).wrapping_add(record.size));
    record.flow == "next"
        && decoded.flow() == Some(FlowControl::Next)
        && record.successors[..] == [next]
}

fn lift_thumb_it(
    record: &InstructionRecord,
    bytes: &[u8],
    decoded: &Decoded,
    schema_version: u32,
    loose_families: bool,
) -> Lifted {
    let next = u64::from((record.address as u32).wrapping_add(record.size));
    let enable_transfers = schema_version >= ARM32_TRANSFERS_IR_SCHEMA_VERSION;
    let enable_wide = schema_version >= ARM32_WIDE_IR_SCHEMA_VERSION;
    let enable_parallel = schema_version >= ARM32_PARALLEL_IR_SCHEMA_VERSION;
    if record.flow == "thumb_it" {
        if record.thumb_it.is_none()
            && bytes.len() == 2
            && is_thumb_it_start(bytes)
            && record.successors[..] == [next]
        {
            return (LiftStatus::Exact, vec![Effect::Nop]);
        }
        return unsupported("Thumb IT marker disagrees with its bytes or flow");
    }

    let Some(slot) = record.thumb_it else {
        return unsupported("Thumb IT slot metadata is unavailable");
    };
    if slot.condition > 0xe
        || !slot.origin.is_multiple_of(2)
        || !matches!(record.address.checked_sub(slot.origin), Some(2..=14))
        || (!slot.last && record.address - slot.origin > 10)
    {
        return unsupported("invalid Thumb IT slot metadata");
    }
    if enable_transfers
        && let Some(lifted) = lift_transfers(
            ArmMode::Thumb,
            record,
            bytes,
            decoded,
            Some(slot),
            enable_wide,
            schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION,
        )
    {
        return lifted;
    }

    if slot.last
        && decoded.flow() == Some(FlowControl::UnconditionalBranch)
        && decoded.target_mode() == Some(ArmMode::Thumb)
        && let Some(target) = decoded.direct_target(record.address)
    {
        if slot.condition == 14 && record.flow == "branch" && record.successors[..] == [target] {
            return direct_control(ArmMode::Thumb, bytes, record.address, decoded);
        }
        if slot.condition < 14
            && record.flow == "conditional_branch"
            && record.successors.len() <= 2
            && record.successors.contains(&target)
            && record.successors.contains(&next)
            && record
                .successors
                .iter()
                .all(|&successor| successor == target || successor == next)
        {
            return (
                LiftStatus::Exact,
                vec![Effect::Arm32Branch {
                    target,
                    condition: Arm32Condition::Nzcv {
                        code: slot.condition,
                    },
                }],
            );
        }
    }

    let reason = "Thumb IT predicated instruction effects are unsupported";
    if slot.last
        && slot.condition == 14
        && record.flow == "return"
        && record.successors.is_empty()
        && decoded.flow() == Some(FlowControl::Return)
        && let Some(lifted) = stack::lift(ArmMode::Thumb, bytes, decoded)
    {
        return lifted;
    }
    if record.flow != "next"
        || record.successors[..] != [next]
        || decoded.flow() != Some(FlowControl::Next)
    {
        return partial_thumb_it(reason);
    }
    if enable_parallel
        && let Some(lifted) = packed::lift_parallel(ArmMode::Thumb, bytes, Some(slot.condition))
    {
        return lifted;
    }
    let Some((status, mut effects)) = (slot.condition == 14)
        .then(|| stack::lift(ArmMode::Thumb, bytes, decoded))
        .flatten()
        .or_else(|| {
            enable_parallel
                .then(|| bit::lift(ArmMode::Thumb, bytes))
                .flatten()
        })
        .or_else(|| {
            enable_wide
                .then(|| {
                    packed::lift(ArmMode::Thumb, bytes).or_else(|| {
                        wide_alu::lift_with(
                            ArmMode::Thumb,
                            bytes,
                            record.address,
                            true,
                            loose_families,
                        )
                    })
                })
                .flatten()
        })
        .or_else(|| scalar_with_flags(ArmMode::Thumb, bytes, loose_families))
        .or_else(|| scalar(ArmMode::Thumb, bytes))
        .or_else(|| {
            (schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION)
                .then(|| match bytes {
                    &[lo, hi] => narrow::lift(u16::from_le_bytes([lo, hi])),
                    _ => multiply::lift_in_it(bytes),
                })
                .flatten()
        })
    else {
        return partial_thumb_it(reason);
    };
    // These encapsulate the implemented Thumb16 encodings with
    // setflags = !InITBlock(). The remaining flag effects need predication.
    // From schema 61 the same holds for the shifts, `NEG`, `MUL`, `BIC` and
    // `MVN` that `arm32_narrow_ir` lifts outside an IT block.
    let narrow_without_flags = |halfword: u16| {
        schema_version >= ARM32_INDIRECT_IR_SCHEMA_VERSION
            && matches!(halfword, 0x0040..=0x17ff | 0x4080..=0x413f | 0x4240..=0x427f | 0x4340..=0x43ff)
    };
    if matches!(bytes, [lo, hi] if matches!(u16::from_le_bytes([*lo, *hi]),
        0x0000..=0x003f | 0x1800..=0x27ff | 0x3000..=0x403f)
        || narrow_without_flags(u16::from_le_bytes([*lo, *hi])))
    {
        effects.retain(|effect| !matches!(effect, Effect::Flags { .. }));
    }
    if slot.condition == 14 || matches!(effects.as_slice(), [Effect::Nop]) {
        return (status, effects);
    }
    let (writes_flags, write) = match effects.as_slice() {
        [write @ Effect::Write { .. }] => (false, write),
        [
            write @ Effect::Write { .. },
            Effect::Flags { .. } | Effect::Opaque { .. },
        ] => (true, write),
        [flags @ Effect::Flags { .. }] => {
            if enable_wide
                && status == LiftStatus::Exact
                && let Some(guarded) = guard_thumb_flags(flags, slot.condition)
            {
                return (status, vec![guarded]);
            }
            return partial_thumb_it("Thumb IT predicated flag effects are unsupported");
        }
        _ => return partial_thumb_it(reason),
    };
    let Effect::Write {
        destination: Location::Register { slice },
        value,
        zero_extend_upper: false,
    } = write
    else {
        return partial_thumb_it(reason);
    };
    if !thumb_it_register_value(value) {
        return partial_thumb_it(reason);
    }
    let write = Effect::Write {
        destination: Location::Register {
            slice: slice.clone(),
        },
        value: Value::Select {
            condition: SelectCondition::Arm32 {
                code: slot.condition,
            },
            when_true: Box::new(value.clone()),
            when_false: Box::new(read_location(Location::Register {
                slice: slice.clone(),
            })),
            bits: 32,
        },
        zero_extend_upper: false,
    };
    if writes_flags {
        if enable_wide
            && status == LiftStatus::Exact
            && let Some(guarded) = guard_thumb_flags(&effects[1], slot.condition)
        {
            return (status, vec![write, guarded]);
        }
        partial(write, "Thumb IT predicated flag effects are unsupported")
    } else {
        (status, vec![write])
    }
}

fn guard_thumb_flags(effect: &Effect, condition: u8) -> Option<Effect> {
    let Effect::Flags {
        op,
        rule,
        left,
        right,
        bits: 32,
    } = effect
    else {
        return None;
    };
    if !rule.is_arm32() || !thumb_it_register_value(left) || !thumb_it_register_value(right) {
        return None;
    }
    Some(Effect::Arm32GuardedFlags {
        condition,
        op: *op,
        rule: *rule,
        left: left.clone(),
        right: right.clone(),
        bits: 32,
    })
}

fn thumb_it_register_value(value: &Value) -> bool {
    match value {
        Value::Constant { .. } => true,
        Value::Read { location } => matches!(location.as_ref(), Location::Register { .. }),
        Value::Binary { left, right, .. } | Value::PackedBinary { left, right, .. } => {
            thumb_it_register_value(left) && thumb_it_register_value(right)
        }
        Value::Extend { value, .. }
        | Value::ByteSwap { value, .. }
        | Value::CountLeadingZeros { value, .. } => thumb_it_register_value(value),
        _ => false,
    }
}

fn partial_thumb_it(reason: &str) -> Lifted {
    (
        LiftStatus::Partial,
        vec![Effect::Opaque {
            reason: reason.to_owned(),
        }],
    )
}

/// The taken successor the graph gave an A32 conditional return (decoded
/// under `DecodeProfile::System`): the address of the same return without
/// its condition.
fn return_site(record: &InstructionRecord, decoded: &Decoded) -> Option<u64> {
    decoded.a32_return_word()?;
    let next = u64::from((record.address as u32).wrapping_add(record.size));
    match record.successors.as_slice() {
        &[first, second] if record.flow == "conditional_branch" => {
            match (first == next, second == next) {
                (true, false) => Some(second),
                (false, true) => Some(first),
                _ => None,
            }
        }
        _ => None,
    }
}

fn conditional_control(
    mode: ArmMode,
    bytes: &[u8],
    address: u64,
    decoded: &Decoded,
    return_site: Option<u64>,
) -> (LiftStatus, Vec<Effect>) {
    let Some(target) = decoded.direct_target(address).or(return_site) else {
        return unsupported("ARM32 conditional target address is unavailable");
    };
    let condition = match (mode, bytes) {
        (ArmMode::Arm, [_, _, _, b3]) => Arm32Condition::Nzcv { code: b3 >> 4 },
        (ArmMode::Thumb, [_, 0xd0..=0xdd]) => Arm32Condition::Nzcv {
            code: bytes[1] & 0xf,
        },
        (ArmMode::Thumb, [lo, hi]) if u16::from_le_bytes([*lo, *hi]) & 0xf500 == 0xb100 => {
            Arm32Condition::Zero {
                value: read(u32::from(lo & 7)),
                negate: hi & 8 != 0,
            }
        }
        (ArmMode::Thumb, [lo, hi, _, _]) => Arm32Condition::Nzcv {
            code: ((u16::from_le_bytes([*lo, *hi]) >> 6) & 0xf) as u8,
        },
        _ => return unsupported("ARM32 conditional branch form is unsupported"),
    };
    (
        LiftStatus::Exact,
        vec![Effect::Arm32Branch { target, condition }],
    )
}

fn direct_control(
    mode: ArmMode,
    bytes: &[u8],
    address: u64,
    decoded: &Decoded,
) -> (LiftStatus, Vec<Effect>) {
    let Some(address) = decoded.direct_target(address) else {
        return unsupported("ARM32 target address is unavailable");
    };
    let target = ControlTarget::Direct { address };
    if decoded.flow() == Some(FlowControl::Call) {
        if mode == ArmMode::Arm && bytes[3] < 0xe0 {
            return unsupported("A32 conditional call effects are unsupported");
        }
        return partial(
            Effect::Call { target },
            "ARM32 link register, execution mode and ABI effects are unsupported",
        );
    }
    (
        LiftStatus::Exact,
        vec![Effect::Branch {
            target,
            condition: None,
        }],
    )
}

fn lift_return(mode: ArmMode, bytes: &[u8]) -> (LiftStatus, Vec<Effect>) {
    if mode == ArmMode::Arm
        && let Some(offset) = arm32::a32_stack_return_adjustment(bytes)
    {
        return (
            LiftStatus::Partial,
            vec![
                Effect::Write {
                    destination: Location::Register {
                        slice: register(13),
                    },
                    value: binary(BinaryOp::Add, read(13), constant(offset), 32),
                    zero_extend_upper: false,
                },
                Effect::RegisterReturn {
                    target: read_location(memory(13, 0)),
                },
                Effect::Opaque {
                    reason: "ARM32 return address alignment and execution mode are unsupported"
                        .to_owned(),
                },
            ],
        );
    }
    let target = match (mode, bytes) {
        (ArmMode::Arm, [0x1e, 0xff, 0x2f, 0xe1] | [0x0e, 0xf0, 0xa0, 0xe1])
        | (ArmMode::Thumb, [0x70, 0x47]) => read(14),
        (ArmMode::Arm, [0, 0xf0..=0xff, 0x8e, 0xe2]) => read(14),
        (ArmMode::Thumb, [list, 0xbd]) => stack_return(u32::from(*list)),
        (ArmMode::Arm, [low, high, 0xbd, 0xe8]) if high & 0xa0 == 0x80 => {
            stack_return(u32::from(u16::from_le_bytes([*low, *high]) & 0x7fff))
        }
        (ArmMode::Thumb, [0xbd, 0xe8, low, high]) if high & 0xe0 == 0x80 => {
            stack_return(u32::from(u16::from_le_bytes([*low, *high]) & 0x7fff))
        }
        _ => return unsupported("ARM32 return form is unsupported"),
    };
    partial(
        Effect::RegisterReturn { target },
        "ARM32 return address alignment, execution mode and stack writeback are unsupported",
    )
}

fn stack_return(register_list: u32) -> Value {
    read_location(memory(13, i64::from(register_list.count_ones()) * 4))
}

type Lifted = (LiftStatus, Vec<Effect>);

fn scalar_with_flags(mode: ArmMode, bytes: &[u8], loose_families: bool) -> Option<Lifted> {
    match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => {
            scalar_a32_with_flags(u32::from_le_bytes([b0, b1, b2, b3]))
        }
        (ArmMode::Thumb, &[b0, b1]) => {
            scalar_t16_with_flags(u32::from(u16::from_le_bytes([b0, b1])))
        }
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => scalar_t32_with_flags(
            u16::from_le_bytes([b0, b1]),
            u16::from_le_bytes([b2, b3]),
            loose_families,
        ),
        _ => None,
    }
}

fn scalar_a32_with_flags(word: u32) -> Option<Lifted> {
    let code = (word >> 28) as u8;
    if code == 15 {
        return None;
    }
    let rd = (word >> 12) & 0xf;
    let rn = (word >> 16) & 0xf;
    if word & 0x0ff0_0000 == 0x0300_0000 {
        return conditional_write(rd, constant((rn << 12) | (word & 0xfff)), code);
    }
    if word & 0x0c00_0000 != 0 {
        return None;
    }
    let sets_flags = word & 0x0010_0000 != 0;
    if code != 14 && sets_flags {
        return None;
    }
    let (right, logic_rule) = if word & 0x0200_0000 != 0 {
        let rotation = ((word >> 8) & 0xf) * 2;
        expanded_immediate((word & 0xff).rotate_right(rotation), rotation != 0)
    } else {
        if word & 0x10 != 0 {
            return None;
        }
        immediate_shift(word & 0xf, (word >> 5) & 3, (word >> 7) & 0x1f)?
    };
    let opcode = (word >> 21) & 0xf;
    if !sets_flags {
        let value = match opcode {
            13 if rn == 0 => right,
            0 | 2 | 4 if rn != 15 => {
                let op = match opcode {
                    0 => BinaryOp::And,
                    2 => BinaryOp::Subtract,
                    _ => BinaryOp::Add,
                };
                binary(op, read(rn), right, 32)
            }
            _ => return None,
        };
        return conditional_write(rd, value, code);
    }
    match opcode {
        13 if rn == 0 => logic_flags(Some(rd), BinaryOp::Or, constant(0), right, logic_rule),
        0 | 8 | 9 if rn != 15 && (opcode == 0 || rd == 0) => logic_flags(
            (opcode == 0).then_some(rd),
            if opcode == 9 {
                BinaryOp::Xor
            } else {
                BinaryOp::And
            },
            read(rn),
            right,
            logic_rule,
        ),
        2 | 4 | 10 | 11 if rn != 15 && (opcode < 8 || rd == 0) => arithmetic_flags(
            (opcode < 8).then_some(rd),
            add_or_subtract(matches!(opcode, 2 | 10)),
            read(rn),
            right,
        ),
        _ => None,
    }
}

fn scalar_t16_with_flags(word: u32) -> Option<Lifted> {
    let rd = word & 7;
    let rn = (word >> 3) & 7;
    let keep = Some(FlagRule::Arm32LogicKeepCv);
    match word {
        0x0000..=0x003f => logic_flags(Some(rd), BinaryOp::Or, constant(0), read(rn), keep),
        0x1800..=0x1fff => {
            let operand = (word >> 6) & 7;
            let right = if word & 0x0400 != 0 {
                constant(operand)
            } else {
                read(operand)
            };
            arithmetic_flags(
                Some(rd),
                add_or_subtract(word & 0x0200 != 0),
                read(rn),
                right,
            )
        }
        0x2000..=0x27ff => logic_flags(
            Some((word >> 8) & 7),
            BinaryOp::Or,
            constant(0),
            constant(word & 0xff),
            keep,
        ),
        0x2800..=0x3fff => {
            let op = (word >> 11) & 3;
            let rd = (word >> 8) & 7;
            arithmetic_flags(
                (op != 1).then_some(rd),
                add_or_subtract(op != 2),
                read(rd),
                constant(word & 0xff),
            )
        }
        0x4000..=0x403f => logic_flags(Some(rd), BinaryOp::And, read(rd), read(rn), keep),
        0x4200..=0x423f => logic_flags(None, BinaryOp::And, read(rd), read(rn), keep),
        0x4280..=0x42ff => {
            arithmetic_flags(None, add_or_subtract(word & 0x40 == 0), read(rd), read(rn))
        }
        0x4500..=0x45ff => {
            let rd = rd | ((word >> 4) & 8);
            let rm = (word >> 3) & 0xf;
            if (rd < 8 && rm < 8) || rd == 15 || rm == 15 {
                return None;
            }
            arithmetic_flags(None, BinaryOp::Subtract, read(rd), read(rm))
        }
        _ => None,
    }
}

/// `loose_families` as in `wide_alu::lift_with`: without it a coprocessor
/// or Advanced SIMD word with bit 4 of its first halfword set (`MRC`, a
/// load) is no flag-setting shifted-register operation.
fn scalar_t32_with_flags(first: u16, second: u16, loose_families: bool) -> Option<Lifted> {
    if first & 0x10 == 0 || second & 0x8000 != 0 {
        return None;
    }
    let rn = u32::from(first & 0xf);
    let rd = u32::from((second >> 8) & 0xf);
    let (opcode, right, logic_rule) = match wide_alu::family(first, loose_families) {
        0xea00 => {
            let rm = u32::from(second & 0xf);
            let kind = u32::from((second >> 4) & 3);
            let shift = u32::from(((second >> 10) & 0x1c) | ((second >> 6) & 3));
            if rm == 13 || (rd == 13 && (kind != 0 || shift > 3)) {
                return None;
            }
            let (right, rule) = immediate_shift(rm, kind, shift)?;
            ((first >> 5) & 0xf, right, rule)
        }
        0xf000 => {
            let immediate = (u32::from(first & 0x0400) << 1)
                | u32::from(((second & 0x7000) >> 4) | (second & 0xff));
            let (right, rule) = thumb_expand_immediate(immediate)?;
            ((first >> 5) & 0xf, right, rule)
        }
        _ => return None,
    };
    match opcode {
        2 if rn == 15 && !matches!(rd, 13 | 15) => {
            logic_flags(Some(rd), BinaryOp::Or, constant(0), right, logic_rule)
        }
        0 | 4 if rn != 13 && rn != 15 && rd != 13 && (opcode == 0 || rd == 15) => logic_flags(
            (rd != 15).then_some(rd),
            if opcode == 4 {
                BinaryOp::Xor
            } else {
                BinaryOp::And
            },
            read(rn),
            right,
            logic_rule,
        ),
        8 | 13 if rn != 15 && (rd != 13 || rn == 13) => arithmetic_flags(
            (rd != 15).then_some(rd),
            add_or_subtract(opcode == 13),
            read(rn),
            right,
        ),
        _ => None,
    }
}

fn thumb_expand_immediate(immediate: u32) -> Option<(Value, Option<FlagRule>)> {
    let low = immediate & 0xff;
    if immediate >> 10 != 0 {
        let rotated = (0x80 | (immediate & 0x7f)).rotate_right(immediate >> 7);
        return Some(expanded_immediate(rotated, true));
    }
    let repetition = immediate >> 8;
    if low == 0 && repetition != 0 {
        return None;
    }
    let multiplier = [1, 0x0001_0001, 0x0100_0100, 0x0101_0101][repetition as usize];
    Some(expanded_immediate(low * multiplier, false))
}

fn expanded_immediate(value: u32, updates_carry: bool) -> (Value, Option<FlagRule>) {
    let rule = if !updates_carry {
        FlagRule::Arm32LogicKeepCv
    } else if value >> 31 == 0 {
        FlagRule::Arm32LogicClearC
    } else {
        FlagRule::Arm32LogicSetC
    };
    (constant(value), Some(rule))
}

fn immediate_shift(rm: u32, kind: u32, amount: u32) -> Option<(Value, Option<FlagRule>)> {
    if rm == 15 {
        return None;
    }
    let (op, count) = match (kind, amount) {
        (0, 0) => return Some((read(rm), Some(FlagRule::Arm32LogicKeepCv))),
        (0, _) => (BinaryOp::ShiftLeft, amount),
        (1, 0) => (BinaryOp::ShiftRight, 32),
        (1, _) => (BinaryOp::ShiftRight, amount),
        (2, 0) => (BinaryOp::ShiftArithmeticRight, 31),
        (2, _) => (BinaryOp::ShiftArithmeticRight, amount),
        (3, 0) => return None, // RRX consumes the incoming carry.
        (3, _) => (BinaryOp::RotateRight, amount),
        _ => unreachable!(),
    };
    Some((binary(op, read(rm), constant(count), 32), None))
}

/// A32 data processing with an immediate or an immediately shifted register
/// operand that the earlier schemas leave unmodeled (schema 61): `EOR`,
/// `RSB`, `ORR`, `BIC` and `MVN`, a shifted `MOV`, and `AND`, `SUB` and
/// `ADD` of a shifted register or of the PC, under any condition; with S,
/// `EORS`, `BICS`, `MVNS` and `RSBS` where the shifter's carry is known.
/// The carry-reading forms (`ADC`, `SBC`, `RSC`), a register-shifted
/// register, `RRX` and a destination PC stay unmodeled.
fn a32_data_processing(word: u32, address: u64) -> Option<Lifted> {
    let code = (word >> 28) as u8;
    if code == 15 || word & 0x0c00_0000 != 0 {
        return None;
    }
    let immediate = word & 0x0200_0000 != 0;
    if !immediate && word & 0x10 != 0 {
        return None;
    }
    let opcode = (word >> 21) & 15;
    let sets_flags = word & 0x0010_0000 != 0;
    // TST, TEQ, CMP and CMN without S are other instructions (MRS, MSR,
    // MOVW, MOVT, the hints).
    if (8..=11).contains(&opcode) {
        return None;
    }
    let rd = (word >> 12) & 15;
    let rn = (word >> 16) & 15;
    if rd == 15 || (word & 15 == 15 && !immediate) {
        return None;
    }
    let (right, rule) = if immediate {
        let rotation = ((word >> 8) & 0xf) * 2;
        expanded_immediate((word & 0xff).rotate_right(rotation), rotation != 0)
    } else {
        immediate_shift(word & 0xf, (word >> 5) & 3, (word >> 7) & 0x1f)?
    };
    // The PC reads as the instruction's address plus 8.
    let left = if rn == 15 {
        constant((address as u32).wrapping_add(8))
    } else {
        read(rn)
    };
    let not = |value: Value| binary(BinaryOp::Xor, value, constant(u32::MAX), 32);
    if sets_flags {
        if code != 14 || rn == 15 {
            return None;
        }
        return match opcode {
            1 => logic_flags(Some(rd), BinaryOp::Xor, left, right, rule),
            14 => logic_flags(Some(rd), BinaryOp::And, left, not(right), rule),
            15 if rn == 0 => logic_flags(Some(rd), BinaryOp::Or, constant(0), not(right), rule),
            3 => arithmetic_flags(Some(rd), BinaryOp::Subtract, right, left),
            _ => None,
        };
    }
    let value = match opcode {
        0 => binary(BinaryOp::And, left, right, 32),
        1 => binary(BinaryOp::Xor, left, right, 32),
        2 => binary(BinaryOp::Subtract, left, right, 32),
        3 => binary(BinaryOp::Subtract, right, left, 32),
        4 => binary(BinaryOp::Add, left, right, 32),
        12 => binary(BinaryOp::Or, left, right, 32),
        13 if rn == 0 => right,
        14 => binary(BinaryOp::And, left, not(right), 32),
        15 if rn == 0 => not(right),
        _ => return None,
    };
    conditional_write(rd, value, code)
}

/// A32 `MOV` and `MVN` of a register shifted by a register (schema 61):
/// `LSL`, `LSR`, `ASR` or `ROR Rd, Rm, Rs` shifts Rm by the low byte of Rs
/// (0 or 32 and past give what the IR shifts give, as `Shift_C`; a
/// rotation goes round by the count modulo 32), and `MVN` inverts the
/// result, under any condition. `MOVS` of `LSL`, `LSR` or `ASR` sets the
/// flags by `FlagRule::Arm32ShiftCarry`; `RORS` and `MVNS` stay unmodeled.
/// The analysis decodes these words under `DecodeProfile::System` only.
fn a32_register_shift(word: u32) -> Option<Lifted> {
    let code = (word >> 28) as u8;
    if code == 15 || word & 0x0fa0_0090 != 0x01a0_0010 || (word >> 16) & 15 != 0 {
        return None;
    }
    let (rd, rs, rm) = ((word >> 12) & 15, (word >> 8) & 15, word & 15);
    if [rd, rs, rm].contains(&15) {
        return None;
    }
    let op = [
        BinaryOp::ShiftLeft,
        BinaryOp::ShiftRight,
        BinaryOp::ShiftArithmeticRight,
        BinaryOp::RotateRight,
    ][((word >> 5) & 3) as usize];
    let count = binary(BinaryOp::And, read(rs), constant(0xff), 32);
    let shifted = binary(op, read(rm), count.clone(), 32);
    let invert = word & 0x0040_0000 != 0;
    let value = if invert {
        binary(BinaryOp::Xor, shifted, constant(u32::MAX), 32)
    } else {
        shifted
    };
    if word & 0x0010_0000 == 0 {
        return conditional_write(rd, value, code);
    }
    if code != 14 || invert || op == BinaryOp::RotateRight {
        return None;
    }
    let (_, mut effects) = write(rd, value, false)?;
    effects.push(Effect::Flags {
        op,
        rule: FlagRule::Arm32ShiftCarry,
        left: read(rm),
        right: count,
        bits: 32,
    });
    Some((LiftStatus::Exact, effects))
}

fn conditional_write(rd: u32, value: Value, code: u8) -> Option<Lifted> {
    let value = if code == 14 {
        value
    } else {
        Value::Select {
            condition: SelectCondition::Arm32 { code },
            when_true: Box::new(value),
            when_false: Box::new(read(rd)),
            bits: 32,
        }
    };
    write(rd, value, false)
}

fn arithmetic_flags(rd: Option<u32>, op: BinaryOp, left: Value, right: Value) -> Option<Lifted> {
    let rule = match op {
        BinaryOp::Add => FlagRule::Arm32Add,
        BinaryOp::Subtract => FlagRule::Arm32Subtract,
        _ => unreachable!(),
    };
    write_flags(rd, op, left, right, rule)
}

fn logic_flags(
    rd: Option<u32>,
    op: BinaryOp,
    left: Value,
    right: Value,
    rule: Option<FlagRule>,
) -> Option<Lifted> {
    write_flags(rd, op, left, right, rule?)
}

fn write_flags(
    rd: Option<u32>,
    op: BinaryOp,
    left: Value,
    right: Value,
    rule: FlagRule,
) -> Option<Lifted> {
    let mut effects = match rd {
        Some(rd) => {
            let value = if op == BinaryOp::Or {
                right.clone() // MOV is represented as 0 OR operand for the flags.
            } else {
                binary(op, left.clone(), right.clone(), 32)
            };
            write(rd, value, false)?.1
        }
        None => Vec::new(),
    };
    effects.push(Effect::Flags {
        op,
        rule,
        left,
        right,
        bits: 32,
    });
    Some((LiftStatus::Exact, effects))
}

fn scalar(mode: ArmMode, bytes: &[u8]) -> Option<(LiftStatus, Vec<Effect>)> {
    match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => scalar_a32(u32::from_le_bytes([b0, b1, b2, b3])),
        (ArmMode::Thumb, &[b0, b1]) => scalar_t16(u16::from_le_bytes([b0, b1])),
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => {
            scalar_t32(u16::from_le_bytes([b0, b1]), u16::from_le_bytes([b2, b3]))
        }
        _ => None,
    }
}

fn scalar_a32(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    if word >> 28 != 0xe {
        return None;
    }
    if word == 0xe320_f000 {
        return nop();
    }
    let rd = (word >> 12) & 0xf;
    let rn = (word >> 16) & 0xf;
    if word & 0x0ff0_0000 == 0x0300_0000 {
        return write(rd, constant((rn << 12) | (word & 0xfff)), false);
    }
    if word & 0x0f60_0000 == 0x0500_0000 {
        let offset = i64::from(word & 0xfff);
        let displacement = if word & 0x0080_0000 != 0 {
            offset
        } else {
            -offset
        };
        return transfer(word & 0x0010_0000 != 0, rd, rn, displacement);
    }
    if word & 0x0c00_0000 != 0 {
        return None;
    }

    let right = if word & 0x0200_0000 != 0 {
        constant((word & 0xff).rotate_right(((word >> 8) & 0xf) * 2))
    } else if word & 0xff0 == 0 && word & 0xf != 15 {
        read(word & 0xf)
    } else {
        return None;
    };
    let sets_flags = word & 0x0010_0000 != 0;
    match (word >> 21) & 0xf {
        13 if rn == 0 => write(rd, right, sets_flags),
        4 => arithmetic(BinaryOp::Add, rd, rn, right, sets_flags),
        2 => arithmetic(BinaryOp::Subtract, rd, rn, right, sets_flags),
        _ => None,
    }
}

fn scalar_t16(halfword: u16) -> Option<(LiftStatus, Vec<Effect>)> {
    let word = u32::from(halfword);
    let rd = word & 7;
    let rn = (word >> 3) & 7;
    match halfword {
        0xbf00 => nop(),
        0x0000..=0x003f => write(rd, read(rn), true), // MOVS / LSLS #0
        0x1800..=0x1fff => {
            let op = add_or_subtract(word & 0x0200 != 0);
            let operand = (word >> 6) & 7;
            let right = if word & 0x0400 != 0 {
                constant(operand)
            } else {
                read(operand)
            };
            arithmetic(op, rd, rn, right, true)
        }
        0x2000..=0x27ff => write((word >> 8) & 7, constant(word & 0xff), true),
        0x3000..=0x3fff => {
            let rdn = (word >> 8) & 7;
            arithmetic(
                add_or_subtract(word & 0x0800 != 0),
                rdn,
                rdn,
                constant(word & 0xff),
                true,
            )
        }
        0x4400..=0x44ff | 0x4600..=0x46ff => {
            let rd = rd | ((word >> 4) & 8);
            let rm = (word >> 3) & 0xf;
            if rm == 15 {
                return None;
            }
            if word & 0x0200 == 0 {
                arithmetic(BinaryOp::Add, rd, rd, read(rm), false)
            } else {
                write(rd, read(rm), false)
            }
        }
        0x6000..=0x6fff => transfer(
            word & 0x0800 != 0,
            rd,
            rn,
            i64::from((word >> 6) & 0x1f) * 4,
        ),
        0x9000..=0x9fff => transfer(
            word & 0x0800 != 0,
            (word >> 8) & 7,
            13,
            i64::from(word & 0xff) * 4,
        ),
        0xa800..=0xafff => arithmetic(
            BinaryOp::Add,
            (word >> 8) & 7,
            13,
            constant((word & 0xff) * 4),
            false,
        ),
        0xb000..=0xb0ff => arithmetic(
            add_or_subtract(word & 0x80 != 0),
            13,
            13,
            constant((word & 0x7f) * 4),
            false,
        ),
        _ => None,
    }
}

fn scalar_t32(first: u16, second: u16) -> Option<(LiftStatus, Vec<Effect>)> {
    if second & 0x8000 != 0 {
        return None;
    }
    let rn = u32::from(first & 0xf);
    let rd = u32::from((second >> 8) & 0xf);
    let imm12 =
        (u32::from(first & 0x0400) << 1) | u32::from(((second & 0x7000) >> 4) | (second & 0xff));

    match first & 0xfbf0 {
        0xf240 if rd != 13 => return write(rd, constant((rn << 12) | imm12), false), // MOVW
        0xf200 => return arithmetic(BinaryOp::Add, rd, rn, constant(imm12), false),
        0xf2a0 => return arithmetic(BinaryOp::Subtract, rd, rn, constant(imm12), false),
        _ => {}
    }
    let rm = u32::from(second & 0xf);
    if rm >= 13 || second & 0x70f0 != 0 {
        return None;
    }
    let sets_flags = first & 0x10 != 0;
    match first & 0xffe0 {
        0xea40 if rn == 15 && rd != 13 => write(rd, read(rm), sets_flags), // MOV / MOVS
        0xeb00 => arithmetic(BinaryOp::Add, rd, rn, read(rm), sets_flags),
        0xeba0 => arithmetic(BinaryOp::Subtract, rd, rn, read(rm), sets_flags),
        _ => None,
    }
}

fn add_or_subtract(subtract: bool) -> BinaryOp {
    if subtract {
        BinaryOp::Subtract
    } else {
        BinaryOp::Add
    }
}

fn arithmetic(
    op: BinaryOp,
    rd: u32,
    rn: u32,
    right: Value,
    sets_flags: bool,
) -> Option<(LiftStatus, Vec<Effect>)> {
    if rn == 15 {
        return None;
    }
    write(rd, binary(op, read(rn), right, 32), sets_flags)
}

fn write(rd: u32, value: Value, sets_flags: bool) -> Option<(LiftStatus, Vec<Effect>)> {
    if rd == 15 {
        return None;
    }
    let effect = Effect::Write {
        destination: Location::Register {
            slice: register(rd),
        },
        value,
        zero_extend_upper: false,
    };
    Some(if sets_flags {
        partial(effect, "ARM32 condition flag effects are unsupported")
    } else {
        (LiftStatus::Exact, vec![effect])
    })
}

fn register(number: u32) -> RegisterSlice {
    RegisterSlice {
        root: format!("arm_r{number}").into(),
        low_bit: 0,
        bits: 32,
    }
}

fn read(number: u32) -> Value {
    read_location(Location::Register {
        slice: register(number),
    })
}

fn read_location(location: Location) -> Value {
    Value::Read {
        location: Box::new(location),
    }
}

fn memory(base: u32, displacement: i64) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            linear_bits: None,
            base: Some(register(base)),
            index: None,
            index_signed: false,
            scale: 1,
            displacement,
            address_bits: 32,
            absolute: None,
        }),
        bits: 32,
    }
}

fn transfer(load: bool, rt: u32, rn: u32, displacement: i64) -> Option<(LiftStatus, Vec<Effect>)> {
    if rt == 15 || rn == 15 {
        return None;
    }
    let memory = memory(rn, displacement);
    if load {
        return write(rt, read_location(memory), false);
    }
    Some((
        LiftStatus::Exact,
        vec![Effect::Write {
            destination: memory,
            value: read(rt),
            zero_extend_upper: false,
        }],
    ))
}

fn constant(value: u32) -> Value {
    Value::Constant {
        value: u64::from(value),
        bits: 32,
    }
}

fn nop() -> Option<(LiftStatus, Vec<Effect>)> {
    Some((LiftStatus::Exact, vec![Effect::Nop]))
}

fn partial(effect: Effect, reason: &str) -> (LiftStatus, Vec<Effect>) {
    (
        LiftStatus::Partial,
        vec![
            effect,
            Effect::Opaque {
                reason: reason.to_owned(),
            },
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lift(mode: ArmMode, hex: &str) -> InstructionIr {
        lift_with_schema(mode, hex, ARM32_CONTROL_IR_SCHEMA_VERSION - 1)
    }

    fn lift_with_schema(mode: ArmMode, hex: &str, schema_version: u32) -> InstructionIr {
        lift_record(
            &InstructionRecord {
                address: 0x1000,
                size: (hex.len() / 2) as u32,
                bytes: crate::analysis::RecordBytes::from_hex(&hex.to_owned()).unwrap(),
                text: String::new(),
                flow: Default::default(),
                successors: smallvec::SmallVec::new(),
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
                thumb_it: None,
            },
            mode,
            schema_version,
        )
    }

    fn it_record(
        hex: &str,
        flow: &str,
        successors: Vec<u64>,
        slot: Option<(u8, bool)>,
    ) -> InstructionRecord {
        InstructionRecord {
            address: 0x1000,
            size: (hex.len() / 2) as u32,
            bytes: crate::analysis::RecordBytes::from_hex(&hex.to_owned()).unwrap(),
            text: String::new(),
            flow: flow.to_owned().into(),
            successors: successors.into(),
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
            thumb_it: slot.map(|(condition, last)| crate::thumb_it::ThumbItSlot {
                origin: 0xffe,
                condition,
                last,
            }),
        }
    }

    #[test]
    fn thumb_it_marker_and_register_write_use_recorded_context() {
        let marker = it_record("08bf", "thumb_it", vec![0x1002], None);
        let lift = |record: &InstructionRecord| {
            lift_record(record, ArmMode::Thumb, THUMB_IT_IR_SCHEMA_VERSION)
        };
        assert_eq!(lift(&marker).effects, [Effect::Nop]);
        assert_eq!(
            lift_record(&marker, ArmMode::Thumb, ARM32_CONTROL_IR_SCHEMA_VERSION).status,
            LiftStatus::Opaque
        );
        for hex in ["00bf", "f8bf", "ecbf"] {
            let invalid_marker = it_record(hex, "thumb_it", vec![0x1002], None);
            assert_eq!(lift(&invalid_marker).status, LiftStatus::Opaque);
        }
        for (hex, condition, register) in [("0122", 0, 2), ("401c", 1, 0), ("0840", 1, 0)] {
            let instruction = lift(&it_record(
                hex,
                "next",
                vec![0x1002],
                Some((condition, true)),
            ));
            assert_eq!(instruction.status, LiftStatus::Exact);
            assert!(matches!(
                instruction.effects.as_slice(),
                [Effect::Write {
                    value: Value::Select { condition: SelectCondition::Arm32 { code }, when_false, .. },
                    ..
                }] if *code == condition && **when_false == read(register)
            ));
        }
        let always = it_record("0122", "next", vec![0x1002], Some((14, true)));
        assert!(matches!(
            lift(&always).effects.as_slice(),
            [Effect::Write {
                value: Value::Constant { value: 1, .. },
                ..
            }]
        ));
    }

    #[test]
    fn thumb_it_effects_that_require_guarding_remain_partial() {
        for (hex, flow, successors) in [
            ("0128", "next", vec![0x1002]),               // CMP r0, #1
            ("c842", "next", vec![0x1002]),               // CMN r0, r1
            ("0842", "next", vec![0x1002]),               // TST r0, r1
            ("0868", "next", vec![0x1002]),               // LDR r0, [r1]
            ("0860", "next", vec![0x1002]),               // STR r0, [r1]
            ("7047", "conditional_branch", vec![0x1002]), // BX LR
            ("00f000f8", "call", vec![0x1004]),           // BL
        ] {
            let record = it_record(hex, flow, successors, Some((0, true)));
            let ir = lift_record(&record, ArmMode::Thumb, THUMB_IT_IR_SCHEMA_VERSION);
            assert_eq!(ir.status, LiftStatus::Partial, "{hex}");
            assert!(
                matches!(ir.effects.as_slice(), [Effect::Opaque { .. }]),
                "{hex}"
            );
        }
        let explicit_flags = it_record("5ff00040", "next", vec![0x1004], Some((0, true)));
        let ir = lift_record(&explicit_flags, ArmMode::Thumb, THUMB_IT_IR_SCHEMA_VERSION);
        assert_eq!(ir.status, LiftStatus::Partial);
        assert!(matches!(
            ir.effects.as_slice(),
            [
                Effect::Write {
                    value: Value::Select { .. },
                    ..
                },
                Effect::Opaque { .. }
            ]
        ));
    }

    /// `negpl r3, r3` and `lslne r0, r1` (16-bit encodings in an IT block,
    /// which set no flags there): from schema 61 the write is selected by
    /// the slot's condition; earlier schemas keep the partial effect.
    #[test]
    fn thumb_it_selects_the_narrow_operations_of_schema_61() {
        use crate::ir::ARM32_INDIRECT_IR_SCHEMA_VERSION as SCHEMA;
        for (hex, condition, rd, value) in [
            (
                "5b42",
                5,
                3,
                binary(BinaryOp::Subtract, constant(0), read(3), 32),
            ),
            (
                "8840",
                1,
                0,
                binary(
                    BinaryOp::ShiftLeft,
                    read(0),
                    binary(BinaryOp::And, read(1), constant(0xff), 32),
                    32,
                ),
            ),
        ] {
            let record = it_record(hex, "next", vec![0x1002], Some((condition, true)));
            let ir = lift_record(&record, ArmMode::Thumb, SCHEMA);
            assert_eq!(ir.status, LiftStatus::Exact, "{hex}");
            assert_eq!(
                ir.effects,
                [Effect::Write {
                    destination: Location::Register {
                        slice: register(rd)
                    },
                    value: Value::Select {
                        condition: SelectCondition::Arm32 { code: condition },
                        when_true: Box::new(value),
                        when_false: Box::new(read(rd)),
                        bits: 32,
                    },
                    zero_extend_upper: false,
                }],
                "{hex}"
            );
            let ir = lift_record(&record, ArmMode::Thumb, SCHEMA - 1);
            assert_eq!(ir.status, LiftStatus::Partial, "{hex}");
        }
    }

    #[test]
    fn thumb_it_cmp_guards_nzcv_without_writing_a_register() {
        let record = it_record("002a", "next", vec![0x1002], Some((1, true)));
        let ir = lift_record(&record, ArmMode::Thumb, ARM32_WIDE_IR_SCHEMA_VERSION);
        assert_eq!(ir.status, LiftStatus::Exact);
        assert!(matches!(ir.effects.as_slice(), [Effect::Arm32GuardedFlags {
            condition: 1, rule: FlagRule::Arm32Subtract, left, right, bits: 32, ..
        }] if *left == read(2) && *right == constant(0)));
    }

    #[test]
    fn thumb_it_direct_branch_checks_recorded_control_flow() {
        let lift = |record: &InstructionRecord| {
            lift_record(record, ArmMode::Thumb, THUMB_IT_IR_SCHEMA_VERSION)
        };
        let valid = it_record(
            "00e0",
            "conditional_branch",
            vec![0x1004, 0x1002],
            Some((1, true)),
        );
        assert_eq!(
            lift(&valid).effects,
            [Effect::Arm32Branch {
                target: 0x1004,
                condition: Arm32Condition::Nzcv { code: 1 }
            }]
        );
        let always = it_record("00e0", "branch", vec![0x1004], Some((14, true)));
        assert_eq!(
            lift(&always).effects,
            [Effect::Branch {
                target: ControlTarget::Direct { address: 0x1004 },
                condition: None
            }]
        );
        let wide = it_record(
            "00f000b8",
            "conditional_branch",
            vec![0x1004],
            Some((0, true)),
        );
        assert_eq!(
            lift(&wide).effects,
            [Effect::Arm32Branch {
                target: 0x1004,
                condition: Arm32Condition::Nzcv { code: 0 },
            }]
        );
        let early = it_record(
            "00e0",
            "conditional_branch",
            vec![0x1004, 0x1002],
            Some((1, false)),
        );
        let target_mismatch = it_record(
            "00e0",
            "conditional_branch",
            vec![0x1006, 0x1002],
            Some((1, true)),
        );
        let explicit_condition = it_record(
            "00d0",
            "conditional_branch",
            vec![0x1004, 0x1002],
            Some((1, true)),
        );
        for record in [early, target_mismatch, explicit_condition] {
            assert_eq!(lift(&record).status, LiftStatus::Partial);
        }
        for label in ["thumb_it_invalid", "thumb_it_conflict"] {
            let record = it_record("0122", label, vec![0x1002], None);
            assert_eq!(lift(&record).status, LiftStatus::Opaque);
        }
    }

    #[test]
    fn arm32_flag_updates_distinguish_arithmetic_and_shifter_carry() {
        for (mode, bytes, expected, effect_count) in [
            (ArmMode::Arm, "010090e2", FlagRule::Arm32Add, 2), // ADDS r0, r0, #1
            (ArmMode::Arm, "010050e3", FlagRule::Arm32Subtract, 1), // CMP r0, #1
            (ArmMode::Arm, "010070e3", FlagRule::Arm32Add, 1), // CMN r0, #1
            (ArmMode::Arm, "0100b0e3", FlagRule::Arm32LogicKeepCv, 2), // MOVS r0, #1
            (ArmMode::Arm, "0201b0e3", FlagRule::Arm32LogicSetC, 2), // MOVS r0, #0x80000000
            (ArmMode::Arm, "010110e3", FlagRule::Arm32LogicClearC, 1), // TST r0, #0x40000000
            (ArmMode::Arm, "010030e1", FlagRule::Arm32LogicKeepCv, 1), // TEQ r0, r1
            (ArmMode::Thumb, "401c", FlagRule::Arm32Add, 2),   // ADDS r0, r0, #1
            (ArmMode::Thumb, "0128", FlagRule::Arm32Subtract, 1), // CMP r0, #1
            (ArmMode::Thumb, "c842", FlagRule::Arm32Add, 1),   // CMN r0, r1
            (ArmMode::Thumb, "0840", FlagRule::Arm32LogicKeepCv, 2), // ANDS r0, r1
            (ArmMode::Thumb, "0842", FlagRule::Arm32LogicKeepCv, 1), // TST r0, r1
            (ArmMode::Thumb, "10f1010f", FlagRule::Arm32Add, 1), // CMN.W r0, #1
            (ArmMode::Thumb, "b0eb410f", FlagRule::Arm32Subtract, 1), // CMP.W r0, r1, LSL #1
            (ArmMode::Thumb, "90ea010f", FlagRule::Arm32LogicKeepCv, 1), // TEQ.W r0, r1
            (ArmMode::Thumb, "5ff00040", FlagRule::Arm32LogicSetC, 2), // MOVS.W r0, #0x80000000
        ] {
            let ir = lift_with_schema(mode, bytes, ARM32_CONTROL_IR_SCHEMA_VERSION);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(ir.effects.len(), effect_count, "{bytes}");
            assert!(
                matches!(ir.effects.last(), Some(Effect::Flags { bits: 32, rule, .. }) if *rule == expected),
                "{bytes}: {:?}",
                ir.effects
            );
        }
    }

    #[test]
    fn arm32_control_conditions_use_mode_specific_encodings() {
        for (mode, bytes, target, condition) in [
            (
                ArmMode::Arm,
                "feffff1a",
                0x1000,
                Arm32Condition::Nzcv { code: 1 },
            ),
            (
                ArmMode::Thumb,
                "fed1",
                0x1000,
                Arm32Condition::Nzcv { code: 1 },
            ),
            (
                ArmMode::Thumb,
                "40f00080",
                0x1004,
                Arm32Condition::Nzcv { code: 1 },
            ),
            (
                ArmMode::Thumb,
                "01b1",
                0x1004,
                Arm32Condition::Zero {
                    value: read(1),
                    negate: false,
                },
            ),
            (
                ArmMode::Thumb,
                "02b9",
                0x1004,
                Arm32Condition::Zero {
                    value: read(2),
                    negate: true,
                },
            ),
        ] {
            let ir = lift_with_schema(mode, bytes, ARM32_CONTROL_IR_SCHEMA_VERSION);
            assert_eq!(ir.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(ir.effects, [Effect::Arm32Branch { target, condition }]);
        }
        let movne = lift_with_schema(ArmMode::Arm, "0120a013", ARM32_CONTROL_IR_SCHEMA_VERSION);
        assert!(matches!(
            movne.effects.as_slice(),
            [Effect::Write { value: Value::Select { condition: SelectCondition::Arm32 { code: 1 }, when_false, .. }, .. }]
                if **when_false == read(2)
        ));
        for (mode, bytes) in [
            (ArmMode::Arm, "0120b013"), // MOVSNE
            (ArmMode::Arm, "04201d15"), // LDRNE
            (ArmMode::Thumb, "08bf"),   // IT EQ
        ] {
            assert_eq!(
                lift_with_schema(mode, bytes, ARM32_CONTROL_IR_SCHEMA_VERSION).status,
                LiftStatus::Opaque
            );
        }
    }

    #[test]
    fn scalar_uses_fixed_width_and_surfaces_flags() {
        let instruction = lift(ArmMode::Arm, "0120a0e3"); // MOV r2, #1
        assert_eq!(instruction.status, LiftStatus::Exact);
        assert_eq!(
            instruction.effects,
            vec![Effect::Write {
                destination: Location::Register { slice: register(2) },
                value: constant(1),
                zero_extend_upper: false,
            }]
        );

        let instruction = lift(ArmMode::Thumb, "401c"); // ADDS r0, r0, #1
        assert_eq!(instruction.status, LiftStatus::Partial);
        assert!(matches!(
            instruction.effects.as_slice(),
            [
                Effect::Write {
                    value: Value::Binary {
                        op: BinaryOp::Add,
                        bits: 32,
                        ..
                    },
                    ..
                },
                Effect::Opaque { .. }
            ],
        ));

        let instruction = lift(ArmMode::Thumb, "4af6cd30"); // MOVW r0, #0xabcd
        assert_eq!(instruction.status, LiftStatus::Exact);
        assert_eq!(
            instruction.effects,
            vec![Effect::Write {
                destination: Location::Register { slice: register(0) },
                value: constant(0xabcd),
                zero_extend_upper: false,
            }]
        );
        assert_eq!(lift(ArmMode::Arm, "0120a013").status, LiftStatus::Opaque); // MOVNE
        assert_eq!(lift(ArmMode::Thumb, "08bf").status, LiftStatus::Opaque); // IT EQ
    }

    #[test]
    fn immediate_word_transfers_keep_address_and_data_32_bit() {
        let load = lift(ArmMode::Arm, "04201de5"); // LDR r2, [sp, #-4]
        assert_eq!(load.status, LiftStatus::Exact);
        assert_eq!(
            load.effects,
            vec![Effect::Write {
                destination: Location::Register { slice: register(2) },
                value: read_location(memory(13, -4)),
                zero_extend_upper: false,
            }]
        );
        let store = lift(ArmMode::Thumb, "0392"); // STR r2, [sp, #12]
        assert_eq!(store.status, LiftStatus::Exact);
        assert_eq!(
            store.effects,
            vec![Effect::Write {
                destination: memory(13, 12),
                value: read(2),
                zero_extend_upper: false,
            }]
        );
    }

    #[test]
    fn a32_data_processing_is_lifted_from_schema_61() {
        use crate::ir::ARM32_INDIRECT_IR_SCHEMA_VERSION as SCHEMA;
        let lifted = |hex: &str, schema| {
            let size = 4;
            let record = InstructionRecord {
                address: 0x1000,
                size,
                bytes: crate::analysis::RecordBytes::from_hex(&hex.to_owned()).unwrap(),
                text: String::new(),
                flow: "next".into(),
                successors: smallvec::smallvec![0x1004],
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
                thumb_it: None,
            };
            lift_record(&record, ArmMode::Arm, schema)
        };
        let write = |rd: u32, value: Value| {
            vec![Effect::Write {
                destination: Location::Register {
                    slice: register(rd),
                },
                value,
                zero_extend_upper: false,
            }]
        };
        // orr r0, r0, #0xc0; bic r0, r0, #0x2000; eor r1, r2, r3, lsl #2;
        // rsb r0, r0, r0, lsl #3; add r3, pc, r3; mvn r2, #0.
        let cases = [
            (
                "c00080e3",
                write(0, binary(BinaryOp::Or, read(0), constant(0xc0), 32)),
            ),
            (
                "020ac0e3",
                write(
                    0,
                    binary(
                        BinaryOp::And,
                        read(0),
                        binary(BinaryOp::Xor, constant(0x2000), constant(u32::MAX), 32),
                        32,
                    ),
                ),
            ),
            (
                "031122e0",
                write(
                    1,
                    binary(
                        BinaryOp::Xor,
                        read(2),
                        binary(BinaryOp::ShiftLeft, read(3), constant(2), 32),
                        32,
                    ),
                ),
            ),
            (
                "800160e0",
                write(
                    0,
                    binary(
                        BinaryOp::Subtract,
                        binary(BinaryOp::ShiftLeft, read(0), constant(3), 32),
                        read(0),
                        32,
                    ),
                ),
            ),
            (
                "03308fe0",
                write(3, binary(BinaryOp::Add, constant(0x1008), read(3), 32)),
            ),
            (
                "0020e0e3",
                write(
                    2,
                    binary(BinaryOp::Xor, constant(0), constant(u32::MAX), 32),
                ),
            ),
        ];
        for (hex, effects) in cases {
            let instruction = lifted(hex, SCHEMA);
            assert_eq!(instruction.status, LiftStatus::Exact, "{hex}");
            assert_eq!(instruction.effects, effects, "{hex}");
            assert_ne!(lifted(hex, SCHEMA - 1).status, LiftStatus::Exact, "{hex}");
        }
        // adc, a register-shifted ADD (MOV and MVN of one are lifted by
        // `a32_register_shift`) and a write of the PC stay unmodeled.
        for hex in ["0100a0e0", "120381e0", "00f08fe0"] {
            assert_ne!(lifted(hex, SCHEMA).status, LiftStatus::Exact, "{hex}");
        }
    }

    /// `lsl r2, ip, r3`, `asrne r0, r1, r2`, `mvn r0, r1, lsr r2` and
    /// `lsls r0, r1, r2` (A32 register-shifted MOV/MVN, which the
    /// analysis decodes under `DecodeProfile::System`).
    #[test]
    fn a32_register_shifted_moves_are_lifted_from_schema_61() {
        use crate::ir::ARM32_INDIRECT_IR_SCHEMA_VERSION as SCHEMA;
        let lifted = |hex: &str, schema| {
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
                thumb_it: None,
            };
            lift_record(&record, ArmMode::Arm, schema)
        };
        let count = |rs| binary(BinaryOp::And, read(rs), constant(0xff), 32);
        let write_of = |rd: u32, value: Value| Effect::Write {
            destination: Location::Register {
                slice: register(rd),
            },
            value,
            zero_extend_upper: false,
        };
        for (hex, effects) in [
            (
                "1c23a0e1",
                vec![write_of(
                    2,
                    binary(BinaryOp::ShiftLeft, read(12), count(3), 32),
                )],
            ),
            (
                "5102a011",
                vec![write_of(
                    0,
                    Value::Select {
                        condition: SelectCondition::Arm32 { code: 1 },
                        when_true: Box::new(binary(
                            BinaryOp::ShiftArithmeticRight,
                            read(1),
                            count(2),
                            32,
                        )),
                        when_false: Box::new(read(0)),
                        bits: 32,
                    },
                )],
            ),
            (
                "3102e0e1",
                vec![write_of(
                    0,
                    binary(
                        BinaryOp::Xor,
                        binary(BinaryOp::ShiftRight, read(1), count(2), 32),
                        constant(u32::MAX),
                        32,
                    ),
                )],
            ),
            (
                "1102b0e1",
                vec![
                    write_of(0, binary(BinaryOp::ShiftLeft, read(1), count(2), 32)),
                    Effect::Flags {
                        op: BinaryOp::ShiftLeft,
                        rule: FlagRule::Arm32ShiftCarry,
                        left: read(1),
                        right: count(2),
                        bits: 32,
                    },
                ],
            ),
        ] {
            let instruction = lifted(hex, SCHEMA);
            assert_eq!(instruction.status, LiftStatus::Exact, "{hex}");
            assert_eq!(instruction.effects, effects, "{hex}");
            assert_ne!(lifted(hex, SCHEMA - 1).status, LiftStatus::Exact, "{hex}");
        }
        // RORS, MVNS and a PC operand stay unmodeled.
        for hex in ["7102b0e1", "3102f0e1", "1f02a0e1"] {
            assert_ne!(lifted(hex, SCHEMA).status, LiftStatus::Exact, "{hex}");
        }
    }

    #[test]
    fn direct_control_and_return_expose_partial_state() {
        let instruction = lift(ArmMode::Arm, "feffffea");
        assert_eq!(instruction.status, LiftStatus::Exact);
        assert_eq!(
            instruction.effects,
            vec![Effect::Branch {
                target: ControlTarget::Direct { address: 0x1000 },
                condition: None,
            }]
        );
        let instruction = lift(ArmMode::Thumb, "00f000e8");
        assert_eq!(instruction.status, LiftStatus::Partial);
        assert!(matches!(
            instruction.effects.as_slice(),
            [
                Effect::Call {
                    target: ControlTarget::Direct { address: 0x1004 }
                },
                Effect::Opaque { .. }
            ],
        ));
        let instruction = lift(ArmMode::Thumb, "70bd");
        assert_eq!(instruction.status, LiftStatus::Partial);
        assert!(matches!(
            instruction.effects.as_slice(),
            [Effect::RegisterReturn { target: Value::Read { location } }, Effect::Opaque { .. }]
              if matches!(location.as_ref(), Location::Memory { address, bits: 32 } if address.displacement == 12)
        ));
    }

    /// T32 `LDR PC, [SP], #4` (`POP.W {pc}`) recorded as a return (the
    /// current ARM32 ELF graphs) lifts from schema 61 as the interworking
    /// return it is: SP moves up by four and the PC is the word at the old
    /// SP. A graph that recorded an indirect branch, or an earlier schema,
    /// keeps the unsupported transfer.
    #[test]
    fn t32_stack_return_lifts_where_the_graph_recorded_a_return() {
        use crate::ir::ARM32_INDIRECT_IR_SCHEMA_VERSION as SCHEMA;
        let lifted = |flow: &str, schema| {
            let record = it_record("5df804fb", flow, Vec::new(), None);
            lift_record(&record, ArmMode::Thumb, schema)
        };
        let instruction = lifted("return", SCHEMA);
        assert_eq!(instruction.status, LiftStatus::Exact);
        assert_eq!(
            instruction.effects,
            [
                Effect::Write {
                    destination: Location::Register {
                        slice: register(13)
                    },
                    value: binary(BinaryOp::Add, read(13), constant(4), 32),
                    zero_extend_upper: false,
                },
                Effect::Arm32Return {
                    target: read_location(memory(13, 0)),
                },
            ]
        );
        for (flow, schema) in [("return", SCHEMA - 1), ("indirect_branch", SCHEMA)] {
            let instruction = lifted(flow, schema);
            assert_ne!(instruction.status, LiftStatus::Exact, "{flow} {schema}");
            assert!(
                !instruction
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::Arm32Return { .. })),
                "{flow} {schema}"
            );
        }
    }

    #[test]
    fn a32_postindexed_return_reads_old_sp_and_writes_back() {
        let instruction = lift(ArmMode::Arm, "38f09de4");
        assert_eq!(instruction.status, LiftStatus::Partial);
        assert_eq!(
            instruction.effects[..2],
            [
                Effect::Write {
                    destination: Location::Register {
                        slice: register(13),
                    },
                    value: binary(BinaryOp::Add, read(13), constant(56), 32),
                    zero_extend_upper: false,
                },
                Effect::RegisterReturn {
                    target: read_location(memory(13, 0)),
                },
            ]
        );
        assert!(matches!(instruction.effects[2], Effect::Opaque { .. }));
    }

    /// A 32-bit Thumb record that continues at the next instruction.
    fn wide_record(first: u16, second: u16) -> InstructionRecord {
        let [a, b] = first.to_le_bytes();
        let [c, d] = second.to_le_bytes();
        it_record(
            &format!("{a:02x}{b:02x}{c:02x}{d:02x}"),
            "next",
            vec![0x1004],
            None,
        )
    }

    fn wide_lift(first: u16, second: u16, thumb_coprocessors: bool) -> InstructionIr {
        lift_record_with(
            &wide_record(first, second),
            ArmMode::Thumb,
            ARM32_INDIRECT_IR_SCHEMA_VERSION,
            thumb_coprocessors,
            false,
        )
    }

    /// Second halfwords: every value of each field of a shifted-register
    /// operation in turn, and a regular sample of the rest.
    fn second_halfwords() -> Vec<u16> {
        let mut all: Vec<u16> = (0..=u16::MAX).step_by(7).collect();
        all.extend((0..16).map(|rd| rd << 8 | 0x15));
        all.extend((0..16).map(|rm| 0x0e00 | rm));
        all.extend((0..4).map(|kind| 0x0e05 | kind << 4));
        all.extend([0x0e15, 0x0e05, 0x0f10, 0x7fff, 0x8000, 0xffff]);
        all.sort_unstable();
        all.dedup();
        all
    }

    #[test]
    fn the_shifted_register_family_is_0xea00_to_0xebff_only() {
        for first in 0..=u16::MAX {
            let strict = wide_alu::family(first, false);
            let loose = wide_alu::family(first, true);
            // Arm ARM, "32-bit Thumb instruction encoding": op1 01, op2
            // 01xxxxx is data processing (shifted register); op2 1xxxxxx
            // is the coprocessor, floating-point and Advanced SIMD space.
            let shifted = (0xea00..=0xebff).contains(&first);
            let coprocessor = (0xec00..=0xefff).contains(&first);
            // op1 10, op 0, op2 x0xxxxx: data processing (modified
            // immediate), where bit 10 is the immediate's `i`.
            let immediate = first & 0xfa00 == 0xf000;
            assert_eq!(strict == 0xea00, shifted, "{first:#06x}");
            assert_eq!(strict == 0xf000, immediate, "{first:#06x}");
            assert!(!(coprocessor && strict != 0), "{first:#06x}");
            // The earlier test differs for 0xEE00 to 0xEFFF only.
            let differs = matches!(loose, 0xea00 | 0xf000) && loose != strict;
            assert_eq!(differs, (0xee00..=0xefff).contains(&first), "{first:#06x}");
        }
    }

    #[test]
    fn shifted_register_words_lift_as_before_and_coprocessor_words_never_as_one() {
        let seconds = second_halfwords();
        // 0xEA00 to 0xEBFF, and every other first halfword outside the
        // coprocessor space that either family test accepts: the same lift
        // with the exact family test as with the earlier one.
        for first in (0xe800..=0xebffu16).chain(0xf000..=0xf7ff) {
            for &second in &seconds {
                assert_eq!(
                    wide_alu::lift_with(
                        ArmMode::Thumb,
                        &bytes_of(first, second),
                        0x1000,
                        false,
                        false
                    ),
                    wide_alu::lift_with(
                        ArmMode::Thumb,
                        &bytes_of(first, second),
                        0x1000,
                        false,
                        true
                    ),
                    "{first:04x} {second:04x}"
                );
                assert_eq!(
                    scalar_t32_with_flags(first, second, false),
                    scalar_t32_with_flags(first, second, true),
                    "{first:04x} {second:04x}"
                );
            }
        }
        // 0xEC00 to 0xEFFF: no integer data-processing lift at all.
        let mut taken_before = 0u32;
        for first in 0xec00..=0xefffu16 {
            for &second in &seconds {
                let bytes = bytes_of(first, second);
                assert_eq!(
                    wide_alu::lift_with(ArmMode::Thumb, &bytes, 0x1000, false, false),
                    None,
                    "{first:04x} {second:04x}"
                );
                assert_eq!(
                    wide_alu::lift_with(ArmMode::Thumb, &bytes, 0x1000, true, false),
                    None,
                    "{first:04x} {second:04x}"
                );
                assert_eq!(
                    scalar_t32_with_flags(first, second, false),
                    None,
                    "{first:04x} {second:04x}"
                );
                taken_before += u32::from(
                    wide_alu::lift_with(ArmMode::Thumb, &bytes, 0x1000, false, true).is_some()
                        || scalar_t32_with_flags(first, second, true).is_some(),
                );
            }
        }
        // The earlier family test took many of them, `mcr p14, 0, r0, c0,
        // c5, 0` among them.
        assert!(taken_before > 0);
        assert!(
            wide_alu::lift_with(
                ArmMode::Thumb,
                &bytes_of(0xee00, 0x0e15),
                0x1000,
                false,
                true
            )
            .is_some()
        );
    }

    fn bytes_of(first: u16, second: u16) -> [u8; 4] {
        let [a, b] = first.to_le_bytes();
        let [c, d] = second.to_le_bytes();
        [a, b, c, d]
    }

    #[test]
    fn thumb_coprocessor_transfers_are_the_effects_of_their_a32_forms() {
        let system =
            |op, name: &str, source: Option<Value>, destination: Option<u32>| Effect::Arm32System {
                op,
                name: name.to_owned(),
                immediate: None,
                source,
                destination: destination.map(register),
            };
        // mcr p14, 0, r0, c0, c5, 0 (ee00 0e15): Arm ARM "MCR", T1.
        let mcr = wide_lift(0xee00, 0x0e15, true);
        assert_eq!(mcr.status, LiftStatus::Exact);
        assert_eq!(
            mcr.effects,
            [system(
                Arm32SystemOp::CoprocessorWrite,
                "p14_0_c0_c5_0",
                Some(read(0)),
                None
            )]
        );
        // The lift before the layer: `and lr, r0, r5, lsr #32`, which is
        // `lr = r0 & 0`.
        let before = wide_lift(0xee00, 0x0e15, false);
        assert_eq!(before.status, LiftStatus::Exact);
        assert_eq!(
            before.effects,
            [Effect::Write {
                destination: Location::Register {
                    slice: register(14),
                },
                value: binary(BinaryOp::And, read(0), constant(0), 32),
                zero_extend_upper: false,
            }]
        );
        // mrc p15, 0, r3, c13, c0, 3 (ee1d 3f70): the read of TPIDRURO.
        let mrc = wide_lift(0xee1d, 0x3f70, true);
        assert_eq!(mrc.status, LiftStatus::Exact);
        assert_eq!(
            mrc.effects,
            [system(
                Arm32SystemOp::CoprocessorRead,
                "p15_0_c13_c0_3",
                None,
                Some(3)
            )]
        );
        // mcr p15, 0, r2, c7, c5, 6 (ee07 2fd5).
        assert_eq!(
            wide_lift(0xee07, 0x2fd5, true).effects,
            [system(
                Arm32SystemOp::CoprocessorWrite,
                "p15_0_c7_c5_6",
                Some(read(2)),
                None
            )]
        );
        // cdp p14, 1, c2, c3, c4, 5 (ee13 2ea4).
        assert_eq!(
            wide_lift(0xee13, 0x2ea4, true).effects,
            [system(
                Arm32SystemOp::CoprocessorOperation,
                "p14_1_c2_c3_c4_5",
                None,
                None
            )]
        );
        // The same words in A32 with the condition AL give the same
        // effects.
        for (first, second) in [
            (0xee00u16, 0x0e15u16),
            (0xee1d, 0x3f70),
            (0xee07, 0x2fd5),
            (0xee13, 0x2ea4),
        ] {
            let word = (u32::from(first) << 16) | u32::from(second);
            let [a, b, c, d] = word.to_le_bytes();
            let a32 = lift_record_with(
                &it_record(
                    &format!("{a:02x}{b:02x}{c:02x}{d:02x}"),
                    "next",
                    vec![0x1004],
                    None,
                ),
                ArmMode::Arm,
                ARM32_INDIRECT_IR_SCHEMA_VERSION,
                true,
                false,
            );
            assert_eq!(
                a32.effects,
                wide_lift(first, second, true).effects,
                "{word:08x}"
            );
        }
        // The PC or SP as the transfer register is UNPREDICTABLE in Thumb,
        // and the unconditional forms (0xFExx) are not modeled: no effect
        // is claimed for them.
        for (first, second) in [
            (0xee00u16, 0xfe15u16),
            (0xee00, 0xde15),
            (0xee10, 0xde15),
            (0xfe00, 0x0e15),
            (0xfe10, 0x0e15),
        ] {
            let lifted = wide_lift(first, second, true);
            assert_ne!(lifted.status, LiftStatus::Exact, "{first:04x} {second:04x}");
            assert!(
                lifted
                    .effects
                    .iter()
                    .all(|effect| matches!(effect, Effect::Opaque { .. })),
                "{first:04x} {second:04x} {:?}",
                lifted.effects
            );
        }
    }

    /// Whatever a word of the coprocessor space lifts to under the layer,
    /// it is not an integer operation on the core registers: a coprocessor
    /// transfer, or what the floating-point lifters make of a word for
    /// coprocessor 10 or 11, or nothing.
    #[test]
    fn no_coprocessor_space_word_lifts_as_core_register_arithmetic() {
        let seconds: Vec<u16> = second_halfwords().into_iter().step_by(23).collect();
        let kind = |effect: &Effect| -> String {
            format!("{effect:?}")
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect()
        };
        let mut misread_before = 0u32;
        for first in (0xec00..=0xefffu16).chain(0xfc00..=0xffff) {
            for &second in &seconds {
                let lifted = wide_lift(first, second, true);
                let earlier = wide_lift(first, second, false);
                // Coprocessors 10 and 11 are the floating-point and SIMD
                // registers; 0xEF00 and 0xFC00 up have no such field.
                let float = first & 0xff00 <= 0xee00 && (second >> 8) & 0xe == 0xa;
                if float {
                    // The floating-point lifters run before the integer
                    // ones: the layer changes nothing for their words.
                    assert_eq!(
                        (lifted.status, &lifted.effects),
                        (earlier.status, &earlier.effects),
                        "{first:04x} {second:04x}"
                    );
                    continue;
                }
                for effect in &lifted.effects {
                    let kind = kind(effect);
                    assert!(
                        matches!(kind.as_str(), "Opaque" | "Arm32System"),
                        "{first:04x} {second:04x} {kind}"
                    );
                    assert!(
                        kind != "Arm32System" || first & 0xff00 == 0xee00,
                        "{first:04x} {second:04x}"
                    );
                }
                misread_before += u32::from(
                    earlier
                        .effects
                        .iter()
                        .any(|effect| matches!(kind(effect).as_str(), "Write" | "Flags")),
                );
            }
        }
        // Without the layer many of them were register writes and flags.
        assert!(misread_before > 1000, "{misread_before}");
    }
}
