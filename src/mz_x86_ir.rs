//! Scalar effects for 16-bit x86 of a plain DOS program, the base that
//! [`super::mz_ir`] adds DOS-specific transfers and interrupts to.
//! 16-bit NE modules use [`super::x86_16_ir`], whose schema-gated layers
//! build on the same iced-x86 operand model.
//!
//! The module mirrors [`super::x86_32_ir`] for the real-addressed 16-bit
//! decoder: the same operand model over iced-x86's `Instruction`, with
//! 16-bit register roots (`ax`, `sp`, `bp`, ...), a 16-bit stack pointer,
//! and near branches that wrap within the instruction's 64 KiB segment
//! window exactly as the analysis traversal does.

use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind,
    Register,
};

use super::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, FlagRule,
    InstructionIr, LiftStatus, Location, RegisterSlice, SelectCondition, Value, X86BitCountOp,
    binary, binary_constant, decode_hex_into, location_bits, opaque, operand_immediate, read,
    unsupported, x86_core,
};
use crate::analysis::InstructionRecord;

/// The instruction of a record, or why its bytes are not one.
pub(super) fn decode_record(record: &InstructionRecord) -> Result<Instruction, &'static str> {
    let mut bytes = [0; 15];
    let Some(length) = decode_hex_into(&record.bytes, &mut bytes) else {
        return Err("invalid source byte encoding");
    };
    if length == 0 || length > bytes.len() || length != record.size as usize {
        return Err("source byte length does not match instruction record");
    }
    let instruction =
        Decoder::with_ip(16, &bytes[..length], record.address, DecoderOptions::NONE).decode();
    if instruction.is_invalid() || instruction.len() != length {
        return Err("source bytes do not decode to the recorded 16-bit instruction");
    }
    Ok(instruction)
}

/// The plain 16-bit lift used by this module's tests; production DOS code goes
/// through [`super::mz_ir::lift_record`] and NE code through
/// [`super::x86_16_ir::lift_record`].
#[allow(dead_code)]
pub(super) fn lift_record(record: &InstructionRecord, _schema_version: u32) -> InstructionIr {
    let instruction = match decode_record(record) {
        Ok(instruction) => instruction,
        Err(reason) => return opaque(record, reason),
    };
    let (status, effects) = lift(record, &instruction, false);
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

/// The effects of one instruction. With `dos`, a memory operand names the
/// segment it goes through also where that is DS by default, because DOS
/// code loads DS as it runs; only the stack has none. A constant offset in
/// CS is the address it has in the instruction's own window.
pub(super) fn lift(
    record: &InstructionRecord,
    instruction: &Instruction,
    dos: bool,
) -> (LiftStatus, Vec<Effect>) {
    if instruction.has_lock_prefix()
        || instruction.has_rep_prefix()
        || instruction.has_repne_prefix()
    {
        return unsupported("atomic or repeat prefix semantics are not modeled");
    }
    let operands = Operands { instruction, dos };
    match instruction.flow_control() {
        // These also count in CX (`super::mz_forms`).
        FlowControl::ConditionalBranch
            if dos && matches!(instruction.mnemonic(), Mnemonic::Loope | Mnemonic::Loopne) =>
        {
            return unsupported("a counted branch");
        }
        // A far call or far jump whose inline 4-byte pointer a relocation
        // record patches: the transfer names the target — an internal
        // address, or an import the decompiler names.
        FlowControl::Call | FlowControl::UnconditionalBranch
            if matches!(instruction.code(), Code::Call_ptr1616 | Code::Jmp_ptr1616) =>
        {
            let Some(transfer) = record.pe_import.as_deref() else {
                return unsupported("far call or jump target is not modeled for 16-bit x86");
            };
            // The analysis attaches the record only to a 5-byte far transfer
            // whose inline pointer (one byte in) a relocation patches.
            let pointer = record.address + 1;
            if transfer.use_site.slot_address != pointer {
                return unsupported("far call or jump target is not modeled for 16-bit x86");
            }
            let target = if transfer.target.library.text.is_empty() {
                // An internal target: the linearized address the loader
                // writes into the pointer.
                ControlTarget::Direct {
                    address: transfer.target.slot_address,
                }
            } else {
                // An import: the transfer goes through the far pointer the
                // loader patches, as a PE call goes through its IAT slot.
                ControlTarget::Indirect {
                    value: read(patched_far_pointer(pointer)),
                }
            };
            if matches!(instruction.code(), Code::Call_ptr1616) {
                return (
                    LiftStatus::Partial,
                    vec![
                        Effect::Call { target },
                        Effect::Opaque {
                            reason: "16-bit call stack and ABI effects are not modeled".to_owned(),
                        },
                    ],
                );
            }
            return (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target,
                    condition: None,
                }],
            );
        }
        FlowControl::ConditionalBranch
            if instruction.condition_code() != ConditionCode::None
                && instruction.op0_kind() == OpKind::NearBranch16 =>
        {
            return (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target: near_target(record.address, instruction),
                    condition: Some(format!("{:?}", instruction.condition_code())),
                }],
            );
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            let target = match (instruction.code(), instruction.op0_kind()) {
                (_, OpKind::NearBranch16) => Some(near_target(record.address, instruction)),
                (Code::Jmp_rm16, OpKind::Register | OpKind::Memory) => operands
                    .value(0, 16)
                    .map(|value| ControlTarget::Indirect { value }),
                _ => None,
            };
            return match target {
                Some(target) => (
                    LiftStatus::Exact,
                    vec![Effect::Branch {
                        target,
                        condition: None,
                    }],
                ),
                None => unsupported("branch target is not modeled"),
            };
        }
        FlowControl::Call if instruction.op0_kind() == OpKind::NearBranch16 => {
            return (
                LiftStatus::Partial,
                vec![
                    Effect::Call {
                        target: near_target(record.address, instruction),
                    },
                    Effect::Opaque {
                        reason: "16-bit call stack and ABI effects are not modeled".to_owned(),
                    },
                ],
            );
        }
        FlowControl::IndirectCall if instruction.code() == Code::Call_rm16 => {
            let Some(value) = operands.value(0, 16) else {
                return unsupported("call target operand is not modeled for 16-bit x86");
            };
            return (
                LiftStatus::Partial,
                vec![
                    Effect::Call {
                        target: ControlTarget::Indirect { value },
                    },
                    Effect::Opaque {
                        reason: "16-bit call stack and ABI effects are not modeled".to_owned(),
                    },
                ],
            );
        }
        FlowControl::Return => {
            let stack_pop_bytes = match instruction.code() {
                Code::Retnw => 0,
                Code::Retnw_imm16 => instruction.immediate16(),
                // A far return also pops CS, and IRET pops CS and FLAGS: the
                // return effect has no form for those, so they stay
                // unsupported rather than lifted as a near return.
                _ => return unsupported("return form is not modeled for 16-bit x86"),
            };
            return (LiftStatus::Exact, vec![Effect::Return { stack_pop_bytes }]);
        }
        FlowControl::Next => {}
        _ => return unsupported("control flow form is not modeled for 16-bit x86"),
    }

    let effects = match instruction.mnemonic() {
        Mnemonic::Nop => Some(vec![Effect::Nop]),
        Mnemonic::Mov => lift_mov(operands),
        Mnemonic::Movsx | Mnemonic::Movzx => lift_extend(operands),
        Mnemonic::Lea => lift_lea(operands),
        Mnemonic::Push => lift_push(operands),
        Mnemonic::Pop => lift_pop(operands),
        Mnemonic::Leave if instruction.code() == Code::Leavew => Some(lift_leave(operands)),
        Mnemonic::Add => lift_binary(operands, BinaryOp::Add, FlagRule::X86Add, true),
        Mnemonic::Sub => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, true),
        Mnemonic::Cmp => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, false),
        Mnemonic::Test => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, false),
        Mnemonic::And => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, true),
        Mnemonic::Or => lift_binary(operands, BinaryOp::Or, FlagRule::X86Logic, true),
        Mnemonic::Xor => lift_binary(operands, BinaryOp::Xor, FlagRule::X86Logic, true),
        _ => lift_integer(operands),
    };
    match effects {
        Some(effects) => (LiftStatus::Exact, effects),
        None => unsupported("instruction or operand form is not modeled for 16-bit x86"),
    }
}

fn lift_integer(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    use Mnemonic::*;
    match instruction.mnemonic() {
        Adc => lift_with_carry(operands, BinaryOp::Add, FlagRule::X86AddCarry),
        Sbb => lift_with_carry(operands, BinaryOp::Subtract, FlagRule::X86SubtractBorrow),
        Shl | Sal => lift_shift(operands, BinaryOp::X86ShiftLeft),
        Shr => lift_shift(operands, BinaryOp::X86ShiftRight),
        Sar => lift_shift(operands, BinaryOp::X86ShiftArithmeticRight),
        Inc | Dec | Neg | Not => lift_unary(operands),
        Imul => lift_imul(operands),
        Xchg => lift_xchg(operands),
        Bsf | Bsr => lift_bit_scan(operands),
        Cbw => lift_sign_extension(operands, Register::AL, Register::AX),
        Cwd => lift_sign_extension(operands, Register::AX, Register::DX),
        Seto | Setno | Setb | Setae | Sete | Setne | Setbe | Seta | Sets | Setns | Setp | Setnp
        | Setl | Setge | Setle | Setg => lift_conditional(operands, true),
        Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns
        | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg => lift_conditional(operands, false),
        _ => None,
    }
}

fn lift_with_carry(operands: Operands<'_>, op: BinaryOp, rule: FlagRule) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let right = operands.value(1, location_bits(&destination))?;
    Some(x86_core::carry_arithmetic(destination, right, op, rule))
}

fn lift_shift(operands: Operands<'_>, op: BinaryOp) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let count = operands.value(1, 8)?;
    let constant_count = match &count {
        Value::Constant { value, .. } => Some(value & 31),
        _ => None,
    };
    let is_memory = matches!(destination, Location::Memory { .. });
    // The IR has no way to express a memory write conditional on the masked count.
    if is_memory && constant_count.is_none_or(|count| count == 0) {
        return None;
    }
    if constant_count == Some(0) {
        return Some(vec![Effect::Nop]);
    }
    let value = read(destination.clone());
    Some(arithmetic_effects16(
        destination,
        op,
        value,
        count,
        Some(FlagRule::X86Shift),
    ))
}

fn lift_unary(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let value = read(destination.clone());
    let one = Value::Constant { value: 1, bits };
    let (op, left, right, rule) = match instruction.mnemonic() {
        Mnemonic::Inc => (BinaryOp::Add, value, one, Some(FlagRule::X86Increment)),
        Mnemonic::Dec => (BinaryOp::Subtract, value, one, Some(FlagRule::X86Decrement)),
        Mnemonic::Neg => (
            BinaryOp::Subtract,
            Value::Constant { value: 0, bits },
            value,
            Some(FlagRule::X86Subtract),
        ),
        Mnemonic::Not => (
            BinaryOp::Xor,
            value,
            Value::Constant {
                value: !0u64 >> (64 - bits),
                bits,
            },
            None,
        ),
        _ => return None,
    };
    Some(arithmetic_effects16(destination, op, left, right, rule))
}

fn lift_imul(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let operand_count = instruction.op_count();
    if !matches!(operand_count, 2 | 3) {
        return None;
    }
    let destination @ Location::Register { .. } = operands.location(0)? else {
        return None;
    };
    let bits = location_bits(&destination);
    let left = operands.value(operand_count - 2, bits)?;
    let right = operands.value(operand_count - 1, bits)?;
    Some(arithmetic_effects16(
        destination,
        BinaryOp::Multiply,
        left,
        right,
        Some(FlagRule::X86SignedMultiply),
    ))
}

fn lift_xchg(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let first = operands.location(0)?;
    let second = operands.location(1)?;
    let (Location::Register { slice: left }, Location::Register { slice: right }) =
        (&first, &second)
    else {
        // The memory form is implicitly locked.
        return None;
    };
    Some(x86_core::exchange_registers(left.clone(), right.clone()))
}

fn lift_bit_scan(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let Location::Register { slice: destination } = operands.location(0)? else {
        return None;
    };
    let source = operands.value(1, u16::from(destination.bits))?;
    let op = if instruction.mnemonic() == Mnemonic::Bsf {
        X86BitCountOp::ForwardScan
    } else {
        X86BitCountOp::ReverseScan
    };
    Some(vec![Effect::X86BitCount {
        op,
        destination,
        source,
    }])
}

fn lift_sign_extension(
    operands: Operands<'_>,
    low: Register,
    high: Register,
) -> Option<Vec<Effect>> {
    Some(x86_core::sign_extend_register(
        operands.slice(low)?,
        operands.slice(high)?,
    ))
}

fn lift_conditional(operands: Operands<'_>, set_byte: bool) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let (when_true, when_false) = if set_byte {
        (
            Value::Constant { value: 1, bits },
            Value::Constant { value: 0, bits },
        )
    } else {
        (operands.value(1, bits)?, read(destination.clone()))
    };
    let condition = SelectCondition::X86 {
        code: format!("{:?}", operands.instruction.condition_code()),
    };
    Some(vec![write(
        destination,
        Value::Select {
            condition,
            when_true: Box::new(when_true),
            when_false: Box::new(when_false),
            bits,
        },
    )])
}

fn lift_mov(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let value = operands.value(1, location_bits(&destination))?;
    Some(vec![write(destination, value)])
}

fn lift_extend(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination @ Location::Register { .. } = operands.location(0)? else {
        return None;
    };
    let source = operands.location(1)?;
    let bits = location_bits(&destination);
    let value = Value::Extend {
        value: Box::new(read(source)),
        bits,
        signed: instruction.mnemonic() == Mnemonic::Movsx,
    };
    Some(vec![write(destination, value)])
}

fn lift_lea(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let address = operands.effective_address(None)?;
    let bits = location_bits(&destination);
    Some(vec![write(destination, Value::Address { address, bits })])
}

fn lift_binary(
    operands: Operands<'_>,
    op: BinaryOp,
    rule: FlagRule,
    writes_result: bool,
) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let left = read(destination.clone());
    let right = operands.value(1, bits)?;
    if writes_result {
        Some(arithmetic_effects16(
            destination,
            op,
            left,
            right,
            Some(rule),
        ))
    } else {
        Some(vec![Effect::Flags {
            op,
            rule,
            left,
            right,
            bits,
        }])
    }
}

fn arithmetic_effects16(
    destination: Location,
    op: BinaryOp,
    left: Value,
    right: Value,
    rule: Option<FlagRule>,
) -> Vec<Effect> {
    let bits = location_bits(&destination);
    match rule {
        Some(rule) => vec![
            write(destination, binary(op, left.clone(), right.clone(), bits)),
            Effect::Flags {
                op,
                rule,
                left,
                right,
                bits,
            },
        ],
        None => vec![write(destination, binary(op, left, right, bits))],
    }
}

fn lift_push(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let bytes = -instruction.stack_pointer_increment();
    if bytes != 2 {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let value = operands.value(0, bits)?;
    Some(vec![
        write(
            stack_memory(operands.full("sp"), bits, -i64::from(bytes)),
            value,
        ),
        adjust_stack_pointer(operands, BinaryOp::Subtract, bytes as u64),
    ])
}

fn lift_pop(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let bytes = instruction.stack_pointer_increment();
    if bytes != 2 {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let mut destination = operands.location(0)?;
    if location_bits(&destination) != bits {
        return None;
    }
    let mut effects = Vec::with_capacity(2);
    match &mut destination {
        Location::Register { slice } if slice.root == operands.root("sp") => {
            if slice.bits != 16 {
                return None;
            }
            // The load replaces the incremented stack pointer.
        }
        Location::Memory { address, .. } => {
            // POP addresses its destination using the incremented SP.
            if address
                .base
                .as_ref()
                .is_some_and(|base| base.root == operands.root("sp"))
            {
                address.displacement += i64::from(bytes);
            }
            effects.push(adjust_stack_pointer(operands, BinaryOp::Add, bytes as u64));
        }
        Location::Register { .. } => {
            effects.push(adjust_stack_pointer(operands, BinaryOp::Add, bytes as u64));
        }
    }
    effects.push(write(
        destination,
        read(stack_memory(operands.full("sp"), bits, 0)),
    ));
    Some(effects)
}

fn lift_leave(operands: Operands<'_>) -> Vec<Effect> {
    x86_core::leave(operands.full("bp"), operands.full("sp"))
}

fn adjust_stack_pointer(operands: Operands<'_>, op: BinaryOp, bytes: u64) -> Effect {
    let stack_pointer = Location::Register {
        slice: operands.full("sp"),
    };
    write(
        stack_pointer.clone(),
        binary_constant(op, read(stack_pointer), bytes, 16),
    )
}

pub(super) fn stack_memory(base: RegisterSlice, bits: u16, displacement: i64) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            base: Some(base),
            index: None,
            index_signed: false,
            scale: 1,
            displacement,
            address_bits: 16,
            linear_bits: None,
            absolute: None,
        }),
        bits,
    }
}

pub(super) fn write(destination: Location, value: Value) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}

/// The direct target of a 16-bit near branch. The analysis traversal wraps
/// the same target into the instruction's 64 KiB segment window, so the
/// graph and the IR agree on where the branch goes.
pub(super) fn near_target(address: u64, instruction: &Instruction) -> ControlTarget {
    let base = address & !0xffff;
    let target = instruction.near_branch_target();
    ControlTarget::Direct {
        address: base | (target.wrapping_sub(base) & 0xffff),
    }
}

#[derive(Clone, Copy)]
pub(super) struct Operands<'a> {
    pub(super) instruction: &'a Instruction,
    /// See [`lift`].
    pub(super) dos: bool,
}

impl Operands<'_> {
    /// The root of the register `name`.
    fn root(self, name: &'static str) -> &'static str {
        if self.dos { dos_root(name) } else { name }
    }

    /// All 16 bits of the register `name`.
    pub(super) fn full(self, name: &'static str) -> RegisterSlice {
        RegisterSlice {
            root: self.root(name).into(),
            low_bit: 0,
            bits: 16,
        }
    }

    pub(super) fn slice(self, register: Register) -> Option<RegisterSlice> {
        let (name, low_bit, bits) = register_part(register)?;
        Some(RegisterSlice {
            root: self.root(name).into(),
            low_bit,
            bits,
        })
    }

    pub(super) fn value(self, operand: u32, bits: u16) -> Option<Value> {
        match self.location(operand) {
            Some(location) => (location_bits(&location) == bits).then(|| read(location)),
            None => operand_immediate(self.instruction, operand, bits),
        }
    }

    pub(super) fn location(self, operand: u32) -> Option<Location> {
        let instruction = self.instruction;
        match instruction.op_kind(operand) {
            OpKind::Register => Some(Location::Register {
                slice: self.slice(instruction.op_register(operand))?,
            }),
            OpKind::Memory => {
                // A segment override names the segment the access goes
                // through; the base is still unknown until the module is
                // loaded, so the address keeps the segment for the
                // decompiler's segment model.
                let segment = match instruction.segment_prefix() {
                    // DS is the default segment except through BP, whose
                    // default is SS: there the override is kept.
                    Register::DS
                        if matches!(instruction.memory_base(), Register::BP | Register::EBP) =>
                    {
                        Some("ds")
                    }
                    Register::ES => Some("es"),
                    Register::CS => Some("cs"),
                    // The stack, which SP and BP reach without a segment.
                    Register::SS if self.dos && instruction.memory_base() != Register::None => None,
                    Register::SS => Some("ss"),
                    Register::FS => Some("fs"),
                    Register::GS => Some("gs"),
                    _ if self.dos && instruction.memory_segment() == Register::DS => Some("ds"),
                    _ => None,
                };
                let bits = instruction.memory_size().size().checked_mul(8)?;
                if !matches!(bits, 8 | 16 | 32) {
                    return None;
                }
                let mut address = self.effective_address(segment)?;
                if self.dos
                    && segment == Some("cs")
                    && let Some(offset) = address.absolute
                {
                    address = window_address(None, (instruction.ip() & !0xffff) | offset);
                }
                Some(Location::Memory {
                    address,
                    bits: bits as u16,
                })
            }
            _ => None,
        }
    }

    fn effective_address(self, segment: Option<&str>) -> Option<EffectiveAddress> {
        let instruction = self.instruction;
        let base = match instruction.memory_base() {
            Register::None => None,
            register => Some(self.slice(register)?),
        };
        let index = match instruction.memory_index() {
            Register::None => None,
            register => Some(self.slice(register)?),
        };
        let raw_displacement = instruction.memory_displacement32();
        let (address_bits, displacement, absolute) = match base.as_ref().or(index.as_ref()) {
            Some(register) if register.bits == 16 => (16, i64::from(raw_displacement as i16), None),
            Some(_) => return None,
            None => match instruction.memory_displ_size() {
                2 => (16, 0, Some(u64::from(raw_displacement as u16))),
                _ => return None,
            },
        };
        Some(EffectiveAddress::from(EffectiveAddressParts {
            segment: segment.map(str::to_owned),
            base,
            index,
            index_signed: false,
            scale: instruction.memory_index_scale(),
            displacement,
            address_bits,
            // The segment base is unknown and segment plus offset is a 24-bit
            // (286) or 32-bit (386) linear address, not a 16-bit one.
            linear_bits: segment.map(|_| 32),
            absolute,
        }))
    }
}

/// `index`, zero extended, from an address of the linearized address space.
pub(super) fn window_address(index: Option<RegisterSlice>, address: u64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        displacement: if index.is_some() { address as i64 } else { 0 },
        absolute: index.is_none().then_some(address),
        base: index,
        index: None,
        index_signed: false,
        scale: 1,
        address_bits: 32,
        linear_bits: None,
    })
}

/// The 4-byte far pointer inside a far call or far jump, which a relocation
/// record patches at load time. Its address is the linearized place.
fn patched_far_pointer(pointer: u64) -> Location {
    Location::Memory {
        address: window_address(None, pointer),
        bits: 32,
    }
}

/// [`Operands::slice`] of a DOS program.
pub(super) fn dos_slice(register: Register) -> Option<RegisterSlice> {
    let (name, low_bit, bits) = register_part(register)?;
    Some(RegisterSlice {
        root: dos_root(name).into(),
        low_bit,
        bits,
    })
}

/// The register of 16 bits that `register` is or is a part of, the part's
/// lowest bit and its width.
fn register_part(register: Register) -> Option<(&'static str, u8, u8)> {
    let (root, low_bit) = match register {
        Register::AX => ("ax", 0),
        Register::CX => ("cx", 0),
        Register::DX => ("dx", 0),
        Register::BX => ("bx", 0),
        Register::SP => ("sp", 0),
        Register::BP => ("bp", 0),
        Register::SI => ("si", 0),
        Register::DI => ("di", 0),
        Register::AL => ("ax", 0),
        Register::CL => ("cx", 0),
        Register::DL => ("dx", 0),
        Register::BL => ("bx", 0),
        Register::AH => ("ax", 8),
        Register::CH => ("cx", 8),
        Register::DH => ("dx", 8),
        Register::BH => ("bx", 8),
        // Segment registers move between a general-purpose register and the
        // segment itself (`mov ax,ds`, `push ds`, ...). They are 16-bit and
        // have no byte-level access.
        Register::DS => ("ds", 0),
        Register::ES => ("es", 0),
        Register::SS => ("ss", 0),
        Register::CS => ("cs", 0),
        _ => return None,
    };
    let bits = if matches!(
        register,
        Register::DS | Register::ES | Register::SS | Register::CS
    ) {
        16
    } else {
        (register.size() * 8) as u8
    };
    if !matches!(bits, 8 | 16) {
        return None;
    }
    Some((root, low_bit, bits))
}

/// The register `name` of a DOS program, with its own width.
fn dos_root(name: &'static str) -> &'static str {
    match name {
        "ax" => "dos_ax",
        "cx" => "dos_cx",
        "dx" => "dos_dx",
        "bx" => "dos_bx",
        "sp" => "dos_sp",
        "bp" => "dos_bp",
        "si" => "dos_si",
        "di" => "dos_di",
        "ds" => "dos_ds",
        "es" => "dos_es",
        "ss" => "dos_ss",
        "cs" => "dos_cs",
        name => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_import_calls::PeImportTransfer;

    fn lift_hex(bytes: &str) -> InstructionIr {
        lift_record(
            &InstructionRecord {
                address: 0x10010,
                size: (bytes.len() / 2) as u32,
                bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                text: String::new(),
                flow: Default::default(),
                successors: smallvec::SmallVec::new(),
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: None,
                xbe_kernel_import: None,
            },
            0,
        )
    }

    #[test]
    fn mov_immediate_writes_a_sixteen_bit_register_slice() {
        let instruction = lift_hex("b83412");
        assert_eq!(instruction.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value: Value::Constant { value, bits: 16 },
                ..
            },
        ] = instruction.effects.as_slice()
        else {
            panic!("unexpected effects: {:?}", instruction.effects);
        };
        assert_eq!((slice.root.as_str(), slice.bits), ("ax", 16));
        assert_eq!(*value, 0x1234);
    }

    #[test]
    fn memory_operands_use_sixteen_bit_addressing() {
        let instruction = lift_hex("8b07");
        assert_eq!(instruction.status, LiftStatus::Exact);
        let [
            Effect::Write {
                value: Value::Read { location },
                ..
            },
        ] = instruction.effects.as_slice()
        else {
            panic!("unexpected operand: {:?}", instruction.effects);
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected operand: {location:?}");
        };
        assert_eq!(address.address_bits, 16);
        assert_eq!(
            address.base.as_ref().map(|reg| reg.root.as_str()),
            Some("bx")
        );
    }

    #[test]
    fn near_branch_targets_wrap_within_the_segment_window() {
        let branch = |address: u64, bytes: &str| -> InstructionIr {
            lift_record(
                &InstructionRecord {
                    address,
                    size: 2,
                    bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                    text: String::new(),
                    flow: Default::default(),
                    successors: smallvec::SmallVec::new(),
                    jump_table: None,
                    go_call: None,
                    thumb_it: None,
                    pe_import: None,
                    xbe_kernel_import: None,
                },
                0,
            )
        };
        let inside = branch(0x10010, "ebf2");
        assert_eq!(inside.status, LiftStatus::Exact);
        let [Effect::Branch { target, .. }] = inside.effects.as_slice() else {
            panic!("unexpected effects: {:?}", inside.effects);
        };
        // 0x10010 + 2 - 14 = 0x10004, inside the window.
        assert_eq!(target, &ControlTarget::Direct { address: 0x10004 });

        // A backward jump from near the segment base wraps inside the
        // window: 0x10002 + 2 - 14 = -10, which is 0x1fff6 within the
        // segment whose base is 0x10000.
        let wrapped = branch(0x10002, "ebf2");
        let [Effect::Branch { target, .. }] = wrapped.effects.as_slice() else {
            panic!("unexpected effects: {:?}", wrapped.effects);
        };
        assert_eq!(target, &ControlTarget::Direct { address: 0x1FFF6 });
    }

    #[test]
    fn returns_and_pushes_use_the_sixteen_bit_stack() {
        let ret = lift_hex("c3");
        assert_eq!(ret.status, LiftStatus::Exact);
        assert!(matches!(
            ret.effects.as_slice(),
            [Effect::Return { stack_pop_bytes: 0 }]
        ));

        let ret_imm = lift_hex("c20c00");
        assert!(matches!(
            ret_imm.effects.as_slice(),
            [Effect::Return {
                stack_pop_bytes: 12
            }]
        ));

        let push = lift_hex("50");
        assert_eq!(push.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Memory { address, .. },
                ..
            },
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = push.effects.as_slice()
        else {
            panic!("unexpected push effects: {:?}", push.effects);
        };
        assert_eq!(slice.root, "sp");
        assert_eq!(address.displacement, -2);
        assert_eq!(address.address_bits, 16);
    }

    #[test]
    fn keeps_unmodeled_control_explicit() {
        // The entry stub of a Windows 3.x module: a far call whose target
        // is patched by a relocation record.
        assert_eq!(lift_hex("9affff0000").status, LiftStatus::Opaque);
        // A 66-prefix is not valid in 16-bit mode, DOS interrupts are not
        // modeled, and a far jump leaves the segment's window.
        for bytes in ["66b83412", "cd21", "ea34120000"] {
            assert_eq!(lift_hex(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    fn lift_at(address: u64, bytes: &str, transfer: Option<PeImportTransfer>) -> InstructionIr {
        lift_record(
            &InstructionRecord {
                address,
                size: (bytes.len() / 2) as u32,
                bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                text: String::new(),
                flow: Default::default(),
                successors: smallvec::SmallVec::new(),
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: transfer.map(Box::new),
                xbe_kernel_import: None,
            },
            0,
        )
    }

    #[test]
    fn unmodeled_sixteen_bit_forms_stay_opaque() {
        for bytes in [
            "cb",             // retf
            "ca0400",         // retf 4
            "cf",             // iret
            "66b878563412",   // mov eax, imm32 (operand-size prefix)
            "678b03",         // mov ax, [ebx] (address-size prefix)
            "678b0578563412", // mov ax, [disp32]
            "a4",             // movsb
            "f3a4",           // rep movsb
            "f0ff07",         // lock inc word [bx]
            "ad",             // lodsw
            "cd21",           // int 21h
            "e3fe",           // jcxz
            "e2fe",           // loop
            "c41e3412",       // les bx, [0x1234]
            "ff1f",           // call far [bx]
            "ff2f",           // jmp far [bx]
            "f7e3",           // mul bx
            "d1c0",           // rol ax, 1
            "e460",           // in al, 0x60
            "fa",             // cli
            "c8040000",       // enter 4, 0
            "6650",           // push eax
            "66e800000100",   // call rel32
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(
                lifted.status,
                LiftStatus::Opaque,
                "{bytes}: {:?}",
                lifted.effects
            );
        }
    }

    #[test]
    fn byte_halves_and_segment_overrides_keep_their_place() {
        let l_b412 = lift_hex("b412");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = l_b412.effects.as_slice()
        else {
            panic!("mov ah, 0x12");
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("ax", 8, 8)
        );
        let l_b012 = lift_hex("b012");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = l_b012.effects.as_slice()
        else {
            panic!("mov al, 0x12");
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("ax", 0, 8)
        );
        // es: mov ax, [bx]
        let lifted = lift_hex("268b07");
        let [
            Effect::Write {
                value: Value::Read { location },
                ..
            },
        ] = lifted.effects.as_slice()
        else {
            panic!("{:?}", lifted.effects);
        };
        let Location::Memory { address, .. } = location.as_ref() else {
            panic!("{location:?}");
        };
        assert_eq!(address.segment.as_deref(), Some("es"));
        assert_eq!(address.linear_bits, Some(32));
        // ds: mov ax, [bp+2] keeps DS (BP's default is SS); plain [bp+2]
        // and ds: [bx] keep the default.
        for (bytes, segment) in [("3e8b4602", Some("ds")), ("8b4602", None), ("3e8b07", None)] {
            let lifted = lift_hex(bytes);
            let [
                Effect::Write {
                    value: Value::Read { location },
                    ..
                },
            ] = lifted.effects.as_slice()
            else {
                panic!("{bytes}: {:?}", lifted.effects);
            };
            let Location::Memory { address, .. } = location.as_ref() else {
                panic!("{location:?}");
            };
            assert_eq!(address.segment.as_deref(), segment, "{bytes}");
        }
        // mov ds, ax writes the segment register.
        let l_8ed8 = lift_hex("8ed8");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = l_8ed8.effects.as_slice()
        else {
            panic!("mov ds, ax");
        };
        assert_eq!((slice.root.as_str(), slice.bits), ("ds", 16));
    }

    #[test]
    fn relocated_far_transfers_name_their_target() {
        use crate::ne::NeRelocation;
        let pointer = 0x1_0011;
        let import = NeRelocation::Import {
            library: "KERNEL".to_owned(),
            name: None,
            ordinal: Some(91),
        };
        let internal = NeRelocation::Internal { address: 0x2_0040 };
        let transfer =
            |target: &NeRelocation| crate::analysis::ne_relocation_transfer(pointer, target);
        // A far call to an import goes through the patched pointer.
        let call = lift_at(0x1_0010, "9affff0000", Some(transfer(&import)));
        assert_eq!(call.status, LiftStatus::Partial);
        let Some(Effect::Call {
            target:
                ControlTarget::Indirect {
                    value: Value::Read { location },
                },
        }) = call.effects.first()
        else {
            panic!("{:?}", call.effects);
        };
        let Location::Memory { address, bits: 32 } = location.as_ref() else {
            panic!("{location:?}");
        };
        assert_eq!(address.absolute, Some(pointer));
        // An internal far call and far jump go to the resolved address.
        let call = lift_at(0x1_0010, "9affff0000", Some(transfer(&internal)));
        assert!(matches!(
            call.effects.first(),
            Some(Effect::Call {
                target: ControlTarget::Direct { address: 0x2_0040 }
            })
        ));
        let jump = lift_at(0x1_0010, "eaffff0000", Some(transfer(&internal)));
        assert!(matches!(
            jump.effects.as_slice(),
            [Effect::Branch {
                target: ControlTarget::Direct { address: 0x2_0040 },
                condition: None
            }]
        ));
        // A record that names another place is not used.
        let wrong = lift_at(0x1_0020, "9affff0000", Some(transfer(&import)));
        assert_eq!(wrong.status, LiftStatus::Opaque);
    }
}
