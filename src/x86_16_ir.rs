//! Scalar effects for 16-bit x86, the code of a 16-bit NE module and, with
//! what [`super::mz_ir`] adds, of a DOS program.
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
    BinaryOp, CallConvention, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts,
    FlagRule, InstructionIr, LiftStatus, Location, RegisterSlice, SelectCondition, Value,
    X86_16_CALL_ABI_IR_SCHEMA_VERSION, X86_16_SCALAR_EXTENSIONS_IR_SCHEMA_VERSION,
    X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION, X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION,
    X86_16_WIDE_FORMS_IR_SCHEMA_VERSION, X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION,
    X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION, X86BcdOp, X86BitCountOp, X86BitUpdate, X86Flag,
    X86Repeat, X86StringOp, X86StringRegisters, binary, binary_constant, decode_hex_into,
    location_bits, opaque, operand_immediate, read, unsupported, x86_core,
};
use crate::analysis::InstructionRecord;

/// A 16-bit call under the assumed NE calling convention. Schema 63 replaces
/// the opaque call-stack boundary with an ABI-scoped call; earlier schemas
/// keep the unsummarized call and opaque pair.
fn call_effects(target: ControlTarget, schema_version: u32, far: bool) -> Vec<Effect> {
    if schema_version >= X86_16_CALL_ABI_IR_SCHEMA_VERSION {
        vec![Effect::AbiCall {
            target,
            convention: CallConvention::X86_16Cdecl,
            link_address: None,
            go_evidence: None,
        }]
    } else {
        vec![
            Effect::Call { target },
            Effect::Opaque {
                reason: if far {
                    "16-bit far call stack and ABI effects are not modeled".to_owned()
                } else {
                    "16-bit call stack and ABI effects are not modeled".to_owned()
                },
            },
        ]
    }
}

/// Most zero-filled bytes a NE segment's tail can lend to one truncated
/// instruction (`retf`/`retn imm16` needs 1, `jmp far ptr16:16` needs 2).
const MAX_ZERO_FILLED_TAIL: usize = 4;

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

/// The instruction of an NE record. From schema 70 a record at the end of
/// the file-backed bytes may be completed by the zero-filled segment tail.
fn decode_record_ne(
    record: &InstructionRecord,
    schema_version: u32,
) -> Result<Instruction, &'static str> {
    let mut bytes = [0; 15];
    let Some(length) = decode_hex_into(&record.bytes, &mut bytes) else {
        return Err("invalid source byte encoding");
    };
    if length == 0 || length > bytes.len() || length != record.size as usize {
        return Err("source byte length does not match instruction record");
    }
    let raw = Decoder::with_ip(16, &bytes[..length], record.address, DecoderOptions::NONE).decode();
    if !raw.is_invalid() && raw.len() == length {
        return Ok(raw);
    }
    // The NE loader zero-fills a segment from `file_size` to
    // `memory_size`, while code reads stop at the file-backed bytes. An
    // instruction at that edge loses the trailing immediate or far
    // pointer bytes (typically `retf imm16`, `retn imm16` or `jmp far
    // ptr16:16`) and the analysis records it as `invalid`. From schema 70,
    // let those trailing zero bytes complete the instruction, accepting
    // the result only when one valid instruction consumes them.
    let padded = (schema_version >= X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION
        && record.flow.as_str() == "invalid")
        .then(|| Decoder::with_ip(16, &bytes, record.address, DecoderOptions::NONE).decode())
        .filter(|decoded| {
            !decoded.is_invalid()
                && decoded.len() > length
                && decoded.len() - length <= MAX_ZERO_FILLED_TAIL
        });
    match padded {
        Some(decoded) => Ok(decoded),
        None => Err("source bytes do not decode to the recorded 16-bit instruction"),
    }
}

pub(crate) fn lift_record(record: &InstructionRecord, schema_version: u32) -> InstructionIr {
    let instruction = match decode_record_ne(record, schema_version) {
        Ok(instruction) => instruction,
        Err(reason) => return opaque(record, reason),
    };
    let (status, effects) = lift_instruction(record, &instruction, schema_version, false);
    let effects = model_segment_base_writes(effects, schema_version);
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

/// A far return is partial only because the popped `CS` segment base is not
/// modeled; its control transfer and cleanup bytes are lowered normally.
pub(super) fn far_return_partial(instruction: &InstructionIr) -> bool {
    instruction.status == LiftStatus::Partial
        && instruction.effects.iter().any(|effect| {
            matches!(
                effect,
                Effect::BoundedOpaque { segment_bases, .. }
                    if segment_bases.iter().any(|segment| segment == "cs")
            )
        })
}

/// The effects of one instruction of a DOS program (`dos`). With `dos`, a
/// memory operand names the segment it goes through also where that is DS by
/// default, because DOS code loads DS as it runs; only the stack has none. A
/// constant offset in CS is the address it has in the instruction's own
/// window. A DOS program keeps the unversioned 16-bit lift of the format's
/// first release, so its schema is zero.
pub(super) fn lift(
    record: &InstructionRecord,
    instruction: &Instruction,
    dos: bool,
) -> (LiftStatus, Vec<Effect>) {
    lift_instruction(record, instruction, 0, dos)
}

fn lift_instruction(
    record: &InstructionRecord,
    instruction: &Instruction,
    schema_version: u32,
    dos: bool,
) -> (LiftStatus, Vec<Effect>) {
    if dos
        && (instruction.has_lock_prefix()
            || instruction.has_rep_prefix()
            || instruction.has_repne_prefix())
    {
        return unsupported("atomic or repeat prefix semantics are not modeled");
    }
    let atomic = instruction.has_lock_prefix();
    if atomic && schema_version < X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION {
        return unsupported("atomic prefix semantics are not modeled");
    }
    if instruction.has_rep_prefix() || instruction.has_repne_prefix() {
        return lift_string(
            Operands {
                instruction,
                schema_version,
                dos,
            },
            schema_version,
        );
    }
    let operands = Operands {
        instruction,
        schema_version,
        dos,
    };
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
            let call = matches!(instruction.code(), Code::Call_ptr1616);
            if let Some(transfer) = record.pe_import.as_deref() {
                // The analysis attaches the record only to a 5-byte far
                // transfer whose inline pointer (one byte in) a relocation
                // patches.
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
                if call {
                    return (
                        LiftStatus::Partial,
                        call_effects(target, operands.schema_version, true),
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
            if schema_version < X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION {
                return unsupported("far call or jump target is not modeled for 16-bit x86");
            }
            // An unrelocated far pointer names a literal selector and offset:
            // the transfer goes to `(selector << 4) + offset`, and the
            // loaded CS base becomes the selector's paragraph.
            let offset = Value::Constant {
                value: u64::from(instruction.far_branch16()),
                bits: 16,
            };
            let selector = Value::Constant {
                value: u64::from(instruction.far_branch_selector()),
                bits: 16,
            };
            let target = ControlTarget::Indirect {
                value: far_target_value(offset, selector.clone()),
            };
            let mut effects = vec![segment_base_write("cs", selector)];
            if call {
                effects.extend(call_effects(target, operands.schema_version, true));
                return (LiftStatus::Partial, effects);
            }
            effects.push(Effect::Branch {
                target,
                condition: None,
            });
            return (LiftStatus::Exact, effects);
        }
        // CX count branches have no condition code in iced-x86, so they
        // need their own flow arm. The target is wrapped like every other
        // 16-bit near branch; the CX decrement is a separate write and the
        // branch reads the decremented value with its ZF qualifier.
        FlowControl::ConditionalBranch
            if !dos
                && matches!(
                    instruction.code(),
                    Code::Jcxz_rel8_16
                        | Code::Loop_rel8_16_CX
                        | Code::Loope_rel8_16_CX
                        | Code::Loopne_rel8_16_CX
                ) =>
        {
            let (register, decrement, zero_flag) = match instruction.code() {
                Code::Jcxz_rel8_16 => (Register::CX, false, None),
                Code::Loop_rel8_16_CX => (Register::CX, true, None),
                Code::Loope_rel8_16_CX => (Register::CX, true, Some(true)),
                Code::Loopne_rel8_16_CX => (Register::CX, true, Some(false)),
                _ => return unsupported("count branch form is not modeled for 16-bit x86"),
            };
            let Some(counter) = register_slice(register) else {
                return unsupported("count branch counter is not modeled for 16-bit x86");
            };
            let address = match direct_target(record, instruction) {
                ControlTarget::Direct { address } => address,
                ControlTarget::Indirect { .. } => {
                    return unsupported("count branch target is not modeled for 16-bit x86");
                }
            };
            let mut effects = Vec::with_capacity(2);
            if decrement {
                let location = Location::Register {
                    slice: counter.clone(),
                };
                effects.push(write(
                    location.clone(),
                    binary_constant(BinaryOp::Subtract, read(location), 1, 16),
                ));
            }
            effects.push(Effect::X86CountBranch {
                target: address,
                counter,
                decrement,
                zero_flag,
            });
            return (LiftStatus::Exact, effects);
        }
        FlowControl::ConditionalBranch
            if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION
                && matches!(instruction.mnemonic(), Mnemonic::Jcxz | Mnemonic::Jecxz)
                && instruction.op0_kind() == OpKind::NearBranch16 =>
        {
            let target = direct_target(record, instruction);
            let condition = if instruction.mnemonic() == Mnemonic::Jecxz {
                "ECX == 0"
            } else {
                "CX == 0"
            };
            return (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target,
                    condition: Some(condition.to_owned()),
                }],
            );
        }
        FlowControl::ConditionalBranch
            if instruction.condition_code() != ConditionCode::None
                && (instruction.op0_kind() == OpKind::NearBranch16
                    || (instruction.op0_kind() == OpKind::NearBranch32
                        && schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION)) =>
        {
            let Some(target) = branch_target(record, instruction, schema_version) else {
                return unsupported("branch target leaves the segment window");
            };
            return (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target,
                    condition: Some(format!("{:?}", instruction.condition_code())),
                }],
            );
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            if instruction.code() == Code::Jmp_m1616
                && operands.schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION
            {
                return lift_indirect_far(
                    operands,
                    false,
                    operands.schema_version,
                    record.pe_import.as_deref(),
                );
            }
            let target = match (instruction.code(), instruction.op0_kind()) {
                (_, OpKind::NearBranch16) => Some(direct_target(record, instruction)),
                (_, OpKind::NearBranch32) => branch_target(record, instruction, schema_version),
                (Code::Jmp_rm16, OpKind::Register | OpKind::Memory) => operands
                    .value(0, 16)
                    .map(|value| ControlTarget::Indirect { value }),
                (Code::Jmp_rm32, OpKind::Register | OpKind::Memory)
                    if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION =>
                {
                    operands
                        .value(0, 32)
                        .map(|value| ControlTarget::Indirect { value })
                }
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
        FlowControl::Call
            if instruction.op0_kind() == OpKind::NearBranch16
                || (instruction.op0_kind() == OpKind::NearBranch32
                    && schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION) =>
        {
            let Some(target) = branch_target(record, instruction, schema_version) else {
                return unsupported("call target leaves the segment window");
            };
            return (
                LiftStatus::Partial,
                call_effects(target, operands.schema_version, false),
            );
        }
        FlowControl::IndirectCall
            if instruction.code() == Code::Call_m1616
                && operands.schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION =>
        {
            return lift_indirect_far(
                operands,
                true,
                operands.schema_version,
                record.pe_import.as_deref(),
            );
        }
        FlowControl::IndirectCall
            if instruction.code() == Code::Call_rm16
                || (instruction.code() == Code::Call_rm32
                    && schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION) =>
        {
            let bits = if instruction.code() == Code::Call_rm32 {
                32
            } else {
                16
            };
            let Some(value) = operands.value(0, bits) else {
                return unsupported("call target operand is not modeled for 16-bit x86");
            };
            return (
                LiftStatus::Partial,
                call_effects(
                    ControlTarget::Indirect { value },
                    operands.schema_version,
                    false,
                ),
            );
        }
        FlowControl::Return => {
            let segmented = operands.schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
            let (status, stack_pop_bytes, far) = match instruction.code() {
                Code::Retnw => (LiftStatus::Exact, 0, false),
                Code::Retnw_imm16 => (LiftStatus::Exact, instruction.immediate16(), false),
                // A far return pops CS after IP. With a segment base in the
                // SSA state the pop is a normal definition of `cs_base`.
                Code::Retfw => (
                    if segmented {
                        LiftStatus::Exact
                    } else {
                        LiftStatus::Partial
                    },
                    0,
                    true,
                ),
                Code::Retfw_imm16 => (
                    if segmented {
                        LiftStatus::Exact
                    } else {
                        LiftStatus::Partial
                    },
                    instruction.immediate16(),
                    true,
                ),
                // IRET pops IP, CS and FLAGS. Under schema 62 the popped CS
                // word defines `cs_base`; FLAGS is left as a bounded boundary
                // because the IR has no whole-flag-stack pop effect.
                Code::Iretw if segmented => {
                    return (
                        LiftStatus::Partial,
                        vec![
                            segment_base_write("cs", read(stack_memory_for(operands, 16, 2))),
                            Effect::Return { stack_pop_bytes: 0 },
                            Effect::BoundedOpaque {
                                reason: "iret pops FLAGS; 16-bit flags state is not modeled"
                                    .to_owned(),
                                registers: Vec::new(),
                                segment_bases: Vec::new(),
                                flags: true,
                                direction_flag: false,
                                memory: false,
                            },
                        ],
                    );
                }
                Code::Sysexitd
                    if operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION =>
                {
                    return (
                        LiftStatus::Partial,
                        vec![Effect::BoundedOpaque {
                            reason: "sysexit returns to ring 3; protected-mode privilege and stack state is not modeled"
                                .to_owned(),
                            registers: Vec::new(),
                            segment_bases: vec!["cs".to_owned(), "ss".to_owned()],
                            flags: false,
                            direction_flag: false,
                            memory: false,
                        }],
                    );
                }
                _ => return unsupported("return form is not modeled for 16-bit x86"),
            };
            let mut effects = Vec::with_capacity(2);
            if far && segmented {
                effects.push(segment_base_write(
                    "cs",
                    read(stack_memory_for(operands, 16, 2)),
                ));
                effects.push(Effect::Return { stack_pop_bytes });
            } else {
                effects.push(Effect::Return { stack_pop_bytes });
                if far {
                    effects.push(Effect::BoundedOpaque {
                        reason: "far return pops CS; 16-bit segment state is not modeled"
                            .to_owned(),
                        registers: Vec::new(),
                        segment_bases: vec!["cs".to_owned()],
                        flags: false,
                        direction_flag: false,
                        memory: false,
                    });
                }
            }
            return (status, effects);
        }
        FlowControl::Interrupt if !dos => return lift_interrupt(operands),
        FlowControl::Next => {}
        _ => return unsupported("control flow form is not modeled for 16-bit x86"),
    }

    // Port I/O has no memory/register effect the IR can name, so it is a
    // bounded opaque boundary rather than a plain unsupported instruction.
    if !dos && matches!(instruction.mnemonic(), Mnemonic::In | Mnemonic::Out) {
        return lift_port(operands);
    }
    if schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION
        && matches!(
            instruction.mnemonic(),
            Mnemonic::Cli | Mnemonic::Sti | Mnemonic::Pushf | Mnemonic::Popf
        )
    {
        return lift_flag_boundary(operands);
    }
    if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION
        && matches!(instruction.code(), Code::Pushad | Code::Popad)
    {
        return lift_pushad_popad(operands);
    }
    if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION
        && matches!(instruction.code(), Code::Pushfd | Code::Popfd)
    {
        return lift_flag_boundary(operands);
    }
    if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION
        && let Some((input, element_bits)) = string_port_io_form(instruction.code())
    {
        return lift_string_port_io(operands, input, element_bits);
    }
    if !dos && string_form(instruction.code(), schema_version).is_some() {
        return lift_string(operands, schema_version);
    }

    let effects = match instruction.mnemonic() {
        Mnemonic::Nop => Some(vec![Effect::Nop]),
        Mnemonic::Wait if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION => {
            Some(vec![Effect::Nop])
        }
        Mnemonic::Mov => lift_mov(operands),
        Mnemonic::Movsx | Mnemonic::Movzx => lift_extend(operands),
        Mnemonic::Lea => lift_lea(operands),
        Mnemonic::Push => lift_push(operands),
        Mnemonic::Pop => lift_pop(operands),
        Mnemonic::Leave if instruction.code() == Code::Leavew => Some(lift_leave(operands)),
        Mnemonic::Enter if !dos => return lift_enter(operands),
        Mnemonic::Add => lift_binary(operands, BinaryOp::Add, FlagRule::X86Add, true),
        Mnemonic::Sub => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, true),
        Mnemonic::Cmp => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, false),
        Mnemonic::Test => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, false),
        Mnemonic::And => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, true),
        Mnemonic::Or => lift_binary(operands, BinaryOp::Or, FlagRule::X86Logic, true),
        Mnemonic::Xor => lift_binary(operands, BinaryOp::Xor, FlagRule::X86Logic, true),
        _ => lift_flag_control(operands).or_else(|| lift_integer(operands)),
    };
    match effects {
        Some(mut effects) => {
            if atomic {
                effects.insert(0, Effect::X86Lock);
            }
            (LiftStatus::Exact, effects)
        }
        None if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION => {
            lift_named_boundary(operands).unwrap_or_else(|| {
                unsupported("instruction or operand form is not modeled for 16-bit x86")
            })
        }
        None => unsupported("instruction or operand form is not modeled for 16-bit x86"),
    }
}

/// Named bounded boundaries for state the 16-bit IR does not model: the x87
/// floating-point stack and protected-mode descriptor/privilege state. They
/// preserve every GPR, segment base and flag the instruction does not write,
/// so the surrounding function stays in the native emitter instead of
/// degrading on a whole-state opaque boundary.
fn lift_named_boundary(operands: Operands<'_>) -> Option<(LiftStatus, Vec<Effect>)> {
    let instruction = operands.instruction;
    let code = format!("{:?}", instruction.code());
    let memory =
        instruction.op0_kind() == OpKind::Memory || instruction.op1_kind() == OpKind::Memory;
    let mnemonic = format!("{:?}", instruction.mnemonic()).to_lowercase();
    let (reason, registers, flags) = if code.starts_with('F') {
        // x87 instructions touch the FPU stack and status word, not EFLAGS.
        // `fnstsw ax` is the one form that writes a general-purpose register.
        let registers = if instruction.code() == Code::Fnstsw_AX {
            vec!["ax".to_owned()]
        } else {
            Vec::new()
        };
        (
            format!(
                "{mnemonic} uses the x87 floating-point stack; x87 register and status state is not modeled"
            ),
            registers,
            false,
        )
    } else {
        if code.contains("xmm") || code.contains("Xmm") {
            (
                format!("{mnemonic} uses SSE vector register state; vector state is not modeled"),
                Vec::new(),
                false,
            )
        } else {
            match instruction.mnemonic() {
                Mnemonic::Lar
                | Mnemonic::Lsl
                | Mnemonic::Verr
                | Mnemonic::Verw
                | Mnemonic::Arpl
                | Mnemonic::Bound => {
                    let registers = if matches!(
                        instruction.mnemonic(),
                        Mnemonic::Lar | Mnemonic::Lsl | Mnemonic::Arpl
                    ) {
                        let destination = operands.location(0)?;
                        if let Location::Register { slice } = destination {
                            vec![slice.root.to_string()]
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };
                    (
                        format!(
                            "{mnemonic} uses protected-mode descriptor and privilege state; 16-bit descriptor and privilege state is not modeled"
                        ),
                        registers,
                        true,
                    )
                }
                Mnemonic::Hlt => (
                    "hlt halts the processor; halt and interrupt state is not modeled".to_owned(),
                    Vec::new(),
                    false,
                ),
                Mnemonic::Salc => (
                    "salc uses CF to set AL; 16-bit flags state is not modeled".to_owned(),
                    vec!["ax".to_owned()],
                    false,
                ),
                Mnemonic::Shl
                | Mnemonic::Shr
                | Mnemonic::Sar
                | Mnemonic::Rol
                | Mnemonic::Ror
                | Mnemonic::Rcl
                | Mnemonic::Rcr
                    if instruction.op0_kind() == OpKind::Memory
                        && instruction.op1_kind() == OpKind::Register
                        && instruction.op1_register() == Register::CL =>
                {
                    (
                        format!(
                            "{mnemonic} of a memory operand by CL has a conditional store; 16-bit operand form is not modeled"
                        ),
                        Vec::new(),
                        true,
                    )
                }
                _ => return None,
            }
        }
    };
    Some((
        LiftStatus::Partial,
        vec![Effect::BoundedOpaque {
            reason,
            registers,
            segment_bases: Vec::new(),
            flags,
            direction_flag: false,
            memory,
        }],
    ))
}

/// A 16-bit string instruction (optionally with `REP`/`REPNE`) indexes
/// `DS:SI` and `ES:DI` with 16-bit registers. Older schemas leave those bases
/// outside the model and use a bounded boundary. Schema 62 names them in the
/// `X86String` layout, so the transfer is exact over the segment-base state.
/// The string operation and element width of an 8-, 16- or (from schema
/// 68) 32-bit string instruction.
fn string_form(code: Code, schema_version: u32) -> Option<(X86StringOp, u16)> {
    Some(match code {
        Code::Movsb_m8_m8 => (X86StringOp::Move, 8),
        Code::Movsw_m16_m16 => (X86StringOp::Move, 16),
        Code::Stosb_m8_AL => (X86StringOp::Store, 8),
        Code::Stosw_m16_AX => (X86StringOp::Store, 16),
        Code::Lodsb_AL_m8 => (X86StringOp::Load, 8),
        Code::Lodsw_AX_m16 => (X86StringOp::Load, 16),
        Code::Cmpsb_m8_m8 => (X86StringOp::Compare, 8),
        Code::Cmpsw_m16_m16 => (X86StringOp::Compare, 16),
        Code::Scasb_AL_m8 => (X86StringOp::Scan, 8),
        Code::Scasw_AX_m16 => (X86StringOp::Scan, 16),
        Code::Movsd_m32_m32 if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION => {
            (X86StringOp::Move, 32)
        }
        Code::Stosd_m32_EAX if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION => {
            (X86StringOp::Store, 32)
        }
        Code::Lodsd_EAX_m32 if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION => {
            (X86StringOp::Load, 32)
        }
        Code::Cmpsd_m32_m32 if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION => {
            (X86StringOp::Compare, 32)
        }
        Code::Scasd_EAX_m32 if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION => {
            (X86StringOp::Scan, 32)
        }
        _ => return None,
    })
}

/// Whether a string instruction reads from (`true`, INS) or writes to
/// (`false`, OUTS) an I/O port, with its element width.
fn string_port_io_form(code: Code) -> Option<(bool, u16)> {
    Some(match code {
        Code::Insb_m8_DX => (true, 8),
        Code::Insw_m16_DX => (true, 16),
        Code::Insd_m32_DX => (true, 32),
        Code::Outsb_DX_m8 => (false, 8),
        Code::Outsw_DX_m16 => (false, 16),
        Code::Outsd_DX_m32 => (false, 32),
        _ => return None,
    })
}

/// `INS`/`OUTS`: the index register moves as in any string instruction, but
/// the port value and the device effects are outside the model, so the
/// instruction is a bounded boundary over the index, the repeat counter and
/// the memory side.
fn lift_string_port_io(
    operands: Operands<'_>,
    input: bool,
    element_bits: u16,
) -> (LiftStatus, Vec<Effect>) {
    let instruction = operands.instruction;
    if instruction.has_repne_prefix() {
        return unsupported("repeat prefix form is not modeled for 16-bit x86");
    }
    let repeated = instruction.has_rep_prefix();
    let mut registers = vec![if input {
        "di".to_owned()
    } else {
        "si".to_owned()
    }];
    if repeated {
        registers.push("cx".to_owned());
    }
    let (segment_bases, memory) = if input {
        (vec!["es".to_owned()], true)
    } else {
        let segment = segment_prefix(instruction).unwrap_or("ds");
        (vec![segment.to_owned()], false)
    };
    let mnemonic = if input { "ins" } else { "outs" };
    let repeat = if repeated { " (REP)" } else { "" };
    (
        LiftStatus::Partial,
        vec![Effect::BoundedOpaque {
            reason: format!(
                "{mnemonic}{repeat} with {element_bits}-bit elements uses an I/O port; the port value and device effects are not modeled"
            ),
            registers,
            segment_bases,
            flags: false,
            direction_flag: false,
            memory,
        }],
    )
}

fn lift_string(operands: Operands<'_>, schema_version: u32) -> (LiftStatus, Vec<Effect>) {
    let instruction = operands.instruction;
    if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION
        && instruction.code() == Code::Hlt
        && instruction.has_rep_prefix()
    {
        // F3 F4 is PAUSE: a processor hint with no register, flag or memory
        // effect.
        return (LiftStatus::Exact, vec![Effect::Nop]);
    }
    if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION
        && let Some((input, element_bits)) = string_port_io_form(instruction.code())
    {
        return lift_string_port_io(operands, input, element_bits);
    }
    let Some((op, element_bits)) = string_form(instruction.code(), schema_version) else {
        return unsupported("string instruction form is not modeled for 16-bit x86");
    };
    let repeat = match (
        instruction.has_rep_prefix(),
        instruction.has_repne_prefix(),
        op.compares(),
    ) {
        (false, false, _) => X86Repeat::None,
        (true, false, true) => X86Repeat::WhileEqual,
        (true, false, false) => X86Repeat::Count,
        (false, true, true) => X86Repeat::WhileNotEqual,
        // REPNE on a non-compare string instruction repeats on CX, like REP.
        (false, true, false) if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION => {
            X86Repeat::Count
        }
        // REPNE is reserved for compare/scan in x86.
        _ => return unsupported("repeat prefix form is not modeled for 16-bit x86"),
    };
    if schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION {
        return (
            LiftStatus::Exact,
            vec![Effect::X86String {
                op,
                element_bits,
                repeat,
                ia32: false,
                registers: Some(X86StringRegisters::segmented_16()),
            }],
        );
    }
    (
        LiftStatus::Partial,
        vec![
            Effect::X86String {
                op,
                element_bits,
                repeat,
                ia32: false,
                registers: Some(X86StringRegisters::flat_16()),
            },
            Effect::BoundedOpaque {
                reason: "16-bit string operands use DS:SI and ES:DI; segment bases are not modeled"
                    .to_owned(),
                registers: Vec::new(),
                segment_bases: vec!["ds".to_owned(), "es".to_owned()],
                flags: false,
                direction_flag: false,
                memory: false,
            },
        ],
    )
}

/// IF and the FLAGS stack word have no aggregate value in the IR, so these
/// instructions adjust `SP` exactly and leave their flag/memory effects as a
/// named bounded boundary.
fn lift_flag_boundary(operands: Operands<'_>) -> (LiftStatus, Vec<Effect>) {
    let instruction = operands.instruction;
    let (name, adjust) = match instruction.mnemonic() {
        Mnemonic::Cli => ("cli clears IF", None),
        Mnemonic::Sti => ("sti sets IF", None),
        Mnemonic::Pushf => (
            "pushf stores FLAGS on the stack",
            Some((BinaryOp::Subtract, 2)),
        ),
        Mnemonic::Popf => ("popf loads FLAGS from the stack", Some((BinaryOp::Add, 2))),
        Mnemonic::Pushfd if operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION => (
            "pushfd stores EFLAGS on the stack",
            Some((BinaryOp::Subtract, 4)),
        ),
        Mnemonic::Popfd if operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION => (
            "popfd loads EFLAGS from the stack",
            Some((BinaryOp::Add, 4)),
        ),
        _ => return unsupported("flag control form is not modeled for 16-bit x86"),
    };
    let mut effects = Vec::with_capacity(2);
    if let Some((op, bytes)) = adjust {
        effects.push(adjust_stack_pointer(operands, op, bytes));
    }
    effects.push(Effect::BoundedOpaque {
        reason: format!("{name}; 16-bit interrupt and flags state is not modeled"),
        registers: Vec::new(),
        segment_bases: Vec::new(),
        flags: true,
        direction_flag: false,
        memory: adjust.is_some(),
    });
    (LiftStatus::Partial, effects)
}

/// `pushad`/`popad` save and restore the eight 32-bit general-purpose
/// registers and adjust `sp` by 32. The IR models a 16-bit stack pointer and
/// 32-bit low register slices, not a full 32-bit `esp` stack state, so the
/// stack adjustment is exact and the register transfers are bounded.
fn lift_pushad_popad(operands: Operands<'_>) -> (LiftStatus, Vec<Effect>) {
    let pop = operands.instruction.code() == Code::Popad;
    let registers = if pop {
        ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    } else {
        vec!["sp".to_owned()]
    };
    (
        LiftStatus::Partial,
        vec![
            adjust_stack_pointer(
                operands,
                if pop { BinaryOp::Add } else { BinaryOp::Subtract },
                32,
            ),
            Effect::BoundedOpaque {
                reason: if pop {
                    "popad restores 32-bit general-purpose registers; 32-bit stack state is not modeled"
                } else {
                    "pushad stores 32-bit general-purpose registers; 32-bit stack state is not modeled"
                }
                .to_owned(),
                registers,
                segment_bases: Vec::new(),
                flags: false,
                direction_flag: false,
                memory: !pop,
            },
        ],
    )
}

/// An interrupt enters a handler outside the analyzed module. The vector is
/// observed; the handler's register, flag and memory effects are not, so
/// they are bounded rather than silently dropped.
fn lift_interrupt(operands: Operands<'_>) -> (LiftStatus, Vec<Effect>) {
    let instruction = operands.instruction;
    let vector = match instruction.code() {
        Code::Int3 => 3,
        Code::Into => 4,
        Code::Int1 => 1,
        Code::Int_imm8 => u16::from(instruction.immediate8()),
        _ => return unsupported("interrupt form is not modeled for 16-bit x86"),
    };
    (
        LiftStatus::Partial,
        vec![Effect::BoundedOpaque {
            reason: format!(
                "int 0x{vector:x} enters a handler; its register, flag and memory effects are not modeled"
            ),
            registers: vec![
                "ax".to_owned(),
                "bx".to_owned(),
                "cx".to_owned(),
                "dx".to_owned(),
            ],
            segment_bases: Vec::new(),
            flags: true,
            direction_flag: true,
            memory: true,
        }],
    )
}

/// Port I/O talks to a device outside the analyzed module. The port and
/// width are observed, but the value read or the device state written is
/// not; only the accumulator (for IN) is a bounded register write.
fn lift_port(operands: Operands<'_>) -> (LiftStatus, Vec<Effect>) {
    let instruction = operands.instruction;
    let code = instruction.code();
    let (input, width, port) = match code {
        Code::In_AL_imm8 | Code::In_AX_imm8 => (
            true,
            if code == Code::In_AL_imm8 { "al" } else { "ax" },
            format!("imm8 0x{:02x}", instruction.immediate8()),
        ),
        Code::In_AL_DX | Code::In_AX_DX => (
            true,
            if code == Code::In_AL_DX { "al" } else { "ax" },
            "dx".to_owned(),
        ),
        Code::Out_imm8_AL | Code::Out_imm8_AX => (
            false,
            if code == Code::Out_imm8_AL {
                "al"
            } else {
                "ax"
            },
            format!("imm8 0x{:02x}", instruction.immediate8()),
        ),
        Code::Out_DX_AL | Code::Out_DX_AX => (
            false,
            if code == Code::Out_DX_AL { "al" } else { "ax" },
            "dx".to_owned(),
        ),
        _ => return unsupported("port I/O form is not modeled for 16-bit x86"),
    };
    let reason = if input {
        format!("in {width}, {port} reads an I/O port; the port value is not modeled")
    } else {
        format!("out {port}, {width} writes an I/O port; device effects are not modeled")
    };
    (
        LiftStatus::Partial,
        vec![Effect::BoundedOpaque {
            reason,
            registers: if input {
                vec!["ax".to_owned()]
            } else {
                Vec::new()
            },
            segment_bases: Vec::new(),
            flags: false,
            direction_flag: false,
            memory: false,
        }],
    )
}

/// CF/DF flag-control and AH-flag instructions. These reuse the x86 core
/// effects, so only the schema-62 NE model enables them; older schemas keep
/// their opaque text.
fn lift_flag_control(operands: Operands<'_>) -> Option<Vec<Effect>> {
    if operands.schema_version < X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION {
        return None;
    }
    let flag = |flag, update| Some(vec![Effect::X86FlagUpdate { flag, update }]);
    match operands.instruction.mnemonic() {
        Mnemonic::Clc => flag(X86Flag::Carry, X86BitUpdate::Reset),
        Mnemonic::Stc => flag(X86Flag::Carry, X86BitUpdate::Set),
        Mnemonic::Cmc => flag(X86Flag::Carry, X86BitUpdate::Complement),
        Mnemonic::Cld => flag(X86Flag::Direction, X86BitUpdate::Reset),
        Mnemonic::Std => flag(X86Flag::Direction, X86BitUpdate::Set),
        Mnemonic::Sahf => Some(vec![Effect::Flags {
            op: BinaryOp::Or,
            rule: FlagRule::X86StoreAh,
            left: read(Location::Register {
                slice: register_slice(Register::AH)?,
            }),
            right: Value::Constant { value: 0, bits: 8 },
            bits: 8,
        }]),
        Mnemonic::Lahf => Some(vec![Effect::X86LoadAh {
            ia32: false,
            ah: Some(RegisterSlice {
                root: "ax".into(),
                low_bit: 8,
                bits: 8,
            }),
        }]),
        _ => None,
    }
}

fn lift_integer(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    if operands.dos {
        // The forms of a DOS program that the 16-bit lift had from the start.
        // Everything else (`mul`, `div`, the rotates, x87 and so on) is
        // `super::mz_forms`'s, with its notes on what each of them leaves.
        use Mnemonic::*;
        return match instruction.mnemonic() {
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
            Seto | Setno | Setb | Setae | Sete | Setne | Setbe | Seta | Sets | Setns | Setp
            | Setnp | Setl | Setge | Setle | Setg => lift_conditional(operands, true),
            Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns
            | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg => lift_conditional(operands, false),
            _ => None,
        };
    }
    if operands.schema_version >= X86_16_SCALAR_EXTENSIONS_IR_SCHEMA_VERSION {
        if let Some(effects) = lift_extended(operands) {
            return Some(effects);
        }
    }
    use Mnemonic::*;
    match instruction.mnemonic() {
        Adc => lift_with_carry(operands, BinaryOp::Add, FlagRule::X86AddCarry),
        Sbb => lift_with_carry(operands, BinaryOp::Subtract, FlagRule::X86SubtractBorrow),
        Shl | Sal => lift_shift(operands, BinaryOp::X86ShiftLeft),
        Shr => lift_shift(operands, BinaryOp::X86ShiftRight),
        Sar => lift_shift(operands, BinaryOp::X86ShiftArithmeticRight),
        Rol => lift_rotate(operands, BinaryOp::RotateLeft),
        Ror => lift_rotate(operands, BinaryOp::RotateRight),
        Rcl => lift_rotate_carry(operands, true),
        Rcr => lift_rotate_carry(operands, false),
        Inc | Dec | Neg | Not => lift_unary(operands),
        Les | Lds | Lgs | Lfs => lift_les_lds(operands),
        Mul => lift_wide_multiply(operands),
        // One-operand IMUL is a wide multiply; 2/3-operand forms are plain
        // arithmetic and already handled by `lift_imul`.
        Imul if instruction.op_count() == 1 => lift_wide_multiply(operands),
        Imul => lift_imul(operands),
        Div | Idiv => lift_divide(operands),
        Xchg => lift_xchg(operands),
        Bt | Bts | Btr | Btc if operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION => {
            lift_bit_test(operands)
        }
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

/// 16-bit scalar instructions enabled from schema 65: the memory form of
/// `XCHG` (implicitly locked), `SHLD`/`SHRD`, `PUSHA`/`POPA`, `XLAT`, and the
/// BCD adjustments. Earlier schemas keep them unsupported.
fn lift_extended(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    use Mnemonic::*;
    match instruction.mnemonic() {
        Xchg if operands.schema_version < X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION => {
            lift_xchg_memory(operands)
        }
        // From schema 69, the register form (including same-root byte aliases
        // like `xchg al, ah`) falls through to `lift_xchg` /
        // `exchange_registers`, which publishes one 16-bit `ByteSwap` write
        // instead of two writes to the same root variable. Take only the
        // implicitly locked memory form here so the two paths never disagree.
        Xchg if operands.instruction.op0_kind() == OpKind::Memory
            || operands.instruction.op1_kind() == OpKind::Memory =>
        {
            lift_xchg_memory(operands)
        }
        Shld | Shrd => lift_double_shift(operands),
        Pusha => Some(vec![Effect::X86StackAll { pop: false }]),
        Popa => Some(vec![Effect::X86StackAll { pop: true }]),
        Xlatb => Some(vec![Effect::X86Xlat {
            segment: segment_prefix(instruction).map(str::to_owned),
        }]),
        Daa => Some(vec![Effect::X86BcdAdjust {
            op: X86BcdOp::DecimalAdjustAfterAddition,
            immediate: 0,
        }]),
        Das => Some(vec![Effect::X86BcdAdjust {
            op: X86BcdOp::DecimalAdjustAfterSubtraction,
            immediate: 0,
        }]),
        Aaa => Some(vec![Effect::X86BcdAdjust {
            op: X86BcdOp::AsciiAdjustAfterAddition,
            immediate: 0,
        }]),
        Aas => Some(vec![Effect::X86BcdAdjust {
            op: X86BcdOp::AsciiAdjustAfterSubtraction,
            immediate: 0,
        }]),
        Aam => Some(vec![Effect::X86BcdAdjust {
            op: X86BcdOp::AsciiAdjustAfterMultiply,
            immediate: instruction.immediate8(),
        }]),
        Aad => Some(vec![Effect::X86BcdAdjust {
            op: X86BcdOp::AsciiAdjustBeforeDivision,
            immediate: instruction.immediate8(),
        }]),
        _ => None,
    }
}

fn lift_xchg_memory(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let first = operands.location(0)?;
    let second = operands.location(1)?;
    if location_bits(&first) != location_bits(&second)
        || matches!(first, Location::Memory { .. }) && matches!(second, Location::Memory { .. })
    {
        return None;
    }
    Some(vec![
        write(first.clone(), read(second.clone())),
        write(second, read(first)),
    ])
}

fn lift_double_shift(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    if bits != 16 && !(bits == 32 && operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION)
    {
        return None;
    }
    let source = operands.value(1, bits)?;
    let count = operands.value(2, 8)?;
    Some(vec![Effect::X86DoubleShift {
        destination,
        source,
        count: Box::new(count),
        left: operands.instruction.mnemonic() == Mnemonic::Shld,
        bits,
    }])
}

fn lift_with_carry(operands: Operands<'_>, op: BinaryOp, rule: FlagRule) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let right = operands.value(1, location_bits(&destination))?;
    Some(x86_core::carry_arithmetic(destination, right, op, rule))
}

/// The count operand of a shift or rotate, and its value masked to five bits
/// when it is an immediate. A memory destination needs a nonzero immediate
/// count: the IR has no way to express a store conditional on the count.
fn count_operand(operands: Operands<'_>, destination: &Location) -> Option<(Value, Option<u64>)> {
    let count = operands.value(1, 8)?;
    let constant = match &count {
        Value::Constant { value, .. } => Some(value & 31),
        _ => None,
    };
    if matches!(destination, Location::Memory { .. }) && constant.is_none_or(|count| count == 0) {
        return None;
    }
    Some((count, constant))
}

fn lift_shift(operands: Operands<'_>, op: BinaryOp) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let (count, constant_count) = count_operand(operands, &destination)?;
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

fn lift_rotate(operands: Operands<'_>, op: BinaryOp) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16)
        && !(bits == 32 && operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION)
    {
        return None;
    }
    let (count, constant_count) = count_operand(operands, &destination)?;
    if constant_count == Some(0) {
        return Some(vec![Effect::Nop]);
    }
    let value = read(destination.clone());
    Some(arithmetic_effects16(
        destination,
        op,
        value,
        count,
        Some(FlagRule::X86Rotate),
    ))
}

fn lift_rotate_carry(operands: Operands<'_>, left: bool) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    if !matches!(bits, 8 | 16)
        && !(bits == 32 && operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION)
    {
        return None;
    }
    let (count, constant_count) = count_operand(operands, &destination)?;
    if constant_count == Some(0) {
        return Some(vec![Effect::Nop]);
    }
    Some(vec![Effect::X86RotateCarry {
        destination,
        count,
        left,
        bits,
    }])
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

fn lift_les_lds(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let wide = operands.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION;
    let (segment_name, offset_bits, segment_offset) = match instruction.code() {
        Code::Les_r16_m1616 => ("es", 16, 2),
        Code::Lds_r16_m1616 => ("ds", 16, 2),
        Code::Lgs_r16_m1616 if wide => ("gs", 16, 2),
        Code::Lfs_r16_m1616 if wide => ("fs", 16, 2),
        Code::Les_r32_m1632 if wide => ("es", 32, 4),
        Code::Lds_r32_m1632 if wide => ("ds", 32, 4),
        Code::Lgs_r32_m1632 if wide => ("gs", 32, 4),
        Code::Lfs_r32_m1632 if wide => ("fs", 32, 4),
        _ => return None,
    };
    let segment = operands.full(segment_name);
    let Location::Register { slice: destination } = operands.location(0)? else {
        return None;
    };
    if destination.bits != offset_bits {
        return None;
    }
    let prefix = segment_prefix(instruction);
    let offset_address = operands.effective_address(prefix)?;
    // The segment word follows the offset word(s) of the far pointer.
    let mut next = *operands.instruction;
    next.set_memory_displacement32(
        instruction
            .memory_displacement32()
            .wrapping_add(segment_offset),
    );
    let next_operands = Operands {
        instruction: &next,
        ..operands
    };
    let segment_address = next_operands.effective_address(prefix)?;
    Some(vec![
        write(
            Location::Register { slice: destination },
            read(Location::Memory {
                address: offset_address,
                bits: offset_bits as u16,
            }),
        ),
        write(
            Location::Register { slice: segment },
            read(Location::Memory {
                address: segment_address,
                bits: 16,
            }),
        ),
    ])
}

fn implicit_multiply_registers(
    bits: u16,
    schema_version: u32,
) -> Option<(RegisterSlice, RegisterSlice)> {
    let (low, high) = match bits {
        8 => (register_slice(Register::AL)?, register_slice(Register::AH)?),
        16 => (register_slice(Register::AX)?, register_slice(Register::DX)?),
        32 if schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION => (
            wide_register_slice(Register::EAX)?,
            wide_register_slice(Register::EDX)?,
        ),
        _ => return None,
    };
    Some((low, high))
}

fn lift_wide_multiply(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let operand = operands.location(0)?;
    let bits = location_bits(&operand);
    let (accumulator, product_high) = implicit_multiply_registers(bits, operands.schema_version)?;
    let multiplier = operands.value(0, bits)?;
    Some(vec![Effect::X86WideMultiply {
        multiplier,
        bits,
        signed: instruction.mnemonic() == Mnemonic::Imul,
        ia32: false,
        accumulator: Some(accumulator),
        product_high: Some(product_high),
    }])
}

fn lift_divide(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let operand = operands.location(0)?;
    let bits = location_bits(&operand);
    let (dividend_low, dividend_high) = implicit_multiply_registers(bits, operands.schema_version)?;
    let divisor = operands.value(0, bits)?;
    Some(vec![Effect::X86Divide {
        divisor,
        bits,
        signed: instruction.mnemonic() == Mnemonic::Idiv,
        ia32: false,
        dividend_low: Some(dividend_low),
        dividend_high: Some(dividend_high),
    }])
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

/// 386 `BT`/`BTS`/`BTR`/`BTC` from schema 71: register or memory target with
/// an immediate or same-width register bit index. The `X86BitTest` effect
/// carries the CF result and the optional bit update.
fn lift_bit_test(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let target = operands.location(0)?;
    let bits = location_bits(&target);
    if !matches!(bits, 16 | 32) {
        return None;
    }
    let index = match instruction.op1_kind() {
        OpKind::Immediate8 => Value::Constant {
            value: u64::from(instruction.immediate8()),
            bits: 8,
        },
        OpKind::Register if matches!(target, Location::Register { .. }) => {
            let slice = operands.location(1)?;
            if location_bits(&slice) != bits {
                return None;
            }
            read(slice)
        }
        // A register index with a memory target addresses a signed bit
        // string that can move the effective address outside the operand.
        _ => return None,
    };
    let update = match instruction.mnemonic() {
        Mnemonic::Bt => None,
        Mnemonic::Bts => Some(X86BitUpdate::Set),
        Mnemonic::Btr => Some(X86BitUpdate::Reset),
        Mnemonic::Btc => Some(X86BitUpdate::Complement),
        _ => return None,
    };
    Some(vec![Effect::X86BitTest {
        target,
        index,
        update,
        bits,
    }])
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
    // LEA computes the offset only; it does not add a segment base. Pass the
    // schema so 32-bit address-size forms decode, then clear the default
    // segment that `effective_address` supplies for data references.
    let mut address = operands.effective_address(None)?.into_parts();
    address.segment = None;
    address.linear_bits = None;
    let bits = location_bits(&destination);
    Some(vec![write(
        destination,
        Value::Address {
            address: address.into(),
            bits,
        },
    )])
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
    let wide = bytes == 4 && operands.schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION;
    if bytes != 2 && !wide {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let value = operands.value(0, bits)?;
    Some(vec![
        write(stack_memory_for(operands, bits, -i64::from(bytes)), value),
        adjust_stack_pointer(operands, BinaryOp::Subtract, bytes as u64),
    ])
}

fn lift_pop(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let bytes = instruction.stack_pointer_increment();
    let wide = bytes == 4 && operands.schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION;
    if bytes != 2 && !wide {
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
        read(stack_memory_for(operands, bits, 0)),
    ));
    Some(effects)
}

fn lift_leave(operands: Operands<'_>) -> Vec<Effect> {
    x86_core::leave(operands.full("bp"), operands.full("sp"))
}

/// ENTER with nesting level zero is `push bp; mov bp, sp; sub sp, imm16`,
/// expressed as one memory write and one write each to `BP` and `SP` so the
/// SSA state has no conflicting writes. Under schema 62 a nonzero nesting
/// level is modeled by a single `Effect::X86Enter` whose ordered stack writes
/// are evaluated inside the effect; older schemas keep the bounded boundary.
fn lift_enter(operands: Operands<'_>) -> (LiftStatus, Vec<Effect>) {
    let instruction = operands.instruction;
    let alloc = u64::from(instruction.immediate16());
    let level = instruction.immediate8_2nd() & 0x1f;
    let bp_location = Location::Register {
        slice: operands.full("bp"),
    };
    let sp_location = Location::Register {
        slice: operands.full("sp"),
    };
    if level == 0 {
        // `FrameTemp` is the stack pointer after pushing BP: SP - 2. Both
        // `BP` and the final `SP` read the pre-instruction stack pointer,
        // so they must precede any SP write.
        return (
            LiftStatus::Exact,
            vec![
                write(
                    stack_memory_for(operands, 16, -2),
                    read(bp_location.clone()),
                ),
                write(
                    bp_location,
                    binary_constant(BinaryOp::Subtract, read(sp_location.clone()), 2, 16),
                ),
                write(
                    sp_location.clone(),
                    binary_constant(BinaryOp::Subtract, read(sp_location), 2 + alloc, 16),
                ),
            ],
        );
    }
    if operands.schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION {
        return (
            LiftStatus::Exact,
            vec![Effect::X86Enter {
                alloc: instruction.immediate16(),
                level,
            }],
        );
    }
    (
        LiftStatus::Partial,
        vec![Effect::BoundedOpaque {
            reason: format!(
                "enter with nesting level {level} pushes a display chain; the multiple stack writes are not modeled"
            ),
            registers: vec!["bp".to_owned(), "sp".to_owned()],
            segment_bases: vec!["ss".to_owned()],
            flags: false,
            direction_flag: false,
            memory: true,
        }],
    )
}

/// The high word of an `m16:16` far pointer sits two bytes above the low word.
fn far_pointer_high_address(address: &EffectiveAddress) -> EffectiveAddress {
    let mut parts = address.clone().into_parts();
    if let Some(absolute) = &mut parts.absolute {
        *absolute = absolute.wrapping_add(2);
    } else {
        parts.displacement += 2;
    }
    parts.into()
}

/// The 32-bit linear target of a far pointer: `(selector << 4) + offset`.
fn far_target_value(offset: Value, selector: Value) -> Value {
    let cs_base = binary(
        BinaryOp::ShiftLeft,
        Value::Extend {
            value: Box::new(selector),
            bits: 64,
            signed: false,
        },
        Value::Constant { value: 4, bits: 64 },
        64,
    );
    binary(
        BinaryOp::And,
        binary(
            BinaryOp::Add,
            cs_base,
            Value::Extend {
                value: Box::new(offset),
                bits: 64,
                signed: false,
            },
            64,
        ),
        Value::Constant {
            value: 0xffff_ffff,
            bits: 64,
        },
        64,
    )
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

/// The direct target of a near branch or call, including a 32-bit
/// operand-size form (`0x66`) from schema 68. A 32-bit near target that
/// leaves the instruction's 64 KiB window fails on a 16-bit CPU, so it
/// has no target, matching the analysis traversal.
fn branch_target(
    record: &InstructionRecord,
    instruction: &Instruction,
    schema_version: u32,
) -> Option<ControlTarget> {
    match instruction.op0_kind() {
        OpKind::NearBranch16 => Some(direct_target(record, instruction)),
        OpKind::NearBranch32 if schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION => {
            let target = instruction.near_branch_target();
            ((target >> 16) == (record.address >> 16))
                .then_some(ControlTarget::Direct { address: target })
        }
        _ => None,
    }
}

/// `JMP FAR m16:16` and `CALL FAR m16:16`: the pointer's low word is the
/// offset and its high word the segment selector. The selector defines
/// `cs_base` (`selector << 4`) and the branch/call target is the 32-bit
/// linear `cs_base + offset`, matching the segment-base model. A far call
/// still does not model pushing the return `CS:IP`, so it stays partial.
fn lift_indirect_far(
    operands: Operands<'_>,
    call: bool,
    schema_version: u32,
    import: Option<&crate::pe_import_calls::PeImportTransfer>,
) -> (LiftStatus, Vec<Effect>) {
    let Some(Location::Memory { address, .. }) = operands.location(0) else {
        return unsupported("indirect far transfer operand is not modeled for 16-bit x86");
    };
    let offset = read(Location::Memory {
        address: address.clone(),
        bits: 16,
    });
    let segment = read(Location::Memory {
        address: far_pointer_high_address(&address),
        bits: 16,
    });
    let target_value = far_target_value(offset, segment.clone());
    let target = if schema_version >= X86_16_SCALAR_EXTENSIONS_IR_SCHEMA_VERSION
        && let Some(import) = import
        && import.target.table == crate::pe_metadata::PeImportTable::NeRelocation
        && import.target.library.text.is_empty()
    {
        // A relocated internal far pointer resolves to a code address. Name
        // it directly so the pseudocode is concrete and callee stack/ABI
        // analysis can use the target.
        ControlTarget::Direct {
            address: import.target.slot_address,
        }
    } else {
        ControlTarget::Indirect {
            value: target_value,
        }
    };
    let mut effects = vec![segment_base_write("cs", segment)];
    if call {
        effects.extend(call_effects(target, schema_version, true));
        (LiftStatus::Partial, effects)
    } else {
        effects.push(Effect::Branch {
            target,
            condition: None,
        });
        (LiftStatus::Exact, effects)
    }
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

/// Memory at `displacement` from the stack pointer of `operands`. Under
/// schema 62 the stack has the `ss` segment base.
fn stack_memory_for(operands: Operands<'_>, bits: u16, displacement: i64) -> Location {
    let segmented = operands.schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
    stack_memory_segmented(operands.full("sp"), bits, displacement, segmented)
}

/// Memory at `displacement` from `base`. Only the stack has no segment of
/// its own: `dos` code names the segment of memory it reaches through a
/// register, while the stack pointer reaches it without one.
pub(super) fn stack_memory(base: RegisterSlice, bits: u16, displacement: i64) -> Location {
    stack_memory_segmented(base, bits, displacement, false)
}

fn stack_memory_segmented(
    base: RegisterSlice,
    bits: u16,
    displacement: i64,
    segmented: bool,
) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: segmented.then(|| "ss".to_owned()),
            base: Some(base),
            index: None,
            index_signed: false,
            scale: 1,
            displacement,
            address_bits: 16,
            linear_bits: segmented.then_some(32),
            absolute: None,
        }),
        bits,
    }
}

/// The `*_base` pseudo-register written when a segment selector changes.
fn segment_base_slice(segment: &str) -> RegisterSlice {
    RegisterSlice {
        root: format!("{segment}_base").into(),
        low_bit: 0,
        bits: 64,
    }
}

fn segment_base_write(segment: &str, selector: Value) -> Effect {
    write(
        Location::Register {
            slice: segment_base_slice(segment),
        },
        binary(
            BinaryOp::ShiftLeft,
            Value::Extend {
                value: Box::new(selector),
                bits: 64,
                signed: false,
            },
            Value::Constant { value: 4, bits: 64 },
            64,
        ),
    )
}

/// Under schema 62, every write of a 16-bit segment selector also defines
/// the matching segment base. The original selector write stays in place for
/// `mov ax,ds`, `push ds` and the segment-load instructions.
fn model_segment_base_writes(effects: Vec<Effect>, schema_version: u32) -> Vec<Effect> {
    if schema_version < X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION {
        return effects;
    }
    let mut expanded = Vec::with_capacity(effects.len() * 2);
    for effect in effects {
        if let Effect::Write {
            destination: Location::Register { slice },
            value,
            ..
        } = &effect
            && slice.bits == 16
            && slice.low_bit == 0
            && (matches!(slice.root.as_str(), "ds" | "es" | "ss")
                || (schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION
                    && matches!(slice.root.as_str(), "fs" | "gs")))
        {
            let segment = slice.root.as_str().to_owned();
            let selector = value.clone();
            expanded.push(effect);
            expanded.push(segment_base_write(&segment, selector));
        } else {
            expanded.push(effect);
        }
    }
    expanded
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
fn direct_target(record: &InstructionRecord, instruction: &Instruction) -> ControlTarget {
    near_target(record.address, instruction)
}

/// The segment override of a memory operand, as the NE segment model names
/// it.
fn segment_prefix(instruction: &Instruction) -> Option<&'static str> {
    match instruction.segment_prefix() {
        // DS is the default segment except through BP, whose default is SS:
        // there an explicit DS override is kept.
        Register::DS if matches!(instruction.memory_base(), Register::BP | Register::EBP) => {
            Some("ds")
        }
        Register::ES => Some("es"),
        Register::CS => Some("cs"),
        Register::SS => Some("ss"),
        Register::FS => Some("fs"),
        Register::GS => Some("gs"),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(super) struct Operands<'a> {
    pub(super) instruction: &'a Instruction,
    schema_version: u32,
    /// See [`lift`].
    dos: bool,
}

impl<'a> Operands<'a> {
    /// The operands of a DOS program.
    pub(super) fn dos(instruction: &'a Instruction) -> Self {
        Self {
            instruction,
            schema_version: 0,
            dos: true,
        }
    }

    /// The root of the register `name`.
    fn root(self, name: &'static str) -> &'static str {
        if self.dos { dos_root(name) } else { name }
    }

    /// All 16 bits of the register `name`.
    fn full(self, name: &'static str) -> RegisterSlice {
        RegisterSlice {
            root: self.root(name).into(),
            low_bit: 0,
            bits: 16,
        }
    }

    /// The register `register` is, or the part of it that is named.
    pub(super) fn slice(self, register: Register) -> Option<RegisterSlice> {
        if self.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION
            && let Some(segment) = match register {
                Register::FS => Some("fs"),
                Register::GS => Some("gs"),
                _ => None,
            }
        {
            return Some(RegisterSlice {
                root: self.root(segment).into(),
                low_bit: 0,
                bits: 16,
            });
        }
        if let Some((name, low_bit, bits)) = register_part(register) {
            return Some(RegisterSlice {
                root: self.root(name).into(),
                low_bit,
                bits,
            });
        }
        if self.schema_version >= X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION
            && let Some(root) = wide_register_root(register)
        {
            return Some(RegisterSlice {
                root: self.root(root).into(),
                low_bit: 0,
                bits: 32,
            });
        }
        None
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
                let bits = instruction.memory_size().size().checked_mul(8)?;
                if !matches!(bits, 8 | 16 | 32) {
                    return None;
                }
                let segment = if self.dos {
                    match instruction.segment_prefix() {
                        // DS is the default segment except through BP, whose
                        // default is SS: there the override is kept.
                        Register::DS
                            if matches!(
                                instruction.memory_base(),
                                Register::BP | Register::EBP
                            ) =>
                        {
                            Some("ds")
                        }
                        Register::ES => Some("es"),
                        Register::CS => Some("cs"),
                        // The stack, which SP and BP reach without a segment.
                        Register::SS if instruction.memory_base() != Register::None => None,
                        Register::SS => Some("ss"),
                        Register::FS => Some("fs"),
                        Register::GS => Some("gs"),
                        _ if instruction.memory_segment() == Register::DS => Some("ds"),
                        _ => None,
                    }
                } else {
                    segment_prefix(instruction)
                };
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

    /// The register slice naming an address-size base or index. Under schema
    /// 71 a 32-bit address-size (`0x67`) operand may use `eax`..`edi`, the
    /// low 32 bits of the same root as `ax`..`di`.
    fn address_register_slice(self, register: Register) -> Option<RegisterSlice> {
        if let Some((name, low_bit, bits)) = register_part(register) {
            return Some(RegisterSlice {
                root: self.root(name).into(),
                low_bit,
                bits,
            });
        }
        if self.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION {
            let root = wide_register_root(register)?;
            return Some(RegisterSlice {
                root: self.root(root).into(),
                low_bit: 0,
                bits: 32,
            });
        }
        None
    }

    fn effective_address(self, segment: Option<&str>) -> Option<EffectiveAddress> {
        let instruction = self.instruction;
        let base = match instruction.memory_base() {
            Register::None => None,
            register => Some(self.address_register_slice(register)?),
        };
        let index = match instruction.memory_index() {
            Register::None => None,
            register => Some(self.address_register_slice(register)?),
        };
        let segment = segment.or_else(|| {
            if self.schema_version >= X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION {
                match base.as_ref().map(|base| base.root.as_str()) {
                    Some("bp" | "ebp" | "sp" | "esp") => Some("ss"),
                    _ => Some("ds"),
                }
            } else {
                None
            }
        });
        let raw_displacement = instruction.memory_displacement32();
        let wide_address = self.schema_version >= X86_16_WIDE_FORMS_IR_SCHEMA_VERSION;
        let (address_bits, displacement, absolute) = match base.as_ref().or(index.as_ref()) {
            Some(register) if register.bits == 16 => (16, i64::from(raw_displacement as i16), None),
            Some(register) if register.bits == 32 && wide_address => {
                (32, i64::from(raw_displacement as i32), None)
            }
            Some(_) => return None,
            None => match instruction.memory_displ_size() {
                2 => (16, 0, Some(u64::from(raw_displacement as u16))),
                4 if wide_address => (32, 0, Some(u64::from(raw_displacement as u32))),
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
            // A segment plus offset is a 24-bit (286) or 32-bit (386) linear
            // address, not a 16-bit one. The base is symbolic under schema 62.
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

/// The root of the 32-bit register `register` (`esi` is the low 32 bits of
/// the root `si`), from IR schema 68.
fn wide_register_root(register: Register) -> Option<&'static str> {
    Some(match register {
        Register::EAX => "ax",
        Register::ECX => "cx",
        Register::EDX => "dx",
        Register::EBX => "bx",
        Register::ESP => "sp",
        Register::EBP => "bp",
        Register::ESI => "si",
        Register::EDI => "di",
        _ => return None,
    })
}

fn wide_register_slice(register: Register) -> Option<RegisterSlice> {
    let root = wide_register_root(register)?;
    Some(RegisterSlice {
        root: root.into(),
        low_bit: 0,
        bits: 32,
    })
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

fn register_slice(register: Register) -> Option<RegisterSlice> {
    let (root, low_bit, bits) = register_part(register)?;
    Some(RegisterSlice {
        root: root.into(),
        low_bit,
        bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_import_calls::PeImportTransfer;

    fn lift_hex_with_schema(bytes: &str, schema_version: u32) -> InstructionIr {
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
            schema_version,
        )
    }

    fn lift_hex(bytes: &str) -> InstructionIr {
        lift_hex_with_schema(bytes, 0)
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
    fn cx_count_branches_are_lifted_with_the_segment_target() {
        let target = 0x1_0010;
        let jcxz = lift_hex("e3fe");
        assert_eq!(jcxz.status, LiftStatus::Exact);
        assert!(matches!(
            jcxz.effects.as_slice(),
            [Effect::X86CountBranch {
                target: branch_target,
                counter,
                decrement: false,
                zero_flag: None,
            }] if branch_target == &target && counter.root == "cx" && counter.bits == 16
        ));

        for (bytes, flag) in [("e2fe", None), ("e1fe", Some(true)), ("e0fe", Some(false))] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert!(matches!(
                lifted.effects.as_slice(),
                [
                    Effect::Write {
                        destination: Location::Register { slice },
                        ..
                    },
                    Effect::X86CountBranch {
                        target: branch_target,
                        counter,
                        decrement: true,
                        zero_flag,
                    },
                ] if slice.root == "cx"
                    && branch_target == &target
                    && counter.root == "cx"
                    && *zero_flag == flag
            ));
        }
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

        let far = lift_hex("cb");
        assert_eq!(far.status, LiftStatus::Partial);
        assert!(matches!(
            far.effects.as_slice(),
            [
                Effect::Return {
                    stack_pop_bytes: 0
                },
                Effect::BoundedOpaque { reason, segment_bases, .. }
            ] if reason == "far return pops CS; 16-bit segment state is not modeled"
                && segment_bases.as_slice() == ["cs"]
        ));
        let far_imm = lift_hex("ca0400");
        assert_eq!(far_imm.status, LiftStatus::Partial);
        assert!(matches!(
            far_imm.effects.as_slice(),
            [
                Effect::Return { stack_pop_bytes: 4 },
                Effect::BoundedOpaque { .. }
            ]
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
        // A 66-prefix is not valid in 16-bit mode and a far jump leaves the
        // segment's window. DOS interrupts are now bounded partial instead.
        for bytes in ["66b83412", "ea34120000"] {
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
    fn les_and_lds_load_the_offset_and_segment_words() {
        for (bytes, root) in [("c41e3412", "es"), ("c51e3412", "ds")] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(lifted.effects.len(), 2, "{bytes}");
            for (effect, absolute, destination) in lifted
                .effects
                .iter()
                .zip([0x1234_u64, 0x1236])
                .zip(["bx", root])
                .map(|((effect, absolute), destination)| (effect, absolute, destination))
            {
                assert!(matches!(
                    effect,
                    Effect::Write {
                        destination: Location::Register { slice },
                        value: Value::Read { location },
                        zero_extend_upper: false,
                    } if slice.root == destination
                        && slice.bits == 16
                        && matches!(
                            &**location,
                            Location::Memory { address, bits: 16 }
                                if address.absolute == Some(absolute)
                        )
                ));
            }
        }
    }

    #[test]
    fn one_operand_multiply_and_divide_use_the_sixteen_bit_accumulators() {
        for (bytes, sign) in [
            ("f6e3", false),
            ("f6eb", true),
            ("f7e3", false),
            ("f7eb", true),
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            let bits = if bytes.starts_with("f6") { 8 } else { 16 };
            let (low_root, high_root, low_bit) = if bits == 8 {
                ("ax", "ax", 8)
            } else {
                ("ax", "dx", 0)
            };
            assert!(matches!(
                lifted.effects.as_slice(),
                [Effect::X86WideMultiply {
                    bits: effect_bits,
                    signed,
                    accumulator: Some(low),
                    product_high: Some(high),
                    ..
                }] if *effect_bits == bits
                    && *signed == sign
                    && low.root == low_root
                    && high.root == high_root
                    && high.low_bit == low_bit
            ));
        }

        for (bytes, sign) in [
            ("f6f3", false),
            ("f6fb", true),
            ("f7f3", false),
            ("f7fb", true),
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            let bits = if bytes.starts_with("f6") { 8 } else { 16 };
            let (low_root, high_root, low_bit) = if bits == 8 {
                ("ax", "ax", 8)
            } else {
                ("ax", "dx", 0)
            };
            assert!(matches!(
                lifted.effects.as_slice(),
                [Effect::X86Divide {
                    bits: effect_bits,
                    signed,
                    dividend_low: Some(low),
                    dividend_high: Some(high),
                    ..
                }] if *effect_bits == bits
                    && *signed == sign
                    && low.root == low_root
                    && high.root == high_root
                    && high.low_bit == low_bit
            ));
        }
    }

    #[test]
    fn interrupts_and_port_io_are_bounded_boundaries() {
        for (bytes, expected) in [
            ("cd21", "int 0x21"),
            ("cc", "int 0x3"),
            ("ce", "int 0x4"),
            ("f1", "int 0x1"),
            ("e460", "in al, imm8 0x60"),
            ("e580", "in ax, imm8 0x80"),
            ("ec", "in al, dx"),
            ("ed", "in ax, dx"),
            ("e660", "out imm8 0x60, al"),
            ("e760", "out imm8 0x60, ax"),
            ("ee", "out dx, al"),
            ("ef", "out dx, ax"),
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Partial, "{bytes}");
            assert!(
                matches!(
                    lifted.effects.as_slice(),
                    [Effect::BoundedOpaque {
                        reason,
                        segment_bases,
                        ..
                    }] if reason.contains(expected) && segment_bases.is_empty()
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
        }
    }

    #[test]
    fn unmodeled_sixteen_bit_forms_stay_opaque() {
        for bytes in [
            "cf",             // iret
            "66b878563412",   // mov eax, imm32 (operand-size prefix)
            "678b03",         // mov ax, [ebx] (address-size prefix)
            "678b0578563412", // mov ax, [disp32]
            "f2a4",           // repne movsb (reserved)
            "f0ff07",         // lock inc word [bx]
            "f2b0ff",         // repne mov al, 0xff
            "ff1f",           // call far [bx]
            "ff2f",           // jmp far [bx]
            "fa",             // cli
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

    #[test]
    fn rotates_are_lifted_with_their_flags_and_count() {
        for (bytes, bits, op, count) in [
            ("d1c0", 16, BinaryOp::RotateLeft, 1),
            ("d1c8", 16, BinaryOp::RotateRight, 1),
            ("d0c0", 8, BinaryOp::RotateLeft, 1),
            ("d0c8", 8, BinaryOp::RotateRight, 1),
            ("c1c004", 16, BinaryOp::RotateLeft, 4),
            ("c0c803", 8, BinaryOp::RotateRight, 3),
            ("d100", 16, BinaryOp::RotateLeft, 1),
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(lifted.effects.len(), 2, "{bytes}");
            assert!(
                matches!(
                    &lifted.effects[0],
                    Effect::Write {
                        value: Value::Binary { op: written_op, right, bits: written_bits, .. },
                        ..
                    } if *written_op == op
                        && *written_bits == bits
                        && matches!(right.as_ref(), Value::Constant { value, .. } if *value == count)
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
            assert!(
                matches!(
                    &lifted.effects[1],
                    Effect::Flags {
                        op: flag_op,
                        rule: FlagRule::X86Rotate,
                        bits: flag_bits,
                        ..
                    } if *flag_op == op && *flag_bits == bits
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
        }

        // A CL count is read from the low byte of CX.
        let lifted = lift_hex("d3c0");
        assert_eq!(lifted.status, LiftStatus::Exact);
        assert!(matches!(
            lifted.effects.as_slice(),
            [
                Effect::Write {
                    value: Value::Binary { op: BinaryOp::RotateLeft, right, .. },
                    ..
                },
                Effect::Flags { op: BinaryOp::RotateLeft, rule: FlagRule::X86Rotate, .. },
            ] if matches!(
                right.as_ref(),
                Value::Read { location } if matches!(
                    &**location,
                    Location::Register { slice } if slice.root == "cx" && slice.low_bit == 0 && slice.bits == 8
                )
            )
        ));

        // A masked zero immediate is a no-op.
        assert!(matches!(
            lift_hex("c1c000").effects.as_slice(),
            [Effect::Nop]
        ));
        // A memory destination with a variable count still has no conditional
        // store in the IR.
        assert_eq!(lift_hex("d300").status, LiftStatus::Opaque);
    }

    #[test]
    fn rotate_through_carry_uses_the_explicit_carry_effect() {
        for (bytes, bits, left, count) in [
            ("d1d0", 16, true, 1),
            ("d1d8", 16, false, 1),
            ("d0d0", 8, true, 1),
            ("d0d8", 8, false, 1),
            ("c1d010", 16, true, 16),
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert!(
                matches!(
                    lifted.effects.as_slice(),
                    [Effect::X86RotateCarry {
                        destination: Location::Register { slice },
                        count: Value::Constant { value, .. },
                        left: direction,
                        bits: effect_bits,
                    }] if *effect_bits == bits
                        && usize::from(slice.bits) == usize::from(bits)
                        && *direction == left
                        && *value == count
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
        }
        // RCR al, CL reads the low byte of CX.
        assert!(matches!(
            lift_hex("d2d8").effects.as_slice(),
            [Effect::X86RotateCarry {
                destination: Location::Register { slice },
                count: Value::Read { location },
                left: false,
                bits: 8,
            }] if slice.bits == 8 && matches!(
                &**location,
                Location::Register { slice } if slice.root == "cx" && slice.bits == 8
            )
        ));
        for bytes in ["c1d000", "c0d800"] {
            assert!(
                matches!(lift_hex(bytes).effects.as_slice(), [Effect::Nop]),
                "{bytes}"
            );
        }
        assert_eq!(lift_hex("d310").status, LiftStatus::Opaque);
    }

    #[test]
    fn string_instructions_use_sixteen_bit_index_registers() {
        for (bytes, op, bits, repeat) in [
            ("a4", X86StringOp::Move, 8, "none"),
            ("a5", X86StringOp::Move, 16, "none"),
            ("f3a4", X86StringOp::Move, 8, "count"),
            ("aa", X86StringOp::Store, 8, "none"),
            ("f3ab", X86StringOp::Store, 16, "count"),
            ("ac", X86StringOp::Load, 8, "none"),
            ("ad", X86StringOp::Load, 16, "none"),
            ("a6", X86StringOp::Compare, 8, "none"),
            ("f3a6", X86StringOp::Compare, 8, "whileequal"),
            ("f3a7", X86StringOp::Compare, 16, "whileequal"),
            ("f2a6", X86StringOp::Compare, 8, "whilenotequal"),
            ("ae", X86StringOp::Scan, 8, "none"),
            ("f2af", X86StringOp::Scan, 16, "whilenotequal"),
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(lifted.status, LiftStatus::Partial, "{bytes}");
            assert!(
                matches!(
                    lifted.effects.as_slice(),
                    [
                        Effect::X86String {
                            op: lifted_op,
                            element_bits,
                            repeat: lifted_repeat,
                            registers: Some(layout),
                            ..
                        },
                        Effect::BoundedOpaque { segment_bases, .. },
                    ] if *lifted_op == op
                        && *element_bits == bits
                        && format!("{lifted_repeat:?}").to_lowercase() == repeat
                        && layout.address_bits == 16
                        && layout.source_index == "si"
                        && layout.destination_index == "di"
                        && layout.counter == "cx"
                        && layout.accumulator == "ax"
                        && segment_bases.as_slice() == ["ds", "es"]
                ),
                "{bytes}: {:?}",
                lifted.effects
            );
        }
    }

    #[test]
    fn enter_zero_level_allocates_a_sixteen_bit_frame() {
        let lifted = lift_hex("c8080000");
        assert_eq!(lifted.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Memory { address, bits: 16 },
                value: Value::Read { location },
                ..
            },
            Effect::Write {
                destination: Location::Register { slice: frame },
                value:
                    Value::Binary {
                        op: frame_op,
                        right: frame_delta,
                        ..
                    },
                ..
            },
            Effect::Write {
                destination: Location::Register { slice: stack },
                value:
                    Value::Binary {
                        op: stack_op,
                        right: stack_delta,
                        ..
                    },
                ..
            },
        ] = lifted.effects.as_slice()
        else {
            panic!("unexpected enter effects: {:?}", lifted.effects);
        };
        assert_eq!(address.displacement, -2);
        assert_eq!(address.address_bits, 16);
        assert!(matches!(
            &**location,
            Location::Register { slice } if slice.root == "bp" && slice.bits == 16
        ));
        assert_eq!((frame.root.as_str(), frame.bits), ("bp", 16));
        assert_eq!((stack.root.as_str(), stack.bits), ("sp", 16));
        assert_eq!(*frame_op, BinaryOp::Subtract);
        assert_eq!(*stack_op, BinaryOp::Subtract);
        assert!(matches!(
            frame_delta.as_ref(),
            Value::Constant { value: 2, .. }
        ));
        assert!(matches!(
            stack_delta.as_ref(),
            Value::Constant { value: 10, .. }
        ));
        let ssa = crate::ssa::build_ssa(&crate::ir::FunctionIr {
            schema_version: crate::ir::IR_SCHEMA_VERSION,
            source_schema_version: crate::ir::X86_CORE_IR_SCHEMA_VERSION,
            entry: 0x10010,
            status: crate::analysis::AnalysisStatus::Complete,
            boundary_confidence: crate::analysis::BoundaryConfidence::Unknown,
            blocks: vec![crate::ir::IrBlock {
                start: 0x10010,
                successors: Vec::new(),
                instructions: vec![lifted.clone()],
            }],
            exact_count: 1,
            partial_count: 0,
            opaque_count: 0,
            lift_coverage: Vec::new(),
        });
        assert_eq!(ssa.status, crate::ssa::SsaStatus::Complete);

        let nested = lift_hex("c8080002");
        assert_eq!(nested.status, LiftStatus::Partial);
        assert!(matches!(
            nested.effects.as_slice(),
            [Effect::BoundedOpaque {
                reason,
                registers,
                segment_bases,
                memory: true,
                ..
            }] if reason.contains("nesting level 2")
                && registers.as_slice() == ["bp", "sp"]
                && segment_bases.as_slice() == ["ss"]
        ));
    }

    #[test]
    fn schema_62_names_default_segment_bases() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        fn address_of(ir: &InstructionIr) -> (Option<String>, Option<u8>) {
            let [
                Effect::Write {
                    value: Value::Read { location },
                    ..
                },
            ] = ir.effects.as_slice()
            else {
                panic!("unexpected effects: {:?}", ir.effects);
            };
            let Location::Memory { address, .. } = location.as_ref() else {
                panic!("unexpected operand: {location:?}");
            };
            (address.segment.clone(), address.linear_bits)
        }
        let ds = address_of(&lift_hex_with_schema("8b4702", SCHEMA));
        assert_eq!(ds.0.as_deref(), Some("ds"));
        assert_eq!(ds.1, Some(32));

        let ss = address_of(&lift_hex_with_schema("8b4602", SCHEMA));
        assert_eq!(ss.0.as_deref(), Some("ss"));
    }

    #[test]
    fn schema_62_defines_segment_bases_for_selector_writes_and_far_returns() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        let mov = lift_hex_with_schema("8ed8", SCHEMA);
        assert_eq!(mov.status, LiftStatus::Exact);
        let bases = mov
            .effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Write {
                    destination: Location::Register { slice },
                    ..
                } if slice.root == "ds_base" => Some(slice.bits),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(bases, [64]);

        let ret = lift_hex_with_schema("cb", SCHEMA);
        assert_eq!(ret.status, LiftStatus::Exact);
        assert!(matches!(
            ret.effects.first(),
            Some(Effect::Write {
                destination: Location::Register { slice },
                ..
            }) if slice.root == "cs_base" && slice.bits == 64
        ));
        assert!(matches!(
            ret.effects.last(),
            Some(Effect::Return { stack_pop_bytes: 0 })
        ));
        assert!(!super::far_return_partial(&ret));
    }

    #[test]
    fn schema_62_string_operations_are_exact_over_segment_bases() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        let string = lift_hex_with_schema("f3a4", SCHEMA);
        assert_eq!(string.status, LiftStatus::Exact);
        assert!(matches!(
            string.effects.as_slice(),
            [Effect::X86String {
                registers: Some(layout),
                ..
            }] if layout.source_segment == Some(crate::ir::X86Segment::Ds)
                && layout.destination_segment == Some(crate::ir::X86Segment::Es)
        ));
    }

    #[test]
    fn schema_62_flag_control_instructions_are_exact() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        let cases = [
            ("f8", X86Flag::Carry, X86BitUpdate::Reset),
            ("f9", X86Flag::Carry, X86BitUpdate::Set),
            ("f5", X86Flag::Carry, X86BitUpdate::Complement),
            ("fc", X86Flag::Direction, X86BitUpdate::Reset),
            ("fd", X86Flag::Direction, X86BitUpdate::Set),
        ];
        for (bytes, flag, update) in cases {
            let lifted = lift_hex_with_schema(bytes, SCHEMA);
            assert_eq!(lifted.status, LiftStatus::Exact, "{bytes}");
            assert_eq!(
                lifted.effects.as_slice(),
                [Effect::X86FlagUpdate { flag, update }],
                "{bytes}"
            );
            assert_eq!(lift_hex(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
        let sahf = lift_hex_with_schema("9e", SCHEMA);
        assert_eq!(sahf.status, LiftStatus::Exact);
        assert!(matches!(
            sahf.effects.as_slice(),
            [Effect::Flags {
                rule: FlagRule::X86StoreAh,
                ..
            }]
        ));
        let lahf = lift_hex_with_schema("9f", SCHEMA);
        assert_eq!(lahf.status, LiftStatus::Exact);
        assert!(matches!(
            lahf.effects.as_slice(),
            [Effect::X86LoadAh { ah: Some(slice), .. }]
                if slice.root == "ax" && slice.low_bit == 8 && slice.bits == 8
        ));
    }

    #[test]
    fn schema_62_lock_prefix_names_the_atomic_boundary() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        let locked = lift_hex_with_schema("f0ff07", SCHEMA);
        assert_eq!(locked.status, LiftStatus::Exact);
        assert_eq!(locked.effects.first(), Some(&Effect::X86Lock));
        assert!(locked.effects.len() > 1);
        assert_eq!(lift_hex("f0ff07").status, LiftStatus::Opaque);
    }

    #[test]
    fn schema_62_iret_pops_the_cs_base_and_bounds_flags() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        let iret = lift_hex_with_schema("cf", SCHEMA);
        assert_eq!(iret.status, LiftStatus::Partial);
        assert!(matches!(
            iret.effects.first(),
            Some(Effect::Write {
                destination: Location::Register { slice },
                ..
            }) if slice.root == "cs_base" && slice.bits == 64
        ));
        assert!(matches!(
            iret.effects.get(1),
            Some(Effect::Return { stack_pop_bytes: 0 })
        ));
        assert!(matches!(
            iret.effects.last(),
            Some(Effect::BoundedOpaque { flags: true, .. })
        ));
        assert!(!super::far_return_partial(&iret));
        assert_eq!(lift_hex("cf").status, LiftStatus::Opaque);
    }

    #[test]
    fn schema_62_indirect_far_transfers_name_the_pointer_and_cs_base() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        let jmp = lift_hex_with_schema("ff2f", SCHEMA);
        assert_eq!(jmp.status, LiftStatus::Exact);
        assert!(matches!(
            jmp.effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                ..
            }, Effect::Branch {
                target: ControlTarget::Indirect { .. },
                condition: None
            }] if slice.root == "cs_base" && slice.bits == 64
        ));
        let call = lift_hex_with_schema("ff1f", SCHEMA);
        assert_eq!(call.status, LiftStatus::Partial);
        assert!(matches!(
            call.effects.as_slice(),
            [
                Effect::Write { .. },
                Effect::Call {
                    target: ControlTarget::Indirect { .. }
                },
                Effect::Opaque { .. }
            ]
        ));
        assert_eq!(lift_hex("ff2f").status, LiftStatus::Opaque);
        assert_eq!(lift_hex("ff1f").status, LiftStatus::Opaque);
    }

    #[test]
    fn schema_62_nested_enter_builds_a_display_chain() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        let lifted = lift_hex_with_schema("c8080002", SCHEMA);
        assert_eq!(lifted.status, LiftStatus::Exact);
        assert_eq!(
            lifted.effects.as_slice(),
            [Effect::X86Enter { alloc: 8, level: 2 }]
        );
        let legacy = lift_hex("c8080002");
        assert_eq!(legacy.status, LiftStatus::Partial);
        assert!(matches!(
            legacy.effects.as_slice(),
            [Effect::BoundedOpaque { .. }]
        ));
    }

    #[test]
    fn schema_62_interrupt_and_flags_control_have_bounded_boundaries() {
        const SCHEMA: u32 = X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION;
        for (bytes, adjust) in [
            ("fa", None),
            ("fb", None),
            ("9c", Some(BinaryOp::Subtract)),
            ("9d", Some(BinaryOp::Add)),
        ] {
            let lifted = lift_hex_with_schema(bytes, SCHEMA);
            assert_eq!(lifted.status, LiftStatus::Partial, "{bytes}");
            assert!(matches!(
                lifted.effects.last(),
                Some(Effect::BoundedOpaque { flags: true, .. })
            ));
            assert_eq!(
                lifted.effects.len(),
                usize::from(adjust.is_some()) + 1,
                "{bytes}"
            );
            if let Some(op) = adjust {
                assert!(matches!(
                    lifted.effects.first(),
                    Some(Effect::Write {
                        destination: Location::Register { slice },
                        value: Value::Binary { op: found, .. },
                        ..
                    }) if slice.root == "sp" && slice.bits == 16 && *found == op
                ));
            }
            assert_eq!(lift_hex(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    #[test]
    fn schema_68_lifts_32_bit_operand_size_forms() {
        const SCHEMA: u32 = X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION;
        // push esi: a 32-bit push, decrementing SP by four and storing ESI
        // through the aliased root `si`.
        let push = lift_hex_with_schema("6656", SCHEMA);
        assert_eq!(push.status, LiftStatus::Exact);
        assert!(matches!(
            push.effects.as_slice(),
            [Effect::Write {
                destination: Location::Memory { address, .. },
                value: Value::Read { location },
                ..
            }, Effect::Write {
                destination: Location::Register { slice: sp },
                value: Value::Binary { op: BinaryOp::Subtract, .. },
                ..
            }] if matches!(&**location, Location::Register { slice }
                    if slice.root == "si" && slice.bits == 32)
                && address.displacement == -4
                && sp.root == "sp"
                && sp.bits == 16
        ));
        let pop = lift_hex_with_schema("665f", SCHEMA);
        assert_eq!(pop.status, LiftStatus::Exact);
        assert!(matches!(
            pop.effects.last(),
            Some(Effect::Write {
                destination: Location::Register { slice },
                value: Value::Read { .. },
                ..
            }) if slice.root == "di" && slice.bits == 32
        ));
        // xor eax, eax writes the 32-bit slice of root `ax`.
        let xor = lift_hex_with_schema("6631c0", SCHEMA);
        assert_eq!(xor.status, LiftStatus::Exact);
        assert!(matches!(
            xor.effects.first(),
            Some(Effect::Write {
                destination: Location::Register { slice },
                ..
            }) if slice.root == "ax" && slice.bits == 32
        ));
        // The previous schema keeps every one of them unmodeled.
        for bytes in ["6656", "665f", "6631c0"] {
            assert_eq!(
                lift_hex_with_schema(bytes, SCHEMA - 1).status,
                LiftStatus::Opaque
            );
        }
    }

    #[test]
    fn schema_68_lifts_operand_size_prefixed_near_branches_and_calls() {
        const SCHEMA: u32 = X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION;
        // 66 74 20: je short with a 32-bit operand-size prefix, from
        // 0x10010 to 0x10010 + 3 + 0x20.
        let branch = lift_hex_with_schema("667420", SCHEMA);
        assert_eq!(branch.status, LiftStatus::Exact, "{:?}", branch.effects);
        assert!(
            matches!(
                branch.effects.as_slice(),
                [Effect::Branch {
                    target: ControlTarget::Direct { address: 0x10033 },
                    condition: Some(condition),
                }] if condition == "e"
            ),
            "{:?}",
            branch.effects
        );
        // A 32-bit near target that leaves the instruction's 64 KiB window
        // faults on a 16-bit CPU and has no target.
        let outside = lift_hex_with_schema("667480", SCHEMA);
        assert_ne!(outside.status, LiftStatus::Exact);
        let call = lift_hex_with_schema("66e800000000", SCHEMA);
        assert_eq!(call.status, LiftStatus::Partial);
        assert!(matches!(
            call.effects.as_slice(),
            [Effect::AbiCall {
                target: ControlTarget::Direct { address: 0x10016 },
                ..
            }]
        ));
        for bytes in ["667420", "66e800000000"] {
            assert_eq!(
                lift_hex_with_schema(bytes, SCHEMA - 1).status,
                LiftStatus::Opaque
            );
        }
    }

    #[test]
    fn schema_68_lifts_unrelocated_far_transfers_through_their_pointer() {
        const SCHEMA: u32 = X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION;
        // 9A 34 12 00 00: call far 0000:1234.
        let call = lift_hex_with_schema("9a34120000", SCHEMA);
        assert_eq!(call.status, LiftStatus::Partial);
        assert!(matches!(
            call.effects.as_slice(),
            [Effect::Write {
                destination: Location::Register { slice },
                value: Value::Binary { op: BinaryOp::ShiftLeft, .. },
                ..
            }, Effect::AbiCall {
                target: ControlTarget::Indirect { .. },
                ..
            }] if slice.root == "cs_base" && slice.bits == 64
        ));
        // EA 34 12 00 00: jmp far 0000:1234.
        let jump = lift_hex_with_schema("ea34120000", SCHEMA);
        assert_eq!(jump.status, LiftStatus::Exact);
        assert!(matches!(
            jump.effects.as_slice(),
            [
                Effect::Write { .. },
                Effect::Branch {
                    target: ControlTarget::Indirect { .. },
                    condition: None,
                }
            ]
        ));
        for bytes in ["9a34120000", "ea34120000"] {
            assert_eq!(
                lift_hex_with_schema(bytes, SCHEMA - 1).status,
                LiftStatus::Opaque
            );
        }
    }

    #[test]
    fn schema_68_lifts_string_port_and_32_bit_string_forms() {
        const SCHEMA: u32 = X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION;
        // outsw / insw are bounded port boundaries naming their index.
        let outs = lift_hex_with_schema("6f", SCHEMA);
        assert_eq!(outs.status, LiftStatus::Partial);
        assert!(matches!(
            outs.effects.as_slice(),
            [Effect::BoundedOpaque {
                reason,
                registers,
                segment_bases,
                memory: false,
                ..
            }] if reason.contains("outs with 16-bit elements uses an I/O port")
                && registers == &["si".to_owned()]
                && segment_bases == &["ds".to_owned()]
        ));
        let ins = lift_hex_with_schema("6d", SCHEMA);
        assert_eq!(ins.status, LiftStatus::Partial);
        assert!(matches!(
            ins.effects.as_slice(),
            [Effect::BoundedOpaque {
                reason,
                registers,
                segment_bases,
                memory: true,
                ..
            }] if reason.contains("ins with 16-bit elements uses an I/O port")
                && registers == &["di".to_owned()]
                && segment_bases == &["es".to_owned()]
        ));
        // rep movsd is an exact 32-bit string move.
        let movsd = lift_hex_with_schema("f366a5", SCHEMA);
        assert_eq!(movsd.status, LiftStatus::Exact);
        assert!(matches!(
            movsd.effects.as_slice(),
            [Effect::X86String {
                op: X86StringOp::Move,
                element_bits: 32,
                repeat: X86Repeat::Count,
                ..
            }]
        ));
        // wait has no modeled state effect.
        let wait = lift_hex_with_schema("9b", SCHEMA);
        assert_eq!(wait.status, LiftStatus::Exact);
        assert_eq!(wait.effects.as_slice(), [Effect::Nop]);
        for bytes in ["6f", "6d", "f366a5", "9b"] {
            assert_eq!(
                lift_hex_with_schema(bytes, SCHEMA - 1).status,
                LiftStatus::Opaque
            );
        }
    }
}
