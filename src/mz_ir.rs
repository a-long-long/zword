//! What the lift of a plain DOS program adds to that of 16-bit x86 code
//! ([`super::mz_x86_ir`]): far transfers, interrupts, loads of a segment
//! register and constants a relocation patches.
//!
//! What only the program as a whole tells of an instruction stands in its
//! record (`analysis::annotate_dos_program`): an address, a segment word, or
//! the reason why neither is known. Every reason goes into the pseudocode,
//! so that it says at the place itself what is not known there.

use iced_x86::{Code, Instruction, Mnemonic, OpKind, Register};

use super::{
    BinaryOp, ControlTarget, Effect, InstructionIr, LiftStatus, Location, Value, X86SystemOp,
    binary_constant, mz_forms, opaque, read, unsupported,
    mz_x86_ir::{Operands, decode_record, dos_slice, lift, near_target, stack_memory, write},
};
use crate::{
    analysis::InstructionRecord,
    mz::{AH_UNKNOWN, Facts, LOAD_PARAGRAPH, Note, pushes_own_address},
    mz_frame::Target,
};

/// How the reason of a call of a DOS program begins ([`bounded_call`]).
const CALL_REASON: &str = "what this call changes is not modeled; taken to be kept: ";

pub(super) fn lift_record(record: &InstructionRecord) -> InstructionIr {
    let instruction = match decode_record(record) {
        Ok(instruction) => instruction,
        Err(reason) => return opaque(record, reason),
    };
    let note = record
        .pe_import
        .as_ref()
        .and_then(|note| note.dos_program())
        .unwrap_or(Note {
            value: 0,
            reason: None,
            facts: Facts::default(),
        });
    let (status, effects) =
        transfer(record, &instruction, note).unwrap_or_else(|| ordinary(record, instruction, note));
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

/// The registers and flags a return leaves, by the bits of
/// [`crate::mz_frame::Return::left`].
pub(crate) fn return_note(record: &InstructionRecord) -> Option<u16> {
    let note = record.pe_import.as_ref()?.dos_program()?;
    note.facts.left.map(|left| left.left)
}

/// Whether `effects` are a call of a DOS program: the call, what it may
/// change and, where the function called tells, the stack pointer behind it.
/// Everything else is as before the call, which the reason states.
pub(crate) fn bounded_call(effects: &[Effect]) -> bool {
    matches!(
        effects,
        [Effect::Call { .. }, Effect::BoundedOpaque { reason, .. }]
            | [
                Effect::Call { .. },
                Effect::BoundedOpaque { reason, .. },
                Effect::Write { .. },
            ] if reason.starts_with(CALL_REASON)
    )
}

/// A call. No convention holds for all DOS programs: what a call changes is
/// not known, besides the frame and stack pointers its caller goes on with.
fn call(
    record: &InstructionRecord,
    target: ControlTarget,
    facts: Facts,
) -> (LiftStatus, Vec<Effect>) {
    let (kept, write_sp) = match facts.call {
        Some(change) => (
            match change {
                0 => "BP, SP and SS".to_owned(),
                2 if facts.near_to_far => {
                    "BP and SS (by its returns the function called is far: it takes the CS pushed \
                     for it)"
                        .to_owned()
                }
                change if facts.near_to_far => format!(
                    "BP and SS (by its returns the function called is far: it takes the CS pushed \
                     for it and {} bytes of arguments)",
                    change - 2
                ),
                change if change < 0 => format!(
                    "BP and SS (by its returns the function called leaves {} bytes on the stack)",
                    -i32::from(change)
                ),
                change => format!(
                    "BP and SS (by its returns the function called takes {change} bytes of \
                     arguments off the stack)"
                ),
            },
            (change != 0).then(|| move_sp(change)),
        ),
        None => ("BP, SP and SS".to_owned(), None),
    };
    let returns = if record.successors.is_empty() {
        ""
    } else {
        "; that the call comes back is assumed"
    };
    let mut effects = vec![
        Effect::Call { target },
        Effect::BoundedOpaque {
            reason: format!("{CALL_REASON}{kept}{returns}"),
            registers: [
                "dos_ax", "dos_bx", "dos_cx", "dos_dx", "dos_si", "dos_di", "dos_ds", "dos_es",
            ]
            .map(String::from)
            .to_vec(),
            segment_bases: vec!["ds".to_owned(), "es".to_owned()],
            flags: true,
            direction_flag: true,
            memory: true,
        },
    ];
    effects.extend(write_sp);
    (LiftStatus::Partial, effects)
}

fn move_sp(change: i16) -> Effect {
    let sp = Location::Register {
        slice: super::RegisterSlice {
            root: "dos_sp".into(),
            low_bit: 0,
            bits: 16,
        },
    };
    write(
        sp.clone(),
        binary_constant(BinaryOp::Add, read(sp), u64::from(change as u16), 16),
    )
}

/// The transfers that 16-bit code of an NE module does not have in this
/// form, and every instruction the analysis gives a reason for.
fn transfer(
    record: &InstructionRecord,
    instruction: &Instruction,
    note: Note<'_>,
) -> Option<(LiftStatus, Vec<Effect>)> {
    let vector = instruction.immediate8();
    let facts = note.facts;
    let direct = facts.named.then_some(ControlTarget::Direct {
        address: note.value,
    });
    Some(match (instruction.code(), note.reason) {
        (Code::Int_imm8, None) if record.flow == "trap" => {
            let op = X86SystemOp::DosExit {
                vector,
                service: facts.service,
            };
            (LiftStatus::Exact, vec![Effect::X86System { op }])
        }
        (Code::Int_imm8, None | Some(AH_UNKNOWN)) if record.flow == "next" => {
            interrupt(vector, facts.service, note.reason.is_some())
        }
        (_, Some(reason)) => unsupported(reason),
        (Code::Call_ptr1616, None) => return direct.map(|target| call(record, target, facts)),
        (Code::Call_rel16, None) if pushes_own_address(record.address, instruction) => {
            let next = record.address + instruction.len() as u64;
            let sp = Location::Register {
                slice: dos_slice(Register::SP)?,
            };
            let down = binary_constant(BinaryOp::Subtract, read(sp.clone()), 2, 16);
            let slot = stack_memory(dos_slice(Register::SP)?, 16, -2);
            let next = Value::Constant {
                value: next & 0xffff,
                bits: 16,
            };
            (LiftStatus::Exact, vec![write(slot, next), write(sp, down)])
        }
        (Code::Call_rel16, None) => call(record, near_target(record.address, instruction), facts),
        (Code::Call_rm16, None) => {
            let operands = Operands {
                instruction,
                dos: true,
            };
            let value = operands.value(0, 16)?;
            call(record, ControlTarget::Indirect { value }, facts)
        }
        (Code::Call_m1616, None) => {
            let (status, effects) = call(
                record,
                ControlTarget::Indirect {
                    value: far_pointer(instruction)?,
                },
                facts,
            );
            (status, effects)
        }
        (Code::Jmp_ptr1616, None) => {
            let effect = Effect::Branch {
                target: direct?,
                condition: None,
            };
            (LiftStatus::Exact, vec![effect])
        }
        (Code::Jmp_m1616, None) => {
            unsupported("far jump through a stored pointer: where it leads is not known")
        }
        (Code::Retnw | Code::Retnw_imm16 | Code::Retfw | Code::Retfw_imm16, None) => {
            let bytes = match instruction.code() {
                Code::Retnw | Code::Retfw => 0,
                _ => instruction.immediate16(),
            };
            returns(bytes, facts.left.map(|left| left.kind).unwrap_or_default())
        }
        (Code::Iretw, None) => unsupported("return from an interrupt (iret) is not modeled"),
        _ => return None,
    })
}

/// A near or far return, which takes `bytes` of arguments off the stack.
/// Both lead back to the caller, whose address a far one takes with its
/// segment.
fn returns(bytes: u16, target: Target) -> (LiftStatus, Vec<Effect>) {
    let leave = Effect::Return {
        stack_pop_bytes: bytes,
    };
    match target {
        Target::Caller => (LiftStatus::Exact, vec![leave]),
        Target::Assumed => (
            LiftStatus::Partial,
            vec![
                remark(
                    "where the stack stands at this return is not known: that it leads to the \
                     caller is assumed"
                        .to_owned(),
                ),
                leave,
            ],
        ),
        Target::Stored => (
            LiftStatus::Partial,
            vec![
                remark(
                    "a store into the stack at an address that is not followed is taken to reach \
                     neither the return address nor a saved register"
                        .to_owned(),
                ),
                leave,
            ],
        ),
        Target::Mixed => (
            LiftStatus::Partial,
            vec![
                remark(
                    "the function has near and far returns: only one kind leads to a given caller"
                        .to_owned(),
                ),
                leave,
            ],
        ),
        Target::Elsewhere => unsupported(
            "this return is not known to lead to the caller: what is on top of the stack here is \
             not known to be the return address",
        ),
    }
}

/// Every other instruction, as in an NE module or as [`super::mz_forms`] has
/// it, with what a relocation or a load of a segment register makes of it.
fn ordinary(
    record: &InstructionRecord,
    mut instruction: Instruction,
    note: Note<'_>,
) -> (LiftStatus, Vec<Effect>) {
    let mut notes = Vec::new();
    if note.facts.named {
        let stored = note.value;
        let loaded = (stored as u16).wrapping_add(LOAD_PARAGRAPH);
        instruction.set_immediate16(loaded);
        notes.push(remark(format!(
            "0x{loaded:x} is segment 0x{stored:x} of the file plus the load paragraph \
             0x{LOAD_PARAGRAPH:x}, which zword chose"
        )));
    }
    let (mut status, mut effects) = match load_far_pointer(&instruction) {
        Some(effects) => (LiftStatus::Exact, effects),
        None => lift(record, &instruction, true),
    };
    if status == LiftStatus::Opaque {
        let known = mz_forms::Known {
            direction: note.facts.direction,
            sign_in_dx: note.facts.sign_in_dx,
        };
        (status, effects) = mz_forms::lift(&instruction, known);
    }
    if status == LiftStatus::Opaque {
        return (status, effects);
    }
    if let [
        Effect::Branch {
            target: ControlTarget::Indirect { .. },
            ..
        },
    ] = &effects[..]
    {
        notes.push(remark(
            "where this jump leads is not known: switch tables of DOS programs are not resolved"
                .to_owned(),
        ));
    }
    if let Some(segment) = loaded_segment(&instruction) {
        notes.push(Effect::BoundedOpaque {
            reason: format!(
                "{} is loaded here: which memory it names from now on is not known",
                segment.to_ascii_uppercase()
            ),
            registers: Vec::new(),
            segment_bases: vec![segment.to_owned()],
            flags: false,
            direction_flag: false,
            // Memory through SP and BP has no segment base of its own.
            memory: segment == "ss",
        });
    }
    if instruction.mnemonic() == Mnemonic::Push
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register() == Register::SP
    {
        notes.push(remark(
            "this pushes SP as it is before, as every processor from the 286 on does; an 8086 \
             pushes it 2 lower"
                .to_owned(),
        ));
    }
    if notes.is_empty() {
        return (status, effects);
    }
    effects.extend(notes);
    (LiftStatus::Partial, effects)
}

/// A reason that leaves no state unknown.
pub(super) fn remark(reason: String) -> Effect {
    Effect::BoundedOpaque {
        reason,
        registers: Vec::new(),
        segment_bases: Vec::new(),
        flags: false,
        direction_flag: false,
        memory: false,
    }
}

/// The registers an interrupt may change. A documented service of DOS
/// changes AX and those it returns something in; what another interrupt
/// returns is not modeled, so it may change every register but SP and SS.
pub(crate) fn interrupt_changes(vector: u8, service: Option<u8>) -> Vec<&'static str> {
    if let (0x21, Some(service)) = (vector, service.and_then(crate::mz_services::service)) {
        return std::iter::once("dos_ax")
            .chain(service.changes.iter().map(|register| register.name()))
            .collect();
    }
    let mut registers = vec![
        "dos_ax", "dos_bx", "dos_cx", "dos_dx", "dos_si", "dos_di", "dos_ds", "dos_es",
    ];
    match vector {
        // Only these are known not to keep BP.
        0x21 if matches!(service, Some(0x4b | 0x59)) => registers.push("dos_bp"),
        0x21 => {}
        // Direct disk access also leaves the flags on the stack.
        0x25 | 0x26 => registers.extend(["dos_bp", "dos_sp"]),
        _ => registers.push("dos_bp"),
    }
    registers
}

/// A service of DOS or the BIOS that comes back.
fn interrupt(vector: u8, service: Option<u8>, unknown_ah: bool) -> (LiftStatus, Vec<Effect>) {
    let changed = interrupt_changes(vector, service);
    let kept: Vec<String> = [
        "dos_ax", "dos_bx", "dos_cx", "dos_dx", "dos_si", "dos_di", "dos_bp", "dos_sp", "dos_ds",
        "dos_es", "dos_ss",
    ]
    .into_iter()
    .filter(|register| !changed.contains(register))
    .map(|register| super::shown_root(register).to_ascii_uppercase())
    .collect();
    let first = if unknown_ah {
        format!("{AH_UNKNOWN}; ")
    } else {
        String::new()
    };
    let effects = vec![
        Effect::X86System {
            op: X86SystemOp::DosInterrupt { vector, service },
        },
        Effect::BoundedOpaque {
            reason: format!(
                "{first}what int {vector:02x}h changes is not modeled; taken to be kept: {}",
                kept.join(", ")
            ),
            segment_bases: changed
                .iter()
                .map(|register| super::shown_root(register))
                .filter(|register| matches!(*register, "ds" | "es"))
                .map(str::to_owned)
                .collect(),
            registers: changed.into_iter().map(str::to_owned).collect(),
            flags: true,
            direction_flag: true,
            memory: true,
        },
    ];
    (LiftStatus::Partial, effects)
}

/// The far pointer in memory that `instruction` goes through: the segment
/// in the high half.
fn far_pointer(instruction: &Instruction) -> Option<Value> {
    let operands = Operands {
        instruction,
        dos: true,
    };
    Some(read(operands.location(0)?))
}

/// The segment register an instruction loads.
fn loaded_segment(instruction: &Instruction) -> Option<&'static str> {
    let register = match instruction.mnemonic() {
        Mnemonic::Mov | Mnemonic::Pop if instruction.op0_kind() == OpKind::Register => {
            instruction.op0_register()
        }
        _ => far_pointer_segment(instruction)?,
    };
    match register {
        Register::DS => Some("ds"),
        Register::ES => Some("es"),
        Register::SS => Some("ss"),
        _ => None,
    }
}

fn far_pointer_segment(instruction: &Instruction) -> Option<Register> {
    Some(match instruction.code() {
        Code::Lds_r16_m1616 => Register::DS,
        Code::Les_r16_m1616 => Register::ES,
        Code::Lss_r16_m1616 => Register::SS,
        _ => return None,
    })
}

/// `lds`, `les` and `lss`: the offset is the first word in memory, the
/// segment the second one.
fn load_far_pointer(instruction: &Instruction) -> Option<Vec<Effect>> {
    let segment = dos_slice(far_pointer_segment(instruction)?)?;
    let operands = Operands {
        instruction,
        dos: true,
    };
    let offset = operands.location(0)?;
    let Location::Memory { address: low, .. } = operands.location(1)? else {
        return None;
    };
    let mut high = low.clone();
    if let Some(at) = high.absolute {
        high.absolute = Some((at & !0xffff) | ((at + 2) & 0xffff));
    } else {
        high.displacement += 2;
    }
    let word = |address| read(Location::Memory { address, bits: 16 });
    Some(vec![
        write(offset, word(low)),
        write(Location::Register { slice: segment }, word(high)),
    ])
}
