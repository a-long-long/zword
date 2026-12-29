//! Instructions of a DOS program that the lift of a 16-bit NE module leaves
//! alone: multiplication and division, counted loops, string instructions,
//! rotates and the like.
//!
//! What has no form here is named, with the registers, the flags and the
//! memory it may change, so that the rest of the function stays readable.

use iced_x86::{
    Code, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
    RflagsBits,
};

use super::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, FlagRule, LiftStatus,
    Location, RegisterSlice, Value, X86BitUpdate, X86Flag, X86Repeat, X86StringOp, X86SystemOp,
    binary, binary_constant, location_bits, read,
    mz_x86_ir::{Operands, dos_slice, write},
    x86_core::{exchange_registers, string_operation},
};

/// What the analysis of the whole function knows at one instruction.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Known {
    /// The direction flag.
    pub direction: Option<bool>,
    /// DX holds the sign of AX: `cwd` comes right before.
    pub sign_in_dx: bool,
}

pub(crate) fn is_string_instruction(instruction: &Instruction) -> bool {
    string_form(instruction).is_some()
}

/// The operation and the element size of a string instruction on bytes or
/// words at SI and DI. With an address-size prefix it goes by ESI, EDI and
/// ECX, which is not modeled.
fn string_form(instruction: &Instruction) -> Option<(X86StringOp, u16)> {
    let short = (0..instruction.op_count()).all(|operand| {
        !matches!(
            instruction.op_kind(operand),
            OpKind::MemorySegESI
                | OpKind::MemorySegEDI
                | OpKind::MemoryESEDI
                | OpKind::MemorySegRSI
                | OpKind::MemorySegRDI
                | OpKind::MemoryESRDI
        )
    });
    string_operation(instruction.code()).filter(|&(_, bits)| short && bits <= 16)
}

/// The effects of an instruction the plain 16-bit lift has no form for.
pub(super) fn lift(instruction: &Instruction, known: Known) -> (LiftStatus, Vec<Effect>) {
    if let Some((op, bits)) = string_form(instruction) {
        return (LiftStatus::Exact, string(instruction, op, bits, known));
    }
    if instruction.has_lock_prefix() {
        return unmodeled(instruction, "a locked instruction");
    }
    match exact(instruction, known) {
        Some(mut effects) if matches!(instruction.mnemonic(), Mnemonic::Div | Mnemonic::Idiv) => {
            effects.push(super::mz_ir::remark(
                "a divisor of 0, or a quotient that does not fit, raises interrupt 0 here; that \
                 is not modeled"
                    .to_owned(),
            ));
            (LiftStatus::Partial, effects)
        }
        Some(effects) => (LiftStatus::Exact, effects),
        None => unmodeled(instruction, what(instruction)),
    }
}

fn register(register: Register) -> Option<Location> {
    Some(Location::Register {
        slice: dos_slice(register)?,
    })
}

fn extend(value: Value, bits: u16, signed: bool) -> Value {
    Value::Extend {
        value: Box::new(value),
        bits,
        signed,
    }
}

fn constant(value: u64, bits: u16) -> Value {
    Value::Constant { value, bits }
}

fn exact(instruction: &Instruction, known: Known) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    let operands = Operands {
        instruction,
        dos: true,
    };
    let flag = |flag, update| Some(vec![Effect::X86FlagUpdate { flag, update }]);
    match instruction.mnemonic() {
        Mul | Imul if instruction.op_count() == 1 => {
            multiply(operands, instruction.mnemonic() == Imul)
        }
        Div | Idiv => divide(operands, instruction.mnemonic() == Idiv, known.sign_in_dx),
        Loop | Loope | Loopne | Jcxz => count_branch(instruction),
        Rol => rotate(operands, BinaryOp::RotateLeft),
        Ror => rotate(operands, BinaryOp::RotateRight),
        Rcl | Rcr => {
            let destination = operands.location(0)?;
            Some(vec![Effect::X86RotateCarry {
                bits: location_bits(&destination),
                destination,
                count: operands.value(1, 8)?,
                left: instruction.mnemonic() == Rcl,
            }])
        }
        // A count in CL may be 0: the word is written all the same, and the
        // flags stay.
        Shl | Sal | Shr | Sar => {
            let op = match instruction.mnemonic() {
                Shr => BinaryOp::X86ShiftRight,
                Sar => BinaryOp::X86ShiftArithmeticRight,
                _ => BinaryOp::X86ShiftLeft,
            };
            let destination = operands.location(0)?;
            let bits = location_bits(&destination);
            let (left, right) = (read(destination.clone()), operands.value(1, 8)?);
            Some(vec![
                write(destination, binary(op, left.clone(), right.clone(), bits)),
                Effect::Flags {
                    op,
                    rule: FlagRule::X86Shift,
                    left,
                    right,
                    bits,
                },
            ])
        }
        Xchg => match (operands.location(0)?, operands.location(1)?) {
            (Location::Register { slice: left }, Location::Register { slice: right }) => {
                Some(exchange_registers(left, right))
            }
            (first, second) if location_bits(&first) == location_bits(&second) => Some(vec![
                write(first.clone(), read(second.clone())),
                write(second, read(first)),
            ]),
            _ => None,
        },
        Clc => flag(X86Flag::Carry, X86BitUpdate::Reset),
        Stc => flag(X86Flag::Carry, X86BitUpdate::Set),
        Cmc => flag(X86Flag::Carry, X86BitUpdate::Complement),
        Cld => flag(X86Flag::Direction, X86BitUpdate::Reset),
        Std => flag(X86Flag::Direction, X86BitUpdate::Set),
        Sahf => Some(vec![Effect::Flags {
            op: BinaryOp::Or,
            rule: FlagRule::X86StoreAh,
            left: read(register(Register::AH)?),
            right: constant(0, 8),
            bits: 8,
        }]),
        Enter
            if instruction.code() == Code::Enterw_imm16_imm8
                && instruction.immediate8_2nd() == 0 =>
        {
            let (sp, bp) = (register(Register::SP)?, register(Register::BP)?);
            let below = |bytes| binary_constant(BinaryOp::Subtract, read(sp.clone()), bytes, 16);
            let size = u64::from(instruction.immediate16());
            Some(vec![
                write(stack(-2), read(bp.clone())),
                write(bp, below(2)),
                write(sp.clone(), below((size + 2) & 0xffff)),
            ])
        }
        _ => None,
    }
}

fn multiply(operands: Operands<'_>, signed: bool) -> Option<Vec<Effect>> {
    let source = operands.location(0)?;
    let bits = location_bits(&source);
    let wide = 2 * bits;
    let accumulator = register(match bits {
        8 => Register::AL,
        16 => Register::AX,
        _ => return None,
    })?;
    let (left, right) = (read(accumulator), read(source));
    let product = binary(
        BinaryOp::Multiply,
        extend(left.clone(), wide, signed),
        extend(right.clone(), wide, signed),
        wide,
    );
    let mut effects = vec![write(register(Register::AX)?, low(product.clone(), wide))];
    if bits == 16 {
        effects.push(write(
            register(Register::DX)?,
            binary_constant(BinaryOp::ShiftRight, product, 16, 32),
        ));
    }
    effects.push(Effect::Flags {
        op: BinaryOp::Multiply,
        rule: if signed {
            FlagRule::X86SignedMultiply
        } else {
            FlagRule::X86UnsignedMultiply
        },
        left,
        right,
        bits,
    });
    Some(effects)
}

/// The low 16 bits of a value of `bits` bits.
fn low(value: Value, bits: u16) -> Value {
    if bits == 16 {
        return value;
    }
    binary_constant(BinaryOp::And, value, 0xffff, bits)
}

/// `div` and `idiv`, where they succeed.
fn divide(operands: Operands<'_>, signed: bool, sign_in_dx: bool) -> Option<Vec<Effect>> {
    let source = operands.location(0)?;
    let bits = location_bits(&source);
    let ax = register(Register::AX)?;
    let dx = register(Register::DX)?;
    let dividend = match bits {
        8 => extend(read(ax.clone()), 32, signed),
        16 if signed && sign_in_dx => extend(read(ax.clone()), 32, true),
        16 => binary(
            BinaryOp::Or,
            binary_constant(
                BinaryOp::ShiftLeft,
                extend(read(dx.clone()), 32, false),
                16,
                32,
            ),
            extend(read(ax.clone()), 32, false),
            32,
        ),
        _ => return None,
    };
    let divisor = extend(read(source.clone()), 32, signed);
    let part = |remainder| Value::MipsDivide {
        left: Box::new(dividend.clone()),
        right: Box::new(divisor.clone()),
        signed,
        remainder,
    };
    let mut effects = if bits == 16 {
        vec![
            write(ax, low(part(false), 32)),
            write(dx, low(part(true), 32)),
        ]
    } else {
        let byte = |remainder| binary_constant(BinaryOp::And, part(remainder), 0xff, 32);
        vec![write(
            ax,
            binary(
                BinaryOp::Or,
                binary_constant(BinaryOp::ShiftLeft, byte(true), 8, 32),
                byte(false),
                32,
            ),
        )]
    };
    effects.push(Effect::Flags {
        op: BinaryOp::Or,
        rule: FlagRule::X86Undefined,
        left: constant(0, bits),
        right: constant(0, bits),
        bits,
    });
    Some(effects)
}

fn rotate(operands: Operands<'_>, op: BinaryOp) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let (left, right) = (read(destination.clone()), operands.value(1, 8)?);
    Some(vec![
        write(destination, binary(op, left.clone(), right.clone(), bits)),
        Effect::Flags {
            op,
            rule: FlagRule::X86Rotate,
            left,
            right,
            bits,
        },
    ])
}

/// `loop`, `loope`, `loopne` and `jcxz`, counting in CX.
fn count_branch(instruction: &Instruction) -> Option<Vec<Effect>> {
    let (decrement, zero_flag) = match instruction.code() {
        Code::Jcxz_rel8_16 => (false, None),
        Code::Loop_rel8_16_CX => (true, None),
        Code::Loope_rel8_16_CX => (true, Some(true)),
        Code::Loopne_rel8_16_CX => (true, Some(false)),
        _ => return None,
    };
    let counter = dos_slice(Register::CX)?;
    let ControlTarget::Direct { address: target } =
        super::mz_x86_ir::near_target(instruction.ip(), instruction)
    else {
        return None;
    };
    let mut effects = Vec::with_capacity(2);
    if decrement {
        let cx = Location::Register {
            slice: counter.clone(),
        };
        effects.push(write(
            cx.clone(),
            binary_constant(BinaryOp::Subtract, read(cx), 1, 16),
        ));
    }
    effects.push(Effect::X86CountBranch {
        target,
        counter,
        decrement,
        zero_flag,
    });
    Some(effects)
}

/// Memory at `offset` from SP.
fn stack(offset: i64) -> Location {
    memory(None, Register::SP, offset, 16)
}

fn memory(segment: Option<&str>, base: Register, displacement: i64, bits: u16) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: segment.map(str::to_owned),
            base: dos_slice(base),
            index: None,
            index_signed: false,
            scale: 1,
            displacement,
            address_bits: 16,
            linear_bits: segment.map(|_| 32),
            absolute: None,
        }),
        bits,
    }
}

/// A string instruction. One that runs once in a direction the function set
/// itself is a plain load, store or comparison; every other one stays one
/// operation, with all the registers it takes and leaves.
fn string(instruction: &Instruction, op: X86StringOp, bits: u16, known: Known) -> Vec<Effect> {
    let repeated = instruction.has_rep_prefix() || instruction.has_repne_prefix();
    let repeat = match (repeated, op.compares()) {
        (false, _) => X86Repeat::None,
        (true, false) => X86Repeat::Count,
        (true, true) if instruction.has_repne_prefix() => X86Repeat::WhileNotEqual,
        (true, true) => X86Repeat::WhileEqual,
    };
    let segment = match instruction.memory_segment() {
        _ if !op.reads_source_index() => None,
        Register::ES => Some("es"),
        Register::CS => Some("cs"),
        Register::SS => Some("ss"),
        Register::FS => Some("fs"),
        Register::GS => Some("gs"),
        _ => Some("ds"),
    };
    if let (X86Repeat::None, Some(down)) = (repeat, known.direction)
        && let Some(effects) = one_element(op, bits, segment, down)
    {
        return effects;
    }
    vec![Effect::X86System {
        op: X86SystemOp::DosString {
            op,
            element_bits: bits,
            repeat,
            source: match segment {
                Some("ds") | None => None,
                Some("es") => Some(super::DosSegment::Es),
                Some("cs") => Some(super::DosSegment::Cs),
                Some("ss") => Some(super::DosSegment::Ss),
                Some("fs") => Some(super::DosSegment::Fs),
                Some(_) => Some(super::DosSegment::Gs),
            },
        },
    }]
}

fn one_element(
    op: X86StringOp,
    bits: u16,
    segment: Option<&str>,
    down: bool,
) -> Option<Vec<Effect>> {
    // The stack has no segment of its own.
    let source = memory(segment.filter(|&s| s != "ss"), Register::SI, 0, bits);
    let destination = memory(Some("es"), Register::DI, 0, bits);
    let accumulator = register(if bits == 8 {
        Register::AL
    } else {
        Register::AX
    })?;
    let compared = |left, right| Effect::Flags {
        op: BinaryOp::Subtract,
        rule: FlagRule::X86Subtract,
        left,
        right,
        bits,
    };
    let mut effects = vec![match op {
        X86StringOp::Move => write(destination, read(source)),
        X86StringOp::Store => write(destination, read(accumulator)),
        X86StringOp::Load => write(accumulator, read(source)),
        X86StringOp::Compare => compared(read(source), read(destination)),
        X86StringOp::Scan => compared(read(accumulator), read(destination)),
    }];
    let step = if down {
        BinaryOp::Subtract
    } else {
        BinaryOp::Add
    };
    for (index, moved) in [
        (Register::SI, op.reads_source_index()),
        (Register::DI, op.reads_destination_index()),
    ] {
        if moved {
            let index = register(index)?;
            let next = binary_constant(step, read(index.clone()), u64::from(bits / 8), 16);
            effects.push(write(index, next));
        }
    }
    Some(effects)
}

/// What an instruction without a form is about.
fn what(instruction: &Instruction) -> &'static str {
    use Mnemonic::*;
    match instruction.mnemonic() {
        In | Out | Insb | Insw | Outsb | Outsw => "an access to an I/O port",
        Cli | Sti => "whether interrupts are allowed",
        Daa | Das | Aaa | Aas | Aam | Aad => "decimal arithmetic",
        Pushf | Popf | Lahf => "the flags as one word",
        Wait => "a wait for the floating-point unit",
        _ if instruction.is_x87() => "a floating-point instruction",
        _ if uses_wide_register(instruction) => "a 32-bit register in 16-bit code",
        _ => "this instruction",
    }
}

trait X87 {
    fn is_x87(&self) -> bool;
}

impl X87 for Instruction {
    fn is_x87(&self) -> bool {
        use iced_x86::CpuidFeature::*;
        self.cpuid_features()
            .iter()
            .any(|feature| matches!(feature, FPU | FPU287 | FPU387 | FPU287XL_ONLY))
    }
}

fn uses_wide_register(instruction: &Instruction) -> bool {
    (0..instruction.op_count()).any(|operand| {
        instruction.op_kind(operand) == OpKind::Register
            && instruction.op_register(operand).is_gpr32()
    })
}

/// The register root of 16-bit code that `register` is, holds or is part of.
fn root(register: Register) -> Option<String> {
    let whole = if register.is_gpr() {
        match register.full_register32() {
            Register::EAX => Register::AX,
            Register::ECX => Register::CX,
            Register::EDX => Register::DX,
            Register::EBX => Register::BX,
            Register::ESP => Register::SP,
            Register::EBP => Register::BP,
            Register::ESI => Register::SI,
            Register::EDI => Register::DI,
            _ => return None,
        }
    } else {
        register
    };
    dos_slice(whole).map(|slice: RegisterSlice| String::from(slice.root))
}

/// An instruction with no form: its name, and all it may change.
fn unmodeled(instruction: &Instruction, what: &str) -> (LiftStatus, Vec<Effect>) {
    let name = format!("{:?}", instruction.mnemonic()).to_ascii_lowercase();
    let reason = format!("{name}: {what} is not modeled");
    if instruction.flow_control() != FlowControl::Next {
        return (LiftStatus::Opaque, vec![Effect::Opaque { reason }]);
    }
    let mut info = InstructionInfoFactory::new();
    let info = info.info(instruction);
    let may_write = |access| {
        !matches!(
            access,
            OpAccess::None | OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess
        )
    };
    let mut registers: Vec<String> = Vec::new();
    let mut segment_bases = Vec::new();
    for used in info.used_registers() {
        if !may_write(used.access()) {
            continue;
        }
        let name = match used.register() {
            Register::FS => "fs".to_owned(),
            Register::GS => "gs".to_owned(),
            register => match root(register) {
                Some(root) => root,
                None => continue,
            },
        };
        let base = super::shown_root(&name).to_owned();
        if used.register().is_segment_register() && !segment_bases.contains(&base) {
            segment_bases.push(base);
        }
        if !matches!(used.register(), Register::FS | Register::GS) && !registers.contains(&name) {
            registers.push(name);
        }
    }
    let memory = info
        .used_memory()
        .iter()
        .any(|used| may_write(used.access()));
    let modified = instruction.rflags_modified();
    let mut effects = Vec::new();
    // How far SP moves is known without the rest.
    let moves = instruction.stack_pointer_increment();
    if moves != 0
        && let Some(sp) = register(Register::SP)
    {
        registers.retain(|name| name != "dos_sp");
        effects.push(write(
            sp.clone(),
            binary_constant(BinaryOp::Add, read(sp), moves as u64 & 0xffff, 16),
        ));
    }
    effects.push(Effect::BoundedOpaque {
        reason,
        registers,
        segment_bases,
        flags: modified
            & (RflagsBits::OF
                | RflagsBits::SF
                | RflagsBits::ZF
                | RflagsBits::AF
                | RflagsBits::CF
                | RflagsBits::PF)
            != 0,
        direction_flag: modified & RflagsBits::DF != 0,
        memory,
    });
    (LiftStatus::Partial, effects)
}
