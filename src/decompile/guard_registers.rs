//! Argument registers in which the stack protector left something.
//!
//! GCC sets the guard of a frame with one fixed group of instructions, and
//! clears the register it used:
//!
//! ```text
//! ldr x1, [x0]          ; x0 holds the address of __stack_chk_guard
//! str x1, [sp, #40]
//! mov x1, #0
//! ```
//!
//! For the compiler the register is spent after the group: it puts no value
//! of the program there and takes the zero for none. The register with the
//! guard's address holds no value of the program either. Both can still be as
//! they are at the next call, where `f(&local, 0)` looks like two arguments.
//!
//! `T copy = *p; f(p, 0)` can be the same three instructions. What tells the
//! two apart is the end of the function: the guard's slot, and no other, is
//! read again in front of the branch to `__stack_chk_fail`. Without that call
//! by name nothing is taken for a guard.
//!
//! The check at the end uses registers up as well. Behind it they hold the
//! difference, which is zero there, a zero and the guard's address, and the
//! function can go on with a jump to another one:
//!
//! ```text
//! ldr x3, [sp, #40]; ldr x2, [x1]; subs x3, x3, x2; mov x2, #0; b.ne fail
//! mov rdx, [rsp+24]; sub rdx, fs:0x28; jne fail
//! ```
//!
//! x86-64 code carries the guard in RAX, which passes no argument. Where it is
//! another register, GCC has joined its zero with the program's own write of
//! that register (`mov rdx, fs:0x28; mov [rsp+24], rdx; xor edx, edx` in front
//! of `f(a, b, 0)`), so what it holds is the program's. Clang clears no
//! register.
//!
//! GCC for other CPUs leaves out a zero of the program as well where the
//! register has just been cleared. So a register that is spent can still pass
//! an argument: `calls::without_spent` asks the callee.

use crate::ir::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, FunctionIr, InstructionIr, IrBlock,
    Location, RegisterName, Value,
};

/// A register that holds nothing of the program from an instruction on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Spent {
    pub(super) address: u64,
    pub(super) root: RegisterName,
}

/// The group that sets a guard.
struct Group<'a> {
    register: &'a RegisterName,
    /// The register that holds the guard's address, if it is another one.
    source: Option<&'a RegisterName>,
    slot: &'a EffectiveAddress,
}

/// The registers the stack protector spends in `ir`, by address. `name` gives
/// the name of a function the code calls directly.
pub(super) fn find(ir: &FunctionIr, name: &dyn Fn(u64) -> Option<String>) -> Vec<Spent> {
    let mut found = Vec::new();
    let mut checked = None;
    for block in &ir.blocks {
        for instructions in block.instructions.windows(3) {
            let Some(group) = group(instructions) else {
                continue;
            };
            // Asked only where there is a group: most functions have none.
            let checked = checked.get_or_insert_with(|| checked_slots(ir, name));
            if !checked.contains(&group.slot) {
                continue;
            }
            found.push(Spent {
                address: instructions[2].address,
                root: group.register.clone(),
            });
            found.extend(group.source.map(|root| Spent {
                address: instructions[0].address,
                root: root.clone(),
            }));
        }
        if block.successors.len() > 1
            && let Some(left) = check(&block.instructions)
        {
            let mut next = ir
                .blocks
                .iter()
                .filter(|next| block.successors.contains(&next.start));
            if next.any(|next| fails(next, name)) {
                found.extend(left);
            }
        }
    }
    found.sort_by_key(|spent| spent.address);
    found.dedup();
    found
}

/// The one write of an instruction. The flags do not count.
fn write(instruction: &InstructionIr) -> Option<(&Location, &Value)> {
    let mut writes = instruction
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Write {
                destination, value, ..
            } => Some((destination, value)),
            _ => None,
        });
    let first = writes.next()?;
    writes.next().is_none().then_some(first)
}

/// What a value reads as it is, whatever the byte order.
fn read(value: &Value) -> Option<&Location> {
    match value {
        Value::Read { location } => Some(location),
        Value::ByteSwap { value, .. } | Value::Extend { value, .. } => read(value),
        _ => None,
    }
}

/// The register an instruction loads, and from where.
fn load(instruction: &InstructionIr) -> Option<(&RegisterName, &EffectiveAddress)> {
    match write(instruction)? {
        (Location::Register { slice }, value) if slice.low_bit == 0 => match read(value)? {
            Location::Memory { address, .. } => Some((&slice.root, address)),
            Location::Register { .. } => None,
        },
        _ => None,
    }
}

fn group(instructions: &[InstructionIr]) -> Option<Group<'_>> {
    let [guard, store, clear] = instructions else {
        return None;
    };
    // The rarest first.
    let (Location::Register { slice }, Value::Constant { value: 0, .. }) = write(clear)? else {
        return None;
    };
    let register = &slice.root;
    let (loaded, from) = load(guard)?;
    // The thread's guard of x86 code is read through a segment.
    if loaded != register || from.segment.is_some() {
        return None;
    }
    let (Location::Memory { address: slot, .. }, value) = write(store)? else {
        return None;
    };
    let Some(Location::Register { slice }) = read(value) else {
        return None;
    };
    (slice.root == *register).then(|| Group {
        register,
        source: from
            .base
            .as_ref()
            .map(|base| &base.root)
            .filter(|&base| base != register),
        slot,
    })
}

/// What an instruction makes of the guard's copy and the guard, and where: the
/// register it writes, and the one or two registers it takes them from. In
/// x86 code the guard is in the memory of the thread.
fn difference(
    instruction: &InstructionIr,
) -> Option<(&RegisterName, &RegisterName, Option<&RegisterName>)> {
    instruction.effects.iter().find_map(|effect| {
        let Effect::Write {
            destination: Location::Register { slice: into },
            value:
                Value::Binary {
                    op: BinaryOp::Subtract | BinaryOp::Xor,
                    left,
                    right,
                    ..
                },
            ..
        } = effect
        else {
            return None;
        };
        let register = |value| match read(value) {
            Some(Location::Register { slice }) => Some(&slice.root),
            _ => None,
        };
        let thread = |value| {
            matches!(read(value),
                Some(Location::Memory { address, .. }) if address.segment.is_some())
        };
        let left = register(left)?;
        match register(right) {
            Some(right) => (right != left).then_some((&into.root, left, Some(right))),
            None => thread(right).then_some((&into.root, left, None)),
        }
    })
}

/// What the check of a guard leaves in registers, if `instructions`, those of
/// a block, have one.
fn check(instructions: &[InstructionIr]) -> Option<Vec<Spent>> {
    let at = instructions
        .iter()
        .rposition(|instruction| difference(instruction).is_some())?;
    let (into, left, right) = difference(&instructions[at])?;
    let front = &instructions[..at];
    let from = |register: &RegisterName| {
        let mut loads = front.iter().rev().take(2).filter_map(load);
        loads.find(|(loaded, _)| *loaded == register)
    };
    let mut found = vec![into];
    for register in [Some(left), right].into_iter().flatten() {
        let (_, address) = from(register)?;
        found.push(register);
        // The guard's address. (The other base is the stack pointer, which
        // passes nothing.)
        if right.is_some() {
            found.extend(address.base.as_ref().map(|base| &base.root));
        }
    }
    let mut found: Vec<Spent> = found
        .into_iter()
        .map(|root| Spent {
            address: instructions[at].address,
            root: root.clone(),
        })
        .collect();
    // The zero is written behind it.
    if let Some(clear) = instructions.get(at + 1)
        && let Some((Location::Register { slice }, Value::Constant { value: 0, .. })) = write(clear)
        && found.iter().any(|spent| spent.root == slice.root)
    {
        found.push(Spent {
            address: clear.address,
            root: slice.root.clone(),
        });
    }
    Some(found)
}

/// Whether a block calls `__stack_chk_fail`.
fn fails(block: &IrBlock, name: &dyn Fn(u64) -> Option<String>) -> bool {
    block.instructions.iter().any(|instruction| {
        instruction.effects.iter().any(|effect| match effect {
            Effect::Call {
                target: ControlTarget::Direct { address },
            }
            | Effect::AbiCall {
                target: ControlTarget::Direct { address },
                ..
            } => name(*address).is_some_and(|name| {
                matches!(
                    name.trim_start_matches('_'),
                    "stack_chk_fail" | "stack_chk_fail_local"
                )
            }),
            _ => false,
        })
    })
}

/// The places read in the blocks that can branch to a call of
/// `__stack_chk_fail`.
fn checked_slots<'a>(
    ir: &'a FunctionIr,
    name: &dyn Fn(u64) -> Option<String>,
) -> Vec<&'a EffectiveAddress> {
    let failing: Vec<u64> = ir
        .blocks
        .iter()
        .filter(|block| fails(block, name))
        .map(|block| block.start)
        .collect();
    ir.blocks
        .iter()
        .filter(|block| {
            block
                .successors
                .iter()
                .any(|successor| failing.contains(successor))
        })
        .flat_map(|block| &block.instructions)
        .filter_map(|instruction| Some(load(instruction)?.1))
        .collect()
}
