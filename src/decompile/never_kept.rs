//! Functions that do not leave the register of an integer result as it was, by
//! a short look at their instructions.
//!
//! Since 0.2.7 the code of nearly every callee whose result is read is asked
//! whether it leaves that register alone, because then the value read is the
//! caller's own (`void_callees::keep_typed`). Nearly none does, and to find that
//! out takes the graph and the lift of the callee and of functions it calls.
//!
//! Mostly the first instructions tell. A function keeps the register only if it
//! has a return, no way to one writes the register, and every function called on
//! such a way keeps it too (`void_callees::resolve`). So the ways from the entry
//! are followed here, each until something on it rules that out. If that is so
//! for all of them, then no return can be reached on another one. The ways are
//! at least those of the graph: a call is taken to come back, also one that the
//! graph ends at. Where a return is found, or the look does not say how a way
//! goes on, nothing is said, and the whole question is asked.
//!
//! What a callee leaves there at all (`callee_reads::left_by`) is asked for the
//! callees whose result is returned. Most make a value, and one way to a return
//! that sets the register shows that ([`leaves_value`]).

use iced_x86::{Code as Form, FlowControl, Instruction, Mnemonic, OpKind, Register};
use smallvec::SmallVec;

use super::pair_results::{Access, branch_target, word_access};

/// Instructions one question decodes.
const MAX_INSTRUCTIONS: usize = 384;
/// Places one function is followed from.
const MAX_STARTS: usize = 32;
/// Instructions [`leaves_value`] decodes.
const MAX_VALUE_INSTRUCTIONS: usize = 96;
/// Functions that call each other, looked at at the same time.
const MAX_DEPTH: usize = 6;
/// The longest x86 instruction.
const MAX_BYTES: usize = 15;

/// What the look needs of the image.
pub(super) trait Code {
    /// Reads code at an address, as much as there is.
    fn read<'b>(&self, address: u64, buffer: &'b mut [u8]) -> Option<&'b [u8]>;
    /// The function that a call or a jump to this address enters: the
    /// definition behind a stub for a function of the same file.
    fn entered(&self, target: u64) -> u64;
    /// What was found of a function before.
    fn known(&self, entry: u64) -> Option<bool>;
    fn remember(&self, entry: u64, never: bool);
}

/// What an instruction does with the register, and where it leads.
enum Step {
    Next,
    /// It writes the register, or enters code that is not known.
    Ends,
    Branch(u64),
    Jump(u64),
    Call(u64),
    /// A return, or a way that is not followed.
    Open,
}

/// Whether the function at `entry` is known not to keep the register. `false`
/// says nothing.
pub(super) fn never_keeps(code: &impl Code, a64: bool, entry: u64) -> bool {
    let mut look = Look {
        code,
        a64,
        left: MAX_INSTRUCTIONS,
        inside: SmallVec::new(),
    };
    look.function(entry)
}

/// Whether a way through the x86-64 function at `entry` sets RAX and comes to a
/// return, without a call and without code that `ends` names, where the body
/// ends. The graph has every such way, or says that it is not whole. So the
/// body makes a value of its own (`OwnLeft::Value`), or is not known, and either
/// says that there is a result. `false` says nothing.
pub(super) fn leaves_value(code: &impl Code, entry: u64, ends: impl Fn(u64) -> bool) -> bool {
    let mut starts: SmallVec<[u64; MAX_STARTS]> = SmallVec::new();
    // Where a way goes on, and whether it has set the register.
    let mut ways: SmallVec<[(u64, bool); MAX_STARTS]> = SmallVec::new();
    ways.push((entry, false));
    let mut left = MAX_VALUE_INSTRUCTIONS;
    while let Some((start, mut set)) = ways.pop() {
        if starts.contains(&start) {
            continue;
        }
        if starts.len() == MAX_STARTS {
            return false;
        }
        starts.push(start);
        let mut reader = Reader::new(false, start);
        let mut pushed = false;
        loop {
            let at = reader.address;
            if left == 0 {
                return false;
            }
            left -= 1;
            if at != entry && ends(at) {
                break;
            }
            let Some(instruction) = reader.instruction(code) else {
                break;
            };
            match (instruction.flow_control(), x86_step(&instruction)) {
                (FlowControl::Next, _) if instruction.mnemonic() != Mnemonic::Hlt => {
                    set |= sets_rax(&instruction);
                    pushed = instruction.mnemonic() == Mnemonic::Push;
                }
                (_, Step::Branch(target)) => {
                    ways.push((target, set));
                    pushed = false;
                }
                // It may leave the body: then the function there answers.
                (_, Step::Jump(target)) => {
                    ways.push((target, false));
                    break;
                }
                // The return to a pushed address is a jump.
                (FlowControl::Return, _) if set && !pushed && instruction.code() == Form::Retnq => {
                    return true;
                }
                _ => break,
            }
        }
    }
    false
}

/// Whether an instruction gives RAX a value, for the most common ones. One that
/// copies the register to itself may be no write.
fn sets_rax(instruction: &Instruction) -> bool {
    let register = |register: Register| register.full_register() == Register::RAX;
    instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && matches!(instruction.op0_register(), Register::RAX | Register::EAX)
        && match instruction.mnemonic() {
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                instruction.op1_kind() != OpKind::Register || !register(instruction.op1_register())
            }
            Mnemonic::Lea => {
                !register(instruction.memory_base()) && !register(instruction.memory_index())
            }
            Mnemonic::Xor => true,
            _ => false,
        }
}

struct Look<'a, C> {
    code: &'a C,
    a64: bool,
    /// Instructions that may still be decoded.
    left: usize,
    /// The functions looked at, each called by the one before it.
    inside: SmallVec<[u64; MAX_DEPTH]>,
}

impl<C: Code> Look<'_, C> {
    fn function(&mut self, entry: u64) -> bool {
        if let Some(known) = self.code.known(entry) {
            return known;
        }
        if self.inside.len() == MAX_DEPTH || self.inside.contains(&entry) {
            return false;
        }
        self.inside.push(entry);
        let never = self.every_way_ends(entry);
        self.inside.pop();
        // One cut short because of those around it is no worse than unknown.
        self.code.remember(entry, never);
        never
    }

    fn every_way_ends(&mut self, entry: u64) -> bool {
        let mut starts: SmallVec<[u64; MAX_STARTS]> = SmallVec::new();
        starts.push(entry);
        let mut at = 0;
        while let Some(&start) = starts.get(at) {
            at += 1;
            let mut reader = Reader::new(self.a64, start);
            loop {
                if self.left == 0 {
                    return false;
                }
                self.left -= 1;
                let Some(step) = reader.step(self.code) else {
                    return false;
                };
                let next = match step {
                    Step::Next => continue,
                    Step::Ends => break,
                    Step::Open => return false,
                    Step::Call(target) => {
                        // `call` of the next instruction reads its address.
                        if target == reader.address {
                            return false;
                        }
                        if self.function(self.code.entered(target)) {
                            break;
                        }
                        continue;
                    }
                    Step::Branch(target) | Step::Jump(target) => self.code.entered(target),
                };
                if !starts.contains(&next) {
                    if starts.len() == MAX_STARTS {
                        return false;
                    }
                    starts.push(next);
                }
                if matches!(step, Step::Jump(_)) {
                    break;
                }
            }
        }
        true
    }
}

/// Decodes instructions that follow each other.
struct Reader {
    a64: bool,
    /// The next instruction.
    address: u64,
    bytes: [u8; 64],
    /// The place of the next instruction in `bytes`, and their number.
    from: usize,
    len: usize,
}

impl Reader {
    fn new(a64: bool, address: u64) -> Self {
        Self {
            a64,
            address,
            bytes: [0; 64],
            from: 0,
            len: 0,
        }
    }

    fn step(&mut self, code: &impl Code) -> Option<Step> {
        if !self.a64 {
            return self.instruction(code).as_ref().map(x86_step);
        }
        self.fill(code)?;
        let word = *self.bytes[self.from..self.len].first_chunk::<4>()?;
        let step = a64_step(self.address, word)?;
        self.pass(word.len())?;
        Some(step)
    }

    /// The next instruction, of x86-64 code.
    fn instruction(&mut self, code: &impl Code) -> Option<Instruction> {
        self.fill(code)?;
        let bytes = &self.bytes[self.from..self.len];
        let instruction = crate::analysis::decode_x86(64, bytes, self.address);
        if instruction.is_invalid() {
            return None;
        }
        self.pass(instruction.len())?;
        Some(instruction)
    }

    fn fill(&mut self, code: &impl Code) -> Option<()> {
        if self.len - self.from < MAX_BYTES {
            self.len = code.read(self.address, &mut self.bytes)?.len();
            self.from = 0;
        }
        Some(())
    }

    fn pass(&mut self, size: usize) -> Option<()> {
        self.from += size;
        self.address = self.address.checked_add(size as u64)?;
        Some(())
    }
}

fn a64_step(at: u64, word: [u8; 4]) -> Option<Step> {
    let (access, flow) = word_access(word, 0)?;
    let raw = u32::from_le_bytes(word);
    Some(match flow {
        FlowControl::Next if access == Access::Write => Step::Ends,
        FlowControl::Next => Step::Next,
        FlowControl::ConditionalBranch => Step::Branch(branch_target(at, raw)?),
        FlowControl::UnconditionalBranch => Step::Jump(branch_target(at, raw)?),
        // `bl`; its offset is that of `b`.
        FlowControl::Call if raw >> 26 == 0b10_0101 => {
            Step::Call(branch_target(at, raw & 0x7fff_ffff)?)
        }
        FlowControl::IndirectCall => Step::Ends,
        _ => Step::Open,
    })
}

fn x86_step(instruction: &Instruction) -> Step {
    let near = |kind| {
        matches!(
            kind,
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    };
    let target = || instruction.near_branch_target();
    let direct = instruction.op_count() == 1 && near(instruction.op0_kind());
    match (instruction.flow_control(), instruction.mnemonic()) {
        (FlowControl::Next, _) if writes_rax(instruction) => Step::Ends,
        (FlowControl::Next, _) => Step::Next,
        (FlowControl::ConditionalBranch, _) if direct => Step::Branch(target()),
        (FlowControl::UnconditionalBranch, Mnemonic::Jmp) if direct => Step::Jump(target()),
        (FlowControl::Call, Mnemonic::Call) if direct => Step::Call(target()),
        (FlowControl::IndirectCall, Mnemonic::Call) => Step::Ends,
        // Through a slot, to a function that this file does not have.
        (FlowControl::IndirectBranch, Mnemonic::Jmp)
            if instruction.op0_kind() == OpKind::Memory
                && instruction.is_ip_rel_memory_operand() =>
        {
            Step::Ends
        }
        _ => Step::Open,
    }
}

/// Whether an instruction writes a part of RAX, for the most common ones.
fn writes_rax(instruction: &Instruction) -> bool {
    use Mnemonic::{
        Add, And, Imul, Lea, Mov, Movsx, Movsxd, Movzx, Neg, Not, Or, Sar, Shl, Shr, Sub, Xor,
    };
    instruction.op_count() > 0
        && instruction.op0_kind() == OpKind::Register
        && matches!(
            instruction.op0_register(),
            Register::RAX | Register::EAX | Register::AX | Register::AL | Register::AH
        )
        && match instruction.mnemonic() {
            Add | And | Lea | Mov | Movsx | Movsxd | Movzx | Neg | Not | Or | Sar | Shl | Shr
            | Sub | Xor => true,
            // With one operand it only reads it.
            Imul => instruction.op_count() > 1,
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// Code at 0x1000, with functions at the places given.
    struct Bytes(Vec<u8>, RefCell<HashMap<u64, bool>>);

    impl Code for Bytes {
        fn read<'b>(&self, address: u64, buffer: &'b mut [u8]) -> Option<&'b [u8]> {
            let from = self
                .0
                .get(usize::try_from(address.checked_sub(0x1000)?).ok()?..)?;
            let len = from.len().min(buffer.len());
            buffer[..len].copy_from_slice(&from[..len]);
            (len != 0).then_some(&buffer[..len])
        }

        fn entered(&self, target: u64) -> u64 {
            target
        }

        fn known(&self, entry: u64) -> Option<bool> {
            self.1.borrow().get(&entry).copied()
        }

        fn remember(&self, entry: u64, never: bool) {
            self.1.borrow_mut().insert(entry, never);
        }
    }

    fn never(a64: bool, code: &[u8]) -> bool {
        never_keeps(&Bytes(code.to_vec(), Default::default()), a64, 0x1000)
    }

    #[test]
    fn every_way_of_x86_code_has_to_write_the_register() {
        let never = |code: &[u8]| never(false, code);
        // mov eax, 1; ret
        assert!(never(&[0xb8, 1, 0, 0, 0, 0xc3]));
        // mov [rdi], eax; ret, and cmp eax, 1; ret
        assert!(!never(&[0x89, 0x07, 0xc3]));
        assert!(!never(&[0x83, 0xf8, 1, 0xc3]));
        // test edi, edi; je +2; xor eax, eax; ret: one way keeps it.
        assert!(!never(&[0x85, 0xff, 0x74, 2, 0x31, 0xc0, 0xc3]));
        // test edi, edi; je +3; xor eax, eax; ret; mov al, 1; ret
        assert!(never(&[
            0x85, 0xff, 0x74, 3, 0x31, 0xc0, 0xc3, 0xb0, 1, 0xc3
        ]));
        // call [rip]; ret, jmp [rip], and jmp rcx
        assert!(never(&[0xff, 0x15, 0, 0, 0, 0, 0xc3]));
        assert!(never(&[0xff, 0x25, 0, 0, 0, 0]));
        assert!(!never(&[0xff, 0xe1]));
        // call +1; ret; and the function behind it: ret, or xor eax, eax; ret
        assert!(!never(&[0xe8, 1, 0, 0, 0, 0xc3, 0xc3]));
        assert!(never(&[0xe8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3]));
        // A call of the next instruction, one of the function itself, and a
        // system call.
        assert!(!never(&[0xe8, 0, 0, 0, 0, 0x31, 0xc0, 0xc3]));
        assert!(!never(&[0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3]));
        assert!(!never(&[0x0f, 0x05, 0x31, 0xc0, 0xc3]));
        // It goes on where there is no code.
        assert!(!never(&[0x90]));
        // jmp -2 has no return.
        assert!(never(&[0xeb, 0xfe]));
    }

    #[test]
    fn every_way_of_a64_code_has_to_write_the_register() {
        let never = |words: &[u32]| {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            never(true, &code)
        };
        const RET: u32 = 0xd65f_03c0;
        const SET: u32 = 0x5280_0020; // mov w0, #1
        assert!(never(&[SET, RET]));
        // str w0, [x1]; add x0, x0, #1 is left to the whole question.
        assert!(!never(&[0xb900_0020, RET]));
        assert!(!never(&[0x9100_0400, RET]));
        // cbz x1, +8: one way keeps it, or both write it.
        assert!(!never(&[0xb400_0041, SET, RET]));
        assert!(never(&[0xb400_0061, SET, RET, SET, RET]));
        // bl +8, to a function that keeps it, and to one that does not.
        assert!(!never(&[0x9400_0002, RET, RET]));
        assert!(never(&[0x9400_0002, RET, SET, RET]));
        // blr x8, and br x8
        assert!(never(&[0xd63f_0100, RET]));
        assert!(!never(&[0xd61f_0100]));
    }

    #[test]
    fn one_way_of_x86_code_that_sets_the_register_is_enough() {
        let ending = |code: &[u8], end: u64| {
            let code = Bytes(code.to_vec(), Default::default());
            leaves_value(&code, 0x1000, |address| address == end)
        };
        let leaves = |code: &[u8]| ending(code, 0);
        // mov eax, 1; ret, and with a mov ecx, 1 between.
        assert!(leaves(&[0xb8, 1, 0, 0, 0, 0xc3]));
        assert!(leaves(&[0xb8, 1, 0, 0, 0, 0xb9, 1, 0, 0, 0, 0xc3]));
        // The function itself may be one of those named, the return is not.
        assert!(ending(&[0x31, 0xc0, 0xc3], 0x1000));
        assert!(!ending(&[0x31, 0xc0, 0xc3], 0x1002));
        // test edi, edi; je +2; xor eax, eax; ret, and the other way round.
        assert!(leaves(&[0x85, 0xff, 0x74, 2, 0x31, 0xc0, 0xc3]));
        assert!(leaves(&[0x85, 0xff, 0x74, 1, 0xc3, 0x31, 0xc0, 0xc3]));
        // ret; mov eax, eax; ret, and lea rax, [rax]; ret
        assert!(!leaves(&[0xc3]));
        assert!(!leaves(&[0x89, 0xc0, 0xc3]));
        assert!(!leaves(&[0x48, 0x8d, 0x00, 0xc3]));
        // xor eax, eax; push rcx; ret, and ret 8
        assert!(!leaves(&[0x31, 0xc0, 0x51, 0xc3]));
        assert!(!leaves(&[0x31, 0xc0, 0xc2, 8, 0]));
        // A call, an indirect jump, int3 and hlt end a way.
        assert!(!leaves(&[0x31, 0xc0, 0xe8, 0, 0, 0, 0, 0x31, 0xc0, 0xc3]));
        assert!(!leaves(&[0x31, 0xc0, 0xff, 0xe1]));
        assert!(!leaves(&[0x31, 0xc0, 0xcc, 0xc3]));
        assert!(!leaves(&[0x31, 0xc0, 0xf4, 0xc3]));
        // jmp +2 in front of the write, and behind it.
        assert!(leaves(&[0xeb, 2, 0x90, 0x90, 0x31, 0xc0, 0xc3]));
        assert!(!leaves(&[0x31, 0xc0, 0xeb, 2, 0x90, 0x90, 0xc3]));
        // jmp -2, and a way that is too long.
        assert!(!leaves(&[0xeb, 0xfe]));
        let mut long = vec![0x90; MAX_VALUE_INSTRUCTIONS];
        long.extend([0x31, 0xc0, 0xc3]);
        assert!(!leaves(&long));
        assert!(leaves(&long[2..]));
    }

    #[test]
    fn the_look_is_bounded() {
        let nops = |count: usize| {
            let mut code = vec![0x90; count];
            code.extend([0x31, 0xc0, 0xc3]);
            never(false, &code)
        };
        assert!(nops(MAX_INSTRUCTIONS - 1));
        assert!(!nops(MAX_INSTRUCTIONS));
        // Each calls the next one, and the last one writes the register.
        let chain = |count: usize| {
            let mut code = [0xe8, 1, 0, 0, 0, 0xc3].repeat(count);
            code.extend([0x31, 0xc0, 0xc3]);
            never(false, &code)
        };
        assert!(chain(MAX_DEPTH - 1));
        assert!(!chain(MAX_DEPTH));
    }
}
