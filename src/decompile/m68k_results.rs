//! Values a 68000-family function leaves for its caller outside D0.
//!
//! The pipeline observes one integer return register at a return (D0). A
//! 68000 routine written by hand returns where its author liked: in D1, in
//! an address register, in the condition codes. Dropping such a value
//! without a word would print a function that is `complete` and wrong.
//!
//! This pass reads the lifted IR before construction and finds, for each
//! `rts` or `rtr`, the registers that reach it holding a value an
//! instruction of the function wrote, and whether the condition codes
//! reach it as a compare or test left them with nothing in the function
//! reading them. The builder observes those at the return
//! (`RetLoc::Left`), the text names each after the return statement, and
//! the function is partial with a reason that says so ([`settle`]).
//!
//! What does not count:
//!
//! - a register reloaded from the slot of the function's own frame that
//!   holds its entry value (`move.l d2,-(sp)` ... `move.l (sp)+,d2`,
//!   `movem.l`, `link`/`unlk`): the caller gets back what it had. The
//!   slots are followed by their offset from the entry stack pointer. A
//!   store through another pointer is assumed not to reach a save slot,
//!   and a call is assumed to return with the stack pointer and the slots
//!   as they were; where either fails the register is named when it need
//!   not be, or the function is partial for the call already;
//! - a register a call left as it is (no instruction of this function
//!   wrote it since): the function is partial for the call;
//! - the condition codes an instruction set beside its result (`move`,
//!   `add`): only an instruction that writes nothing but condition codes
//!   (`tst`, `cmp`, `btst`, a write of CCR) is taken for a result, since
//!   it has no other purpose.
//!
//! Under the GCC convention (`crate::m68k::Abi::Gcc`) D1 and A1 are
//! scratch and C returns nothing in the condition codes, so only two
//! things are reported: a preserved register (D2-D7, A2-A6) the function
//! returns changed, which breaks the convention its callers are read
//! under, and A0 written where D0 is not (a pointer result of a target
//! that returns pointers in A0 alone).

use std::collections::{BTreeMap, BTreeSet};

use super::hir::{Function, Issue, IssueKind, MAX_ISSUES, Op, RetLoc, Terminator};
use crate::ir::{Effect, FunctionIr, InstructionIr, LiftStatus};
use crate::m68k::{Abi, Cpu, Ea, Insn, Op as Operand, Size};
use crate::ssa::{Variable, effect_variables};

/// D0-D7 then A0-A6, by index.
const REGISTERS: [&str; 15] = [
    "m68k_d0", "m68k_d1", "m68k_d2", "m68k_d3", "m68k_d4", "m68k_d5", "m68k_d6", "m68k_d7",
    "m68k_a0", "m68k_a1", "m68k_a2", "m68k_a3", "m68k_a4", "m68k_a5", "m68k_a6",
];
const STACK_POINTER: &str = "m68k_sp";
/// The condition codes a compare or test sets, in the order they are named.
const FLAGS: [&str; 4] = ["m68k_z", "m68k_n", "m68k_c", "m68k_v"];

/// What the builder observes at the returns of one function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    /// By the address of a return instruction: the register roots that
    /// reach it with a value the function wrote.
    pub registers: BTreeMap<u64, Vec<&'static str>>,
    /// The return instructions the condition codes of a compare or test
    /// reach unread.
    pub flags: BTreeSet<u64>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.registers.is_empty() && self.flags.is_empty()
    }

    /// The roots the builder observes at the return at `address`.
    pub fn observed(&self) -> BTreeMap<u64, Vec<&'static str>> {
        let mut observed = self.registers.clone();
        for &address in &self.flags {
            observed.entry(address).or_default().extend(FLAGS);
        }
        observed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    /// The value the function was entered with.
    Entry,
    /// What a call or an unmodelled instruction left.
    Left,
    /// A value an instruction of the function wrote.
    Written,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    registers: [Held; 15],
    /// Address registers that hold a frame address, as an offset from the
    /// entry stack pointer (`link`).
    frames: [Option<i64>; 15],
    /// The stack pointer as an offset from its entry value.
    sp: Option<i64>,
    /// Frame slots that hold the entry value of a register, by offset.
    slots: BTreeMap<i64, u8>,
    /// The compares and tests whose condition codes reach this point.
    tests: BTreeSet<u64>,
}

impl State {
    fn entry() -> Self {
        Self {
            registers: [Held::Entry; 15],
            frames: [None; 15],
            sp: Some(0),
            slots: BTreeMap::new(),
            tests: BTreeSet::new(),
        }
    }

    /// Whether joining `other` in changed this state.
    fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();
        for index in 0..15 {
            self.registers[index] = self.registers[index].max(other.registers[index]);
            if self.frames[index] != other.frames[index] {
                if self.frames[index].is_some() || other.frames[index].is_some() {
                    self.registers[index] = Held::Written;
                }
                self.frames[index] = None;
            }
        }
        if self.sp != other.sp {
            self.sp = None;
        }
        self.slots
            .retain(|offset, register| other.slots.get(offset) == Some(register));
        self.tests.extend(other.tests.iter().copied());
        *self != before
    }

    fn write(&mut self, register: usize) {
        self.registers[register] = Held::Written;
        self.frames[register] = None;
    }

    fn lose_stack(&mut self) {
        self.sp = None;
        self.slots.clear();
        self.frames = [None; 15];
    }

    /// The offset of the byte a stack or frame operand addresses.
    fn offset(&self, ea: &Ea) -> Option<i64> {
        let (register, displacement) = match *ea {
            Ea::Ind(register) => (register, 0),
            Ea::Disp(register, displacement) => (register, i64::from(displacement)),
            _ => return None,
        };
        let base = if register == 7 {
            self.sp?
        } else {
            self.frames[8 + usize::from(register)]?
        };
        Some(base + displacement)
    }

    fn forget_slots(&mut self, offset: i64, bytes: i64) {
        self.slots
            .retain(|&slot, _| slot + 4 <= offset || slot >= offset + bytes);
    }

    /// Store the long `register` (0-14, or 15 for the stack pointer) at
    /// `offset`.
    fn save(&mut self, offset: i64, register: usize) {
        self.forget_slots(offset, 4);
        if register < 15 && self.registers[register] == Held::Entry {
            self.slots.insert(offset, register as u8);
        }
    }

    /// Load the long at `offset` into `register`.
    fn restore(&mut self, offset: Option<i64>, register: usize) {
        if register >= 15 {
            self.lose_stack();
            return;
        }
        let own = offset.is_some_and(|offset| self.slots.get(&offset) == Some(&(register as u8)));
        self.frames[register] = None;
        self.registers[register] = if own { Held::Entry } else { Held::Written };
    }
}

fn register_index(root: &str) -> Option<usize> {
    REGISTERS.iter().position(|name| *name == root)
}

/// The general register an operand names whole: 0-7 data, 8-15 address.
fn general(operand: &Operand) -> Option<usize> {
    match *operand {
        Operand::Ea(Ea::Dn(n)) => Some(usize::from(n)),
        Operand::Ea(Ea::An(n)) => Some(8 + usize::from(n)),
        _ => None,
    }
}

enum Class {
    /// A call: what the convention does not preserve is what it left.
    Call,
    /// Everything may differ afterwards.
    Unknown,
    /// The listed roots are written.
    Writes(Vec<String>),
}

struct Facts {
    class: Class,
    reads_flags: bool,
    /// The instruction writes condition codes and nothing else.
    test: bool,
    writes_flags: bool,
    returns: bool,
}

fn is_flag(root: &str) -> bool {
    crate::m68k_ir::CCR.contains(&root)
}

fn facts(instruction: &InstructionIr, schema_version: u32) -> Facts {
    let mut writes = Vec::new();
    let mut reads_flags = false;
    let mut unknown = false;
    let mut call = false;
    let mut returns = false;
    let mut other_write = false;
    for effect in &instruction.effects {
        match effect {
            Effect::Call { .. } | Effect::AbiCall { .. } => call = true,
            Effect::Opaque { .. } => unknown = true,
            Effect::BoundedOpaque {
                registers, memory, ..
            } => {
                writes.extend(registers.iter().cloned());
                other_write |= *memory;
            }
            Effect::RegisterReturn { .. } => returns = true,
            _ => {}
        }
        if matches!(
            effect,
            Effect::Call { .. }
                | Effect::AbiCall { .. }
                | Effect::Opaque { .. }
                | Effect::BoundedOpaque { .. }
        ) {
            continue;
        }
        let Some((read, written)) = effect_variables(effect, schema_version) else {
            unknown = true;
            continue;
        };
        for variable in read {
            if let Variable::Register { root } = variable {
                reads_flags |= is_flag(&root);
            }
        }
        for variable in written {
            match variable {
                Variable::Register { root } => writes.push(root),
                _ => other_write = true,
            }
        }
        if !matches!(effect, Effect::Write { .. }) {
            other_write = true;
        }
    }
    if instruction.status != LiftStatus::Exact
        && !call
        && !crate::m68k_ir::defined_domain_partial(instruction)
        && !instruction
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::BoundedOpaque { .. }))
    {
        unknown = true;
    }
    let writes_flags = writes.iter().any(|root| is_flag(root));
    let test = writes_flags
        && !other_write
        && !call
        && !unknown
        && instruction.status == LiftStatus::Exact
        && writes.iter().all(|root| is_flag(root));
    Facts {
        class: if call {
            Class::Call
        } else if unknown {
            Class::Unknown
        } else {
            Class::Writes(writes)
        },
        reads_flags,
        test,
        writes_flags,
        returns,
    }
}

/// Whether the processor reads a condition code to execute `decoded`.
fn reads_condition_codes(decoded: &Insn) -> bool {
    use crate::m68k::Flow;
    let name = decoded.mnemonic;
    decoded.flow == Flow::Conditional
        || matches!(
            name,
            "addx"
                | "subx"
                | "negx"
                | "roxl"
                | "roxr"
                | "abcd"
                | "sbcd"
                | "nbcd"
                | "st"
                | "sf"
                | "shi"
                | "sls"
                | "scc"
                | "scs"
                | "sne"
                | "seq"
                | "svc"
                | "svs"
                | "spl"
                | "smi"
                | "sge"
                | "slt"
                | "sgt"
                | "sle"
        )
        || name.starts_with("trap")
        || decoded
            .operands()
            .iter()
            .any(|op| matches!(op, Operand::Ccr | Operand::Sr))
}

/// The registers of a `movem` list in memory order (D0 lowest).
fn listed(mask: u16) -> impl Iterator<Item = usize> {
    (0..16).filter(move |n| mask >> n & 1 == 1)
}

/// Apply the stack and frame meaning of `decoded` to `state`. Returns the
/// registers whose new value this set, so the generic rule (a written
/// register holds a value the function wrote) leaves them alone, and
/// whether the stack pointer was accounted for.
fn stack_effects(state: &mut State, decoded: &Insn) -> (Vec<usize>, bool) {
    let ops = decoded.operands();
    let long = decoded.size == Some(Size::Long);
    let mut settled = Vec::new();
    // An instruction this does not follow that names the stack pointer as
    // a register operand may write it.
    let direct = ops.iter().any(|op| matches!(op, Operand::Ea(Ea::An(7))));
    match decoded.mnemonic {
        "bsr" | "jsr" | "rts" | "rtr" => return (settled, true),
        "link" => {
            if let (Some(register), Some(Operand::Imm(displacement)), Some(sp)) =
                (ops.first().and_then(general), ops.get(1), state.sp)
                && (8..15).contains(&register)
            {
                let displacement = if long {
                    i64::from(*displacement as i32)
                } else {
                    i64::from(*displacement as u16 as i16)
                };
                state.save(sp - 4, register);
                state.registers[register] = Held::Written;
                state.frames[register] = Some(sp - 4);
                state.sp = Some(sp - 4 + displacement);
                settled.push(register);
                return (settled, true);
            }
        }
        "unlk" => {
            if let Some(register) = ops.first().and_then(general)
                && (8..15).contains(&register)
                && let Some(frame) = state.frames[register]
            {
                state.restore(Some(frame), register);
                state.sp = Some(frame + 4);
                settled.push(register);
                return (settled, true);
            }
        }
        "pea" => {
            if let Some(sp) = state.sp {
                state.forget_slots(sp - 4, 4);
                state.sp = Some(sp - 4);
                return (settled, true);
            }
        }
        "lea" => {
            if let [Operand::Ea(source), Operand::Ea(Ea::An(7))] = ops {
                if let Some(offset) = state.offset(source) {
                    state.sp = Some(offset);
                    return (settled, true);
                }
            } else {
                return (settled, true);
            }
            return (settled, false);
        }
        "addq" | "subq" | "adda" | "suba" | "addi" | "subi"
            if matches!(ops.get(1), Some(Operand::Ea(Ea::An(7)))) =>
        {
            let amount = match ops[0] {
                Operand::Imm(value) => Some(i64::from(value)),
                Operand::Ea(Ea::Imm(value)) if long => Some(i64::from(value as i32)),
                Operand::Ea(Ea::Imm(value)) => Some(i64::from(value as u16 as i16)),
                _ => None,
            };
            if let (Some(amount), Some(sp)) = (amount, state.sp) {
                let add = decoded.mnemonic.starts_with("add");
                state.sp = Some(if add { sp + amount } else { sp - amount });
                return (settled, true);
            }
            return (settled, false);
        }
        "movem" => match ops {
            // Registers to memory.
            [Operand::RegList(mask), Operand::Ea(destination)] => {
                let count = listed(*mask).count() as i64;
                let bytes = if long { 4 } else { 2 };
                let base = match *destination {
                    Ea::PreDec(7) => state.sp.map(|sp| {
                        state.sp = Some(sp - bytes * count);
                        sp - bytes * count
                    }),
                    Ea::PreDec(_) | Ea::PostInc(_) => None,
                    ref other => state.offset(other),
                };
                if let Some(base) = base {
                    state.forget_slots(base, bytes * count);
                    if long {
                        for (position, register) in listed(*mask).enumerate() {
                            state.save(base + 4 * position as i64, register);
                        }
                    }
                }
                let stack = !matches!(destination, Ea::PreDec(7)) || base.is_some();
                return (settled, stack);
            }
            // Memory to registers.
            [Operand::Ea(source), Operand::RegList(mask)] => {
                let count = listed(*mask).count() as i64;
                let base = match *source {
                    Ea::PostInc(7) => state.sp,
                    Ea::PostInc(_) => None,
                    ref other => state.offset(other),
                };
                let pops = matches!(source, Ea::PostInc(7));
                for (position, register) in listed(*mask).enumerate() {
                    let offset = base.filter(|_| long).map(|base| base + 4 * position as i64);
                    state.restore(offset, register);
                    if register < 15 {
                        settled.push(register);
                    }
                }
                if pops {
                    state.sp = base.map(|base| base + if long { 4 } else { 2 } * count);
                    if state.sp.is_none() {
                        state.slots.clear();
                    }
                }
                return (settled, true);
            }
            _ => {}
        },
        _ => {}
    }
    // Any other instruction: its operands in order.
    let bytes = decoded.size.map_or(2, |size| i64::from(size.bytes()));
    // A byte through the stack pointer moves it by two.
    let step = bytes.max(2);
    let mut stack = !direct && !matches!(decoded.mnemonic, "link" | "unlk" | "pea");
    let source = ops.first();
    let destination = if ops.len() > 1 { ops.last() } else { None };
    let mut loaded = None;
    if let Some(Operand::Ea(ea)) = source {
        match *ea {
            Ea::PostInc(7) => {
                loaded = Some(state.sp);
                state.sp = state.sp.map(|sp| sp + step);
            }
            Ea::PreDec(7) => {
                state.sp = state.sp.map(|sp| sp - step);
                if ops.len() == 1
                    && let Some(sp) = state.sp
                {
                    state.forget_slots(sp, step);
                }
                loaded = Some(state.sp);
            }
            ref other => {
                if let Some(offset) = state.offset(other) {
                    loaded = Some(Some(offset));
                    if ops.len() == 1 {
                        // A single operand may be written (`clr`, `neg`).
                        state.forget_slots(offset, bytes);
                    }
                }
            }
        }
    }
    if let Some(Operand::Ea(ea)) = destination {
        let saved = source
            .and_then(general)
            .filter(|_| long && matches!(decoded.mnemonic, "move" | "movea"));
        let target = match *ea {
            Ea::PreDec(7) => {
                state.sp = state.sp.map(|sp| sp - step);
                state.sp
            }
            Ea::PostInc(7) => {
                let at = state.sp;
                state.sp = state.sp.map(|sp| sp + step);
                at
            }
            ref other => state.offset(other),
        };
        if let Some(offset) = target {
            match saved {
                Some(register) => state.save(offset, register),
                None => state.forget_slots(offset, bytes),
            }
        }
        // A long move from a frame slot into a register.
        if let (Some(register), Some(offset)) = (general(&Operand::Ea(*ea)), loaded)
            && long
            && matches!(decoded.mnemonic, "move" | "movea")
        {
            state.restore(offset, register);
            if register < 15 {
                settled.push(register);
            } else {
                stack = false;
            }
        }
    }
    if state.sp.is_none() {
        state.slots.clear();
    }
    (settled, stack)
}

fn step(
    state: &mut State,
    instruction: &InstructionIr,
    schema_version: u32,
    cpu: Cpu,
    abi: Abi,
    read: &mut BTreeSet<u64>,
) -> bool {
    let decoded =
        crate::m68k::record_instruction(instruction.address, instruction.bytes.as_str(), cpu);
    let mut facts = facts(instruction, schema_version);
    // A conditional instruction may be lifted from the operands of the
    // compare before it, without a read of the condition codes.
    facts.reads_flags |= decoded.as_ref().is_none_or(reads_condition_codes);
    if facts.reads_flags {
        read.extend(state.tests.iter().copied());
    }
    match &facts.class {
        Class::Call => {
            for index in 0..15 {
                let kept = abi == Abi::Gcc && !matches!(index, 0 | 1 | 8 | 9);
                if !kept {
                    state.registers[index] = Held::Left;
                    state.frames[index] = None;
                }
            }
            state.tests.clear();
        }
        Class::Unknown => {
            // The condition codes may have been read as well.
            read.extend(state.tests.iter().copied());
            state.registers = [Held::Left; 15];
            state.lose_stack();
            state.tests.clear();
        }
        Class::Writes(writes) => {
            let (settled, stack) = match &decoded {
                Some(decoded) => stack_effects(state, decoded),
                None => (Vec::new(), false),
            };
            for root in writes {
                if root == STACK_POINTER {
                    if !stack {
                        state.lose_stack();
                    }
                } else if let Some(index) = register_index(root)
                    && !settled.contains(&index)
                {
                    state.write(index);
                }
            }
            if facts.test {
                state.tests = BTreeSet::from([instruction.address]);
            } else if facts.writes_flags {
                state.tests.clear();
            }
        }
    }
    facts.returns
}

/// What the builder observes at the returns of `ir`.
pub(crate) fn plan(ir: &FunctionIr, cpu: Cpu, abi: Abi) -> Plan {
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let Some(&entry) = index.get(&ir.entry) else {
        return Plan::default();
    };
    let mut states: Vec<Option<State>> = vec![None; ir.blocks.len()];
    states[entry] = Some(State::entry());
    let mut read = BTreeSet::new();
    let mut work = vec![entry];
    // Each state only grows (registers rise, the stack facts and slots are
    // dropped, the tests accumulate), so the passes end.
    while let Some(position) = work.pop() {
        let Some(mut state) = states[position].clone() else {
            continue;
        };
        let block = &ir.blocks[position];
        for instruction in &block.instructions {
            step(
                &mut state,
                instruction,
                ir.schema_version,
                cpu,
                abi,
                &mut read,
            );
        }
        for successor in &block.successors {
            let Some(&next) = index.get(successor) else {
                continue;
            };
            let changed = match &mut states[next] {
                Some(held) => held.join(&state),
                slot @ None => {
                    *slot = Some(state.clone());
                    true
                }
            };
            if changed && !work.contains(&next) {
                work.push(next);
            }
        }
    }
    // With the states settled, read each return.
    let mut plan = Plan::default();
    let mut returns = Vec::new();
    for (position, block) in ir.blocks.iter().enumerate() {
        let Some(mut state) = states[position].clone() else {
            continue;
        };
        for instruction in &block.instructions {
            let before = state.clone();
            if step(
                &mut state,
                instruction,
                ir.schema_version,
                cpu,
                abi,
                &mut read,
            ) {
                returns.push((instruction.address, before));
            }
        }
    }
    for (address, state) in returns {
        let held = |index: usize| state.registers[index] == Held::Written;
        // Without a convention D0 counts too: the text shows it as the
        // result only where every path wrote it (`settle`).
        let registers: Vec<&'static str> = (0..15)
            .filter(|&index| held(index))
            .filter(|&index| match abi {
                Abi::None => true,
                Abi::Gcc if index == 0 => false,
                // Scratch registers are the callee's to use; A0 may be the
                // pointer result where D0 holds nothing the function made.
                Abi::Gcc => match index {
                    1 | 9 => false,
                    8 => !held(0),
                    _ => true,
                },
            })
            .map(|index| REGISTERS[index])
            .collect();
        if !registers.is_empty() {
            plan.registers.insert(address, registers);
        }
        if abi == Abi::None && state.tests.iter().any(|test| !read.contains(test)) {
            plan.flags.insert(address);
        }
    }
    plan
}

pub(super) fn add_issue(function: &mut Function, kind: IssueKind, address: u64) {
    let issue = Issue {
        kind,
        address: Some(address),
    };
    if function.issues.contains(&issue) {
        return;
    }
    if function.issues.len() < MAX_ISSUES {
        function.issues.push(issue);
    } else if function.issues.iter().any(|issue| issue.kind == kind) {
        function.omitted_issues += 1;
    } else {
        // The reason must survive: it is what makes the function partial
        // for the value.
        function.issues.pop();
        function.issues.push(issue);
        function.omitted_issues += 1;
    }
}

/// Makes a built function partial at each return that leaves such a value,
/// and keeps for the text the values it can print: one the function made,
/// known on every path. A register that turns out to hold what the
/// function received is dropped without a reason.
pub(crate) fn settle(function: &mut Function, plan: &Plan) {
    if plan.is_empty() {
        return;
    }
    let mut issues = Vec::new();
    for position in 0..function.blocks.len() {
        let block = &function.blocks[position];
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        let last = (block.first_insn + block.insn_count).checked_sub(1);
        let Some(address) = last
            .and_then(|last| function.insns.get(last as usize))
            .map(|insn| insn.address)
        else {
            continue;
        };
        let mut register_left = false;
        let mut keep = Vec::with_capacity(values.len());
        for &(loc, value) in values {
            let RetLoc::Left(var) = loc else {
                keep.push(true);
                continue;
            };
            let name = function.var_name(var);
            if is_flag(&name) {
                // A constant condition code says nothing the test did not.
                keep.push(
                    !matches!(function.value(value).op, Op::Const(_))
                        && !unknown_on_a_path(function, value),
                );
                continue;
            }
            if matches!(function.value(value).op, Op::LiveIn(same) if same == var) {
                keep.push(false);
                continue;
            }
            register_left = true;
            keep.push(!unknown_on_a_path(function, value));
        }
        // D0 where the return statement does not show it: some path
        // leaves it as the function received it, or unknown.
        let mut unshown = None;
        if plan
            .registers
            .get(&address)
            .is_some_and(|roots| roots.contains(&REGISTERS[0]))
        {
            for &(loc, value) in values {
                if let RetLoc::Integer(var) = loc
                    && function.var_is(var, REGISTERS[0])
                    && !super::summary::returned_value(function, var, value)
                    && !matches!(function.value(value).op, Op::LiveIn(same) if same == var)
                {
                    register_left = true;
                    if !unknown_on_a_path(function, value) {
                        unshown = Some((RetLoc::Left(var), value));
                    }
                }
            }
        }
        if register_left && plan.registers.contains_key(&address) {
            issues.push((IssueKind::M68kValueLeftInRegister, address));
        }
        if plan.flags.contains(&address) {
            issues.push((IssueKind::M68kConditionCodesLeft, address));
        }
        if let Terminator::Return { values, .. } = &mut function.blocks[position].term {
            let mut keep = keep.into_iter();
            values.retain(|_| keep.next().unwrap_or(true));
            values.extend(unshown);
        }
    }
    for (kind, address) in issues {
        add_issue(function, kind, address);
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

/// Whether some path brings `value` from an unknown (what a call or an
/// unmodelled instruction left): the text could not show it.
pub(super) fn unknown_on_a_path(function: &Function, value: super::hir::ValueId) -> bool {
    let mut seen = Vec::new();
    let mut work = vec![(value, 0u8)];
    while let Some((id, depth)) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::Unknown { .. } => return true,
            Op::CallResult { loc, .. }
                if !matches!(loc, RetLoc::Integer(_) | RetLoc::Memory(_)) =>
            {
                return true;
            }
            Op::Phi { inputs, .. } => {
                if depth >= 8 || seen.len() >= 64 {
                    return true;
                }
                work.extend(inputs.iter().map(|&(_, input)| (input, depth + 1)));
            }
            _ => {}
        }
    }
    false
}

/// The values a return statement names after it: each register or
/// condition code the function leaves for its caller, with its name as
/// the text shows it.
pub(crate) fn left_at(
    function: &Function,
    values: &[(RetLoc, super::hir::ValueId)],
) -> Vec<(String, super::hir::ValueId)> {
    values
        .iter()
        .filter_map(|&(loc, value)| match loc {
            RetLoc::Left(var) => {
                let name = function.var_name(var);
                let short = name.strip_prefix("m68k_").unwrap_or(&name).to_owned();
                Some((short, value))
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
#[path = "m68k_results_tests.rs"]
mod tests;
