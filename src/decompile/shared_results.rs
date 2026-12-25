//! The shared-results layer (`PassSet::SHARED_RESULTS`, semantic profile
//! bit 60): a result that meets the incoming return register before the
//! return, on the CPUs whose first argument register is the return register:
//! ARM32, AArch64, PowerPC, RISC-V, SPARC, AVR and Xtensa.
//!
//! There `T *next(T *p) { return p ? p->next : p; }` compiles to one return
//! that one path reaches with the register as the caller passed it. A join
//! with an entry value is no value of the function's own
//! (`summary::returned_value`), so that return showed none; as the
//! function's only return it made the function `void`, and nothing said
//! that a value was dropped. The same happened to a function that puts its
//! first argument back in the register behind a call and returns it.
//!
//! What the function does with the register decides, read from the lifted
//! instructions ([`written_unread`]):
//!
//! - some return is reached by a write of the register by an instruction
//!   other than a call, and nothing reads what it wrote before the return:
//!   a compiler writes such a value to return it. The function is declared
//!   with a result and every return states what the register holds, as
//!   under the explicit-returns layer (`explicit_returns`);
//! - the register holds what the caller passed on one path and only what a
//!   call left there on every other (`if (p) g(p);` and `return p ? g(p) :
//!   p;` are the same code): undecided. The text and the status stay, and
//!   the text's `// assumes:` line and `ConfidenceSummary::undecided_result`
//!   say so;
//! - Go code writes the register from a stack slot only: undecided as well.
//!   Go's register allocator gives a variable that crosses a loop one
//!   register and loads it there again after every call, used or not;
//! - the register holds what the caller passed on one path and a value of
//!   the function's own on another, and the instructions read that value too
//!   (`while (a >= b) a -= b; return a;`, a result tested before the return)
//!   or what they do with it is not known: undecided as well
//!   (`Function::undecided_value`), because `while (n--) *d++ = 0;` leaves
//!   its pointer there in the same way. What a Go prologue loads back
//!   behind its stack-growth call is no such value: it is the argument it
//!   stored in front of the call ([`Restart`]);
//! - anything else keeps its text.
//!
//! An undecided function is asked about once more ([`told`]), and so is one
//! whose every return leaves the register as received, `T *f(T *p) { ...;
//! return p; }` or no result at all. A call that ends the function in another
//! one of that kind leaves it as well. The prototype that the function's own
//! symbol names decides, and then its callers: where the code behind a direct
//! call uses the register first, the function returns a result, and every
//! return states it. The text says which of the two it was. A caller says
//! nothing where neither the function nor what it calls sets the register
//! (`pair_results::sets_x0`): a compiler that sees them all may keep the
//! caller's own value there. A function that only leaves the register as
//! received is undecided then, and the text names the call. The result is as
//! wide as what the function leaves there, 32 bits only where every value of
//! its own is and no caller uses more.
//!
//! A write is no evidence where an instruction reads it (an address, a
//! temporary, the counter of a loop), where it only moves a base register
//! by the access itself, where it pops the stack, where the instruction is
//! there for the flags it sets, or where it is a copy of the register to
//! itself. A callee declared without a result leaves none: a return its
//! leftover reaches is not stated (`Function::void_leftovers`).
//!
//! The layer is one of the printed text alone, as the explicit-returns
//! layer is: the summary a caller reads is the one before it. A caller of
//! an ARM32 or AArch64 function reads the return register after the call
//! whatever the callee's body declares, so its text shows the result.
//!
//! Raw firmware views, Mach-O and PE images, and big-endian and ELF32
//! AArch64 images print through this layer what bit 99 prints for the other
//! ELF images: their returns that differ are stated under it as well.

use smallvec::SmallVec;

use super::calls::{Callee, CalleeSource, entry_stack_offset};
use super::emit;
use super::hir::{
    ArgLoc, Block, CallSite, Function, LeftInteger, MemId, Op, RetLoc, Terminator, ValueId, VarId,
};
use super::library_types::OwnResult;
use super::origin::InsnIx;
use super::overwritten::Escapes;
use super::pair_results::{ResultRead, ResultUse, SecondResult, SecondResultView};
use crate::arm32::ArmMode;
use crate::ir::{CallConvention, Effect, FunctionIr, InstructionIr, Location, Value};
use crate::ssa::{
    Read, Variable, effect_variables, native_arm_effect_variables, simple_effect_variables,
};

/// Rounds of the liveness; a function that needs more keeps its text.
const MAX_ROUNDS: usize = 64;

/// The images the layer is for. Of ARM32 and AArch64 every format with code
/// that Zword decompiles (a COFF object of either is not laid out, a PE file
/// of ARM32 is not lifted, and of an ARMv7 Mach-O image only the entry is).
/// Of the others those whose convention returns a result in the register of
/// the first argument.
pub(super) fn has_layer(format: &str, architecture: &str, mode: Option<ArmMode>) -> bool {
    match architecture {
        "arm" => {
            mode.is_some()
                && matches!(
                    format,
                    "elf" | "macho" | "raw_firmware" | crate::gba::FORMAT
                )
        }
        "aarch64" => matches!(format, "elf" | "macho" | "pe" | "raw_firmware"),
        _ => super::calls::convention_for_image(format, architecture).is_some_and(|convention| {
            let first = super::calls::argument_registers(convention).first();
            first.is_some_and(|&first| {
                super::ssa_build::integer_return_register(convention) == Some(first)
            })
        }),
    }
}

/// Decide the layer for `function` after the explicit-returns layer did,
/// where that layer runs. Sets
/// `Function::explicit_returns`, `Function::shared_result`,
/// `Function::undecided_result`, `Function::undecided_value`,
/// `Function::result_read` and `Function::result_declared`.
pub(crate) fn settle(
    function: &mut Function,
    ir: &FunctionIr,
    enabled: bool,
    convention: Option<CallConvention>,
    format: &str,
    callees: &dyn CalleeSource,
) {
    function.shared_result = false;
    function.undecided_result = false;
    function.undecided_value = false;
    function.result_read = None;
    function.result_declared = false;
    function.integer_left = None;
    let Some(convention) = convention.filter(|_| enabled) else {
        return;
    };
    let wide = super::calls::stack_argument_slot_bytes(convention) == 8;
    let entry = function.entry;
    let declared = || super::library_types::own_symbol_result(callees, format, wide, entry);
    let arm = leftover(function, ir, convention);
    if let Some(left) = arm.filter(|left| !left.entry) {
        function.integer_left = Some(match (left.call, left.other) {
            (true, true) => LeftInteger::Either,
            (_, true) => LeftInteger::Used,
            _ => LeftInteger::Call,
        });
        function.result_declared = declared() == Some(OwnResult::Integer);
    }
    // A function may only have returns that lie behind a jump.
    if !super::explicit_returns::result_is_argument(function, convention)
        && !super::void_callees::a_jump_keeps(function)
    {
        // No instruction names the register: every return leaves the argument.
        let exits = |block: &Block| !matches!(block.term, Terminator::TailCall { .. });
        if second_argument(convention).is_some()
            && function.blocks.iter().all(exits)
            && declared().is_none()
            && let Told::Kept(read) = told(function, callees, (format, convention), false)
        {
            function.undecided_result = true;
            function.result_read = Some(read);
        }
        return;
    }
    // The images without bit 99: their returns that differ are stated here.
    if !function.explicit_returns {
        super::explicit_returns::settle(function, true, true, callees);
    }
    // The text shows what each path leaves.
    if let Some(left) = arm.filter(|left| left.entry)
        && (left.shown || function.explicit_returns)
        && declared().is_none()
    {
        function.undecided_result = true;
        function.undecided_value = left.other;
        return;
    }
    let Some(root) = super::ssa_build::integer_return_register(convention) else {
        return;
    };
    let mut left = Left::default();
    let restart = Restart::new(function);
    for block in &function.blocks {
        let more = match &block.term {
            Terminator::Return { values, .. } => left_at(function, values, restart.as_ref()),
            // What the function put in the register, or received there.
            Terminator::TailCall { site, .. }
                if super::void_callees::keeps_at_jump(function, block) =>
            {
                handed_on(function, site, root)
                    .and_then(|(var, value)| left_in(function, var, value, restart.as_ref()))
            }
            // What the callee returns, as a call leaves it.
            Terminator::TailCall { .. } => Some(Left {
                call: true,
                ..Left::default()
            }),
            _ => continue,
        };
        let Some(more) = more else {
            return;
        };
        left.add(more);
    }
    if !left.entry {
        return;
    }
    // Go reloads a variable into the register it had, whether or not it is
    // used again (see above).
    let go = matches!(
        convention,
        CallConvention::GoInternalArm64 | CallConvention::GoInternalAmd64
    );
    let written = sets_result(ir, convention, root, !go);
    let reloaded = go && written == Some(false) && written_unread(ir, root, true) == Some(true);
    if !left.unknown
        && written == Some(false)
        && (reloaded && !left.shown || left.call && !left.other && !(left.shown && left.restored))
    {
        match told(function, callees, (format, convention), go) {
            Told::Result => function.shared_result = !left.shown,
            Told::Nothing | Told::Kept(_) => function.undecided_result = true,
        }
        return;
    }
    if function.explicit_returns || left.shown {
        return;
    }
    if !left.unknown && written == Some(true) {
        function.explicit_returns = true;
        function.explicit_entry_returns = true;
        function.shared_result = true;
        return;
    }
    let told = if left.unknown {
        Told::Nothing
    } else {
        told(function, callees, (format, convention), go)
    };
    match told {
        Told::Result => function.shared_result = true,
        _ if left.other => {
            function.undecided_result = true;
            function.undecided_value = true;
        }
        // Received and left at every return: only that caller asks.
        Told::Kept(read) if !left.call => {
            function.undecided_result = true;
            function.result_read = Some(read);
        }
        Told::Nothing | Told::Kept(_) => {}
    }
}

/// What an ARM32 function leaves in R0 where no instruction writes a value there
/// for a return alone ([`written_unread`]). `void f(p) { p->next = g(p); }` leaves
/// what the call left, and `int f(p) { return p->next = g(p); }` is the same code.
/// `None` where it does no such thing, or the text says where the value is from.
fn leftover(function: &Function, ir: &FunctionIr, convention: CallConvention) -> Option<Left> {
    if !matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    ) || function.float_tail.is_some()
        || !function.float_tails.is_empty()
        || function.result_of_pointer.is_some()
        || function.float_result_left.is_some()
    {
        return None;
    }
    let root = super::ssa_build::integer_return_register(convention)?;
    let mut left = Left::default();
    for block in &function.blocks {
        left.add(match &block.term {
            Terminator::Return { values, .. } => left_at(function, values, None)?,
            // What the function put in the register, or received there.
            Terminator::TailCall { site, .. }
                if super::void_callees::keeps_at_jump(function, block) =>
            {
                let (var, value) = handed_on(function, site, root)?;
                left_in(function, var, value, None)?
            }
            // What the callee returns, as a call leaves it.
            Terminator::TailCall { .. } => Left {
                call: true,
                ..Left::default()
            },
            _ => continue,
        });
    }
    ((left.call || left.other)
        && !left.unknown
        && sets_result(ir, convention, root, true) == Some(false))
    .then_some(left)
}

/// The second register of a 64-bit result where the first two arguments are in
/// the registers of the result: `long long join(int high, int low)` that puts
/// the two together sets neither (R3 and R4 of 32-bit PowerPC, whose first
/// register has the high half). A caller that uses the second one behind a call
/// may use what it passed itself.
pub(super) fn second_argument(convention: CallConvention) -> Option<&'static str> {
    matches!(convention, CallConvention::Ppc32Sysv).then_some("ppc32_r4")
}

/// What is known of a function's result beside its own code.
enum Told {
    Nothing,
    /// It returns one: every return states what the register holds.
    Result,
    /// A caller uses the register, and may know that its own value is there.
    Kept(ResultRead),
}

/// Whether a declaration or a caller says that `function` returns a result.
///
/// The prototype that the function's own symbol names comes first. A caller
/// says it whose code behind a direct call uses what the function left in the
/// return register: no caller uses a register that a function without a
/// result has overwritten. A caller that keeps X0 together with other
/// argument registers says it only for a Go function, whose results come back
/// in several registers. A piece of code its callers share returns nothing
/// (`outlined`). Debug information is not known here: the types it gives are
/// laid over the finished text.
///
/// Callers are asked on AArch64, and on 32-bit PowerPC what they do with the
/// second register of a result ([`second_argument`]): no index of the calls of
/// another image has the answer.
fn told(
    function: &mut Function,
    callees: &dyn CalleeSource,
    (format, convention): (&str, CallConvention),
    go: bool,
) -> Told {
    let entry = function.entry;
    if super::outlined::hands_back(function, go) || callees.returns_void(&Callee::Address(entry)) {
        return Told::Nothing;
    }
    let second = || {
        let view = SecondResultView {
            entries: true,
            ..SecondResultView::default()
        };
        match callees.second_result(entry, view).as_deref() {
            // The address behind the call, a `bl`.
            Some(&SecondResult::Read { call: behind }) => Told::Kept(ResultRead {
                call: behind.wrapping_sub(4),
                by: ResultUse::Read,
                low_half: false,
                kept: true,
            }),
            _ => Told::Nothing,
        }
    };
    let wide = super::calls::stack_argument_slot_bytes(convention) == 8;
    match super::library_types::own_symbol_result(callees, format, wide, entry) {
        Some(OwnResult::Integer) => function.result_declared = true,
        Some(OwnResult::Void | OwnResult::Other) => return Told::Nothing,
        None if second_argument(convention).is_some() => return second(),
        None => {
            let read = callees
                .result_read(entry)
                .filter(|read| go || read.by != ResultUse::KeptWithOthers);
            let Some(mut read) = read else {
                return Told::Nothing;
            };
            if read.kept {
                return Told::Kept(read);
            }
            // Not every caller is seen: one behind a branch, one that passes
            // the result on and one in another image may use all of it.
            read.low_half = read.low_half && leaves_32_bits(function);
            function.result_read = Some(read);
        }
    }
    function.explicit_returns = true;
    function.explicit_entry_returns = true;
    Told::Result
}

/// Whether every value of its own that the function leaves in the integer
/// return register has nothing above its low 32 bits, as a write of W0
/// leaves it. What a callee returned has its width, which is not known here.
fn leaves_32_bits(function: &Function) -> bool {
    let mut seen: SmallVec<[ValueId; 16]> = SmallVec::new();
    let mut work: SmallVec<[ValueId; 16]> = SmallVec::new();
    let mut root = None;
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. } => {
                let integer = values
                    .iter()
                    .find(|(loc, _)| matches!(loc, RetLoc::Integer(_)));
                let Some(&(RetLoc::Integer(var), value)) = integer else {
                    return false;
                };
                root = Some(var);
                work.push(value);
            }
            Terminator::TailCall { .. } => return false,
            _ => {}
        }
    }
    let low = |bits: u16| bits <= 32;
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == 64 {
            return false;
        }
        seen.push(id);
        let value = function.value(id);
        if low(value.bits) {
            continue;
        }
        match &value.op {
            Op::LiveIn(var) if Some(*var) == root => {}
            Op::Const(constant) if constant.get() >> 32 == 0 => {}
            Op::Ext { signed: false, v } if low(function.value(*v).bits) => {}
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::Select { t, f, .. } => work.extend([*t, *f]),
            _ => return false,
        }
    }
    true
}

/// What the returns of a function hold in the integer return register.
#[derive(Debug, Default, Clone, Copy)]
struct Left {
    /// The value the caller passed, alone or joined.
    entry: bool,
    /// What a call left.
    call: bool,
    /// Any other value.
    other: bool,
    /// An argument loaded back behind a Go growth call ([`Restart`]): as
    /// received, and no reason to call a result the text shows open.
    restored: bool,
    /// An unknown, what a callee without a result left among them.
    unknown: bool,
    /// The return shows a value without the layer.
    shown: bool,
}

impl Left {
    fn add(&mut self, more: Self) {
        self.entry |= more.entry;
        self.call |= more.call;
        self.other |= more.other;
        self.restored |= more.restored;
        self.unknown |= more.unknown;
        self.shown |= more.shown;
    }
}

/// [`Left`] of one return; `None` for one that shows another register.
fn left_at(
    function: &Function,
    values: &[(RetLoc, ValueId)],
    restart: Option<&Restart<'_>>,
) -> Option<Left> {
    let &(RetLoc::Integer(var), value) = values
        .iter()
        .find(|(loc, _)| matches!(loc, RetLoc::Integer(_)))?
    else {
        return None;
    };
    let shown = emit::declared_returned(function, values);
    if shown.is_some_and(|shown| shown != value) {
        return None;
    }
    let left = left_in(function, var, value, restart)?;
    Some(Left {
        shown: shown.is_some(),
        ..left
    })
}

/// The register `root` and its value where a tail call hands both on.
fn handed_on(function: &Function, site: &CallSite, root: &str) -> Option<(VarId, ValueId)> {
    site.args.iter().find_map(|arg| match arg.loc {
        ArgLoc::Register(var) if function.var_name_ref(var) == root => Some((var, arg.value)),
        _ => None,
    })
}

/// [`Left`] of `value` in the register `var`; `None` where it says nothing.
fn left_in(
    function: &Function,
    var: VarId,
    value: ValueId,
    restart: Option<&Restart<'_>>,
) -> Option<Left> {
    let mut left = Left::default();
    let mut seen: SmallVec<[ValueId; 16]> = SmallVec::new();
    let mut work: SmallVec<[ValueId; 16]> = smallvec::smallvec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::LiveIn(same) if *same == var => left.entry = true,
            // A callee without a result left nothing.
            op if super::void_callees::is_leftover(function, var, op) => {}
            Op::CallResult { .. } => left.call = true,
            Op::Unknown { .. } => left.unknown = true,
            Op::Phi { inputs, .. } if seen.len() < 64 => {
                work.extend(inputs.iter().map(|&(_, input)| input));
            }
            // A join too large to follow says nothing.
            Op::Phi { .. } => return None,
            // The stored value is followed instead: usually the join of the
            // entry value with this same load, which adds nothing to it.
            Op::Load { .. } => match restart.and_then(|restart| restart.stored(id)) {
                Some(stored) => {
                    left.restored = true;
                    work.push(stored);
                }
                None => left.other = true,
            },
            _ => left.other = true,
        }
    }
    Some(left)
}

/// The stack-growth restart of a Go prologue:
///
/// ```text
/// grow: stp x0, x1, [sp, #8]; mov x3, x30; bl runtime.morestack_noctxt
///       ldp x0, x1, [sp, #8]; b entry
/// ```
///
/// A load behind the call holds what the store in front of it wrote, where
/// the instructions prove it: load and store are of one slot at a constant
/// offset from the entry stack pointer and of one width, every store
/// between them is to another slot of the stack, the growth call is the one
/// call between them, and the address of the slot has not left the function
/// before the load ([`Escapes`]).
///
/// The slot is the function's own: Go's internal ABI makes the caller
/// reserve a spill area for the register arguments above its call, and
/// only the called function uses it.
///
/// That the growth call leaves the slot alone is no fact of the function's
/// instructions. It is the contract of `runtime.morestack` and
/// `runtime.morestack_noctxt`: they run on another stack, copy the frames
/// to a larger one, the spill area with them, and resume behind the call
/// (a pointer into the old stack then points to the same object in the new
/// one). A call counts as one of the two only as
/// [`CallConvention::GoMorestackArm64`], which the analysis gives a callee
/// that Go's own function table names so and whose call follows the copy of
/// the link register (`analysis::GoAbiEvidence::morestack_callee`). A
/// symbol of that name alone is no evidence.
struct Restart<'a> {
    function: &'a Function,
    sp: VarId,
    /// The growth calls: the instruction and the memory state in front.
    calls: SmallVec<[(InsnIx, MemId); 1]>,
    /// Read for the first load whose store was found.
    escapes: std::cell::OnceCell<Escapes>,
}

/// Memory states followed from a load to the store it reads; a prologue
/// stores sixteen integer and sixteen float arguments at most.
const MAX_SPILLS: usize = 64;

impl<'a> Restart<'a> {
    /// `None` for a function without a growth call.
    fn new(function: &'a Function) -> Option<Self> {
        let body = function.blocks.iter().flat_map(|block| &block.body);
        let calls: SmallVec<_> = body
            .filter_map(|&id| {
                let value = function.value(id);
                let Op::Call(site) = &value.op else {
                    return None;
                };
                let grows = site.convention == Some(CallConvention::GoMorestackArm64);
                let &cause = function.origins.members(value.origin).first()?;
                grows.then_some((cause, site.mem))
            })
            .collect();
        if calls.is_empty() {
            return None;
        }
        let root = super::calls::stack_pointer(CallConvention::GoInternalArm64)?;
        let sp = (0..function.vars.len() as VarId).find(|&var| function.var_is(var, root))?;
        Some(Self {
            function,
            sp,
            calls,
            escapes: std::cell::OnceCell::new(),
        })
    }

    /// The offset of the slot at `address` from the entry stack pointer and
    /// the offset of its end, for an access of `bits`.
    fn slot(&self, address: ValueId, bits: u16) -> Option<(i64, i64)> {
        let start = entry_stack_offset(self.function, address, self.sp)?;
        Some((start, start.checked_add(i64::from(bits.div_ceil(8)))?))
    }

    /// The value stored in the slot that `load` reads behind the growth call.
    fn stored(&self, load: ValueId) -> Option<ValueId> {
        let function = self.function;
        let value = function.value(load);
        let Op::Load { mem, addr } = value.op else {
            return None;
        };
        let slot = self.slot(addr, value.bits)?;
        let mut memory = mem;
        let mut grown = false;
        for _ in 0..MAX_SPILLS {
            match &function.value(memory).op {
                // The state behind one call: an unknown it alone caused.
                Op::Unknown { cause, .. }
                    if !grown
                        && function.origins.members(function.value(memory).origin) == [*cause] =>
                {
                    grown = true;
                    memory = self.calls.iter().find(|(call, _)| call == cause)?.1;
                }
                Op::Store { mem_in, addr, v } => {
                    let written = self.slot(*addr, function.value(*v).bits)?;
                    if written == slot {
                        return (grown && !self.escaped(load, slot.1)).then_some(*v);
                    }
                    if written.0 < slot.1 && slot.0 < written.1 {
                        return None;
                    }
                    memory = *mem_in;
                }
                _ => return None,
            }
        }
        None
    }

    /// Whether the address of the slot that ends at `end` may have left the
    /// function before `load`.
    fn escaped(&self, load: ValueId, end: i64) -> bool {
        let escapes = self
            .escapes
            .get_or_init(|| Escapes::new(self.function, self.sp));
        self.function
            .blocks
            .iter()
            .enumerate()
            .find_map(|(at, block)| {
                let position = block.body.iter().position(|&id| id == load)?;
                Some(escapes.reaches(at, position, end))
            })
            .unwrap_or(true)
    }
}

/// What one instruction does to the return register and the flags.
#[derive(Debug, Default, Clone, Copy)]
struct Use {
    reads: bool,
    /// The value the register held is gone after it.
    ends: bool,
    /// It puts a value of its own in the register.
    defines: bool,
    /// The value is loaded from a stack slot.
    reload: bool,
    flags_read: bool,
    /// It sets a flag, and it sets them all.
    flags_written: bool,
    flags_end: bool,
}

/// The register a function leaves its result in, and what else touches it.
#[derive(Clone, Copy)]
struct Place<'a> {
    root: &'a str,
    /// Whether a call takes it as an argument and leaves a result there. In
    /// code with register windows a call uses another register.
    called: bool,
    /// The register a SPARC window shift takes its value from or hands it to.
    shifted: Option<&'a str>,
    /// Whether the register is seen from inside the window: the shift back at
    /// the end of the function hands it on, and is not one of its uses.
    inside: bool,
    /// Whether an instruction that calls or leaves the function hands the
    /// register over; every one may without an answer.
    takes: Option<&'a dyn Fn(&InstructionIr) -> bool>,
}

impl<'a> Place<'a> {
    fn of(root: &'a str) -> Self {
        Self {
            root,
            called: true,
            shifted: None,
            inside: false,
            takes: None,
        }
    }

    fn taken(&self, instruction: &InstructionIr) -> bool {
        self.takes.is_none_or(|takes| takes(instruction))
    }
}

/// [`written_unread`] of the return register `root` of a function under
/// `convention`.
///
/// SPARC code with a register window computes its result in `%i0`, and the
/// `restore` in front of the return copies that to `%o0`: so it does in a
/// function without a result, and the copy says nothing. What counts is a
/// write of `%i0` that only the `restore` reads. A `save` copies the first
/// argument to `%i0`; that is no write of the function's own either.
/// The windows of Xtensa leave A2 to the function; its calls pass arguments
/// and get results in other registers.
fn sets_result(
    ir: &FunctionIr,
    convention: CallConvention,
    root: &str,
    reloads: bool,
) -> Option<bool> {
    let mut place = Place::of(root);
    match convention {
        CallConvention::Sparc32 | CallConvention::Sparc64 => {
            let inside = if convention == CallConvention::Sparc64 {
                "sparc_i0"
            } else {
                "sparc32_i0"
            };
            place.shifted = Some(inside);
            let outside = unread_write(ir, place, reloads);
            if outside != Some(false) {
                return outside;
            }
            let window = Place {
                root: inside,
                called: false,
                shifted: Some(root),
                inside: true,
                takes: None,
            };
            return unread_write(ir, window, reloads);
        }
        CallConvention::XtensaWindowed
        | CallConvention::XtensaCall4
        | CallConvention::XtensaCall8
        | CallConvention::XtensaCall12 => place.called = false,
        _ => {}
    }
    unread_write(ir, place, reloads)
}

/// Whether an instruction is a SPARC `save`, or a `restore` or `return`: it
/// moves the window, which the lifter shows as copies of all its registers
/// (`sparc_ir`).
pub(super) fn moves_window(instruction: &InstructionIr) -> bool {
    let kept = |location: &Location| matches!(location, Location::Register { slice } if slice.root.contains("_wsave_"));
    instruction.effects.iter().any(|effect| match effect {
        Effect::Write {
            destination, value, ..
        } => kept(destination) || matches!(value, Value::Read { location } if kept(location)),
        _ => false,
    })
}

/// Whether a value that an instruction other than a call wrote to `root`
/// reaches some return without being read on any path. `None` where the
/// function has an instruction whose effects are not known, or is too
/// large. A load from a stack slot counts as such a write with `reloads`.
pub(super) fn written_unread(ir: &FunctionIr, root: &str, reloads: bool) -> Option<bool> {
    unread_write(ir, Place::of(root), reloads)
}

/// [`written_unread`] of a register that only the calls and jumps `takes`
/// names take as an argument.
pub(super) fn written_unread_but(
    ir: &FunctionIr,
    root: &str,
    takes: &dyn Fn(&InstructionIr) -> bool,
) -> Option<bool> {
    let place = Place {
        takes: Some(takes),
        ..Place::of(root)
    };
    unread_write(ir, place, true)
}

/// [`written_unread`] of a register that not every instruction uses as it
/// says.
fn unread_write(ir: &FunctionIr, place: Place<'_>, reloads: bool) -> Option<bool> {
    let mut starts = Vec::with_capacity(ir.blocks.len() + 1);
    let mut uses = Vec::new();
    for block in &ir.blocks {
        starts.push(uses.len());
        for instruction in &block.instructions {
            uses.push(instruction_use(instruction, ir.schema_version, place)?);
        }
    }
    starts.push(uses.len());
    let index: std::collections::HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(at, block)| (block.start, at))
        .collect();
    let returns = |at: usize| ir.blocks[at].instructions.last().is_some_and(is_return);
    // Backward: whether the register and the flags are read before they are
    // written again. Leaving the function other than by a return reads the
    // register: a tail call takes it as an argument.
    type Live = (bool, bool);
    let back = |(register, flags): Live, step: &Use| {
        (
            step.reads || (register && !step.ends),
            step.flags_read || (flags && !step.flags_end),
        )
    };
    let mut live_in: Vec<Live> = vec![(false, false); ir.blocks.len()];
    let live_out = |live_in: &[Live], at: usize| {
        let block = &ir.blocks[at];
        let leaves = block.successors.is_empty() && !returns(at);
        let taken = leaves && block.instructions.last().is_none_or(|one| place.taken(one));
        let mut live = (taken, false);
        for successor in &block.successors {
            match index.get(successor) {
                Some(&next) => {
                    live.0 |= live_in[next].0;
                    live.1 |= live_in[next].1;
                }
                None => live.0 = true,
            }
        }
        live
    };
    let mut settled = false;
    for _ in 0..MAX_ROUNDS {
        let mut changed = false;
        for at in (0..ir.blocks.len()).rev() {
            let live = uses[starts[at]..starts[at + 1]]
                .iter()
                .rev()
                .fold(live_out(&live_in, at), back);
            changed |= live != live_in[at];
            live_in[at] = live;
        }
        if !changed {
            settled = true;
            break;
        }
    }
    if !settled {
        return None;
    }
    // From each write nothing reads, forward to a return. The write that is
    // read on one path and returned on another is no evidence.
    let mut work: Vec<usize> = Vec::new();
    for at in 0..ir.blocks.len() {
        let mut live = live_out(&live_in, at);
        let mut last = true;
        for step in uses[starts[at]..starts[at + 1]].iter().rev() {
            if step.ends {
                if last
                    && step.defines
                    && (reloads || !step.reload)
                    && !live.0
                    && !(step.flags_written && live.1)
                {
                    if returns(at) {
                        return Some(true);
                    }
                    work.push(at);
                }
                last = false;
            }
            live = back(live, step);
        }
    }
    let ends = |at: usize| {
        uses[starts[at]..starts[at + 1]]
            .iter()
            .any(|step| step.ends)
    };
    let mut seen = vec![false; ir.blocks.len()];
    while let Some(at) = work.pop() {
        for successor in &ir.blocks[at].successors {
            let Some(&next) = index.get(successor) else {
                continue;
            };
            if std::mem::replace(&mut seen[next], true) || ends(next) {
                continue;
            }
            if returns(next) {
                return Some(true);
            }
            work.push(next);
        }
    }
    Some(false)
}

/// The calls that some return finds what they left in `root` behind: the
/// addresses of those from which a path leads to a return on which no
/// instruction writes the register. An instruction whose effects are not
/// known ends the path.
pub(super) fn calls_before_returns(ir: &FunctionIr, root: &str) -> Vec<u64> {
    let index: std::collections::HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(at, block)| (block.start, at))
        .collect();
    let mut into: Vec<SmallVec<[usize; 2]>> = vec![SmallVec::new(); ir.blocks.len()];
    let mut work = Vec::new();
    for (at, block) in ir.blocks.iter().enumerate() {
        for successor in &block.successors {
            if let Some(&next) = index.get(successor) {
                into[next].push(at);
            }
        }
        if block.instructions.last().is_some_and(is_return) {
            work.push(at);
        }
    }
    let mut found = Vec::new();
    let mut seen = vec![false; ir.blocks.len()];
    while let Some(at) = work.pop() {
        if std::mem::replace(&mut seen[at], true) {
            continue;
        }
        let last = ir.blocks[at].instructions.iter().rev().find(|instruction| {
            instruction_use(instruction, ir.schema_version, Place::of(root))
                .is_none_or(|step| step.ends)
        });
        let Some(last) = last else {
            work.extend(&into[at]);
            continue;
        };
        let calls =
            |effect: &Effect| matches!(effect, Effect::Call { .. } | Effect::AbiCall { .. });
        if last.effects.iter().any(calls) {
            found.push(last.address);
        }
    }
    found
}

fn is_return(instruction: &InstructionIr) -> bool {
    instruction.effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::Return { .. } | Effect::RegisterReturn { .. } | Effect::Arm32Return { .. }
        )
    })
}

fn root_of<'a>(variable: &'a Read<'_>) -> Option<&'a str> {
    match variable {
        Read::Root(name) => Some(name),
        Read::Variable(Variable::Register { root }) => Some(root),
        Read::Variable(_) => None,
    }
}

fn is_root(variable: &Read<'_>, root: &str) -> bool {
    root_of(variable) == Some(root)
}

fn is_stack_pointer(root: &str) -> bool {
    matches!(
        root,
        "sp" | "arm_r13" | "ppc_r1" | "ppc32_r1" | "sparc_sp" | "sparc32_sp" | "avr_sp" | "xt_a1"
    )
}

/// The flags of ARM code, or one bit of the condition codes of another CPU,
/// which are registers of one bit here. They are followed as one: a write of
/// one bit leaves the others for a later reader.
fn is_condition(variable: &Read<'_>) -> bool {
    is_flags(variable)
        || root_of(variable).is_some_and(|root| {
            root.starts_with("ppc_cr")
                || root.starts_with("sparc_icc")
                || root.starts_with("sparc_xcc")
                || crate::avr_ir::SREG.contains(&root)
        })
}

/// All the flags of ARM code.
fn is_flags(variable: &Read<'_>) -> bool {
    matches!(variable, Read::Variable(Variable::Nzcv))
}

/// [`Use`] of one instruction; `None` for an effect that is not known.
fn instruction_use(instruction: &InstructionIr, schema: u32, place: Place<'_>) -> Option<Use> {
    let mut found = Use::default();
    let root = place.root;
    let shift = place.shifted.filter(|_| moves_window(instruction));
    if shift.is_some() && place.inside {
        return Some(found);
    }
    let mut writes = 0;
    let (mut stack, mut identity) = (false, false);
    // Whether the value written to the register is read from memory, and
    // whether another effect of the instruction touches memory.
    let (mut loads, mut accesses) = (false, false);
    let mut stack_read = false;
    for effect in &instruction.effects {
        match effect {
            Effect::Call { .. } | Effect::AbiCall { .. } => {
                found.reads |= place.called && place.taken(instruction);
                found.ends |= place.called;
                found.flags_written = true;
                found.flags_end = true;
                // Its own result, not a value of an instruction.
                identity = true;
                continue;
            }
            // Beside a call: the reason its registers are open.
            Effect::Opaque { .. } if identity => continue,
            Effect::Opaque { .. } | Effect::BoundedOpaque { .. } => return None,
            // The return hands the register on; that is the use asked for.
            Effect::Return { .. } | Effect::RegisterReturn { .. } | Effect::Arm32Return { .. } => {
                continue;
            }
            Effect::Write {
                destination: Location::Register { slice },
                value,
                ..
            } => {
                let copied = matches!(value, Value::Read { location }
                    if matches!(&**location, Location::Register { slice: from }
                        if from == slice || shift.is_some_and(|shifted| *from.root == *shifted)));
                if slice.root == root {
                    writes += 1;
                    identity |= copied;
                }
                stack |= is_stack_pointer(&slice.root) && !copied;
            }
            _ => {}
        }
        let (mut memory, mut written) = (false, false);
        let mut on_read = |variable: Read<'_>| {
            found.reads |= is_root(&variable, root);
            memory |= matches!(variable, Read::Variable(Variable::Memory));
            stack_read |= root_of(&variable).is_some_and(is_stack_pointer);
            found.flags_read |= is_condition(&variable);
        };
        let mut on_write = |variable: Read<'_>| {
            written |= is_root(&variable, root);
            found.flags_written |= is_condition(&variable);
            found.flags_end |= is_flags(&variable);
        };
        match simple_effect_variables(effect, schema, &mut on_read, &mut on_write) {
            Some(true) => {}
            Some(false) => return None,
            None => {
                if let Some((reads, written)) = effect_variables(effect, schema) {
                    for variable in reads {
                        on_read(Read::Variable(variable));
                    }
                    for variable in written {
                        on_write(Read::Variable(variable));
                    }
                } else {
                    native_arm_effect_variables(effect, &mut on_read, &mut on_write)?;
                    // Whether a store happened, or what the memory held, is
                    // a by-product of the access.
                    if written
                        && !matches!(
                            effect,
                            Effect::Aarch64StoreExclusive { .. }
                                | Effect::Aarch64CompareAndSwap { .. }
                        )
                    {
                        writes += 1;
                    }
                }
            }
        }
        found.ends |= written;
        if written {
            loads |= memory;
        } else {
            accesses |= memory;
        }
    }
    // The value is the instruction's purpose: not what a call left, not a
    // copy of the register to itself, not a base register the access moved
    // (another effect is the access, and the value is no loaded one), and
    // not a word popped from the stack.
    let moved_base = accesses && found.reads && !loads;
    let popped = loads && stack;
    found.defines = writes == 1 && !identity && !moved_base && !popped;
    found.reload = loads && stack_read;
    Some(found)
}
