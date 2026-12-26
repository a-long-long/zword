//! The instructions of an image as [`super::left`] walks them, read from the
//! graphs of its functions. The CPUs whose code the caller index does not
//! read instruction by instruction are answered from here.
//!
//! A function is analyzed when a path first comes to it, with the analyzer and
//! the lift its own text has. A stub that leads to an import is no code of the
//! image: its jump leaves by the stub's address, whose name says where to.
//!
//! ARM32 code has two instruction sets. An address of Thumb code has bit 0
//! set in every walk here, as in a function pointer ([`place`]). A stub that
//! a linker put between a branch and its target is passed over. D0 holds S0
//! and S1, the two parts of a `float` pair: a write of S1 is one of the
//! second register.
//!
//! The lift of MIPS, PowerPC and SPARC code leaves the floating-point
//! arithmetic out ([`Cpu`]). An instruction in a delay slot runs before the
//! transfer does ([`Graphs::delayed`]). A call through a register is no
//! evidence of a pointer there: MIPS code calls every function of another
//! module that way.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::super::super::abi::AbiId;
use super::super::super::arm_vectors;
use super::super::super::calls::Callee;
use super::super::super::hir::{PointerResult, ResultOf};
use super::super::super::id_hash::keep;
use super::super::super::lifted_callees::LiftedCallees;
use super::super::super::recent::Recent;
use super::super::{MAX_CALL_SITES, MAX_JUMPS, MAX_KNOWN_USES, Sites};
use super::callers::{self, Calls};
use super::fields::{Cpu, Named};
use super::left::{self, Beside, Flow, Place, Step, Steps, Ways};
use super::{FloatResult, Links};
use crate::analysis::{
    AnalysisProfile, Block, FunctionGraph, InstructionRecord, Limits, MIPS_BEFORE_SLOT,
    MIPS_LOCAL_CALL, SPARC_BEFORE_SLOT,
};
use crate::arm32::ArmMode;
use crate::image::Image;
use crate::ir::{
    BinaryOp, ControlTarget, Effect, InstructionIr, IrBlock, Location, RegisterSlice, Value,
};
use crate::ssa::{
    Read, Variable, direct_value_bits, effect_variables, native_arm_effect_variables,
};

/// The functions analyzed for one question ([`Graphs::most`]).
const MAX_FUNCTIONS: usize = 256;

/// The code read for the branches of an image, and in one piece.
const MAX_CODE_BYTES: u64 = 512 << 20;
const PIECE_BYTES: usize = 64 * 1024;

/// A function past these bounds is not followed.
const LIMITS: Limits = Limits {
    max_instructions: super::MAX_BODY_STEPS,
    max_blocks: 512,
};

/// The IR roots of the registers a convention returns a value in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Registers {
    pub integer: &'static str,
    pub float: &'static str,
    pub second: &'static str,
    /// The start of the names of all registers of the kind.
    pub kind: &'static str,
    /// ARM32 code, whose D0 is two registers for scalars of 32 bits.
    pub arm32: bool,
    /// A CPU whose text shows no floating-point result register.
    pub hidden: Option<Cpu>,
}

impl Registers {
    fn of(image: &Image) -> Option<Self> {
        if crate::aarch64::is_aarch64(&image.info.architecture) {
            return Some(Self {
                integer: "x0",
                float: "v0",
                second: "v1",
                kind: "v",
                arm32: false,
                hidden: None,
            });
        }
        if image.info.format == "elf"
            && let Some(cpu) = Cpu::of(&image.info.architecture)
        {
            let id = AbiId::default_for("elf", &image.info.architecture)?;
            let model = id.model();
            return Some(Self {
                integer: model.int_ret.first()?,
                // The lift has no SPARC floating-point register at all.
                float: model.fp_ret.first().unwrap_or(&"sparc_f0"),
                second: "",
                kind: "\0",
                arm32: false,
                hidden: Some(cpu),
            });
        }
        hard_float(image).then_some(Self {
            integer: "arm_r0",
            float: "arm_d0",
            second: "arm_d1",
            kind: "arm_d",
            arm32: true,
            hidden: None,
        })
    }
}

/// Whether the image is an ARM32 one that returns floating-point values in
/// VFP registers.
fn hard_float(image: &Image) -> bool {
    image.info.format == "elf" && image.info.architecture == "arm" && image.arm32_vfp_arguments()
}

/// An address with the instruction set of the code there.
pub(in super::super::super) fn place((address, mode): (u64, ArmMode)) -> u64 {
    address | u64::from(mode == ArmMode::Thumb)
}

fn split(place: u64) -> (u64, ArmMode) {
    let mode = if place & 1 == 1 {
        ArmMode::Thumb
    } else {
        ArmMode::Arm
    };
    (place & !1, mode)
}

/// Where a branch to `place` really goes: past the stubs of a linker.
fn past_veneers(image: &Image, mut at: u64) -> u64 {
    for _ in 0..2 {
        let (address, mode) = split(at);
        let mut buffer = [0; 20];
        let Ok(code) = image.read_code_into(address, &mut buffer) else {
            break;
        };
        let Some(stub) = crate::arm32::veneer(mode, code, address) else {
            break;
        };
        if !image.arm32_code_is_final(address, address + stub.length) {
            break;
        }
        at = place(stub.target);
    }
    at
}

/// What is known of the functions of an image, by their entry and the analyzer
/// they were read with.
pub(in super::super::super) struct Known {
    /// What each one leaves that a walk asked about ([`Steps::known`]).
    beside: Mutex<HashMap<(u64, AnalysisProfile), Beside>>,
    /// The instructions of those read last. The callers of a function are read
    /// again for the next one they call.
    bodies: Recent<(u64, AnalysisProfile), Body>,
}

/// The bytes of [`Known::bodies`].
const MAX_BODY_BYTES: usize = 1 << 20;

impl Default for Known {
    fn default() -> Self {
        Self {
            beside: Mutex::default(),
            bodies: Recent::new(MAX_BODY_BYTES),
        }
    }
}

/// The direct branches of an image, read once from its code: the calls with
/// the address behind each, and the jumps.
pub(in super::super::super) struct Branches {
    calls: Sites,
    jumps: Sites,
}

impl Branches {
    /// `None` for a CPU that is not read, and where a read fails.
    pub(in super::super::super) fn build(image: &Image) -> Option<Self> {
        let arm32 = hard_float(image);
        if !arm32 && !crate::aarch64::is_aarch64(&image.info.architecture) {
            return None;
        }
        let segments = image.info.segments.iter().filter(|part| part.executable);
        let segments: Vec<(u64, u64)> = segments
            .map(|part| (part.address, part.file_size.min(part.memory_size)))
            .filter(|&(_, backed)| backed != 0)
            .collect();
        let total = segments
            .iter()
            .try_fold(0u64, |sum, &(_, backed)| sum.checked_add(backed))?;
        let lowest = segments.iter().map(|part| part.0).min()?;
        let highest = segments
            .iter()
            .try_fold(0, |end, part| Some(part.0.checked_add(part.1)?.max(end)))?;
        if total > MAX_CODE_BYTES {
            return None;
        }
        let mut calls = Sites::for_code(lowest, highest);
        let mut jumps = Sites::for_code(lowest, highest);
        if arm32 {
            each_arm32_branch(image, &segments, |at, target, call| {
                if call {
                    calls.push(target, at + 4);
                } else {
                    jumps.push(target, at);
                }
            })?;
        } else {
            each_word(image, &segments, |at, word| match word & 0xfc00_0000 {
                0x9400_0000 => calls.push(branch(at, word), at + 4),
                0x1400_0000 => jumps.push(branch(at, word), at),
                _ => {}
            })?;
        }
        calls.finish();
        jumps.finish();
        Some(Self { calls, jumps })
    }

    /// The last address up to `address` that a call enters.
    fn entered_before(&self, address: u64) -> Option<u64> {
        let after = self.calls.seek(0, address.checked_add(1)?);
        let last = after.checked_sub(1)?;
        self.calls.slice(last..after).iter().next().map(|row| row.0)
    }
}

/// Every direct branch of ARM32 code that leads into the image's code, with
/// whether it is a call. As `arm32_calls` reads them: Thumb code from the
/// start of a segment, one instruction after the other, and A32 code at every
/// word. What is data, or code of the other instruction set, may look like one
/// too; the function around it decides ([`Graphs::function_of`]).
pub(in super::super) fn each_arm32_branch(
    image: &Image,
    segments: &[(u64, u64)],
    mut each: impl FnMut(u64, u64, bool),
) -> Option<()> {
    use iced_x86::FlowControl;
    let thumb_only = image.arm32_elf_core_mode(segments.first()?.0).is_some();
    for &(start, backed) in segments {
        let bytes = super::super::super::arm32_calls::read_segment(image, start, backed)?;
        let mut read = |mode, code: &[u8], at: u64| {
            let Some((target, to, flow)) = crate::arm32::direct(mode, code, at) else {
                return;
            };
            let call = flow == FlowControl::Call;
            let jump = matches!(
                flow,
                FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
            );
            if (call || jump) && image.is_executable_address(target) {
                each(place((at, mode)), place((target, to)), call);
            }
        };
        let mut at = 0;
        while let Some(half) = bytes.get(at..at + 2) {
            let wide = u16::from_le_bytes([half[0], half[1]]) >= 0xe800;
            let size = if wide { 4 } else { 2 };
            let Some(code) = bytes.get(at..at + size) else {
                break;
            };
            read(ArmMode::Thumb, code, start + at as u64);
            at += size;
        }
        if !thumb_only {
            for (index, code) in bytes.chunks_exact(4).enumerate() {
                read(ArmMode::Arm, code, start + 4 * index as u64);
            }
        }
        if super::super::super::cancel::requested() {
            return None;
        }
    }
    Some(())
}

/// The target of the A64 `b` or `bl` at `at`.
fn branch(at: u64, word: u32) -> u64 {
    at.wrapping_add_signed(i64::from((word << 6) as i32 >> 6) * 4)
}

fn each_word(image: &Image, segments: &[(u64, u64)], mut each: impl FnMut(u64, u32)) -> Option<()> {
    for &(start, backed) in segments {
        let mut read = 0;
        while read < backed {
            if super::super::super::cancel::requested() {
                return None;
            }
            let want = (backed - read).min(PIECE_BYTES as u64) as usize;
            let at = start.checked_add(read)?;
            let bytes = image.read_code(at, want).ok()?;
            if bytes.len() != want {
                return None;
            }
            for (index, word) in bytes.chunks_exact(4).enumerate() {
                let word = u32::from_le_bytes(word.try_into().expect("four bytes"));
                each(at + 4 * index as u64, word);
            }
            read += want as u64;
        }
    }
    Some(())
}

/// The floating-point result the function at `entry` hands on from the
/// functions it ends in a jump to or calls last, by their code. Where that is
/// what a call through a pointer left, its callers are asked; `branches` gives
/// the calls of the image.
pub(in super::super::super) fn handed_on<'a>(
    image: &'a Image,
    analysis: AnalysisProfile,
    known: &'a Known,
    lifted: &'a LiftedCallees,
    branches: &'a dyn Fn() -> Option<&'a Branches>,
    entry: u64,
    links: &Links<'_>,
) -> Option<FloatResult> {
    let registers = Registers::of(image)?;
    let graphs = || Graphs {
        image,
        analysis,
        registers,
        known,
        lifted,
        functions: RefCell::default(),
        most: MAX_FUNCTIONS,
        full: Cell::new(false),
        branches,
    };
    let code = graphs();
    let beside = left::sets_beside(&code, entry, links);
    if let Some(from) = beside.ok().and_then(|beside| beside.of_pointers()) {
        // A call through a register is often one of a named function there,
        // and whoever asks sees which ([`super::name_pointers`]).
        if registers.hidden.is_some() {
            return (from != ResultOf::Pointer).then_some(FloatResult::OfPointer(super::NOT_READ));
        }
        // Without the calls of the image no caller is asked. They have a bound
        // of their own: how much was read so far depends on what was known.
        return match branches() {
            Some(_) => callers::of_pointer(&graphs(), entry, from, links),
            None => Some(FloatResult::OfPointer(PointerResult { from, all: false })),
        };
    }
    left::handed(&beside, links.pairs)
        .or_else(|| left::lost(&beside).then_some(FloatResult::NotFollowed))
        .or_else(|| {
            let open = beside.is_err();
            open.then_some(FloatResult::OfPointer(super::NOT_READ))
        })
}

struct Graphs<'a> {
    image: &'a Image,
    analysis: AnalysisProfile,
    registers: Registers,
    known: &'a Known,
    lifted: &'a LiftedCallees,
    /// The functions read so far, by their start.
    functions: RefCell<HashMap<u64, Arc<Body>>>,
    /// How many are read, and whether one was not because of that.
    most: usize,
    full: Cell<bool>,
    branches: &'a dyn Fn() -> Option<&'a Branches>,
}

/// One function of an image.
#[derive(Default)]
struct Body {
    /// Its instructions, by address.
    rows: Vec<(u64, Step, Ways)>,
    /// The jumps among them that may be switches.
    switches: Vec<u64>,
    /// It is the stub of an import.
    stub: bool,
}

impl Body {
    fn row(&self, address: u64) -> Option<&(u64, Step, Ways)> {
        let found = self.rows.binary_search_by_key(&address, |row| row.0);
        found.ok().map(|index| &self.rows[index])
    }

    fn bytes(&self) -> usize {
        let many = |row: &(u64, Step, Ways)| match &row.2 {
            Ways::Many(all) => size_of_val(&all[..]),
            _ => 0,
        };
        size_of::<Self>()
            + self.rows.capacity() * size_of::<(u64, Step, Ways)>()
            + self.rows.iter().map(many).sum::<usize>()
            + self.switches.capacity() * size_of::<u64>()
    }
}

impl Graphs<'_> {
    /// The function at `start`. It is empty where it cannot be read, and where
    /// too many were.
    fn function(&self, start: u64) -> Arc<Body> {
        if let Some(read) = self.functions.borrow().get(&start) {
            return read.clone();
        }
        if self.functions.borrow().len() >= self.most {
            self.full.set(true);
            return Arc::default();
        }
        let read = self.shared(start);
        self.functions.borrow_mut().insert(start, read.clone());
        read
    }

    /// [`Self::read`], or what an earlier question read. It counts for this
    /// one all the same.
    fn shared(&self, start: u64) -> Arc<Body> {
        let key = (start, self.analysis);
        if let Some(read) = self.known.bodies.get(&key) {
            return read;
        }
        let mut read = self.read(start);
        read.rows.shrink_to_fit();
        let read = Arc::new(read);
        // What a failed read of the file or a cancellation cut short is not
        // kept.
        if self.image.capture_failure().is_none() && !super::super::super::cancel::requested() {
            let bytes = read.bytes();
            self.known.bodies.insert(key, read.clone(), bytes);
        }
        read
    }

    fn read(&self, start: u64) -> Body {
        let mut read = Body::default();
        let (address, mode) = if self.registers.arm32 {
            let (address, mode) = split(start);
            (address, Some(mode))
        } else {
            (start, None)
        };
        let bit = start - address;
        let lifted = self.lifted;
        let Some(code) = lifted.read(self.image, address, mode, LIMITS, self.analysis) else {
            return read;
        };
        let (graph, ir) = (code.graph(), &code.ir);
        let unresolved = unresolved_jumps(graph);
        let rows = &mut read.rows;
        let window = self.registers.hidden == Some(Cpu::Sparc)
            && ir.blocks.iter().any(|block| {
                let mut code = block.instructions.iter();
                code.any(|lifted| windows(&lifted.effects) == Some(Window::Opens))
            });
        for (block, lifted) in graph.blocks.iter().zip(lifted_blocks(graph, &ir.blocks)) {
            let pairs = paired(block, lifted);
            if let Some(cpu) = self.registers.hidden {
                rows.extend(self.delayed(cpu, &pairs, ir.schema_version, window));
                continue;
            }
            // The graph of a function that ends in a jump to a stub can hold
            // the stub as well.
            let leaves = if self.registers.arm32 {
                super::super::super::callee_reads::is_arm32_plt_entry(self.image, block.start)
            } else {
                is_stub(&pairs, ir.schema_version)
            };
            read.stub |= leaves && block.start == address;
            let conditional = if lifted.len() > 1 {
                under_a_condition(lifted)
            } else {
                HashMap::new()
            };
            for (index, &(record, lifted)) in pairs.iter().enumerate() {
                if record.address != lifted.address {
                    continue;
                }
                let at = record.address | bit;
                if let Some((start, on)) = conditional.get(&index) {
                    // The branch around the instruction, or the instruction.
                    let mut step =
                        effects(&lifted.effects, ir.schema_version, self.registers, None);
                    if lifted.size == record.size {
                        step.flow = flow(record, lifted, None);
                    } else {
                        step.reads |= left::FLAGS;
                    }
                    let mut ways = on.clone();
                    if let Some(mode) = mode {
                        (step.flow, ways) = self.in_arm32(lifted, mode, step.flow, ways);
                    }
                    rows.push((*start | bit, step, ways));
                    continue;
                }
                // A predicated instruction the lift has no value for leaves
                // its own one, or what was there.
                let taken = mode.and_then(|mode| taken(record, lifted, mode));
                let gap = match mode {
                    Some(_) => None,
                    None => arm_vectors::a64_gap(lifted),
                };
                let own = taken.as_ref().or(gap.as_ref());
                let own = own.unwrap_or(&lifted.effects);
                let mut step = mode
                    .filter(|_| matches!(own[..], [Effect::Opaque { .. }]))
                    .and_then(|mode| core(mode, record.bytes.as_slice()))
                    .unwrap_or_else(|| effects(own, ir.schema_version, self.registers, None));
                if taken.is_some() {
                    step.reads |= left::FLAGS;
                }
                step.flow = flow(record, lifted, leaves.then_some(block.start | bit));
                if step.flow == Flow::Pointer
                    && unresolved.contains(&record.address)
                    && !through_object(&pairs)
                {
                    read.switches.push(at);
                }
                let mut ways = ways(record);
                if let Some(mode) = mode {
                    (step.flow, ways) = self.in_arm32(lifted, mode, step.flow, ways);
                    // The stub goes on in the function it leads to.
                    if block.successors.is_empty() && block.start == record.address {
                        let to = past_veneers(self.image, at);
                        if to != at {
                            (step.flow, ways) = (Flow::Jump(to), Ways::One(to));
                        }
                    }
                }
                rows.push((at, step, ways));
            }
        }
        // Where two blocks hold an address, the first one counts.
        rows.sort_by_key(|row| row.0);
        rows.dedup_by_key(|row| row.0);
        read
    }

    /// The steps of a block of a CPU whose text shows no floating-point
    /// result. The lift gives what the instruction in a delay slot does to the
    /// transfer in front of it, or to the instruction itself together with the
    /// jump or return: that one has the address after its own then, which is
    /// no address of an instruction. `window`: the function is a SPARC one with
    /// a register window ([`in_window`]).
    fn delayed(
        &self,
        cpu: Cpu,
        code: &[(&InstructionRecord, &InstructionIr)],
        schema: u32,
        window: bool,
    ) -> Vec<(u64, Step, Ways)> {
        let in_front = |record: &InstructionRecord| {
            matches!(
                record.flow.as_str(),
                MIPS_BEFORE_SLOT | MIPS_LOCAL_CALL | SPARC_BEFORE_SLOT
            )
        };
        let bare = |lifted: &InstructionIr| lifted.effects.iter().all(is_transfer);
        let mut rows = Vec::with_capacity(code.len() + 1);
        for (index, &(record, lifted)) in code.iter().enumerate() {
            if record.address != lifted.address {
                continue;
            }
            // The instruction whose effects these are.
            let own = if in_front(record) {
                let slot = code.get(index + 1);
                slot.map_or(record, |slot| if bare(slot.1) { slot.0 } else { record })
            } else {
                record
            };
            let named = cpu.named(own.address, own.bytes.as_slice());
            let transfer = lifted.effects.iter().find(|effect| is_transfer(effect));
            let (flow, ways) = match transfer {
                Some(effect) => transferred(effect, record),
                None if record.flow == "return" => (Flow::Return, Ways::None),
                None => (Flow::On, ways(record)),
            };
            let mut at = record.address;
            if transfer.is_none() || !bare(lifted) {
                let mut step = if window {
                    in_window(&lifted.effects, schema, self.registers, named)
                } else {
                    effects(&lifted.effects, schema, self.registers, named)
                };
                if transfer.is_none() {
                    step.flow = flow;
                    rows.push((at, step, ways));
                    continue;
                }
                rows.push((at, step, Ways::One(at + 1)));
                at += 1;
            }
            rows.push((at, Step::new(flow), ways));
        }
        rows
    }

    /// The same way out and ways on of an instruction of ARM32 code in `mode`,
    /// by places.
    fn in_arm32(
        &self,
        lifted: &InstructionIr,
        mode: ArmMode,
        flow: Flow,
        ways: Ways,
    ) -> (Flow, Ways) {
        let here = |address| place((address, mode));
        let flow = match flow {
            Flow::Call(Some(Callee::Address(target))) => {
                let to = super::super::super::second_registers::leads_to(lifted, mode, target);
                Flow::Call(to.map(|to| Callee::Address(past_veneers(self.image, place(to)))))
            }
            Flow::Jump(target) => Flow::Jump(here(target)),
            flow => flow,
        };
        let ways = match ways {
            Ways::One(one) => Ways::One(here(one)),
            Ways::Two(one, other) => Ways::Two(here(one), here(other)),
            Ways::Many(all) => Ways::Many(all.iter().map(|&address| here(address)).collect()),
            ways => ways,
        };
        (flow, ways)
    }

    /// Whether the function at `start` has an instruction at `address`.
    fn holds(&self, start: u64, address: u64) -> bool {
        self.function(start).row(address).is_some()
    }
}

impl Steps for Graphs<'_> {
    fn home(&self, own: u64, from: u64, address: u64) -> u64 {
        let mut near = [own, from].into_iter();
        let holds = near.find(|&start| self.holds(start, address));
        holds.unwrap_or(address)
    }

    fn step(&self, (home, address): Place) -> Option<(Step, Ways)> {
        let read = self.function(home);
        let (_, step, ways) = read.row(address)?;
        Some((*step, ways.clone()))
    }

    fn body(&self, address: u64) -> bool {
        let code = if self.registers.arm32 {
            split(address).0
        } else {
            address
        };
        self.image.is_executable_address(code) && !self.function(address).stub
    }

    fn known(&self, entry: u64) -> Option<Beside> {
        let known = self.known.beside.lock();
        let known = known.unwrap_or_else(|error| error.into_inner());
        known.get(&(entry, self.analysis)).copied()
    }

    fn remember(&self, entry: u64, found: Beside) {
        // What a failed read of the file cut short is not kept.
        if self.image.capture_failure().is_some() {
            return;
        }
        let known = self.known.beside.lock();
        let mut known = known.unwrap_or_else(|error| error.into_inner());
        keep(&mut known, MAX_KNOWN_USES, (entry, self.analysis), found);
    }

    fn full(&self) -> bool {
        self.full.get()
    }

    fn holder(&self, (home, _): Place) -> u64 {
        home
    }

    fn enters(&self, (home, address): Place, target: u64) -> bool {
        if !self.holds(home, target) {
            return true;
        }
        // The graph of a function can hold the one it leads to. A part of the
        // function that lies elsewhere can have a symbol of its own, but no
        // call.
        target != home
            && (self.branches)().is_some_and(|all| !all.calls.targeting(target).is_empty())
            && self.function_of(target) == Some(target)
            && self.function_of(address) != Some(target)
    }

    fn leaves(&self, (home, address): Place) -> bool {
        !self.function(home).switches.contains(&address)
    }

    fn window(&self) -> bool {
        self.registers.hidden == Some(Cpu::Sparc)
    }
}

impl Calls for Graphs<'_> {
    fn calls(&self, entry: u64) -> Vec<(u64, Place)> {
        let Some(branches) = (self.branches)() else {
            return Vec::new();
        };
        let rows = branches.calls.targeting(entry);
        let calls = rows.iter().take(MAX_CALL_SITES + 1);
        calls
            .filter_map(|(_, next)| {
                // The code behind a call is read as a part of its function.
                let at = next - 4;
                match self.function_of(at) {
                    Some(own) => Some((at, (own, next))),
                    // Not every row of ARM32 code is an instruction.
                    None => (!self.registers.arm32).then_some((at, (next, next))),
                }
            })
            .collect()
    }

    fn jumps(&self, entry: u64) -> Vec<u64> {
        let Some(branches) = (self.branches)() else {
            return Vec::new();
        };
        let rows = branches.jumps.targeting(entry);
        rows.iter()
            .take(MAX_CALL_SITES + 1)
            .map(|row| row.1)
            .collect()
    }

    fn function_of(&self, address: u64) -> Option<u64> {
        // A function the image declares, or one that a call enters.
        let mut declared = self.image.function_extents().range(..=address);
        let mode = if self.registers.arm32 { address & 1 } else { 0 };
        let declared = declared.next_back().map(|row| *row.0 | mode);
        let entered = || (self.branches)()?.entered_before(address);
        let holds = |start: &u64| self.holds(*start, address);
        declared.filter(holds).or_else(|| entered().filter(holds))
    }

    fn more(&self, _: u64, _: &Links<'_>) -> bool {
        // An address in the data or the code can lead to the function too.
        true
    }

    fn passes_integer(&self) -> bool {
        true
    }
}

/// The jumps through a register or a loaded word whose targets the analysis
/// did not find, and does not take for calls.
fn unresolved_jumps(graph: &FunctionGraph) -> Vec<u64> {
    let warnings = graph.warnings.iter();
    let jumps = warnings.filter_map(|text| text.strip_prefix("unresolved indirect branch at 0x"));
    jumps
        .filter_map(|address| u64::from_str_radix(address, 16).ok())
        .collect()
}

/// Whether the function at `entry` leaves by the jump at `address`, through a
/// pointer ([`Links::leaves`]).
pub(in super::super::super) fn leaves_by(
    image: &Image,
    analysis: AnalysisProfile,
    lifted: &LiftedCallees,
    entry: u64,
    address: u64,
) -> bool {
    let Some(code) = lifted.read(image, entry, None, LIMITS, analysis) else {
        return false;
    };
    let graph = code.graph();
    let at = |record: &InstructionRecord| record.address == address;
    let Some(index) = graph.blocks.iter().position(|block| {
        let last = block.instructions.last();
        last.is_some_and(|last| at(last) && last.flow == "indirect_branch")
    }) else {
        return false;
    };
    if !unresolved_jumps(graph).contains(&address) {
        return true;
    }
    let lifted = lifted_blocks(graph, &code.ir.blocks);
    through_object(&paired(&graph.blocks[index], lifted[index]))
}

/// The blocks of the lift for each block of the graph. The lift cuts a block
/// of A32 code at the instructions that run under a condition only.
fn lifted_blocks<'a>(graph: &FunctionGraph, blocks: &'a [IrBlock]) -> Vec<&'a [IrBlock]> {
    let mut rest = blocks;
    let starts = graph.blocks.iter().skip(1).map(|block| Some(block.start));
    starts
        .chain([None])
        .map(|next| {
            let ends = |next| rest.iter().position(|block| block.start == next);
            let (own, behind) = rest.split_at(next.and_then(ends).unwrap_or(rest.len()));
            rest = behind;
            own
        })
        .collect()
}

/// The instructions of a block of the graph with their lift, in the order of
/// the lift.
fn paired<'a>(
    block: &'a Block,
    lifted: &'a [IrBlock],
) -> Vec<(&'a InstructionRecord, &'a InstructionIr)> {
    let records = &block.instructions;
    if let [lifted] = lifted {
        return records.iter().zip(&lifted.instructions).collect();
    }
    let all = lifted.iter().flat_map(|part| &part.instructions);
    all.filter_map(|lifted| {
        let index = records.binary_search_by_key(&lifted.address, |record| record.address);
        Some((&records[index.ok()?], lifted))
    })
    .collect()
}

/// Set in the place of an instruction behind such a branch: 32-bit code has no
/// address there. The lift starts its block inside the instruction, where the
/// lowest bit can be the one of [`place`].
const BEHIND_A_CONDITION: u64 = 1 << 32;

/// The instructions of a cut block that run under a condition, and the
/// branches the lift put in front of them, by their number in [`paired`]:
/// where each stands, and where it goes. A branch has the address of the
/// first of its instructions, and that one the start of its block with
/// [`BEHIND_A_CONDITION`]. So does a branch of the program that the lift found
/// answered by the one it put there: it has one way left.
fn under_a_condition(lifted: &[IrBlock]) -> HashMap<usize, (u64, Ways)> {
    let is_guarded = |part: &IrBlock| {
        let first = part.instructions.first();
        first.is_some_and(|first| first.address != part.start)
    };
    let to = |start: u64| {
        let mut parts = lifted.iter();
        if parts.any(|part| part.start == start && is_guarded(part)) {
            start | BEHIND_A_CONDITION
        } else {
            start
        }
    };
    let mut rows = HashMap::new();
    let mut index = 0;
    for part in lifted {
        let code = &part.instructions;
        let on = match part.successors.as_slice() {
            &[one] => Ways::One(to(one)),
            &[one, other] => Ways::Two(to(one), to(other)),
            // The rows of a jump table.
            [_, _, _, ..] => Ways::Many(part.successors.iter().copied().map(to).collect()),
            [] => Ways::Unknown,
        };
        let guarded = is_guarded(part);
        for (place, lifted) in code.iter().enumerate() {
            let next = code.get(place + 1);
            let around = |effect: &Effect| matches!(effect, Effect::Arm32Branch { .. });
            let answered = |effect: &Effect| {
                matches!(
                    effect,
                    Effect::Branch {
                        target: ControlTarget::Direct { .. },
                        condition: None,
                    }
                )
            };
            if guarded {
                let start = if place == 0 {
                    to(part.start)
                } else {
                    lifted.address
                };
                let next = next.map(|next| Ways::One(next.address));
                rows.insert(index, (start, next.unwrap_or_else(|| on.clone())));
            } else if next.is_none()
                && (lifted.size <= 2 && lifted.effects.iter().any(around)
                    || matches!(on, Ways::One(_)) && lifted.effects.iter().any(answered))
            {
                rows.insert(index, (lifted.address, on.clone()));
            }
            index += 1;
        }
    }
    rows
}

/// Whether the jump at the end of a block goes to a pointer that the block
/// read from an object or a fixed place. What it read by an index may be the
/// entry of a table, and the jump a switch.
fn through_object(block: &[(&InstructionRecord, &InstructionIr)]) -> bool {
    let Some(((_, last), before)) = block.split_last() else {
        return false;
    };
    let target = last.effects.iter().find_map(|effect| match effect {
        Effect::Branch {
            target: ControlTarget::Indirect { value },
            condition: None,
        } => Some(value),
        _ => None,
    });
    target.is_some_and(|target| pointer(target, before))
}

/// What the block wrote to a register last, and the instructions before it.
/// `None` inside for an instruction whose value is not known here.
fn written<'a, 'b>(
    root: &str,
    before: &'b [(&'a InstructionRecord, &'a InstructionIr)],
) -> Option<(
    Option<&'a Value>,
    &'b [(&'a InstructionRecord, &'a InstructionIr)],
)> {
    before
        .iter()
        .enumerate()
        .rev()
        .find_map(|(at, (_, lifted))| {
            lifted.effects.iter().rev().find_map(|effect| match effect {
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    ..
                } if slice.root == root => Some((Some(value), &before[..at])),
                Effect::Opaque { .. } | Effect::BoundedOpaque { .. } => Some((None, &before[..at])),
                _ => None,
            })
        })
}

/// The register or number that a move copies: AArch64 `mov x16, x1` is an
/// `orr` with zero.
fn copied(value: &Value) -> &Value {
    let zero = |value: &Value| matches!(value, Value::Constant { value: 0, .. });
    match value {
        Value::Binary {
            op: BinaryOp::Or,
            left,
            right,
            ..
        } if zero(left) => right,
        value => value,
    }
}

/// Whether a value is a pointer loaded from an object ([`through_object`]).
fn pointer(value: &Value, before: &[(&InstructionRecord, &InstructionIr)]) -> bool {
    match copied(value) {
        Value::Extend { value, .. } => pointer(value, before),
        // The bit that names an instruction set.
        Value::Binary {
            op: BinaryOp::And,
            left,
            right,
            ..
        } if matches!(**right, Value::Constant { .. }) => pointer(left, before),
        Value::Read { location } => match &**location {
            Location::Memory { address, .. } => {
                address.index.is_none()
                    && address
                        .base
                        .as_ref()
                        .is_none_or(|base| !indexed(&base.root, before))
            }
            Location::Register { slice } => written(&slice.root, before)
                .is_some_and(|(value, before)| value.is_some_and(|value| pointer(value, before))),
        },
        _ => false,
    }
}

/// Whether the address in a register was computed from an index.
fn indexed(root: &str, before: &[(&InstructionRecord, &InstructionIr)]) -> bool {
    fn scaled(value: &Value, before: &[(&InstructionRecord, &InstructionIr)]) -> bool {
        match copied(value) {
            Value::Constant { .. } => false,
            Value::Extend { value, .. } => scaled(value, before),
            Value::Address { address, .. } => {
                address.index.is_some()
                    || address
                        .base
                        .as_ref()
                        .is_some_and(|base| indexed(&base.root, before))
            }
            Value::Binary {
                op: BinaryOp::Add | BinaryOp::Subtract | BinaryOp::And,
                left,
                right,
                ..
            } => scaled(left, before) || scaled(right, before),
            Value::Read { location } => match &**location {
                // A pointer, wherever it was read.
                Location::Memory { .. } => false,
                Location::Register { slice } => indexed(&slice.root, before),
            },
            _ => true,
        }
    }
    match written(root, before) {
        Some((Some(value), before)) => scaled(value, before),
        Some((None, _)) => true,
        None => false,
    }
}

/// Whether a block is the stub of an import: a few instructions that load the
/// address the loader wrote and jump to it, with nothing else than the two
/// registers a linker may use between a call and its target.
fn is_stub(code: &[(&InstructionRecord, &InstructionIr)], schema: u32) -> bool {
    let Some(((last, _), before)) = code.split_last() else {
        return false;
    };
    let scratch = |effect: &Effect| {
        let mut only = true;
        let mut each = |variable: Read<'_>| {
            only &= match &variable {
                Read::Root(root) => matches!(*root, "x16" | "x17"),
                Read::Variable(Variable::Register { root }) => {
                    matches!(root.as_str(), "x16" | "x17")
                }
                Read::Variable(variable) => *variable == Variable::Memory,
            };
        };
        match effect {
            Effect::Nop | Effect::Aarch64Bti { .. } => return true,
            _ => {}
        }
        let known = match effect_variables(effect, schema) {
            Some((read, written)) => {
                read.into_iter()
                    .chain(written)
                    .map(Read::Variable)
                    .for_each(&mut each);
                true
            }
            None => {
                let mut all = Vec::new();
                let mut more = Vec::new();
                let known =
                    native_arm_effect_variables(effect, &mut |read| all.push(read), &mut |write| {
                        more.push(write)
                    });
                all.into_iter().chain(more).for_each(&mut each);
                known.is_some()
            }
        };
        known && only
    };
    last.flow == "indirect_branch"
        && last.successors.is_empty()
        && (1..=5).contains(&before.len())
        && before
            .iter()
            .all(|(record, lifted)| record.flow == "next" && lifted.effects.iter().all(scratch))
}

/// What a predicated VFP instruction does where its condition holds, if the
/// lift gives only the registers it may change.
fn taken(record: &InstructionRecord, lifted: &InstructionIr, mode: ArmMode) -> Option<Vec<Effect>> {
    let unknown = |effect: &Effect| matches!(effect, Effect::BoundedOpaque { .. });
    lifted.effects.iter().any(unknown).then(|| {
        crate::ir::arm32_float_unconditional(mode, record.bytes.as_slice(), record.address)
    })?
}

/// Where an instruction goes; `stub` is the start of the stub it is in.
fn flow(record: &InstructionRecord, lifted: &InstructionIr, stub: Option<u64>) -> Flow {
    let slot = || match &record.pe_import {
        Some(import) => Some(Callee::Slot(import.use_site.slot_address)),
        None => None,
    };
    match record.flow.as_str() {
        "return" => Flow::Return,
        "call" => Flow::Call(lifted.effects.iter().find_map(called).map(Callee::Address)),
        "indirect_call" => Flow::Call(slot()),
        "branch" => match record.successors.as_slice() {
            &[target] => Flow::Jump(target),
            _ => Flow::Lost,
        },
        "indirect_branch" if record.successors.is_empty() => slot()
            .or(stub.map(Callee::Address))
            .map_or(Flow::Pointer, Flow::Leave),
        _ => Flow::On,
    }
}

/// Whether an effect sends the program somewhere else.
fn is_transfer(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::Call { .. }
            | Effect::AbiCall { .. }
            | Effect::RegisterReturn { .. }
            | Effect::Branch { .. }
            | Effect::RiscvBranch { .. }
    )
}

/// Where such an effect goes, and where a path goes on behind it.
fn transferred(effect: &Effect, record: &InstructionRecord) -> (Flow, Ways) {
    match effect {
        Effect::Call { .. } | Effect::AbiCall { .. } => {
            let ways = if record.successors.is_empty() {
                Ways::None
            } else {
                onward(record)
            };
            (Flow::Call(called(effect).map(Callee::Address)), ways)
        }
        Effect::RegisterReturn { .. } => (Flow::Return, Ways::None),
        // Also one to another function, as a last call.
        &Effect::Branch {
            target: ControlTarget::Direct { address },
            condition: None,
        } => (Flow::Jump(address), Ways::One(address)),
        Effect::Branch {
            condition: None, ..
        } if record.successors.is_empty() => (Flow::Lost, Ways::Unknown),
        _ => (Flow::On, onward(record)),
    }
}

fn called(effect: &Effect) -> Option<u64> {
    match effect {
        Effect::Call {
            target: ControlTarget::Direct { address },
        }
        | Effect::AbiCall {
            target: ControlTarget::Direct { address },
            ..
        } => Some(*address),
        _ => None,
    }
}

fn ways(record: &InstructionRecord) -> Ways {
    match (record.flow.as_str(), record.successors.is_empty()) {
        ("return" | "call" | "indirect_call" | "trap", true) => Ways::None,
        ("invalid" | "thumb_it_conflict", _) => Ways::Unknown,
        _ => onward(record),
    }
}

/// The successors of an instruction that has some.
fn onward(record: &InstructionRecord) -> Ways {
    match record.successors.as_slice() {
        [] => Ways::Unknown,
        next if next.len() > MAX_JUMPS => Ways::Unknown,
        &[one] => Ways::One(one),
        &[one, other] => Ways::Two(one, other),
        many => Ways::Many(many.into()),
    }
}

/// What an ARM32 instruction the lift has no value for does, where it is one
/// of the core set: it names no register of the floating-point unit. Of an A32
/// data-processing one the fields tell the rest; another one may do anything
/// with R0.
fn core(mode: ArmMode, bytes: &[u8]) -> Option<Step> {
    use left::{FLAGS, INTEGER};
    let mut step = Step::new(Flow::On);
    let other = Step {
        reads: INTEGER | FLAGS,
        writes: INTEGER | FLAGS,
        opaque: true,
        ..step
    };
    if mode == ArmMode::Thumb {
        // Coprocessors, the vector unit and its loads and stores.
        let unit = |half: u16| half & 0xec00 == 0xec00 || half & 0xff10 == 0xf900;
        let wide = |half: u16| half >= 0xe800;
        return match *bytes {
            [low, high] => (!wide(u16::from_le_bytes([low, high]))).then_some(other),
            [low, high, ..] => (!unit(u16::from_le_bytes([low, high]))).then_some(other),
            _ => None,
        };
    }
    let word = u32::from_le_bytes(bytes.try_into().ok()?);
    let (condition, class) = (word >> 28, word >> 24 & 15);
    if condition == 15 || class >= 12 {
        return None;
    }
    let immediate = word & 1 << 25 != 0;
    let multiplies = !immediate && word & 0x90 == 0x90;
    let operation = word >> 21 & 15;
    let sets = word & 1 << 20 != 0;
    let compares = operation & 12 == 8;
    if condition != 14 || class >= 4 || multiplies || compares && !sets {
        return Some(other);
    }
    let register = |shift: u32| word >> shift & 15 == 0;
    let first = !matches!(operation, 13 | 15) && register(16);
    let second = !immediate && (register(0) || word & 1 << 4 != 0 && register(8));
    // `adc`, `sbc` and `rsc` read the carry, and so does `rrx`.
    let carry = matches!(operation, 5..=7) || !immediate && word & 0xff0 == 0x060;
    step.reads = bit(first || second, INTEGER) | bit(carry, FLAGS);
    step.writes = bit(!compares && register(12), INTEGER) | bit(sets, FLAGS);
    Some(step)
}

fn bit(set: bool, bit: u8) -> u8 {
    if set { bit } else { 0 }
}

/// A SPARC instruction that changes the register window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Window {
    /// `save`: the outs of the caller are the ins from here on.
    Opens,
    /// `restore` and `return`: the ins are its outs again.
    Closes,
}

/// The register whose copy an effect puts into another one, that one first.
fn moved(effect: &Effect) -> Option<(&str, &str)> {
    match effect {
        Effect::Write {
            destination: Location::Register { slice: to },
            value: Value::Read { location },
            ..
        } => match &**location {
            Location::Register { slice: from } => Some((to.root.as_str(), from.root.as_str())),
            Location::Memory { .. } => None,
        },
        _ => None,
    }
}

fn windows(effects: &[Effect]) -> Option<Window> {
    let moves = |to: &str, from: &str| {
        let both = |(one, other): (&str, &str)| one.starts_with(to) && other.starts_with(from);
        // All of the eight but the one the instruction itself writes.
        effects
            .iter()
            .filter_map(moved)
            .filter(|&row| both(row))
            .count()
            >= 7
    };
    if moves("sparc_i", "sparc_o") {
        Some(Window::Opens)
    } else {
        moves("sparc_o", "sparc_i").then_some(Window::Closes)
    }
}

/// [`effects`] of an instruction of a function with a register window. The
/// result its caller finds in %o0 is what stands in %i0, or what a `restore`
/// computes: `restore %g0, %o0, %o0` hands on what a call returned, and the
/// instruction behind a `return` writes the register of the caller.
fn in_window(all: &[Effect], schema: u32, registers: Registers, named: Option<Named>) -> Step {
    let inside = Registers {
        integer: "sparc_i0",
        ..registers
    };
    let returns = |effect: &Effect| matches!(effect, Effect::RegisterReturn { .. });
    match windows(all) {
        None if all.iter().any(returns) => effects(all, schema, registers, named),
        None => effects(all, schema, inside, named),
        Some(Window::Opens) => Step::new(Flow::On),
        Some(Window::Closes) => {
            let mut step = Step::new(Flow::On);
            let result = all.iter().rev().find_map(|effect| match effect {
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    ..
                } if slice.root == registers.integer => Some(value),
                _ => None,
            });
            match result.and_then(unchanged) {
                Some("sparc_i0") => {}
                Some("sparc_o0") => step.reads = left::INTEGER,
                _ if result.is_some() => step.writes = left::INTEGER,
                _ => {}
            }
            step
        }
    }
}

/// The register that a value is, also as the sum of it and zero.
fn unchanged(value: &Value) -> Option<&str> {
    let zero = |value: &Value| matches!(value, Value::Constant { value: 0, .. });
    match value {
        Value::Read { location } => match &**location {
            Location::Register { slice } => Some(slice.root.as_str()),
            Location::Memory { .. } => None,
        },
        Value::Binary {
            op: BinaryOp::Add,
            left,
            right,
            ..
        } if zero(left) => unchanged(right),
        Value::Binary {
            op: BinaryOp::Add,
            left,
            right,
            ..
        } if zero(right) => unchanged(left),
        _ => None,
    }
}

/// What the effects of an instruction do with the result registers. One that
/// is not modeled may read all of them, unless its fields name the
/// floating-point registers it uses (`named`).
fn effects(all: &[Effect], schema: u32, registers: Registers, named: Option<Named>) -> Step {
    const ALL: u8 = left::FLOAT | left::SECOND | left::INTEGER | left::FLAGS;
    let bit = |variable: &Read<'_>| match variable {
        Read::Root(root) => registers.bit(root),
        Read::Variable(Variable::Register { root }) => registers.bit(root),
        Read::Variable(Variable::Flags | Variable::Nzcv) => left::FLAGS,
        Read::Variable(_) => 0,
    };
    let mut step = Step::new(Flow::On);
    for effect in all {
        let (mut reads, mut writes) = (0, 0);
        let halves = registers.arm32.then(|| halves(effect, registers));
        let apart = halves.as_ref().and_then(|halves| halves.reads.as_ref());
        let effect = apart.unwrap_or(effect);
        match effect {
            // The walk asks about the callee.
            Effect::Call { .. } | Effect::AbiCall { .. } => continue,
            _ if copies_to_itself(effect) => continue,
            _ if registers.hidden.is_some() && is_transfer(effect) => continue,
            Effect::Opaque { .. } | Effect::BoundedOpaque { .. } if named.is_some() => {}
            // Its fields name no floating-point register.
            Effect::Opaque { .. } | Effect::BoundedOpaque { .. } if registers.hidden.is_some() => {
                reads = ALL & !(left::FLOAT | left::SECOND);
            }
            Effect::Opaque { .. } | Effect::BoundedOpaque { .. } => {
                reads = ALL;
                step.opaque = true;
            }
            _ => {
                if let Some((read, written)) = effect_variables(effect, schema) {
                    let merged = merged(effect);
                    for variable in read {
                        if !matches!((&variable, merged), (Variable::Register { root }, Some(slice))
                            if *root == slice.root)
                        {
                            reads |= bit(&Read::Variable(variable));
                        }
                    }
                    for variable in written {
                        writes |= bit(&Read::Variable(variable));
                    }
                } else {
                    let mut read = |variable: Read<'_>| reads |= bit(&variable);
                    let mut write = |variable: Read<'_>| writes |= bit(&variable);
                    if native_arm_effect_variables(effect, &mut read, &mut write).is_none() {
                        reads = ALL;
                        step.opaque = true;
                    }
                }
            }
        }
        let mut scalar = 0;
        if let Some(halves) = &halves {
            writes |= halves.writes;
            scalar = halves.width;
            if reads & left::FLOAT != 0 && halves.read != 0 {
                reads = reads & !left::FLOAT | halves.read;
            }
        }
        // An effect behind another one of the instruction sees what that wrote.
        step.reads |= reads & !step.writes;
        step.writes |= writes;
        if writes & left::FLOAT != 0 {
            step.width = if registers.arm32 {
                scalar
            } else {
                width(effect)
            };
        }
        let (taken, moves) = registers.taken(effect);
        step.taken |= taken;
        step.moves |= moves;
    }
    if let Some(named) = named {
        step.reads |= if named.reads { left::FLOAT } else { 0 };
        step.writes |= if named.writes { left::FLOAT } else { 0 };
    }
    // Both words of D0, one after the other.
    if registers.arm32 && step.taken & left::SINGLE != 0 && step.reads & left::SECOND != 0 {
        step.taken = left::DOUBLE;
    }
    step
}

/// What an effect of ARM32 code does with the two words of D0.
struct Halves {
    /// The effect with another destination where that is one of them: a write
    /// of one word is no read of the other.
    reads: Option<Effect>,
    writes: u8,
    /// The width of the scalar it writes.
    width: u8,
    /// The words it reads, where the slices are known.
    read: u8,
}

fn halves(effect: &Effect, registers: Registers) -> Halves {
    let word = |slice: &RegisterSlice| match (slice.low_bit, slice.bits) {
        (32, 32) => (left::SECOND, 0),
        (0, 32) => (left::FLOAT, left::SINGLE),
        _ => (left::FLOAT, left::DOUBLE),
    };
    let mut found = Halves {
        reads: None,
        writes: 0,
        width: 0,
        read: 0,
    };
    let destination = match effect {
        Effect::Write {
            destination: Location::Register { slice },
            ..
        } => Some(slice),
        Effect::Arm32Float { destination, .. } => destination.as_ref(),
        _ => None,
    };
    if let Some(slice) = destination.filter(|slice| *slice.root == *registers.float) {
        (found.writes, found.width) = word(slice);
        let mut other = effect.clone();
        if let Effect::Write {
            destination: Location::Register { slice },
            ..
        }
        | Effect::Arm32Float {
            destination: Some(slice),
            ..
        } = &mut other
        {
            slice.root = "arm_d31".into();
        }
        found.reads = Some(other);
    }
    let (values, more): (&[Value], &[Value]) = match effect {
        Effect::Write { value, .. } => (std::slice::from_ref(value), &[]),
        Effect::Arm32Float { operands, .. } => (operands, &[]),
        Effect::StoreWords32 { values, .. } => (values, &[]),
        Effect::StorePair { first, second, .. } => {
            (std::slice::from_ref(first), std::slice::from_ref(second))
        }
        _ => (&[], &[]),
    };
    let own = values.iter().chain(more).filter_map(read_slice);
    for slice in own.filter(|slice| *slice.root == *registers.float) {
        found.read |= word(slice).0;
    }
    found
}

/// The register slice a value is, but for an extension with zeros.
fn read_slice(value: &Value) -> Option<&RegisterSlice> {
    let value = match value {
        Value::Extend {
            value,
            signed: false,
            ..
        } => value.as_ref(),
        value => value,
    };
    match value {
        Value::Read { location } => match location.as_ref() {
            Location::Register { slice } => Some(slice),
            Location::Memory { .. } => None,
        },
        _ => None,
    }
}

impl Registers {
    fn bit(&self, root: &str) -> u8 {
        if root == self.float {
            left::FLOAT
        } else if root == self.integer {
            left::INTEGER
        } else if root == self.second {
            left::SECOND
        } else {
            0
        }
    }
}

impl Registers {
    /// The scalar width in which an effect reads the floating-point result
    /// register, and whether it only moves that register, or stores another
    /// of the kind ([`Step::moves`]).
    fn taken(&self, effect: &Effect) -> (u8, u8) {
        let of = |operands: &[Value]| {
            let slices = operands.iter().filter_map(read_slice);
            let own = slices.filter(|slice| *slice.root == *self.float && slice.low_bit == 0);
            own.fold(0, |found, slice| found | scalar(slice.bits.into()))
        };
        match effect {
            Effect::Write {
                destination, value, ..
            } => match read_slice(value) {
                // The upper word of D0, next to the lower one.
                Some(slice) if *slice.root == *self.float && slice.low_bit != 0 => {
                    (0, left::RESULT)
                }
                Some(slice) if *slice.root == *self.float => {
                    (scalar(slice.bits.into()), left::RESULT)
                }
                Some(slice)
                    if slice.root.starts_with(self.kind)
                        && matches!(destination, Location::Memory { .. }) =>
                {
                    (0, left::ANOTHER)
                }
                _ => (0, 0),
            },
            Effect::Aarch64Float { operands, .. } | Effect::Arm32Float { operands, .. } => {
                (of(operands), 0)
            }
            Effect::Aarch64FloatFixed { source, .. } => (of(std::slice::from_ref(source)), 0),
            Effect::StoreWords32 { values, .. } => self.stored(values.iter()),
            Effect::StorePair { first, second, .. } => self.stored([first, &**second].into_iter()),
            _ => (0, 0),
        }
    }
}

impl Registers {
    /// [`Self::taken`] for the words of a register list, or of one register
    /// that is stored as two words, and for a pair of them.
    fn stored<'a>(&self, values: impl Iterator<Item = &'a Value>) -> (u8, u8) {
        let mut own = 0;
        let mut others = false;
        for slice in values.filter_map(read_slice) {
            if *slice.root == *self.float {
                own |= match (slice.low_bit, slice.bits) {
                    (0, 32) => 1,
                    (0, 64) => 3,
                    (0, _) => 4,
                    _ => 2,
                };
            } else {
                others |= slice.root.starts_with(self.kind);
            }
        }
        let width = match own {
            1 => left::SINGLE,
            3 => left::DOUBLE,
            _ => 0,
        };
        let moves = bit(own != 0, left::RESULT) | bit(others, left::ANOTHER);
        (if others { 0 } else { width }, moves)
    }
}

fn scalar(bits: u16) -> u8 {
    match bits {
        32 => left::SINGLE,
        64 => left::DOUBLE,
        _ => 0,
    }
}

/// The register whose upper bits an AArch64 scalar operation takes over, only
/// under a control bit no program sets (`FPCR.NEP`), where it reads nothing
/// else of it.
fn merged(effect: &Effect) -> Option<&RegisterSlice> {
    let (from, operands) = match effect {
        Effect::Aarch64Float {
            merge_from,
            operands,
            ..
        } => (merge_from, operands.as_slice()),
        Effect::Aarch64FloatFixed {
            merge_from, source, ..
        } => (merge_from, std::slice::from_ref(source.as_ref())),
        _ => return None,
    };
    let mut read = operands.iter().filter_map(read_slice);
    let from = from.as_ref()?;
    read.all(|slice| slice.root != from.root).then_some(from)
}

fn copies_to_itself(effect: &Effect) -> bool {
    matches!(effect, Effect::Write { destination, value: Value::Read { location }, .. }
        if **location == *destination)
}

/// [`left::SINGLE`] or [`left::DOUBLE`] for an effect that writes a scalar of
/// that width to a vector register and clears the rest of it.
fn width(effect: &Effect) -> u8 {
    let bits = match effect {
        Effect::Write {
            value:
                Value::Extend {
                    value,
                    signed: false,
                    ..
                },
            ..
        } => direct_value_bits(value),
        Effect::Aarch64Float { bits, .. } => Some(*bits),
        Effect::Aarch64FloatFixed { floating_bits, .. } => Some(*floating_bits),
        // FNMUL, as `arm_vectors::a64_gap` has it.
        Effect::Write {
            value:
                Value::Binary {
                    op: BinaryOp::Multiply,
                    bits,
                    ..
                },
            ..
        } => Some(*bits),
        _ => None,
    };
    bits.map_or(0, scalar)
}

#[cfg(test)]
mod tests {
    use super::super::super::super::profile;
    use super::*;

    /// `effects` of an AArch64 instruction: the registers read and written,
    /// and the width of what is left in V0.
    fn aarch64(word: u32) -> (u8, u8, u8) {
        let graph = super::super::super::super::system_float_values_tests::graph(
            "elf",
            "aarch64",
            0x1000,
            &[(&[&word.to_le_bytes()], &[])],
        );
        let ir = crate::ir::lift_function_for_profile(&graph, profile::current());
        let registers = Registers {
            integer: "x0",
            float: "v0",
            second: "v1",
            kind: "v",
            arm32: false,
            hidden: None,
        };
        let lifted = &ir.blocks[0].instructions[0];
        let gap = arm_vectors::a64_gap(lifted);
        let own = gap.as_ref().unwrap_or(&lifted.effects);
        let step = effects(own, ir.schema_version, registers, None);
        assert!(!step.opaque, "{word:x}");
        (step.reads, step.writes, step.width)
    }

    /// What was not read because of the bound counts for the question that met
    /// it, and for no later one.
    #[test]
    fn an_answer_that_met_the_bound_is_not_kept() {
        let file = include_bytes!("../../../../tests/fixtures/float_results/handed_on.a64");
        let image = Image::open_snapshot_bytes("handed_on.a64".as_ref(), file[..].into()).unwrap();
        let symbols = image.function_symbols(1 << 10).unwrap().entries;
        let entry = |name| {
            let mut symbols = symbols.values();
            let symbol = symbols.find(|symbol| symbol.name.as_deref() == Some(name));
            symbol.unwrap().address
        };
        let links = Links {
            pairs: true,
            exported: &|_| false,
            stubs: &|_| Vec::new(),
            takes: &|_, _| None,
            returns: &|_| None,
            own: &|_| None,
            leaves: &|_, _| true,
            named: &|_| true,
            untaken: &|_, _, _| false,
        };
        let ask = |known: &Known, most, name| {
            let code = Graphs {
                image: &image,
                analysis: AnalysisProfile::Current,
                registers: Registers::of(&image).unwrap(),
                known,
                lifted: &LiftedCallees::default(),
                functions: RefCell::default(),
                most,
                full: Cell::new(false),
                branches: &|| None,
            };
            let answer = left::sets_beside(&code, entry(name), &links);
            (answer, code.full())
        };
        let callers = ["calls_inner", "calls_deeper", "calls_either"];
        let alone = |name| ask(&Known::default(), MAX_FUNCTIONS, name);
        assert!(alone("calls_inner").0.unwrap().float().is_some());
        for most in 1..4 {
            let known = Known::default();
            let met = callers.map(|name| ask(&known, most, name).1);
            assert_eq!(met[0], most == 1);
            for name in callers {
                let after = ask(&known, MAX_FUNCTIONS, name);
                assert_eq!(after, alone(name), "{name} after {most}");
            }
        }
    }

    /// `return f(a, b);` as a jump, where `f` computes the two parts of a
    /// structure and FNMUL gives the first one.
    #[test]
    fn a_result_of_fnmul_is_one_the_jump_hands_on() {
        use super::super::super::super::shared_returns_tests::{BASE, CODE, Cpu, elf};
        let code = [
            0x1400_0002u32, // b f
            0xd503_201f,    // nop
            0x1e60_4003,    // f: fmov d3, d0
            0x1e61_8840,    // fnmul d0, d2, d1
            0x1e63_0841,    // fmul d1, d2, d3
            0xd65f_03c0,    // ret
        ];
        let bytes = code.map(u32::to_le_bytes).concat();
        let file = elf(Cpu::Aarch64, &bytes);
        let image = Image::open_snapshot_bytes("fnmul.elf".as_ref(), file.into()).unwrap();
        let known = Known::default();
        let code = Graphs {
            image: &image,
            analysis: AnalysisProfile::Current,
            registers: Registers::of(&image).unwrap(),
            known: &known,
            lifted: &LiftedCallees::default(),
            functions: RefCell::default(),
            most: MAX_FUNCTIONS,
            full: Cell::new(false),
            branches: &|| None,
        };
        let links = Links {
            pairs: true,
            exported: &|_| false,
            stubs: &|_| Vec::new(),
            takes: &|_, _| None,
            returns: &|_| None,
            own: &|_| None,
            leaves: &|_, _| true,
            named: &|_| true,
            untaken: &|_, _, _| false,
        };
        let beside = left::sets_beside(&code, u64::from(BASE + CODE), &links);
        let handed = left::handed(&beside, true);
        assert_eq!(handed, Some(FloatResult::MayBeTwo), "{beside:?}");
    }

    /// A branch around an instruction and the instruction have places of their
    /// own, in Thumb code as well, where the lowest bit of a place is set.
    #[test]
    fn an_instruction_under_a_condition_is_not_the_branch_in_front_of_it() {
        // How far inside the instruction its block starts, and its size.
        for (mode, inside, size) in [(ArmMode::Arm, 2, 4), (ArmMode::Thumb, 1, 2)] {
            let instruction = |size, effects| InstructionIr {
                address: 0x1000,
                size,
                bytes: "".into(),
                status: crate::ir::LiftStatus::Exact,
                effects,
                pe_import: None,
            };
            let (body, join) = (0x1000 + u64::from(inside), 0x1000 + u64::from(size));
            let around = Effect::Arm32Branch {
                target: body,
                condition: crate::ir::Arm32Condition::Nzcv { code: 0 },
            };
            let cut = [
                IrBlock {
                    start: 0x1000,
                    successors: vec![body, join],
                    instructions: vec![instruction(inside, vec![around])],
                },
                IrBlock {
                    start: body,
                    successors: vec![join],
                    instructions: vec![instruction(size, Vec::new())],
                },
            ];
            let rows = under_a_condition(&cut);
            let (branch, Ways::Two(taken, other)) = &rows[&0] else {
                panic!("{mode:?}: the branch has two ways");
            };
            let (instruction, Ways::One(behind)) = &rows[&1] else {
                panic!("{mode:?}: the instruction has one way");
            };
            assert_eq!((taken, other, behind), (instruction, &join, &join));
            assert_ne!(
                place((*branch, mode)),
                place((*instruction, mode)),
                "{mode:?}"
            );
        }
    }

    /// The old value of the register an operation writes is no operand of it.
    #[test]
    fn an_aarch64_operation_reads_its_operands_alone() {
        use left::{DOUBLE, FLOAT, INTEGER, SECOND, SINGLE};
        for (word, reads, width) in [
            (0x1e61_2820, SECOND, DOUBLE),         // fadd d0, d1, d1
            (0x1e60_2800, FLOAT, DOUBLE),          // fadd d0, d0, d0
            (0x1e61_2800, FLOAT | SECOND, DOUBLE), // fadd d0, d0, d1
            (0x1f41_0420, SECOND, DOUBLE),         // fmadd d0, d1, d1, d1
            (0x1e21_0820, SECOND, SINGLE),         // fmul s0, s1, s1
            (0x1e60_c020, SECOND, DOUBLE),         // fabs d0, d1
            (0x1e62_4020, SECOND, SINGLE),         // fcvt s0, d1
            (0x1e62_0000, INTEGER, DOUBLE),        // scvtf d0, w0
            (0x9e23_0000, INTEGER, SINGLE),        // ucvtf s0, x0
            (0x1e61_8840, SECOND, DOUBLE),         // fnmul d0, d2, d1
            (0x1e20_8820, FLOAT | SECOND, SINGLE), // fnmul s0, s1, s0
        ] {
            assert_eq!(aarch64(word), (reads, FLOAT, width), "{word:x}");
        }
    }
}
