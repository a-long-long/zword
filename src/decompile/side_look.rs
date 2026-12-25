//! Whether the instructions of an x86 function say by themselves that it does
//! nothing with the registers its convention passes nothing in. For AArch64 see
//! [`aarch64`].
//!
//! `StoredReads::side_registers` tells a caller which of them a function reads
//! as it was called, and which it leaves changed. Nearly every function does
//! neither: it saves the registers it must preserve, and gives them back. That
//! can be seen in its instructions, for a small part of what the analysis of
//! its body costs. [`nothing`] is certain only when it says yes; anything that
//! is not plain is left to that analysis.

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register, UsedRegister,
};
use smallvec::SmallVec;

use super::id_hash::InputMap;
use crate::image::Image;
use crate::ir::CallConvention;

/// Instructions looked at, those looked at again included.
const MAX_INSTRUCTIONS: usize = 1200;
/// Bytes read at once.
const BYTES: usize = 256;
const MAX_HELPER_BYTES: usize = 192;
/// The number of the stack pointer.
const STACK: usize = 4;

/// What a register may hold, as bits: what it held at the entry,
const ENTRY: u8 = 1;
/// a value of the function,
const NEW: u8 = 2;
/// an address in its frame,
const FRAME: u8 = 4;
/// what an instruction took from the stack, where it was saved or may have
/// been,
const TAKEN: u8 = 8;
/// or what one loaded from a place there that is not known.
const LOADED: u8 = 16;

/// A place on the stack: its distance from where the stack pointer stood at
/// the entry, or behind an instruction that far from the entry. What 32-bit
/// code calls may take its arguments from the stack, and nothing is known then
/// of the places above.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Spot {
    since: u32,
    at: i32,
}

impl Spot {
    const ENTRY: Self = Self { since: 0, at: 0 };

    fn moved(self, by: i32) -> Self {
        Self {
            at: self.at.wrapping_add(by),
            ..self
        }
    }
}

/// Words that 32-bit code makes room for with the push of a register, `push
/// ecx`, that one place in the code knows of.
const MAX_ROOMS: usize = 4;

/// Such a word: a call would take it for an argument unless a saved register
/// lies `below` it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Room {
    spot: Spot,
    below: bool,
}

/// The registers of one place in the code. `low` has the bytes of a register
/// at its lower end that were written alone on every way, and `part` the
/// registers of which such bytes were written on one. `spots` says which
/// address of the stack a register holds, where that is known.
#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    held: [u8; 16],
    low: [u8; 16],
    part: u16,
    spots: [Option<Spot>; 16],
    /// The words where a pushed register still stands, and whether there are
    /// more of them.
    rooms: [Option<Room>; MAX_ROOMS],
    crowded: bool,
}

impl State {
    /// With what `other` may hold as well. Whether that is anything new.
    fn join(&mut self, other: &Self) -> bool {
        let before = *self;
        for place in 0..16 {
            self.held[place] |= other.held[place];
            self.low[place] = self.low[place].min(other.low[place]);
            if self.spots[place] != other.spots[place] {
                self.spots[place] = None;
            }
        }
        self.part |= other.part;
        self.crowded |= other.crowded;
        for room in other.rooms.into_iter().flatten() {
            self.make_room(room);
        }
        *self != before
    }

    fn make_room(&mut self, room: Room) {
        let mut places = self.rooms.iter_mut();
        match places.find(|known| known.is_none_or(|known| known.spot == room.spot)) {
            Some(Some(known)) => known.below &= room.below,
            Some(free) => *free = Some(room),
            None => self.crowded = true,
        }
    }

    /// Whether `size` bytes from `spot` on hold a word where a register was
    /// pushed. With `fill` it no longer stands there.
    fn finds_room(&mut self, spot: Spot, size: usize, fill: bool) -> bool {
        let mut found = false;
        for place in &mut self.rooms {
            let Some(room) = *place else { continue };
            let distance = room.spot.at.wrapping_sub(spot.at);
            let inside = room.spot.since == spot.since
                && if fill {
                    distance >= 0 && distance as usize + 4 <= size
                } else {
                    distance > -4 && distance < size as i32
                };
            if inside {
                found = true;
                if fill {
                    *place = None;
                }
            }
        }
        found
    }

    /// Whether a function called here may take a pushed register for its
    /// argument. Behind the call each may have been written through its
    /// address, or is gone.
    fn gives_room(&mut self) -> bool {
        let top = self.spots[STACK];
        let rooms = std::mem::take(&mut self.rooms);
        self.crowded
            || rooms.into_iter().flatten().any(|room| {
                !room.below
                    && top.is_none_or(|top| top.since != room.spot.since || room.spot.at >= top.at)
            })
    }
}

/// The registers in question and those of them that a function preserves, by
/// their numbers.
fn asked(convention: CallConvention) -> Option<(u16, u16)> {
    use Register::*;
    let of = |registers: &[Register]| {
        let places = registers.iter().map(|register| register.number());
        places.fold(0u16, |mask, place| mask | 1 << place)
    };
    let (volatile, preserved): (&[_], &[_]) = match convention {
        CallConvention::SysvAmd64 => (&[RAX, R10, R11], &[RBX, RBP, R12, R13, R14, R15]),
        CallConvention::MicrosoftX64 => {
            (&[RAX, R10, R11], &[RBX, RBP, RSI, RDI, R12, R13, R14, R15])
        }
        CallConvention::I386(_) => (&[RAX, RCX, RDX], &[RBX, RBP, RSI, RDI]),
        _ => return Option::None,
    };
    Some((of(volatile) | of(preserved), of(preserved)))
}

/// Whether the function at `entry` certainly neither reads one of the
/// registers `entry_registers::registers` has for `convention`, nor leaves one
/// of them changed.
pub(super) fn nothing(image: &Image, entry: u64, convention: CallConvention) -> bool {
    if convention == CallConvention::Aapcs64 {
        return aarch64::nothing(image, entry);
    }
    let Some((asked, preserved)) = asked(convention) else {
        return false;
    };
    let bitness = match convention {
        CallConvention::I386(_) => 32,
        _ => 64,
    };
    // The function, and those it goes on in at its end.
    let mut entries: SmallVec<[u64; 4]> = smallvec::smallvec![entry];
    let mut seen = 0;
    let mut next = 0;
    while let Some(&entry) = entries.get(next) {
        next += 1;
        let look = Look {
            image,
            bitness,
            asked,
            preserved,
            entry,
            seen,
            tails: SmallVec::new(),
            saved: 0,
            changed: 0,
            saves: SmallVec::new(),
            loads: SmallVec::new(),
            writes: SmallVec::new(),
            helped: 0,
            helpers: SmallVec::new(),
            in_helper: false,
            switches: None,
        };
        let Some((tails, count)) = look.follow() else {
            return false;
        };
        seen = count;
        for to in tails {
            if !entries.contains(&to) {
                entries.push(to);
            }
        }
    }
    true
}

/// Whether the instructions in front of the first jump or call of the function
/// at `entry` certainly read a register that it must preserve as it got it:
/// one goes to memory through it, or compares it. The parts of a function that
/// a compiler puts elsewhere do. For x86-64 only.
pub(super) fn reads(image: &Image, entry: u64, convention: CallConvention) -> bool {
    let (CallConvention::SysvAmd64 | CallConvention::MicrosoftX64) = convention else {
        return false;
    };
    let Some((_, preserved)) = asked(convention) else {
        return false;
    };
    let mut buffer = [0; BYTES];
    let Ok(bytes) = image.read_code_into(entry, &mut buffer) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(64, bytes, entry, DecoderOptions::NONE);
    let mut factory = InstructionInfoFactory::new();
    // The registers that still hold what they held at the entry.
    let mut kept = preserved;
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() || instruction.flow_control() != FlowControl::Next {
            return false;
        }
        let is_kept =
            |register: Register| general(register).is_some_and(|place| kept & 1 << place != 0);
        let compared = |operand| {
            instruction.op_kind(operand) == OpKind::Register
                && is_kept(instruction.op_register(operand))
        };
        let is_used = match instruction.mnemonic() {
            Mnemonic::Lea | Mnemonic::Nop => false,
            Mnemonic::Cmp | Mnemonic::Test if compared(0) || compared(1) => true,
            _ => {
                instruction.op_kinds().any(|kind| kind == OpKind::Memory)
                    && (is_kept(instruction.memory_base()) || is_kept(instruction.memory_index()))
            }
        };
        if is_used {
            return true;
        }
        for one in factory.info(&instruction).used_registers() {
            if !matches!(one.access(), OpAccess::Read | OpAccess::CondRead)
                && let Some(place) = general(one.register())
            {
                kept &= !(1 << place);
            }
        }
    }
    false
}

struct Look<'a> {
    image: &'a Image,
    bitness: u32,
    asked: u16,
    preserved: u16,
    entry: u64,
    /// The instructions looked at.
    seen: usize,
    /// The functions it goes to with everything given back, as at a return.
    tails: SmallVec<[u64; 4]>,
    /// The preserved registers it puts into its frame.
    saved: u16,
    /// The registers that it writes.
    changed: u16,
    /// Where it puts which register as it got it.
    saves: SmallVec<[(Spot, usize); 8]>,
    /// The places it reads something else from,
    loads: SmallVec<[Spot; 8]>,
    /// and those it writes something else to.
    writes: SmallVec<[Spot; 8]>,
    /// The preserved registers that a helper saves for it.
    helped: u16,
    /// The functions called from 32-bit code that has such a helper, and
    /// whether they are one.
    helpers: SmallVec<[(u64, bool); 4]>,
    /// It goes through the code of one.
    in_helper: bool,
    /// Where its switches lead, see [`super::switch_targets`].
    switches: Option<Option<super::switch_targets::Switches>>,
}

impl Look<'_> {
    /// [`Self::tails`] and [`Self::seen`]; `None` where something is not
    /// certain.
    fn follow(mut self) -> Option<(SmallVec<[u64; 4]>, usize)> {
        let mut states: InputMap<u64, State> = InputMap::default();
        let mut waiting: SmallVec<[(u64, State); 4]> = SmallVec::new();
        let mut spots = [None; 16];
        spots[STACK] = Some(Spot::ENTRY);
        waiting.push((
            self.entry,
            State {
                held: [ENTRY; 16],
                low: [0; 16],
                part: 0,
                spots,
                rooms: [None; MAX_ROOMS],
                crowded: false,
            },
        ));
        let mut factory = InstructionInfoFactory::new();
        let mut instruction = Instruction::default();
        let mut buffer = [0; BYTES];
        // What the ways out leave of the registers it preserves.
        let mut left = 0u16;
        while let Some((start, mut state)) = waiting.pop() {
            // Only the places a jump leads to have a state of their own.
            match states.get_mut(&start) {
                Some(known) => {
                    if !known.join(&state) {
                        continue;
                    }
                    state = *known;
                }
                None => {
                    states.insert(start, state);
                }
            }
            if state.crowded {
                return None;
            }
            let mut address = start;
            // Nothing but padding since a call.
            let mut behind_call = false;
            // Only constants have been put anywhere yet.
            let mut leads = self.bitness == 32 && start == self.entry;
            'run: loop {
                if !self.image.is_executable_address(address) {
                    return None;
                }
                let bytes = self.image.read_code_into(address, &mut buffer).ok()?;
                let mut decoder =
                    Decoder::with_ip(self.bitness, bytes, address, DecoderOptions::NONE);
                let first = address;
                loop {
                    // The last bytes may be a part of an instruction.
                    if decoder.position() + 15 > bytes.len() && address != first {
                        continue 'run;
                    }
                    if !decoder.can_decode() || self.seen == MAX_INSTRUCTIONS {
                        return None;
                    }
                    self.seen += 1;
                    decoder.decode_out(&mut instruction);
                    if instruction.is_invalid() {
                        return None;
                    }
                    if address != start && states.contains_key(&address) {
                        waiting.push((address, state));
                        break 'run;
                    }
                    // The code of the function ends in the call, which does not
                    // return.
                    if behind_call && self.image.function_extents().contains_key(&address) {
                        break 'run;
                    }
                    behind_call &= super::first_reads::is_filler(&instruction);
                    address = instruction.next_ip();
                    self.step(&instruction, &mut factory, &mut state)?;
                    match instruction.flow_control() {
                        FlowControl::Next => leads &= puts_constant(&instruction),
                        flow @ (FlowControl::ConditionalBranch
                        | FlowControl::UnconditionalBranch) => {
                            let to = instruction.near_branch_target();
                            match self.gives_all(to, &state) {
                                Some(back) => {
                                    left |= back;
                                    self.tails.push(to);
                                }
                                None => waiting.push((to, state)),
                            }
                            if flow == FlowControl::UnconditionalBranch {
                                break 'run;
                            }
                        }
                        FlowControl::Call
                            if (leads || !self.helpers.is_empty())
                                && self.is_helper(&instruction, leads) =>
                        {
                            // What it saves goes where the constants stood.
                            if std::mem::take(&mut leads) {
                                self.writes.clear();
                            }
                            self.help(&instruction, &mut factory, &mut state)?;
                        }
                        FlowControl::Call | FlowControl::IndirectCall => {
                            leads = false;
                            behind_call = true;
                            if state.gives_room() {
                                return None;
                            }
                            self.call(&mut state);
                            if self.bitness == 32 {
                                state.spots[STACK] = Some(self.behind(&instruction));
                            }
                        }
                        // A system call, and the way Windows ends a program.
                        FlowControl::Interrupt if is_interrupt(&instruction, 0x2e) => {
                            self.call(&mut state);
                        }
                        FlowControl::Interrupt if is_interrupt(&instruction, 0x29) => break 'run,
                        // The slot of an import has an address of its own.
                        FlowControl::IndirectBranch
                            if instruction.op0_kind() == OpKind::Memory
                                && matches!(
                                    instruction.memory_base(),
                                    Register::None | Register::RIP
                                )
                                && instruction.memory_index() == Register::None =>
                        {
                            left |= self.left(&state)?;
                            break 'run;
                        }
                        FlowControl::Return => {
                            left |= self.left(&state)?;
                            break 'run;
                        }
                        FlowControl::IndirectBranch
                            if self.bitness == 64 && instruction.op0_kind() == OpKind::Register =>
                        {
                            let switches = self.switches.get_or_insert_with(|| {
                                super::switch_targets::switches(self.image, self.entry)
                            });
                            let targets = switches.as_ref()?.targets(instruction.ip())?;
                            waiting.extend(targets.iter().map(|&to| (to, state)));
                            break 'run;
                        }
                        // `int3` behind a call that does not return.
                        FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => {
                            break 'run;
                        }
                        FlowControl::Exception => break 'run,
                        _ => return None,
                    }
                }
            }
        }
        // A register that is only put on the stack is an argument there, and
        // one that comes back from the stack was saved before.
        let saved = left & !(self.saved | self.helped) == 0 && self.saved & !self.changed == 0;
        // On another way, a register may have been at the place something else
        // was read from, or something else at that of a register.
        let is_plain = self.saves.iter().all(|(spot, place)| {
            !self.loads.contains(spot)
                && (self.preserved & 1 << *place == 0 || !self.writes.contains(spot))
        });
        (saved && is_plain).then_some((self.tails, self.seen))
    }

    /// Whether `call` goes to a function that makes the frame of its caller or
    /// ends it, as `__SEH_prolog4` and `__SEH_epilog4` do: one block without
    /// calls. The first of them stands at the start of a function (`leads`).
    fn is_helper(&mut self, call: &Instruction, leads: bool) -> bool {
        if call.op0_kind() != OpKind::NearBranch32 {
            return false;
        }
        let target = call.near_branch_target();
        if let Some(&(_, known)) = self.helpers.iter().find(|(known, _)| *known == target) {
            return known;
        }
        let mut frames = false;
        let found = self.straight(target, |instruction| {
            let own = |register| general(register) == Some(Register::RBP.number());
            let named = instruction.op0_kind() == OpKind::Register;
            frames |= match instruction.mnemonic() {
                Mnemonic::Lea => own(instruction.op0_register()),
                Mnemonic::Mov => {
                    let to = instruction.op0_register();
                    let ends = general(to) == Some(STACK) && own(instruction.op1_register());
                    named && (own(to) || ends)
                }
                Mnemonic::Leave => true,
                _ => false,
            };
            Some(())
        });
        let found = found.is_some() && frames;
        if found || !leads {
            self.helpers.push((target, found));
        }
        found
    }

    /// `each` of the instructions from `start` to a return, where nothing but
    /// these is between.
    fn straight(&self, start: u64, mut each: impl FnMut(&Instruction) -> Option<()>) -> Option<()> {
        let mut buffer = [0; MAX_HELPER_BYTES];
        let bytes = self.image.read_code_into(start, &mut buffer).ok()?;
        let mut decoder = Decoder::with_ip(self.bitness, bytes, start, DecoderOptions::NONE);
        while decoder.can_decode() {
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                return None;
            }
            match instruction.flow_control() {
                FlowControl::Next => each(&instruction)?,
                FlowControl::Return => return Some(()),
                _ => return None,
            }
        }
        None
    }

    /// Goes through the code of the helper that `call` calls, as if it stood
    /// there.
    fn help(
        &mut self,
        call: &Instruction,
        factory: &mut InstructionInfoFactory,
        state: &mut State,
    ) -> Option<()> {
        let word = self.bitness as i32 / 8;
        let top = state.spots[STACK].unwrap_or(self.behind(call));
        state.spots[STACK] = Some(top.moved(-word));
        let mut code: SmallVec<[Instruction; 32]> = SmallVec::new();
        self.straight(call.near_branch_target(), |instruction| {
            code.push(*instruction);
            Some(())
        })?;
        self.in_helper = true;
        for instruction in &code {
            self.step(instruction, factory, state)?;
        }
        self.in_helper = false;
        state.spots[STACK] = state.spots[STACK].map(|top| top.moved(word));
        Some(())
    }

    /// Where the stack pointer stands behind `instruction`.
    fn behind(&self, instruction: &Instruction) -> Spot {
        Spot {
            since: instruction.next_ip().wrapping_sub(self.entry) as u32,
            at: 0,
        }
    }

    /// What a function called leaves of the registers.
    fn call(&self, state: &mut State) {
        for place in places(self.asked & !self.preserved) {
            state.held[place] = NEW;
            state.low[place] = 0;
            state.spots[place] = None;
        }
    }

    /// [`Self::left`] where the jump to `to` goes to the start of another
    /// function with the stack as it was.
    fn gives_all(&self, to: u64, state: &State) -> Option<u16> {
        let is_other = to != self.entry
            && state.spots[STACK] == Some(Spot::ENTRY)
            && self.image.function_extents().contains_key(&to);
        is_other.then(|| self.left(state)).flatten()
    }

    /// The preserved registers that come from the stack at a way out. `None`
    /// if one holds something else than it did, or may.
    fn left(&self, state: &State) -> Option<u16> {
        let mut back = 0;
        for place in places(self.preserved) {
            let held = state.held[place];
            if held & (NEW | FRAME) != 0 || state.part & 1 << place != 0 {
                return None;
            }
            if held & (TAKEN | LOADED) != 0 {
                back |= 1 << place;
            }
        }
        Some(back)
    }

    /// The place on the stack that the memory operand of `instruction` is at:
    /// `None` where it is not on the stack, and `Some(None)` where it is not
    /// known which one.
    fn operand(&self, instruction: &Instruction, state: &State) -> Option<Option<Spot>> {
        let base = general(instruction.memory_base())?;
        if base != STACK && state.held[base] != FRAME {
            return None;
        }
        if instruction.memory_index() != Register::None {
            return Some(None);
        }
        let distance = instruction.memory_displacement64() as i32;
        Some(state.spots[base].map(|spot| spot.moved(distance)))
    }

    /// What a load from `spot` into the register `place` brings. `None` for
    /// the value of another one.
    fn loaded(&mut self, spot: Option<Spot>, place: Option<usize>, otherwise: u8) -> Option<u8> {
        let Some(spot) = spot.filter(|spot| spot.since == 0 || spot.at < 0) else {
            return Some(otherwise);
        };
        let mut saves = self.saves.iter().filter(|(save, _)| *save == spot);
        let Some(&(_, first)) = saves.next() else {
            if !self.in_helper {
                note(&mut self.loads, spot);
            }
            return Some(NEW);
        };
        (Some(first) == place && saves.next().is_none()).then_some(TAKEN)
    }

    /// Moves the stack pointer as `instruction` does, which gives it the
    /// address of `spot` or none that is known.
    fn move_stack(&self, instruction: &Instruction, state: &mut State, spot: Option<Spot>) {
        let behind = self.behind(instruction);
        let own = |register: Register| register.is_gpr() && general(register) == Some(STACK);
        let constant = constant_operand(instruction).map(|value| value as i32);
        let is_own = own(instruction.op0_register());
        let by = match (instruction.mnemonic(), constant) {
            (Mnemonic::Cmp | Mnemonic::Test, _) => return,
            (Mnemonic::Mov | Mnemonic::Lea, _) if is_own && spot.is_some() => {
                state.spots[STACK] = spot;
                return;
            }
            (Mnemonic::Sub, Some(by)) if is_own => by.wrapping_neg(),
            (Mnemonic::Add, Some(by)) if is_own => by,
            _ if is_own || own(instruction.op1_register()) && is_exchange(instruction) => {
                state.spots[STACK] = Some(behind);
                return;
            }
            _ => instruction.stack_pointer_increment(),
        };
        if by != 0 {
            let spot = state.spots[STACK].unwrap_or(behind).moved(by);
            // Nothing is known of what stands above where the count began.
            let is_known = spot.since == 0 || spot.at <= 0;
            state.spots[STACK] = Some(if is_known { spot } else { behind });
        }
    }

    /// What `instruction` does to the registers.
    fn step(
        &mut self,
        instruction: &Instruction,
        factory: &mut InstructionInfoFactory,
        state: &mut State,
    ) -> Option<()> {
        if self.is_padding(instruction) {
            return Some(());
        }
        let in_memory = instruction.op_kinds().any(|kind| kind == OpKind::Memory);
        let operand = in_memory
            .then(|| self.operand(instruction, state))
            .flatten();
        let is_push = instruction.mnemonic() == Mnemonic::Push;
        if is_push {
            self.move_stack(instruction, state, None);
        }
        // The place this puts something in.
        let put = match instruction.mnemonic() {
            Mnemonic::Push => state.spots[STACK],
            Mnemonic::Mov if instruction.op0_kind() == OpKind::Memory => operand.flatten(),
            _ => None,
        };
        let saves = match instruction.mnemonic() {
            Mnemonic::Push if instruction.op0_kind() == OpKind::Register => {
                Some(instruction.op0_register())
            }
            Mnemonic::Mov
                if instruction.op0_kind() == OpKind::Memory
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.memory_index() == Register::None
                    && operand.is_some() =>
            {
                Some(instruction.op1_register())
            }
            _ => None,
        };
        let saves = saves.filter(|register| register.size() * 8 == self.bitness as usize);
        let saves = saves.and_then(general);
        // `push ecx` makes room for a local, or gives an argument: see `Room`.
        let makes_room = self.bitness == 32
            && is_push
            && put.is_some_and(|spot| spot.since == 0)
            && saves.is_some_and(|place| {
                (self.asked & !self.preserved) & 1 << place != 0
                    && state.held[place] == ENTRY
                    && state.part & 1 << place == 0
            });
        if let Some(place) = saves.filter(|&place| self.asked & 1 << place != 0)
            && state.held[place] & (ENTRY | TAKEN) != 0
            && !makes_room
        {
            let saved = 1 << place & self.preserved;
            if self.in_helper {
                self.helped |= saved;
            } else {
                self.saved |= saved;
            }
            if is_push && saved != 0 {
                let rooms = state.rooms.iter_mut().flatten();
                rooms.for_each(|room| room.below = true);
            }
            let spot = put?;
            note(&mut self.saves, (spot, place));
            // On one of the ways here it is no longer what it was.
            if state.held[place] & (NEW | FRAME) != 0 || state.part & 1 << place != 0 {
                note(&mut self.writes, spot);
            }
        } else if let Some(spot) = put
            && !self.in_helper
        {
            note(&mut self.writes, spot);
        }
        if let Some(spot) = put.filter(|_| makes_room) {
            state.make_room(Room { spot, below: false });
        }
        // `mov` and `pop` are looked at below.
        if let Some(spot) = operand.flatten()
            && !matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Lea)
            && !self.in_helper
        {
            note(&mut self.loads, spot);
        }
        if self.bitness == 32 && instruction.mnemonic() != Mnemonic::Lea {
            let read = match instruction.mnemonic() {
                Mnemonic::Pop => state.spots[STACK],
                _ => operand.flatten(),
            };
            let size = match instruction.mnemonic() {
                Mnemonic::Pop => 4,
                _ => instruction.memory_size().size(),
            };
            if let Some(spot) = read
                && state.finds_room(spot, size, fills(instruction))
                && !fills(instruction)
            {
                return None;
            }
        }
        // A pushed register keeps the stack of 64-bit code aligned.
        let aligns = self.bitness == 64 && is_push;
        // `or eax, -1` and `and eax, 0` load a constant, and `sbb eax, eax`
        // gives a carry alone.
        let loads = match instruction.mnemonic() {
            Mnemonic::Sbb => {
                instruction.op1_kind() == OpKind::Register
                    && instruction.op0_register() == instruction.op1_register()
            }
            Mnemonic::Or => constant_operand(instruction) == Some(-1),
            Mnemonic::And => constant_operand(instruction) == Some(0),
            _ => false,
        };
        let written = general(instruction.op0_register());
        // Of `cmove eax, ecx` only ECX is read.
        let moves_or_keeps =
            instruction.condition_code() != ConditionCode::None && instruction.op_count() == 2;
        let keeps = moves_or_keeps && general(instruction.op1_register()) != written;
        let moves = matches!(
            instruction.mnemonic(),
            Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Pop | Mnemonic::Leave
        );
        // The value it brings, and the place on the stack that is.
        let mut spot = None;
        let new = match instruction.mnemonic() {
            Mnemonic::Pop => {
                let top = state.spots[STACK];
                self.loaded(top, written, TAKEN)?
            }
            Mnemonic::Leave => {
                let frame = Register::RBP.number();
                let spot = state.spots[frame].filter(|_| state.held[frame] == FRAME);
                let word = self.bitness as i32 / 8;
                state.spots[STACK] = spot.map(|spot| spot.moved(word));
                self.loaded(spot, Some(frame), TAKEN)?
            }
            Mnemonic::Mov if instruction.op1_kind() == OpKind::Memory => match operand {
                Some(from) => self.loaded(from, written, LOADED)?,
                None => NEW,
            },
            Mnemonic::Mov if instruction.op1_kind() == OpKind::Register => {
                let from = general(instruction.op1_register());
                match from.filter(|&from| from == STACK || state.held[from] == FRAME) {
                    Some(from) => {
                        spot = state.spots[from];
                        FRAME
                    }
                    None => NEW,
                }
            }
            Mnemonic::Lea => match operand {
                Some(place) if instruction.memory_index() == Register::None => {
                    spot = place;
                    FRAME
                }
                _ => NEW,
            },
            _ => NEW,
        };
        let is_call = matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        );
        if !is_push && !is_call && instruction.mnemonic() != Mnemonic::Leave {
            self.move_stack(instruction, state, spot);
        }
        let info = factory.info(instruction);
        let used: &[UsedRegister] = info.used_registers();
        for one in used {
            let Some((place, size)) = self.place(one.register()) else {
                continue;
            };
            let reads = !matches!(one.access(), OpAccess::Write | OpAccess::CondWrite)
                && !((keeps || loads) && written == Some(place));
            let saved =
                saves == Some(place) && (aligns || makes_room || self.preserved & 1 << place != 0);
            if reads && !saved {
                let low = usize::from(state.low[place]);
                if state.held[place] & (ENTRY | TAKEN) != 0 && (low == 0 || size > low) {
                    return None;
                }
            }
        }
        for one in used {
            let Some((place, size)) = self.place(one.register()) else {
                continue;
            };
            let conditional = match one.access() {
                OpAccess::Read | OpAccess::CondRead => continue,
                OpAccess::CondWrite | OpAccess::ReadCondWrite => true,
                _ => moves_or_keeps,
            };
            let new = if moves { new } else { NEW };
            if new & (NEW | FRAME) != 0 {
                self.changed |= 1 << place;
            }
            state.part |= 1 << place;
            if conditional {
                state.held[place] |= NEW;
            } else if size < 4 {
                // The upper byte of the low half says nothing about the lower.
                let high = matches!(
                    one.register(),
                    Register::AH | Register::BH | Register::CH | Register::DH
                );
                if !high {
                    state.low[place] = state.low[place].max(size as u8);
                }
            } else {
                state.held[place] = new;
                state.low[place] = 0;
                state.part &= !(1 << place);
                state.spots[place] = spot.filter(|_| new == FRAME);
            }
        }
        Some(())
    }

    /// The number of a register in question, and how many bytes of it are
    /// named.
    fn place(&self, register: Register) -> Option<(usize, usize)> {
        let place = general(register)?;
        (self.asked & 1 << place != 0).then(|| (place, register.size()))
    }

    /// `mov edi, edi`, `lea esi, [esi+0]` and `nop [eax+eax]` do nothing.
    fn is_padding(&self, instruction: &Instruction) -> bool {
        let whole = instruction.op0_register().size() * 8 == self.bitness as usize;
        match instruction.mnemonic() {
            Mnemonic::Nop | Mnemonic::Endbr32 | Mnemonic::Endbr64 => true,
            Mnemonic::Mov | Mnemonic::Xchg => {
                instruction.op0_kind() == OpKind::Register
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.op0_register() == instruction.op1_register()
                    && whole
            }
            Mnemonic::Lea => {
                instruction.memory_base() == instruction.op0_register()
                    && instruction.memory_index() == Register::None
                    && instruction.memory_displacement64() == 0
                    && whole
            }
            _ => false,
        }
    }
}

/// Adds `one` to `all` if it is not among them.
fn note<T: Copy + PartialEq>(all: &mut SmallVec<[T; 8]>, one: T) {
    if !all.contains(&one) {
        all.push(one);
    }
}

/// Whether it puts a constant on the stack or in EAX.
fn puts_constant(instruction: &Instruction) -> bool {
    let kind = match instruction.mnemonic() {
        Mnemonic::Push => instruction.op0_kind(),
        Mnemonic::Mov if instruction.op0_register() == Register::EAX => instruction.op1_kind(),
        _ => return false,
    };
    !matches!(kind, OpKind::Register | OpKind::Memory)
}

/// Whether it writes its operand in memory and does not read it.
fn fills(instruction: &Instruction) -> bool {
    use Mnemonic::*;
    if instruction.op0_kind() != OpKind::Memory {
        return false;
    }
    match instruction.mnemonic() {
        Mov | Movd | Movq | Movss | Movsd | Movlps | Movlpd | Movups | Movupd | Movaps | Movapd
        | Movdqu | Movdqa | Fst | Fstp | Fist | Fistp | Fisttp => true,
        And => constant_operand(instruction) == Some(0),
        Or => constant_operand(instruction) == Some(-1),
        _ => false,
    }
}

fn is_exchange(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Xchg | Mnemonic::Xadd)
}

fn is_interrupt(instruction: &Instruction, number: u8) -> bool {
    instruction.mnemonic() == Mnemonic::Int && instruction.immediate8() == number
}

/// The number of the general register that `register` is a part of.
fn general(register: Register) -> Option<usize> {
    let whole = register.full_register();
    whole.is_gpr64().then(|| whole.number())
}

/// The value of the immediate operand of `instruction`, extended with its
/// sign.
fn constant_operand(instruction: &Instruction) -> Option<i64> {
    match instruction.op1_kind() {
        OpKind::Immediate8 => Some(i64::from(instruction.immediate8() as i8)),
        OpKind::Immediate16 => Some(i64::from(instruction.immediate16() as i16)),
        OpKind::Immediate32 => Some(i64::from(instruction.immediate32() as i32)),
        OpKind::Immediate8to16 => Some(i64::from(instruction.immediate8to16())),
        OpKind::Immediate8to32 => Some(i64::from(instruction.immediate8to32())),
        OpKind::Immediate8to64 => Some(instruction.immediate8to64()),
        OpKind::Immediate32to64 => Some(instruction.immediate32to64()),
        _ => None,
    }
}

/// The numbers of the set bits of `mask`.
fn places(mask: u16) -> impl Iterator<Item = usize> {
    (0..16).filter(move |place| mask & 1 << place != 0)
}

#[path = "side_look_a64.rs"]
mod aarch64;

#[cfg(test)]
#[path = "side_look_tests.rs"]
mod tests;
