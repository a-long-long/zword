//! Plain DOS programs: an MZ header, a relocation table and one load image.
//!
//! The header declares no segments. What the file does hold is every word
//! that names one: the entry's CS, the stack's SS and each word a
//! relocation patches when DOS loads the program. zword infers the segments
//! from those, and says so wherever it names one.
//!
//! A segment is code only when known code leads there: the entry, or a far
//! call or jump whose segment word a relocation patches ([`Walk`]). Every
//! other segment is data and never becomes a function, also when a stored
//! pointer names it.
//!
//! Addresses. DOS picks the paragraph a program is loaded at when it runs
//! it. zword loads it at [`LOAD_PARAGRAPH`]: offset `o` of the segment the
//! file calls `p` is the address `((0x1000 + p) mod 0x10000) << 16 | o`, one
//! 64 KiB window per segment. Paragraph 0 is not used, because a window at
//! address 0 would hold the same numbers as plain 16-bit offsets.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Seek, SeekFrom},
    sync::{Mutex, OnceLock},
};

use anyhow::{Result, bail, ensure};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, OpAccess,
    OpKind, Register,
};
use serde::Serialize;

/// The image format name of a plain DOS program. Its code has the
/// architecture name of 16-bit NE code, [`crate::ne::ARCHITECTURE`].
pub const FORMAT: &str = "mz";
/// The paragraph zword loads a DOS program at.
pub const LOAD_PARAGRAPH: u16 = 0x1000;
/// The load image must end below 1 MiB when it starts at [`LOAD_PARAGRAPH`].
const MAX_IMAGE: u32 = 0x10_0000 - ((LOAD_PARAGRAPH as u32) << 4);
/// The fixed part of an MZ header.
const HEADER_BYTES: usize = 0x1c;
/// How far before an interrupt AH may have been set, in bytes. One rule for
/// every reader of an interrupt, so that all of them say the same.
const AH_REACH: u64 = 64;
/// Said of a program for which [`Program::calls_everywhere`] holds.
pub(crate) const CALLS_EVERYWHERE: &str = "the near calls of this DOS program lead to more than 32768 \
     different places, which is not what code looks like: the places they lead to are not listed as \
     functions; one can still be analyzed by its address";
/// How the graph's warnings about DOS transfers begin. Each says at which
/// address, and the pseudocode says the same there.
pub(crate) const WARNING_PREFIX: &str = "DOS program: ";
/// An `int 21h` whose service is not known.
pub(crate) const AH_UNKNOWN: &str = "int 21h with an AH that is not known on every path here: it \
     is taken to come back, but AH = 00h, 31h or 4Ch would end the program";

/// What the function around an instruction says of it, for the lift, which
/// sees one instruction at a time ([`crate::mz_frame`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    /// The note's value is the target of a transfer or a segment word.
    pub named: bool,
    /// The service of an `int 21h`: a proven AH.
    pub service: Option<u8>,
    /// The direction flag at a string instruction.
    pub direction: Option<bool>,
    /// `cwd` comes right before a division.
    pub sign_in_dx: bool,
    /// By how many bytes SP is higher after a call than before it, which the
    /// returns of the function called tell.
    pub call: Option<i16>,
    /// A near call right behind `push cs` to a function that returns far.
    pub near_to_far: bool,
    /// How a return leaves the function.
    pub left: Option<crate::mz_frame::Return>,
}

impl Facts {
    pub(crate) fn pack(self) -> u64 {
        use crate::mz_frame::Target;
        let mut word = u64::from(self.named)
            | u64::from(self.sign_in_dx) << 1
            | u64::from(self.near_to_far) << 7;
        if let Some(ah) = self.service {
            word |= 1 << 2 | u64::from(ah) << 8;
        }
        if let Some(down) = self.direction {
            word |= 1 << 3 | u64::from(down) << 4;
        }
        if let Some(change) = self.call {
            word |= 1 << 5 | u64::from(change as u16) << 16;
        }
        if let Some(left) = self.left {
            let target = match left.kind {
                Target::Caller => 0,
                Target::Assumed => 1,
                Target::Elsewhere => 2,
                Target::Stored => 3,
                Target::Mixed => 4,
            };
            word |= 1 << 6 | u64::from(left.left) << 32 | target << 48;
        }
        word
    }

    pub(crate) fn unpack(word: u64) -> Self {
        use crate::mz_frame::{Return, Target};
        let bit = |at: u32| word >> at & 1 != 0;
        Self {
            named: bit(0),
            sign_in_dx: bit(1),
            near_to_far: bit(7),
            service: bit(2).then_some((word >> 8) as u8),
            direction: bit(3).then_some(bit(4)),
            call: bit(5).then_some((word >> 16) as u16 as i16),
            left: bit(6).then_some(Return {
                left: (word >> 32) as u16,
                kind: match word >> 48 & 7 {
                    0 => Target::Caller,
                    1 => Target::Assumed,
                    3 => Target::Stored,
                    4 => Target::Mixed,
                    _ => Target::Elsewhere,
                },
            }),
        }
    }
}

/// What the program and the function say of one instruction.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Note<'a> {
    pub value: u64,
    /// Why the instruction is not followed or not modeled.
    pub reason: Option<&'a str>,
    pub facts: Facts,
}

/// The header fields that place a DOS program in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    /// Where the load image starts in the file: the header's size.
    pub image_offset: u32,
    /// The size of the load image the header declares.
    pub declared: u32,
    /// Paragraphs of memory the program needs after its load image.
    pub extra: u16,
    pub relocations: u16,
    pub relocation_table: u16,
    pub cs: u16,
    pub ip: u16,
    pub ss: u16,
    pub sp: u16,
}

/// The header of a plain DOS program, or `None` when the file is no MZ
/// file, belongs to a newer format after an MZ stub, or declares no load
/// image. A relocation table at 0x40 or later is how a newer format is
/// announced, with its header's offset at 0x3c: such a file stays what it
/// is when that header is damaged or cut off.
pub(crate) fn probe(source: &mut (impl Read + Seek)) -> io::Result<Option<Header>> {
    let length = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    let mut first = [0; 0x40];
    let read = length.min(0x40) as usize;
    source.read_exact(&mut first[..read])?;
    if read < HEADER_BYTES || &first[..2] != b"MZ" {
        return Ok(None);
    }
    let word = |at: usize| u16::from_le_bytes([first[at], first[at + 1]]);
    if read == first.len() {
        let newer = u32::from(word(0x3c)) | u32::from(word(0x3e)) << 16;
        if newer != 0 && word(0x18) >= 0x40 {
            // An early stub of DJGPP has a text there and no relocations.
            let mut start = [0; 8];
            let image = u64::from(word(8)) * 16;
            if word(6) != 0 || image + start.len() as u64 > length {
                return Ok(None);
            }
            source.seek(SeekFrom::Start(image))?;
            source.read_exact(&mut start)?;
            if &start != b"go32stub" {
                return Ok(None);
            }
        }
        if u64::from(newer) + 4 <= length {
            let mut signature = [0; 4];
            source.seek(SeekFrom::Start(newer.into()))?;
            source.read_exact(&mut signature)?;
            if &signature == b"PE\0\0" || matches!(&signature[..2], b"NE" | b"LE" | b"LX") {
                return Ok(None);
            }
        }
    }
    let (last_page, pages) = (u32::from(word(2)), u32::from(word(4)));
    let image_offset = u32::from(word(8)) * 16;
    if pages == 0 || last_page > 511 {
        return Ok(None);
    }
    let end = pages * 512 - if last_page == 0 { 0 } else { 512 - last_page };
    if (image_offset as usize) < HEADER_BYTES
        || image_offset >= end
        || u64::from(image_offset) >= length
    {
        return Ok(None);
    }
    Ok(Some(Header {
        image_offset,
        declared: end - image_offset,
        extra: word(0x0a),
        relocations: word(6),
        relocation_table: word(0x18),
        cs: word(0x16),
        ip: word(0x14),
        ss: word(0x0e),
        sp: word(0x10),
    }))
}

/// Why a segment is in the list, in order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Basis {
    /// The header's CS names it.
    Entry,
    /// The far call or jump at `source`, in known code, leads there.
    Far { source: u64 },
    /// The header's SS names it.
    Stack,
    /// The relocated word at this place of the load image names it.
    Word { place: u32 },
    /// Nothing names it: bytes that no named segment reaches.
    Unnamed,
}

/// One inferred segment. Positions count from the start of the load image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    /// The segment's paragraph as the file stores it.
    pub paragraph: u16,
    /// The bytes of the file its window maps.
    pub begin: u32,
    pub end: u32,
    /// Where the segment ends in memory: `end`, or later for memory the
    /// program only asks for.
    pub memory_end: u32,
    /// Where the next segment starts, at most `end`. The bytes from there
    /// are mapped in both windows, because code of this segment runs there.
    pub shared_from: u32,
    pub code: bool,
    pub basis: Basis,
}

impl Segment {
    fn loaded(&self) -> u16 {
        self.paragraph.wrapping_add(LOAD_PARAGRAPH)
    }

    /// The address of the first byte the segment maps.
    pub(crate) fn address(&self) -> u64 {
        address(
            self.paragraph,
            (i64::from(self.begin) - start(self.paragraph)) as u16,
        )
    }
}

/// How a function returns: far or near, and by how much SP is higher behind
/// a call of its kind than before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Returns {
    far: bool,
    taken: i64,
}

type Code16 = (Vec<crate::mz_frame::Block>, Vec<(usize, bool)>, Returns);

/// Whether an instruction is a near call of the one behind it, with which
/// code finds out where it runs: it pushes that address and goes on.
pub(crate) fn pushes_own_address(address: u64, instruction: &Instruction) -> bool {
    instruction.code() == Code::Call_rel16
        && instruction.near_branch16() == (address + instruction.len() as u64) as u16
}

/// The address of `offset` in the segment the file calls `paragraph`.
pub(crate) fn address(paragraph: u16, offset: u16) -> u64 {
    u64::from(paragraph.wrapping_add(LOAD_PARAGRAPH)) << 16 | u64::from(offset)
}

/// Where a segment's offset 0 is, from the start of the load image. DOS
/// adds paragraphs modulo 64 Ki, so a paragraph near the top starts before
/// the image (`CS = 0xfff0, IP = 0x100` is how a former .COM file starts at
/// its first byte). Images end below 0xf0000, so the two do not meet.
fn start(paragraph: u16) -> i64 {
    let start = i64::from(paragraph) * 16;
    if start >= i64::from(MAX_IMAGE) {
        start - 0x10_0000
    } else {
        start
    }
}

/// What a control transfer that only DOS programs have does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// A far call or jump whose segment word a relocation patches.
    Far { call: bool, target: u64 },
    /// An interrupt that comes back to the next instruction. `known` is
    /// false when that depends on an AH this path does not show; `service`
    /// is the AH of an `int 21h` it does show.
    Returns { known: bool, service: Option<u8> },
    /// An interrupt that ends the program, with the address of the
    /// instruction that set AH, and AH itself, where that decides it.
    Exit {
        setter: Option<u64>,
        service: Option<u8>,
    },
    /// Where control goes is not known, and why.
    Unknown { reason: String },
}

/// The value of AH on a straight run of instructions, when one of them set
/// it to a constant.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Ah(Option<(u8, u64)>);

impl Ah {
    /// The value and the instruction that set it, for an interrupt at
    /// `address`.
    fn at(self, address: u64) -> Option<(u8, u64)> {
        self.0
            .filter(|&(_, setter)| address.wrapping_sub(setter) <= AH_REACH)
    }

    /// Move past `instruction`. `patched`: a relocation changes its bytes.
    pub(crate) fn pass(&mut self, instruction: &Instruction, patched: bool) {
        let register = instruction.op0_register();
        let high = matches!(register, Register::AH | Register::AX);
        let set = match instruction.code() {
            _ if patched || !high => None,
            Code::Mov_r8_imm8 => Some(instruction.immediate8()),
            Code::Mov_r16_imm16 => Some((instruction.immediate16() >> 8) as u8),
            Code::Xor_r8_rm8 | Code::Xor_rm8_r8 | Code::Xor_r16_rm16 | Code::Xor_rm16_r16
                if instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == register =>
            {
                Some(0)
            }
            _ => None,
        };
        if let Some(value) = set {
            self.0 = Some((value, instruction.ip()));
        } else if self.0.is_some()
            && (instruction.flow_control() != FlowControl::Next || writes_ah(instruction))
        {
            self.0 = None;
        }
    }
}

fn writes_ah(instruction: &Instruction) -> bool {
    InstructionInfoFactory::new()
        .info(instruction)
        .used_registers()
        .iter()
        .any(|used| {
            matches!(
                used.register(),
                Register::AH | Register::AX | Register::EAX | Register::RAX
            ) && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
        })
}

/// What `int vector` does, by the conventions of DOS and the PC BIOS. An
/// interrupt not listed here belongs to the program or a driver.
fn interrupt(vector: u8, ah: Option<(u8, u64)>) -> Step {
    match (vector, ah) {
        // Start BASIC, restart the machine, end the program, stay resident.
        (0x18 | 0x19 | 0x20 | 0x27, _) => Step::Exit {
            setter: None,
            service: None,
        },
        // End the program, stay resident, end with a code.
        (0x21, Some((service @ (0x00 | 0x31 | 0x4c), setter))) => Step::Exit {
            setter: Some(setter),
            service: Some(service),
        },
        (0x21, ah) => Step::Returns {
            known: ah.is_some(),
            service: ah.map(|(ah, _)| ah),
        },
        (0x10..=0x17 | 0x1a | 0x25 | 0x26 | 0x28..=0x2a | 0x2f | 0x33 | 0x5c | 0x67, _) => {
            Step::Returns {
                known: true,
                service: None,
            }
        }
        (0x34..=0x3e, _) => Step::Unknown {
            reason: format!(
                "int {vector:02x}h stands for a floating-point instruction (the emulation of \
                 Microsoft and Borland compilers): the bytes after it belong to that instruction \
                 and are not decoded"
            ),
        },
        (0x3f, _) => Step::Unknown {
            reason: "int 3fh calls the overlay manager: the bytes after it name an overlay that \
                     is not in the load image"
                .to_owned(),
        },
        _ => Step::Unknown {
            reason: format!(
                "int {vector:02x}h is no DOS or BIOS service zword knows: whether it comes back \
                 is not known"
            ),
        },
    }
}

/// A DOS program with its inferred segments.
#[derive(Debug)]
pub(crate) struct Program {
    pub header: Header,
    /// The load image, as far as the file holds it.
    image: Vec<u8>,
    /// Bytes of the file after the load image.
    after: u64,
    /// The segments, in order of address.
    pub segments: Vec<Segment>,
    /// The words the relocations patch, by their place in the load image,
    /// and whether each is patched once and alone.
    places: Vec<(u32, bool)>,
    /// What a reader has to know about the file and the inference.
    pub notes: Vec<String>,
    /// Exits a branch enters between the instruction that sets AH and the
    /// interrupt. AH is not known there on every path.
    resumed: BTreeSet<u64>,
    /// What [`Self::returns_of`] found, by the function's start.
    returns: Mutex<BTreeMap<u64, Option<Returns>>>,
    /// The same of the return instructions alone.
    stated: Mutex<BTreeMap<u64, Option<Returns>>>,
    /// See [`Self::called`].
    called: OnceLock<usize>,
}

impl Program {
    pub(crate) fn read(source: &mut (impl Read + Seek), header: Header) -> Result<Self> {
        ensure!(
            header.declared <= MAX_IMAGE,
            "unsupported DOS program: its load image of {} bytes does not end below 1 MiB when it \
             is loaded at paragraph 0x{LOAD_PARAGRAPH:x}",
            header.declared
        );
        let length = source.seek(SeekFrom::End(0))?;
        let stored = length.saturating_sub(header.image_offset.into());
        let mut image = vec![0; stored.min(header.declared.into()) as usize];
        source.seek(SeekFrom::Start(header.image_offset.into()))?;
        source.read_exact(&mut image)?;
        // A 16-bit count of 4-byte items: at most 256 KiB.
        let table_bytes = length
            .saturating_sub(header.relocation_table.into())
            .min(u64::from(header.relocations) * 4)
            & !3;
        let mut table = vec![0; table_bytes as usize];
        source.seek(SeekFrom::Start(header.relocation_table.into()))?;
        source.read_exact(&mut table)?;

        if let Some(packer) = packer(source, &header, &image)? {
            bail!(
                "unsupported DOS program: it is packed with {packer}. Its own code is only there \
                 once it runs, and what could be read here is the unpacker; unpack the file first"
            );
        }

        let mut notes = Vec::new();
        let missing = header.declared as usize - image.len();
        if missing != 0 {
            notes.push(format!(
                "the file ends {missing} bytes before the load image its header declares: code and \
                 data there are not in this file"
            ));
        }
        let after = stored.saturating_sub(header.declared.into());
        if after != 0 {
            notes.push(format!(
                "{after} bytes follow the load image. DOS does not load them (overlays, debug \
                 information or data the program reads itself) and zword does not analyze them"
            ));
            let mut first = [0; 4];
            let read = after.min(4) as usize;
            source.seek(SeekFrom::Start(
                u64::from(header.image_offset) + u64::from(header.declared),
            ))?;
            source.read_exact(&mut first[..read])?;
            notes.extend(appended(&first).map(str::to_owned));
        }
        let unread = usize::from(header.relocations) - table.len() / 4;
        if unread != 0 {
            notes.push(format!(
                "{unread} of {} relocation items lie past the end of the file and are not read",
                header.relocations
            ));
        }
        let (places, outside) = relocated_places(&table, image.len());
        if outside != 0 {
            notes.push(format!(
                "{outside} relocation items name a place outside the load image and are ignored"
            ));
        }
        let clashes = places.iter().filter(|(_, alone)| !alone).count();
        if clashes != 0 {
            notes.push(format!(
                "{clashes} relocation items patch bytes that another item patches too: what these \
                 words name is not known"
            ));
        }
        let mut program = Self {
            header,
            image,
            after,
            segments: Vec::new(),
            places,
            notes,
            resumed: BTreeSet::new(),
            returns: Mutex::default(),
            stated: Mutex::default(),
            called: OnceLock::new(),
        };
        program.infer_segments();
        Ok(program)
    }

    /// The entry, when it is inside the load image.
    pub(crate) fn entry(&self) -> Option<u64> {
        let entry = address(self.header.cs, self.header.ip);
        self.linear(entry).map(|_| entry)
    }

    /// The place of `address` in the load image, if the file holds it.
    pub(crate) fn linear(&self, address: u64) -> Option<u32> {
        let loaded = u16::try_from(address >> 16).ok()?;
        let at = start(loaded.wrapping_sub(LOAD_PARAGRAPH)) + (address & 0xffff) as i64;
        u32::try_from(at)
            .ok()
            .filter(|&at| (at as usize) < self.image.len())
    }

    /// Up to `most` bytes of the file from `address` to the end of its
    /// 64 KiB window, where an offset wraps.
    pub(crate) fn bytes(&self, address: u64, most: usize) -> &[u8] {
        let Some(at) = self.linear(address) else {
            return &[];
        };
        let rest = &self.image[at as usize..];
        let window = 0x1_0000 - (address & 0xffff) as usize;
        &rest[..rest.len().min(window).min(most)]
    }

    fn decode(&self, address: u64) -> Option<Instruction> {
        let bytes = self.bytes(address, 15);
        if bytes.is_empty() {
            return None;
        }
        let instruction = Decoder::with_ip(16, bytes, address, DecoderOptions::NONE).decode();
        (!instruction.is_invalid()).then_some(instruction)
    }

    /// The segment whose window holds `address`.
    fn index(&self, address: u64) -> Option<usize> {
        let loaded = u16::try_from(address >> 16).ok()?;
        self.segments
            .binary_search_by_key(&loaded, Segment::loaded)
            .ok()
    }

    /// The relocated words that overlap `length` bytes at `address`.
    pub(crate) fn patches(&self, address: u64, length: usize) -> &[(u32, bool)] {
        let Some(begin) = self.linear(address) else {
            return &[];
        };
        let end = begin.saturating_add(length as u32);
        let first = self
            .places
            .partition_point(|&(place, _)| place + 2 <= begin);
        let last = self.places.partition_point(|&(place, _)| place < end);
        &self.places[first..last]
    }

    /// The address a stored `paragraph:offset` names, when the load image
    /// holds it.
    fn target(&self, paragraph: u16, offset: u16) -> Option<u64> {
        let target = address(paragraph, offset);
        (self.linear(target).is_some() && self.index(target).is_some()).then_some(target)
    }

    /// What the instruction at `address` does, when it is one that only the
    /// file or the conventions of DOS explain.
    pub(crate) fn step(&self, address: u64, instruction: &Instruction, ah: Ah) -> Option<Step> {
        let flow = instruction.flow_control();
        if flow == FlowControl::Next {
            return None;
        }
        let patches = self.patches(address, instruction.len());
        let unknown = |reason: String| Some(Step::Unknown { reason });
        if matches!(instruction.code(), Code::Call_ptr1616 | Code::Jmp_ptr1616) {
            let call = flow == FlowControl::Call;
            let what = if call { "far call" } else { "far jump" };
            let paragraph = instruction.far_branch_selector();
            let offset = instruction.far_branch16();
            // The segment word is the last two bytes.
            let word = self
                .linear(address)
                .map(|at| at + instruction.len() as u32 - 2);
            return match patches {
                [] => unknown(format!(
                    "{what} to the absolute address {paragraph:04x}:{offset:04x}: no relocation \
                     patches its segment, so it does not name a place in this program"
                )),
                [(place, true)] if Some(*place) == word => match self.target(paragraph, offset) {
                    Some(target) => Some(Step::Far { call, target }),
                    None => unknown(format!(
                        "{what} to {paragraph:04x}:{offset:04x} of this program, which is outside \
                         its load image"
                    )),
                },
                _ => unknown(format!(
                    "the relocations change other bytes of this {what} than its segment"
                )),
            };
        }
        if !patches.is_empty() {
            return unknown(
                "a relocation changes the bytes of this jump, call or interrupt when the program \
                 is loaded"
                    .to_owned(),
            );
        }
        if instruction.code() != Code::Int_imm8 {
            return None;
        }
        Some(match interrupt(instruction.immediate8(), ah.at(address)) {
            Step::Exit {
                setter: Some(_), ..
            } if self.resumed.contains(&address) => Step::Returns {
                known: false,
                service: None,
            },
            step => step,
        })
    }

    /// Where the direct call or jump at `address` leads, when that is known.
    pub(crate) fn transfer_target(&self, address: u64) -> Option<u64> {
        let instruction = self.decode(address)?;
        match self.step(address, &instruction, Ah::default()) {
            Some(Step::Far { target, .. }) => Some(target),
            Some(_) => None,
            None => near_target(address, &instruction),
        }
    }

    /// By how much SP is higher behind the call at `address` than before it,
    /// if every return the function called reaches says the same. `pushed`:
    /// `push cs` comes right before, which makes a near call a far one.
    /// With whether it is such a pair.
    pub(crate) fn call_change(&self, address: u64, pushed: bool) -> Option<(i16, bool)> {
        self.change_by(address, pushed, &self.returns, Self::returns_of)
    }

    fn change_by(
        &self,
        address: u64,
        pushed: bool,
        known: &Mutex<BTreeMap<u64, Option<Returns>>>,
        find: impl Fn(&Self, u64) -> Option<Returns>,
    ) -> Option<(i16, bool)> {
        let instruction = self.decode(address)?;
        let far_call = instruction.code() == Code::Call_ptr1616;
        let target = self
            .transfer_target(address)
            .filter(|&target| self.maps(target))?;
        let found = known.lock().unwrap().get(&target).copied();
        let Returns { far, taken } = found.unwrap_or_else(|| {
            let returns = find(self, target);
            known.lock().unwrap().insert(target, returns);
            returns
        })?;
        let change = match (far_call, far) {
            (false, false) | (true, true) => taken,
            // The return takes the CS that was pushed.
            (false, true) if pushed => taken + 2,
            _ => return None,
        };
        Some((i16::try_from(change).ok()?, far != far_call))
    }

    /// How the function at `start` returns, if all its returns lead to its
    /// caller and agree, by its stack over all its paths. The functions it
    /// calls itself count by their return instructions alone: what the text
    /// says of a call names this as an assumption.
    fn returns_of(&self, start: u64) -> Option<Returns> {
        use crate::mz_frame::{Kind, Target, follow};
        let (mut blocks, calls, stated) = self.code_of(start)?;
        for (at, pushed) in calls {
            let block: &mut crate::mz_frame::Block = &mut blocks[at];
            let change = self.change_by(block.start, pushed, &self.stated, |program, start| {
                program.code_of(start).map(|(_, _, stated)| stated)
            });
            block.rows[0].kind = Kind::Call(change.map(|(change, _)| change.into()));
        }
        let facts = follow(start, &blocks, blocks.len() * 8)?;
        let mut found = None;
        for (address, left) in &facts.returns {
            if !matches!(left.kind, Target::Caller | Target::Stored) {
                return None;
            }
            let depth = *facts.depths.get(address)?;
            if *found.get_or_insert(depth) != depth {
                return None;
            }
        }
        Some(Returns {
            taken: stated.taken + found?,
            ..stated
        })
    }

    /// Where the function starts whose `push bp; mov bp, sp` is at `frame`:
    /// Open Watcom saves other registers first. Only what lies right behind a
    /// return or where `exit` says that one ends counts, and nothing before
    /// `first`.
    pub(crate) fn start_with_pushes(
        &self,
        frame: u64,
        first: u64,
        exit: impl Fn(u64) -> bool,
    ) -> u64 {
        const REGISTERS: u64 = 8;
        let first = first.max(frame & !0xffff);
        let mut start = frame;
        while start > first
            && frame - start < REGISTERS
            && matches!(self.bytes(start - 1, 1), [0x50..=0x57 | 0x06 | 0x1e])
        {
            start -= 1;
        }
        let returns = |length: u64| {
            (start & 0xffff)
                .checked_sub(length)
                .map_or(&[][..], |_| self.bytes(start - length, length as usize))
        };
        let behind_return = matches!(returns(1), [0xc3 | 0xcb])
            // It takes an even number of bytes off the stack, and not many.
            || matches!(returns(3), [0xc2 | 0xca, taken, 0] if taken % 2 == 0);
        if behind_return || exit(start) {
            start
        } else {
            frame
        }
    }

    /// Whether the window of the segment that `address` names maps it.
    fn maps(&self, address: u64) -> bool {
        let segment = self.index(address).map(|index| &self.segments[index]);
        self.linear(address)
            .zip(segment)
            .is_some_and(|(at, segment)| (segment.begin..segment.end).contains(&at))
    }

    /// How many instructions of a called function are read to learn how it
    /// returns. The reading of all of them together is bounded: a file made
    /// of calls has a function at every third byte, and each of them runs on
    /// through the others. The limit depends on nothing but the file, so that
    /// a function analyzed alone gets the text it has in a sweep.
    fn reading_limit(&self) -> usize {
        const MOST: usize = 2000;
        const TOGETHER: usize = 4_000_000;
        (TOGETHER / self.called().max(1)).clamp(1, MOST)
    }

    /// Whether the file has so many places calls may lead to that they are no
    /// functions: 1 MiB of code has some thousands. The targets of near calls
    /// are then not listed as functions ([`CALLS_EVERYWHERE`]), and which calls
    /// do not come back is not looked for; that they come back is an
    /// assumption the text names.
    pub(crate) fn calls_everywhere(&self) -> bool {
        self.called() > 1 << 15
    }

    /// How many places the calls of the program may lead to, at most, counted
    /// in all of its bytes.
    fn called(&self) -> usize {
        const EACH: usize = 1 << 22;
        *self.called.get_or_init(|| {
            // No more functions are called than there are places near calls in
            // the mapped windows lead to, and relocated words that can be in
            // far ones.
            let calls = |segment: &Segment| {
                let bytes = self.image.iter().take(segment.end as usize);
                (0..)
                    .zip(bytes)
                    .skip(segment.begin as usize)
                    .filter_map(|(at, &byte)| (byte == 0xe8).then_some(at))
            };
            let mut near: usize = (self.segments.iter())
                .map(|segment| calls(segment).count())
                .sum();
            // Calls of one function count once, unless that is much to count.
            if near < EACH {
                let mut targets = BTreeSet::new();
                for segment in &self.segments {
                    let from = segment.address();
                    targets.extend(calls(segment).filter_map(|at| {
                        let distance = self.image.get(at + 1..at + 3)?;
                        let distance = u16::from_le_bytes([distance[0], distance[1]]);
                        let next = from + (at as u64 - u64::from(segment.begin)) + 3;
                        let target = from & !0xffff | next.wrapping_add(distance.into()) & 0xffff;
                        self.maps(target).then_some(target)
                    }));
                }
                near = targets.len();
            }
            near + self.places.len()
        })
    }

    /// The code of the function at `start`, one block for each instruction,
    /// the blocks that are calls, each with whether `push cs` comes right
    /// before it, and what its return instructions say, if they agree. Its
    /// code is read up to a limit; past it nothing is said.
    fn code_of(&self, start: u64) -> Option<Code16> {
        use crate::mz_frame::{Block, Kind, Row, interrupt_changes};
        let most = self.reading_limit();
        let mut seen = BTreeSet::new();
        let mut queue = vec![start];
        let mut found = None;
        let (mut blocks, mut calls) = (Vec::new(), Vec::new());
        while let Some(mut address) = queue.pop() {
            let mut ah = Ah::default();
            let mut pushed = false;
            while seen.insert(address) {
                if seen.len() > most || !self.maps(address) {
                    return None;
                }
                let instruction = self.decode(address)?;
                let step = self.step(address, &instruction, ah);
                let patched = !self.patches(address, instruction.len()).is_empty();
                ah.pass(&instruction, patched);
                let next = address & !0xffff | (address + instruction.len() as u64) & 0xffff;
                let mut kind = Kind::Plain;
                let mut successors = vec![next];
                match &step {
                    Some(Step::Far { call: false, .. } | Step::Unknown { .. }) => return None,
                    Some(Step::Far { .. }) => {}
                    Some(Step::Returns { service, .. }) => {
                        kind =
                            Kind::Interrupt(interrupt_changes(instruction.immediate8(), *service));
                    }
                    // What follows may still be reached with another AH.
                    Some(Step::Exit { .. }) => successors.clear(),
                    None => match instruction.flow_control() {
                        FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {}
                        FlowControl::ConditionalBranch => {
                            let target = near_target(address, &instruction)?;
                            queue.push(target);
                            successors.push(target);
                        }
                        FlowControl::UnconditionalBranch => {
                            successors = vec![near_target(address, &instruction)?];
                        }
                        FlowControl::Return => {
                            let (far, taken) = match instruction.code() {
                                Code::Retnw => (false, 0),
                                Code::Retnw_imm16 => (false, instruction.immediate16()),
                                Code::Retfw => (true, 0),
                                Code::Retfw_imm16 => (true, instruction.immediate16()),
                                _ => return None,
                            };
                            let taken = taken.into();
                            let this = Returns { far, taken };
                            if *found.get_or_insert(this) != this {
                                return None;
                            }
                            successors.clear();
                        }
                        _ => return None,
                    },
                }
                if pushes_own_address(address, &instruction) {
                    kind = Kind::Address;
                } else if matches!(
                    instruction.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                ) {
                    kind = Kind::Call(None);
                    calls.push((blocks.len(), pushed));
                }
                pushed = instruction.mnemonic() == iced_x86::Mnemonic::Push
                    && instruction.op0_register() == iced_x86::Register::CS;
                let follows = successors.first().copied();
                blocks.push(Block {
                    start: address,
                    successors,
                    rows: vec![Row { instruction, kind }],
                });
                let Some(follows) = follows else {
                    break;
                };
                address = follows;
            }
        }
        Some((blocks, calls, found?))
    }

    /// Each word that names one of the segments: its address, and that of
    /// the start of the segment.
    pub(crate) fn segment_words(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.places
            .iter()
            .filter(|&&(_, alone)| alone)
            .filter_map(|&(place, _)| {
                let word = self.image.get(place as usize..place as usize + 2)?;
                let named = address(u16::from_le_bytes([word[0], word[1]]), 0);
                let holder = self
                    .segments
                    .partition_point(|segment| segment.begin <= place);
                let holder = &self.segments[holder.checked_sub(1)?];
                let source = holder.address() + u64::from(place - holder.begin);
                (place < holder.end && self.index(named).is_some()).then_some((source, named))
            })
    }

    /// The segment word in an instruction that a relocation patches, as the
    /// file stores it: its place in the instruction must be a whole 16-bit
    /// constant. `Err` says why it cannot be read.
    pub(crate) fn segment_word(
        &self,
        address: u64,
        bytes: &[u8],
    ) -> Option<Result<u16, &'static str>> {
        let patches = self.patches(address, bytes.len());
        if patches.is_empty() {
            return None;
        }
        let mut decoder = Decoder::with_ip(16, bytes, address, DecoderOptions::NONE);
        let instruction = decoder.decode();
        let constant = decoder.get_constant_offsets(&instruction);
        Some(match (patches, self.linear(address)) {
            (&[(place, true)], Some(at))
                if constant.immediate_size() == 2
                    && at + constant.immediate_offset() as u32 == place =>
            {
                Ok(instruction.immediate16())
            }
            _ => Err(
                "a relocation changes bytes of this instruction when the program is loaded that \
                 are not one whole 16-bit constant",
            ),
        })
    }

    /// Infer the segments and which of them known code leads to.
    fn infer_segments(&mut self) {
        let present = self.image.len() as u32;
        let memory = (u64::from(self.header.declared) + u64::from(self.header.extra) * 16)
            .min(MAX_IMAGE.into()) as u32;
        let holds = |paragraph: u16| start(paragraph) < i64::from(memory) && paragraph != 0xf000;
        let mut named = BTreeMap::new();
        let mut outside = 0;
        for (paragraph, basis) in [
            (self.header.cs, Basis::Entry),
            (self.header.ss, Basis::Stack),
        ] {
            if holds(paragraph) {
                named
                    .entry(paragraph.wrapping_add(LOAD_PARAGRAPH))
                    .or_insert(basis);
            }
        }
        for &(place, alone) in &self.places {
            let at = place as usize;
            let paragraph = u16::from_le_bytes([self.image[at], self.image[at + 1]]);
            if !alone {
                continue;
            }
            if holds(paragraph) {
                named
                    .entry(paragraph.wrapping_add(LOAD_PARAGRAPH))
                    .or_insert(Basis::Word { place });
            } else {
                outside += 1;
            }
        }
        // Bytes before the first segment, or more than 64 KiB after the
        // start of the last one before them, get a window nothing names.
        let mut covered = 0;
        let mut unnamed = Vec::new();
        let starts = named
            .keys()
            .map(|loaded| start(loaded.wrapping_sub(LOAD_PARAGRAPH)));
        for next in starts.chain([i64::from(present)]) {
            while covered < next.min(present.into()) {
                unnamed.push((covered / 16) as u16);
                covered += 0x1_0000;
            }
            covered = covered.max(next + 0x1_0000);
        }
        for paragraph in unnamed {
            named.insert(paragraph.wrapping_add(LOAD_PARAGRAPH), Basis::Unnamed);
        }
        let rows: Vec<_> = named.into_iter().collect();
        self.segments = rows
            .iter()
            .enumerate()
            .map(|(index, &(loaded, basis))| {
                let paragraph = loaded.wrapping_sub(LOAD_PARAGRAPH);
                let from = start(paragraph);
                let next = rows.get(index + 1).map_or(i64::MAX, |&(next, _)| {
                    start(next.wrapping_sub(LOAD_PARAGRAPH))
                });
                let begin = from.max(0);
                let limit = next.min(from + 0x1_0000).min(memory.into()).max(begin) as u32;
                let begin = begin as u32;
                let end = limit.min(present).max(begin);
                Segment {
                    paragraph,
                    begin,
                    end,
                    memory_end: limit,
                    shared_from: end,
                    code: false,
                    basis,
                }
            })
            .collect();

        let walked = Walk::over(self);
        self.resumed = walked.resumed;
        for (segment, (end, reached)) in self
            .segments
            .iter_mut()
            .zip(walked.ends.into_iter().zip(walked.code))
        {
            segment.end = end;
            segment.memory_end = segment.memory_end.max(end);
            if let Some(basis) = reached {
                segment.code = true;
                segment.basis = basis;
            }
        }
        // A window that ends up with no memory says nothing.
        self.segments
            .retain(|segment| segment.memory_end > segment.begin);

        if self.entry().is_none() {
            self.notes.push(format!(
                "the entry {:04x}:{:04x} is outside the load image: no code is known",
                self.header.cs, self.header.ip
            ));
        }
        if outside != 0 {
            self.notes.push(format!(
                "{outside} relocated words name a segment outside the program's memory"
            ));
        }
        let only_named = self
            .segments
            .iter()
            .filter(|segment| !segment.code && matches!(segment.basis, Basis::Word { .. }))
            .count();
        if only_named != 0 {
            self.notes.push(format!(
                "{only_named} segments are only named by a stored segment word. They are data \
                 here: no known code calls or jumps there"
            ));
        }
        if walked.cut != 0 {
            self.notes.push(format!(
                "{} paths of known code run on into the bytes of later segments further than \
                 zword follows them",
                walked.cut
            ));
        }
    }
}

/// The program that packed this one, by the mark it leaves.
fn packer(
    source: &mut (impl Read + Seek),
    header: &Header,
    image: &[u8],
) -> io::Result<Option<&'static str>> {
    let com = header.image_offset == 0;
    let entry = usize::try_from(start(header.cs) + i64::from(header.ip)).ok();
    // UPX's own header lies in the unpacker: its mark, its version, and a
    // number for the kind of file.
    let unpacker = entry.filter(|_| !com).unwrap_or(0);
    let kind = if com { 1 } else { 3 };
    if (image.get(unpacker..).unwrap_or_default())
        .windows(6)
        .take(0x1000)
        .any(|bytes| bytes.starts_with(b"UPX!") && bytes[4] < 0x20 && bytes[5] == kind)
    {
        return Ok(Some("UPX"));
    }
    // A .COM program has no header to be marked.
    if com {
        return Ok(None);
    }
    let mut mark = [0; 10];
    source.seek(SeekFrom::Start(HEADER_BYTES as u64))?;
    if header.image_offset as usize >= HEADER_BYTES + mark.len() {
        source.read_exact(&mut mark)?;
    } else {
        source.read_exact(&mut mark[..4])?;
    }
    if matches!(&mark[..4], b"LZ09" | b"LZ91") {
        return Ok(Some("LZEXE"));
    }
    if &mark[..4] == b"diet" {
        return Ok(Some("DIET"));
    }
    if mark[2..8].eq_ignore_ascii_case(b"PKLITE") {
        return Ok(Some("PKLITE"));
    }
    // EXEPACK's variables lie right before the entry and end with "RB".
    let variables = entry
        .filter(|_| matches!(header.ip, 0x10 | 0x12 | 0x14))
        .and_then(|entry| image.get(entry.checked_sub(2)?..entry));
    Ok((variables == Some(b"RB")).then_some("EXEPACK"))
}

/// What the bytes behind the load image are, by how they start.
fn appended(first: &[u8; 4]) -> Option<&'static str> {
    Some(match first {
        b"FBOV" => {
            "the bytes after the load image are overlays of a Borland compiler: their code is not \
             analyzed"
        }
        [b'M', b'Z', ..] => {
            "the bytes after the load image start with another MZ header, as overlays do: their \
             code is not analyzed"
        }
        [0x4c, 0x01, ..] => {
            "the bytes after the load image are a 32-bit COFF program for a DOS extender (DJGPP): \
             zword reads only the 16-bit stub that starts it"
        }
        [b'L', b'E' | b'X', ..]
        | [b'P', b'2' | b'3', ..]
        | [b'M', b'P' | b'Q', ..]
        | [b'B', b'W', ..] => {
            "the bytes after the load image start like a program for a DOS extender: zword reads \
             only the 16-bit stub that starts it"
        }
        _ => return None,
    })
}

/// The places the relocation items patch, sorted, with whether each is
/// patched once and alone, and how many items name a place outside the
/// image.
fn relocated_places(table: &[u8], image: usize) -> (Vec<(u32, bool)>, usize) {
    let mut places = Vec::with_capacity(table.len() / 4);
    let mut outside = 0;
    for item in table.as_chunks::<4>().0 {
        let offset = u32::from(u16::from_le_bytes([item[0], item[1]]));
        let paragraph = u32::from(u16::from_le_bytes([item[2], item[3]]));
        // The loader's own arithmetic wraps at 1 MiB too.
        let place = (paragraph * 16 + offset) & 0xf_ffff;
        if place as usize + 2 <= image {
            places.push(place);
        } else {
            outside += 1;
        }
    }
    places.sort_unstable();
    let near = |a: Option<&u32>, b: Option<&u32>| matches!((a, b), (Some(a), Some(b)) if b - a < 2);
    let places = (0..places.len())
        .map(|index| {
            let place = places.get(index);
            let before = index.checked_sub(1).and_then(|index| places.get(index));
            let clash = near(before, place) || near(place, places.get(index + 1));
            (places[index], !clash)
        })
        .collect();
    (places, outside)
}

/// The address a near branch of a 16-bit program leads to: offsets wrap
/// inside the segment.
fn near_target(address: u64, instruction: &Instruction) -> Option<u64> {
    (instruction.op0_kind() == OpKind::NearBranch16)
        .then(|| address & !0xffff | u64::from(instruction.near_branch16()))
}

/// What the known code of a program reaches.
struct Walked {
    /// Where each segment's mapped bytes end.
    ends: Vec<u32>,
    /// Why each code segment is one.
    code: Vec<Option<Basis>>,
    resumed: BTreeSet<u64>,
    cut: usize,
}

/// Follow the code from the entry, to learn which segments it leads to.
///
/// The work is bounded by the file: an instruction start is decoded once in
/// each window, and all windows together map no more than the load image,
/// one paragraph per segment and [`Walk::spare`].
struct Walk<'a> {
    program: &'a Program,
    walked: Walked,
    /// How many bytes code may still claim behind the start of the next
    /// segment, in all windows together. A segment that starts inside a
    /// paragraph shares it with the one before, and a frame may be named in
    /// the middle of a larger one.
    spare: u32,
    /// The decoded instruction starts of each segment, one bit per byte.
    seen: Vec<Vec<u64>>,
    queue: Vec<u64>,
    /// Every address a transfer leads to.
    leaders: BTreeSet<u64>,
    /// Exits that an AH set before them proves: the setter and the next
    /// instruction, by the interrupt's address.
    exits: BTreeMap<u64, (u64, u64)>,
}

impl<'a> Walk<'a> {
    fn over(program: &'a Program) -> Walked {
        let count = program.segments.len();
        let mut walk = Self {
            program,
            walked: Walked {
                ends: program.segments.iter().map(|segment| segment.end).collect(),
                code: vec![None; count],
                resumed: BTreeSet::new(),
                cut: 0,
            },
            spare: (program.image.len() + 16 * count) as u32,
            seen: vec![Vec::new(); count],
            queue: Vec::new(),
            leaders: BTreeSet::new(),
            exits: BTreeMap::new(),
        };
        if let Some(entry) = program.entry() {
            walk.reach(entry, Basis::Entry);
        }
        while let Some(start) = walk.queue.pop() {
            walk.path(start);
        }
        walk.walked
    }

    /// Known code leads to `target` in another segment, or starts there.
    fn reach(&mut self, target: u64, basis: Basis) {
        if let Some(index) = self.program.index(target) {
            self.walked.code[index].get_or_insert(basis);
            self.enter(target);
        }
    }

    /// A transfer leads to `target`.
    fn enter(&mut self, target: u64) {
        let mut next = Some(target);
        while let Some(target) = next.take() {
            if !self.leaders.insert(target) {
                return;
            }
            self.queue.push(target);
            // An exit is one only while no branch enters after the
            // instruction that sets its AH.
            let entered = self
                .exits
                .range(target..)
                .next()
                .filter(|&(_, &(setter, _))| setter < target)
                .map(|(&address, &(_, after))| (address, after));
            if let Some((address, after)) = entered {
                self.exits.remove(&address);
                self.walked.resumed.insert(address);
                next = Some(after);
            }
        }
    }

    /// Whether the segment maps its window up to `end`, after claiming the
    /// missing bytes.
    fn claim(&mut self, index: usize, end: u32) -> bool {
        let more = end.saturating_sub(self.walked.ends[index]);
        if more > self.spare {
            return false;
        }
        self.spare -= more;
        self.walked.ends[index] += more;
        true
    }

    /// Decode from `start` until control leaves the straight run.
    fn path(&mut self, start: u64) {
        let program = self.program;
        let Some(index) = program.index(start) else {
            return;
        };
        let begin = program.segments[index].begin;
        let mut address = start;
        let mut ah = Ah::default();
        loop {
            let Some(at) = program.linear(address) else {
                return;
            };
            let (slot, bit) = ((at - begin) as usize / 64, 1_u64 << ((at - begin) % 64));
            let seen = &mut self.seen[index];
            if seen.get(slot).is_some_and(|word| word & bit != 0) {
                return;
            }
            let Some(instruction) = program.decode(address) else {
                return;
            };
            if !self.claim(index, at + instruction.len() as u32) {
                self.walked.cut += 1;
                return;
            }
            let seen = &mut self.seen[index];
            if seen.len() <= slot {
                seen.resize(slot + 1, 0);
            }
            seen[slot] |= bit;
            let next = address + instruction.len() as u64;
            let step = program.step(address, &instruction, ah);
            ah.pass(
                &instruction,
                !program.patches(address, instruction.len()).is_empty(),
            );
            if !self.follow(address, next, &instruction, step) || next >> 16 != address >> 16 {
                return;
            }
            address = next;
        }
    }

    /// Take the transfers of one instruction; whether the run goes on.
    fn follow(
        &mut self,
        address: u64,
        next: u64,
        instruction: &Instruction,
        step: Option<Step>,
    ) -> bool {
        let flow = instruction.flow_control();
        match step {
            Some(Step::Far { call, target }) => {
                self.reach(target, Basis::Far { source: address });
                return call;
            }
            Some(Step::Returns { .. }) => return true,
            Some(Step::Exit { setter: None, .. }) => return false,
            Some(Step::Exit {
                setter: Some(setter),
                ..
            }) => {
                let entered = self.leaders.range(setter + 1..=address).next().is_some();
                if entered {
                    self.walked.resumed.insert(address);
                } else {
                    self.exits.insert(address, (setter, next));
                }
                return entered;
            }
            Some(Step::Unknown { .. }) => return flow == FlowControl::Call,
            None => {}
        }
        if let Some(target) = near_target(address, instruction) {
            self.enter(target);
        }
        match flow {
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => true,
            FlowControl::ConditionalBranch => {
                self.enter(next);
                false
            }
            _ => false,
        }
    }
}

/// What `inspect` says of a DOS program.
#[derive(Debug, Clone, Serialize)]
pub struct DosProgram {
    /// Always `inferred`: the header declares no segments.
    pub segments_are: &'static str,
    pub load_paragraph: String,
    pub load_paragraph_basis: &'static str,
    pub header_bytes: u32,
    pub load_image_bytes: u32,
    pub load_image_bytes_in_file: usize,
    pub bytes_after_load_image: u64,
    /// CS:IP and SS:SP as the header stores them.
    pub entry: String,
    pub stack: String,
    pub relocations: u16,
    pub code_segments: usize,
    pub data_segments: usize,
    pub offset: usize,
    pub segments: Vec<DosSegment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DosSegment {
    /// The paragraph as the file stores it.
    pub paragraph: String,
    pub address: u64,
    pub role: &'static str,
    pub basis: String,
    pub bytes_in_file: u32,
    pub bytes_in_memory: u32,
    /// Trailing bytes that the next segment maps too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_shared_with_next: Option<u32>,
}

impl Program {
    pub(crate) fn report(&self, offset: usize, limit: usize) -> DosProgram {
        let header = &self.header;
        let code_segments = self.segments.iter().filter(|segment| segment.code).count();
        let end = offset.saturating_add(limit).min(self.segments.len());
        DosProgram {
            segments_are: "inferred",
            load_paragraph: format!("0x{LOAD_PARAGRAPH:x}"),
            load_paragraph_basis: "chosen by zword: DOS chooses it when it loads the program",
            header_bytes: header.image_offset,
            load_image_bytes: header.declared,
            load_image_bytes_in_file: self.image.len(),
            bytes_after_load_image: self.after,
            entry: format!("{:04x}:{:04x}", header.cs, header.ip),
            stack: format!("{:04x}:{:04x}", header.ss, header.sp),
            relocations: header.relocations,
            code_segments,
            data_segments: self.segments.len() - code_segments,
            offset,
            segments: self
                .segments
                .get(offset..end)
                .unwrap_or_default()
                .iter()
                .map(|segment| DosSegment {
                    paragraph: format!("0x{:04x}", segment.paragraph),
                    address: segment.address(),
                    role: if segment.code { "code" } else { "data" },
                    basis: match segment.basis {
                        Basis::Entry => "the header's entry is in it".to_owned(),
                        Basis::Far { source } => {
                            format!("the far call or jump at 0x{source:x} leads there")
                        }
                        Basis::Stack => "the header's stack is in it".to_owned(),
                        Basis::Word { place } => format!(
                            "the relocated word at 0x{place:x} of the load image names it; no \
                             known code leads there"
                        ),
                        Basis::Unnamed => "nothing in the file names it".to_owned(),
                    },
                    bytes_in_file: segment.end - segment.begin,
                    bytes_in_memory: segment.memory_end - segment.begin,
                    bytes_shared_with_next: (segment.end > segment.shared_from)
                        .then(|| segment.end - segment.shared_from),
                })
                .collect(),
            next_offset: (offset < end && end < self.segments.len()).then_some(end),
            notes: self.notes.clone(),
        }
    }
}

#[cfg(test)]
#[path = "mz_tests.rs"]
pub(crate) mod tests;
