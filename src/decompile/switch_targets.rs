//! Where the switches of an x86-64 function may lead, from its code alone.
//!
//! The looks at a function (`float_look`, `side_look`) follow its direct
//! branches. A `switch` goes on through a table of distances:
//!
//! ```text
//! lea rdx, [rip+table]                 lea rdx, [rip+__ImageBase]
//! movsxd rax, dword ptr [rdx+rax*4]    mov ecx, dword ptr [rdx+rax*4+table]
//! add rax, rdx                         add rcx, rdx
//! jmp rax                              jmp rcx
//! ```
//!
//! [`Switches::targets`] gives at least all places that such jumps lead to. The
//! comparison in front of a jump tells how many rows its table has at least. What
//! follows them is taken for more where it could be, so there may be too many
//! places, and they are no evidence for a table.

use std::ops::Range;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use smallvec::SmallVec;

use crate::image::Image;

/// Bytes of a function that is read from its start to its end.
const MAX_BYTES: u64 = 1 << 16;
/// Rows of one table.
const MAX_ROWS: usize = 1024;

/// The switches of one function.
pub(super) struct Switches {
    code: Range<u64>,
    targets: Vec<u64>,
}

impl Switches {
    /// The places that the jump `at` may lead to: all those of the function.
    pub(super) fn targets(&self, at: u64) -> Option<&[u64]> {
        self.code.contains(&at).then_some(&self.targets)
    }
}

/// The switches of the function at `entry`. `None` where it is not certain
/// where each jump through a register in it leads.
pub(super) fn switches(image: &Image, entry: u64) -> Option<Switches> {
    let mut functions = image.function_extents().range(entry..);
    let (_, &end) = functions.next().filter(|&(&start, _)| start == entry)?;
    // The unwind table of an ELF file is read for the starts only.
    let end = end.or_else(|| functions.next().map(|(&next, _)| next))?;
    let size = end.checked_sub(entry).filter(|&size| size <= MAX_BYTES)?;
    let mut buffer = vec![0; size as usize];
    let code = image.read_code_into(entry, &mut buffer).ok()?;
    if code.len() as u64 != size {
        return None;
    }
    let found = Found::read(entry, code).filter(|found| !found.jumps.is_empty())?;
    let mut targets = Vec::new();
    for jump in &found.jumps {
        let before = targets.len();
        found.rows(image, jump.table, Some(jump.rows), &mut targets)?;
        if targets.len() == before {
            return None;
        }
    }
    // The code does not run in the order it stands in, so a jump can have
    // another one of the tables that the function takes the address of.
    for table in found.tables() {
        if !found.jumps.iter().any(|jump| jump.table == table) {
            found.rows(image, table, None, &mut targets)?;
        }
    }
    targets.sort_unstable();
    targets.dedup();
    let code = entry..end;
    Some(Switches { code, targets })
}

/// Where rows may stand, and what they are added to.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Table {
    at: u64,
    base: u64,
}

/// A jump by the row it loaded last, from this table.
struct Jump {
    table: Table,
    /// The rows that what was compared or masked in front of it leaves.
    rows: u64,
}

/// What the code of a function says of its switches.
struct Found {
    entry: u64,
    /// Whether an instruction starts at each byte.
    starts: Vec<bool>,
    /// The addresses that it takes, and how far behind one of them it loads
    /// rows.
    bases: SmallVec<[u64; 8]>,
    distances: SmallVec<[u64; 2]>,
    /// The numbers of rows that a comparison in front of a branch, or a mask,
    /// leaves.
    counts: SmallVec<[u64; 8]>,
    /// Its jumps through a register.
    jumps: SmallVec<[Jump; 2]>,
}

impl Found {
    fn read(entry: u64, code: &[u8]) -> Option<Self> {
        let mut found = Self {
            entry,
            starts: vec![false; code.len()],
            bases: SmallVec::new(),
            distances: SmallVec::new(),
            counts: SmallVec::new(),
            jumps: SmallVec::new(),
        };
        let mut decoder = Decoder::with_ip(64, code, entry, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        // The address that each register got last, the table of the last row
        // loaded, the register that holds a sum of two, and what was compared.
        let mut held = [None; 16];
        let mut loaded = None;
        let mut sum = Register::None;
        let mut compared = None;
        while decoder.can_decode() {
            found.starts[decoder.position()] = true;
            decoder.decode_out(&mut instruction);
            if instruction.is_invalid() {
                return None;
            }
            match instruction.flow_control() {
                FlowControl::IndirectBranch => {
                    match instruction.op0_kind() {
                        // A function called through a pointer.
                        OpKind::Memory if instruction.memory_index() == Register::None => {}
                        OpKind::Register if instruction.op0_register() == sum => {
                            let rows = *found.counts.last()?;
                            let table = loaded.take()?;
                            found.jumps.push(Jump { table, rows });
                        }
                        _ => return None,
                    }
                    continue;
                }
                FlowControl::ConditionalBranch => {
                    let count = compared.and_then(|last: u64| match instruction.mnemonic() {
                        Mnemonic::Ja | Mnemonic::Jbe => last.checked_add(1),
                        Mnemonic::Jae | Mnemonic::Jb => Some(last),
                        _ => None,
                    });
                    found.counts.extend(count);
                    continue;
                }
                FlowControl::Next => {}
                _ => continue,
            }
            let to = instruction.op0_register();
            match instruction.code() {
                Code::Lea_r64_m if instruction.is_ip_rel_memory_operand() => {
                    let address = instruction.ip_rel_memory_address();
                    held[to.number()] = Some(address);
                    found.bases.push(address);
                }
                Code::Mov_r32_rm32 | Code::Movsxd_r64_rm32
                    if instruction.op1_kind() == OpKind::Memory
                        && instruction.memory_index() != Register::None
                        && instruction.memory_index_scale() == 4
                        && instruction.memory_base().is_gpr64() =>
                {
                    let distance = instruction.memory_displacement64();
                    found.distances.push(distance);
                    loaded = held[instruction.memory_base().number()].map(|base| Table {
                        at: base.wrapping_add(distance),
                        base,
                    });
                }
                _ => {}
            }
            let number = || match instruction.op1_kind() {
                OpKind::Register | OpKind::Memory => None,
                _ => Some(instruction.immediate(1) & u64::from(u32::MAX)),
            };
            match instruction.mnemonic() {
                Mnemonic::Cmp => {
                    compared = number();
                    continue;
                }
                Mnemonic::Test => {
                    compared = None;
                    continue;
                }
                Mnemonic::And => found
                    .counts
                    .extend(number().and_then(|mask| mask.checked_add(1))),
                Mnemonic::Add if to.is_gpr64() && instruction.op1_register().is_gpr64() => {
                    sum = to;
                    continue;
                }
                _ => {}
            }
            if to.full_register() == sum {
                sum = Register::None;
            }
        }
        found.bases.sort_unstable();
        found.bases.dedup();
        found.distances.sort_unstable();
        found.distances.dedup();
        Some(found)
    }

    /// All the places where a table may stand.
    fn tables(&self) -> impl Iterator<Item = Table> {
        self.bases.iter().flat_map(|&base| {
            self.distances.iter().map(move |&distance| Table {
                at: base.wrapping_add(distance),
                base,
            })
        })
    }

    /// Adds the places that the rows of `table` lead to, which are at least
    /// `least` if that is known: nothing for what is no table. `None` where it
    /// is not certain that these are all.
    fn rows(
        &self,
        image: &Image,
        table: Table,
        least: Option<u64>,
        all: &mut Vec<u64>,
    ) -> Option<()> {
        let mut segments = image.info.segments.iter();
        let is_constant = segments
            .find(|segment| table.at.wrapping_sub(segment.address) < segment.memory_size)
            .is_some_and(|segment| !segment.writable);
        if !is_constant {
            return Some(());
        }
        // Rows between the instructions: these may not be where they seem.
        if table.at.wrapping_sub(self.entry) < self.starts.len() as u64 {
            return None;
        }
        let before = all.len();
        let certain = least.unwrap_or(1);
        if certain > MAX_ROWS as u64 {
            return None;
        }
        // Most addresses are no table.
        let mut length = 4 * certain as usize;
        loop {
            let bytes = image.read_mapped_prefix(table.at, length).ok()?.bytes;
            all.truncate(before);
            for (row, number) in bytes.chunks_exact(4).zip(0u64..) {
                let row = i32::from_le_bytes(row.try_into().ok()?);
                let place = table.at.wrapping_add(4 * number);
                // The next table of this function begins.
                if number >= certain && self.bases.binary_search(&place).is_ok() {
                    return Some(());
                }
                let to = table.base.wrapping_add_signed(i64::from(row));
                let inside = self.starts.get(to.wrapping_sub(self.entry) as usize);
                let is_code = inside.is_none() && image.is_executable_address(to);
                match least {
                    _ if inside == Some(&true) => {}
                    // Another part of this function.
                    Some(least) if number < least && is_code => {}
                    Some(least) => return (number >= least).then_some(()),
                    // The same, or a row of the table of another function.
                    None if is_code => {
                        return self
                            .counts
                            .iter()
                            .all(|&count| count <= number)
                            .then_some(());
                    }
                    None => return Some(()),
                }
                all.push(to);
            }
            if bytes.len() < length {
                return (bytes.len() as u64 / 4 >= certain).then_some(());
            }
            length *= 4;
            if length > 4 * MAX_ROWS {
                return None;
            }
        }
    }
}

#[cfg(test)]
#[path = "switch_targets_tests.rs"]
mod tests;
