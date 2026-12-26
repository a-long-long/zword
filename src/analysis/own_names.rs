//! Functions of an ELF image that have the name of one that does not return
//! (`abort`, `exit`) and return.
//!
//! A program can define a function of such a name with another meaning, as
//! `void abort(int code)` of a driver that notes the code and goes on. So the
//! function's own code is asked, whether a call enters it directly or through
//! the image's import stub:
//!
//! - It reaches a return on a path that is certain: over instructions, jumps
//!   and calls that return, which are those of an import whose name does not
//!   say otherwise and of a function that itself reaches a return this way.
//!   The name says nothing then, and a call of it is one like any other.
//! - It reaches a return, but only behind something whose effect is not known
//!   here: a call or a jump through a register, a system call, a function
//!   deeper than [`MAX_DEPTH`]. A call ends its path as the name says, and
//!   the function that makes it says that this is not certain ([`OPEN`]).
//! - It reaches no return, or its code cannot be read. The name counts.
//!
//! Two kinds of names count whatever the code is. Those that begin with an
//! underscore (`__stack_chk_fail`, `_Exit`, `_exit`): C reserves them for the
//! implementation, so a program defines none, and some C libraries have a
//! return behind the system call or the fault that such a function ends in.
//! And those of the `longjmp` family, which return, but to where `setjmp` was
//! called.
//!
//! An ARM32 function is read in the instruction set that the image gives its
//! start; where it gives none, the code cannot be read. What a call that
//! changes the instruction set does is not known here.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::{
    FunctionGraph, InstructionRecord, InstructionSet, Reach, arm32_elf_current, call_cycles,
    called_function, declared_extents, direct_record_target, is_conditional_arm_call,
    is_noreturn_name, observed_arm_mode_with, own_slot_definition, own_slot_definitions,
    proof_graph, record_bytes, settles_arm32_calls, settles_call_cycles, settles_later_elf_calls,
    stays_in_isa, stub_slot,
};
use crate::image::Image;
use crate::power;

/// How many calls deep a callee is examined.
const MAX_DEPTH: u8 = 2;
/// Traversals made for the names of one image, each within
/// [`super::NORETURN_PROOF_LIMITS`]. A name past them counts as before.
const MAX_TRAVERSALS: usize = 1024;
/// In the evidence of a call that ends its path by the name of a function
/// whose own code may return.
pub(super) const OPEN: &str = "has the name of a function that does not return, but its own code \
     reaches a return behind a call or a jump whose effect is not known";

/// Why a call of the function at `target`, which has the `name` of one that
/// does not return, ends its path, if it does.
pub(super) fn reason(
    image: &Image,
    target: u64,
    name: &str,
    isa: InstructionSet,
) -> Option<String> {
    match returning(image, target, isa) {
        None => Some(format!("{name} does not return")),
        Some(true) => None,
        Some(false) => Some(format!(
            "{name}, which this image defines at 0x{target:x}, {OPEN}"
        )),
    }
}

/// Whether the code of the function that a call of `target` enters, which has
/// the name of one that does not return, reaches a return: for certain, or
/// maybe. `None` where the name counts.
pub(super) fn returning(image: &Image, target: u64, isa: InstructionSet) -> Option<bool> {
    if !call_cycles::active()
        || image.info.format != "elf"
        || !(settles_later_elf_calls(image)
            || settles_arm32_calls(image)
            || settles_call_cycles(&image.info.format, &image.info.architecture))
    {
        return None;
    }
    let found = image.returning_names(|| find(image, isa));
    if found.is_empty() {
        return None;
    }
    found.get(&start_of(image, target, isa)).copied()
}

/// The start of the function whose local entry point (ELFv2) `target` is.
fn start_of(image: &Image, target: u64, isa: InstructionSet) -> u64 {
    match isa {
        InstructionSet::Power(variant) => power::call_target(image, variant, target),
        _ => target,
    }
}

/// The instruction set of the function that starts at `start`, where that of
/// the image is `isa`.
fn isa_at(image: &Image, start: u64, isa: InstructionSet) -> Option<InstructionSet> {
    match isa {
        InstructionSet::Arm32(_) => {
            observed_arm_mode_with(image, start, true).map(InstructionSet::Arm32)
        }
        _ => Some(isa),
    }
}

/// Whether a program may define a function of this name.
fn free(name: &str) -> bool {
    // Go's functions have a dot in their names.
    !name.starts_with('_') && !name.contains('.') && !matches!(name, "longjmp" | "siglongjmp")
}

fn find(image: &Image, isa: InstructionSet) -> BTreeMap<u64, bool> {
    let mut names: BTreeMap<u64, &str> = image
        .noreturn_code_names()
        .iter()
        .map(|(&start, name)| (start, name.as_str()))
        .collect();
    for definition in own_slot_definitions(image) {
        if is_noreturn_name(&definition.name, true) {
            let start = start_of(image, definition.address, isa);
            names.entry(start).or_insert(&definition.name);
        }
    }
    let mut search = Search {
        image,
        isa,
        names: &names,
        known: BTreeMap::new(),
        left: MAX_TRAVERSALS,
    };
    names
        .iter()
        .filter(|(_, name)| free(name))
        .filter_map(|(&start, _)| {
            search.isa = isa_at(image, start, isa)?;
            match search.examine(start, MAX_DEPTH)? {
                Answer::Returns => Some((start, true)),
                Answer::Unknown => Some((start, false)),
                Answer::Ends => None,
            }
        })
        .collect()
}

/// What control does behind an instruction or a call.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// It goes on there.
    Returns,
    /// That is not known.
    Unknown,
    /// It does not go on there.
    Ends,
}

struct Search<'a> {
    image: &'a Image,
    /// That of the function examined and of all that are examined for it.
    isa: InstructionSet,
    names: &'a BTreeMap<u64, &'a str>,
    /// By function and the depth it was examined at.
    known: BTreeMap<(u64, u8), Answer>,
    left: usize,
}

impl Search<'_> {
    /// Whether the function at `start` returns; none where no return was
    /// found and its code is not all known.
    fn examine(&mut self, start: u64, depth: u8) -> Option<Answer> {
        self.left = self.left.checked_sub(1)?;
        let extents = declared_extents(self.image);
        let end = extents
            .get(&start)
            .copied()
            .flatten()
            .or_else(|| {
                let next = extents.range(start.checked_add(1)?..).next();
                next.map(|(&next, _)| next)
            })
            .unwrap_or(u64::MAX);
        let graph = proof_graph(
            self.image,
            start,
            Reach::default(),
            self.isa,
            &BTreeMap::new(),
        )
        .ok()?;
        for certain in [true, false] {
            if self.finds_return(&graph, start..end, depth, certain) {
                return Some(if certain {
                    Answer::Returns
                } else {
                    Answer::Unknown
                });
            }
        }
        (!super::noreturn_closure::stopped_at_limit(&graph)).then_some(Answer::Ends)
    }

    /// Whether a path from the entry of `graph` inside `own` reaches a
    /// return: only over what is `certain`, or also over what is not known.
    fn finds_return(
        &mut self,
        graph: &FunctionGraph,
        own: Range<u64>,
        depth: u8,
        certain: bool,
    ) -> bool {
        let block_at = |address: u64| {
            graph
                .blocks
                .binary_search_by_key(&address, |block| block.start)
                .ok()
        };
        let goes_on = |answer| answer == Answer::Returns || !certain && answer == Answer::Unknown;
        let mut work: Vec<usize> = block_at(graph.entry).into_iter().collect();
        let mut seen: BTreeSet<usize> = work.iter().copied().collect();
        'blocks: while let Some(index) = work.pop() {
            let block = &graph.blocks[index];
            for record in &block.instructions {
                if !own.contains(&record.address) {
                    continue 'blocks;
                }
                let answer = match record.flow.as_str() {
                    "return" => return true,
                    // Into a function that is not known, or by a table that
                    // was not read.
                    "indirect_branch" if !certain => return true,
                    "next" if is_system_call(self.isa, record) => Answer::Unknown,
                    "next" => Answer::Returns,
                    // A jump out of the function is a call before a return.
                    "branch" | "conditional_branch" => {
                        let target = direct_record_target(self.isa, record);
                        // A conditional return, or a jump through a register.
                        // Its path can go through another function's code.
                        if target.is_none() && !certain {
                            return true;
                        }
                        if target
                            .filter(|target| !own.contains(target))
                            .is_some_and(|target| goes_on(self.call_of(target, true, depth)))
                        {
                            return true;
                        }
                        Answer::Returns
                    }
                    // Its condition need not hold.
                    "call" if is_conditional_arm_call(self.isa, record) => Answer::Returns,
                    "call" => match called_function(self.image, self.isa, record) {
                        Some(callee) => self.call_of(callee, stays_in_isa(self.isa, record), depth),
                        // One that only reads its own address.
                        None if direct_record_target(self.isa, record).is_some() => Answer::Returns,
                        None => Answer::Unknown,
                    },
                    "indirect_call" => Answer::Unknown,
                    _ => Answer::Ends,
                };
                if !goes_on(answer) {
                    continue 'blocks;
                }
            }
            let next = block.successors.iter().filter_map(|&next| block_at(next));
            work.extend(next.filter(|&next| seen.insert(next)));
        }
        false
    }

    /// What a direct call of `callee` does, from a function examined at
    /// `depth`. `same_isa` says whether it is code of the same instruction set
    /// ([`stays_in_isa`]).
    fn call_of(&mut self, callee: u64, mut same_isa: bool, depth: u8) -> Answer {
        let mut callee = start_of(self.image, callee, self.isa);
        if let Some(slot) = stub_slot(self.image, callee, self.isa) {
            match own_slot_definition(self.image, slot) {
                Some(own) => {
                    callee = start_of(self.image, own.address, self.isa);
                    same_isa = isa_at(self.image, callee, self.isa) == Some(self.isa);
                }
                None if self.image.noreturn_slot_name(slot).is_some() => return Answer::Ends,
                None if self.image.import_slots().contains_key(&slot)
                    || self.image.loader_slots().contains_key(&slot) =>
                {
                    return Answer::Returns;
                }
                None => return Answer::Unknown,
            }
        }
        if self.names.get(&callee).is_some_and(|name| !free(name)) {
            return Answer::Ends;
        }
        let Some(depth) = depth.checked_sub(1).filter(|_| same_isa) else {
            return Answer::Unknown;
        };
        if let Some(&known) = self.known.get(&(callee, depth)) {
            return known;
        }
        let answer = self.examine(callee, depth).unwrap_or(Answer::Unknown);
        self.known.insert((callee, depth), answer);
        answer
    }
}

/// Whether `record` asks the system for a service, which may be the end of
/// the process.
fn is_system_call(isa: InstructionSet, record: &InstructionRecord) -> bool {
    let mut buffer = [0; 15];
    let Some(bytes) = record_bytes(record, &mut buffer) else {
        return false;
    };
    let word = <[u8; 4]>::try_from(bytes).ok();
    match isa {
        // syscall, sysenter, int n
        InstructionSet::X86 | InstructionSet::X86_32 => {
            matches!(bytes, [0x0f, 0x05 | 0x34] | [0xcd, _])
        }
        // svc #n
        InstructionSet::Aarch64 => {
            word.is_some_and(|word| u32::from_le_bytes(word) & 0xffe0_001f == 0xd400_0001)
        }
        // ecall
        InstructionSet::Riscv(_) => word == Some([0x73, 0, 0, 0]),
        InstructionSet::Arm32(_) => arm32_elf_current::is_svc(isa, bytes),
        // sc, sc 1, scv n
        InstructionSet::Power(variant) => word.is_some_and(|word| variant.word(word) >> 26 == 17),
        _ => false,
    }
}

#[cfg(test)]
#[path = "own_names_tests.rs"]
mod tests;
