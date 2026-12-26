//! What the registers and the function's own words of the stack hold where
//! each block of position-independent ELF code starts, as far as it is one
//! constant on every path.
//!
//! Such code finds its own address once, with `call` and `pop` or with a
//! function that returns it, makes the address of the image's data of it, and
//! keeps that in a register for the rest of the function. The words of its
//! jump tables are distances from there. Where the function needs the
//! register for something else, it keeps the address in its frame.
//!
//! A word of the frame is followed where the function stores an address made
//! of its own there, where no address of the word is taken, and where the
//! place of the stack pointer is known in all of the function.

use super::{ESP, InstructionInfoFactory, Linear, MAX_WORDS, Noted, OpKind, Values};
use crate::analysis::{Block, FunctionGraph, only_reads_own_address};
use crate::image::Image;
use crate::x86_32_abi::decode;
use std::collections::{BTreeMap, BTreeSet};

/// How often a block is read before it is taken to start with nothing known.
const MAX_VISITS: usize = 16;
/// How often the words of the frame are chosen again.
const MAX_ROUNDS: usize = 4;

/// Constants, and addresses in the frame.
#[derive(Clone, Debug, Default)]
pub(super) struct State {
    /// By the number of the register.
    pub(super) registers: [Option<Linear>; 8],
    /// By the place in [`Starts::words`].
    pub(super) words: Vec<Option<Linear>>,
}

/// What is known at the start of each block.
#[derive(Default)]
pub(super) struct Starts {
    states: BTreeMap<u64, State>,
    nothing: State,
    /// The words of the frame that are followed, by their distance from the
    /// return address.
    pub(super) words: Vec<u32>,
    /// The function returns, each time with the stack pointer at its return
    /// address.
    pub(super) returns: bool,
}

impl Starts {
    pub(super) fn at(&self, block: &Block) -> &State {
        self.states.get(&block.start).unwrap_or(&self.nothing)
    }

    pub(super) fn of(
        image: &Image,
        graph: &FunctionGraph,
        factory: &mut InstructionInfoFactory,
    ) -> Self {
        let mut words = Vec::new();
        for _ in 0..MAX_ROUNDS {
            let (states, noted) = follow(image, graph, &words, factory);
            // A choice changes no place of the stack pointer, but it may show
            // that one more word holds such an address.
            let found = own_words(&noted);
            if found == words {
                return Self {
                    states,
                    nothing: State::default(),
                    words,
                    returns: noted.returns && !noted.lost,
                };
            }
            words = found;
        }
        let (states, noted) = follow(image, graph, &[], factory);
        Self {
            states,
            returns: noted.returns && !noted.lost,
            ..Self::default()
        }
    }
}

/// The words that hold an address made of the code's own, and whose address
/// is not taken.
fn own_words(noted: &Noted) -> Vec<u32> {
    if noted.lost {
        return Vec::new();
    }
    let taken = |word: u32| noted.taken.iter().any(|at| at.wrapping_sub(word) < 4);
    let words: BTreeSet<u32> = noted.stored.iter().copied().collect();
    let words = words.into_iter().filter(|&word| !taken(word));
    words.take(MAX_WORDS).collect()
}

/// The state at the start of each block that is read, and what the
/// instructions of the function say of its frame.
fn follow(
    image: &Image,
    graph: &FunctionGraph,
    words: &[u32],
    factory: &mut InstructionInfoFactory,
) -> (BTreeMap<u64, State>, Noted) {
    let blocks: BTreeMap<u64, &Block> = graph
        .blocks
        .iter()
        .map(|block| (block.start, block))
        .collect();
    let nothing = State {
        registers: [None; 8],
        words: vec![None; words.len()],
    };
    let mut states = BTreeMap::new();
    // Nothing is known where another function enters, or the function calls a
    // place in itself, or where no way leads that the graph knows.
    let entered: BTreeSet<u64> = graph
        .blocks
        .iter()
        .flat_map(|block| block.successors.iter().copied())
        .collect();
    let mut open: Vec<u64> = blocks
        .keys()
        .copied()
        .filter(|start| !entered.contains(start))
        .collect();
    for target in called(image, graph) {
        if blocks.contains_key(&target) {
            open.push(target);
        } else if inside(&blocks, target) {
            let lost = Noted {
                lost: true,
                ..Noted::default()
            };
            return (states, lost);
        }
    }
    let mut unread = blocks.keys().copied();
    let mut visits: BTreeMap<u64, usize> = BTreeMap::new();
    // Where the function starts, by a call of itself too, the stack pointer
    // is at the return address.
    let mut entry = nothing.clone();
    entry.registers[ESP] = Some(Linear::in_frame(0));
    open.retain(|&start| start != graph.entry);
    states.insert(graph.entry, entry);
    let mut work = vec![graph.entry];
    loop {
        for start in std::mem::take(&mut open) {
            states.insert(start, nothing.clone());
            work.push(start);
        }
        while let Some(start) = work.pop() {
            let Some(block) = blocks.get(&start) else {
                continue;
            };
            let visits = visits.entry(start).or_default();
            *visits += 1;
            if *visits > MAX_VISITS {
                // It cannot change again.
                states.insert(start, nothing.clone());
            }
            let state = states.get(&start).unwrap_or(&nothing);
            let after = run(image, block, state, words, factory).state();
            for &successor in &block.successors {
                let met = match states.get(&successor) {
                    None => after.clone(),
                    Some(before) => before.meet(&after),
                };
                if states
                    .get(&successor)
                    .is_none_or(|before| !before.same(&met))
                {
                    states.insert(successor, met);
                    work.push(successor);
                }
            }
        }
        // A ring of blocks that nothing outside it enters.
        match unread.find(|start| !states.contains_key(start)) {
            Some(start) => open.push(start),
            None => break,
        }
    }
    let mut noted = Noted::default();
    for block in &graph.blocks {
        let state = states.get(&block.start).unwrap_or(&nothing);
        noted.add(run(image, block, state, words, factory).noted);
    }
    (states, noted)
}

fn run<'a>(
    image: &Image,
    block: &Block,
    state: &State,
    words: &'a [u32],
    factory: &mut InstructionInfoFactory,
) -> Values<'a> {
    let mut values = Values::starting(state, words);
    for record in &block.instructions {
        values.step(image, decode(record).as_ref(), factory);
    }
    values
}

/// The places that direct calls of the function lead to. A call that only
/// reads its own address enters nothing.
fn called<'a>(image: &'a Image, graph: &'a FunctionGraph) -> impl Iterator<Item = u64> + 'a {
    let records = graph.blocks.iter().flat_map(|block| &block.instructions);
    records
        .filter(|record| record.flow == "call")
        .filter_map(decode)
        .filter(|call| call.op0_kind() == OpKind::NearBranch32)
        .filter(|call| {
            let target = call.near_branch_target();
            !only_reads_own_address(image, call.ip(), call.len() as u64, target)
        })
        .map(|call| call.near_branch_target())
}

/// Whether `address` lies in a block, behind its start.
fn inside(blocks: &BTreeMap<u64, &Block>, address: u64) -> bool {
    blocks
        .range(..address)
        .next_back()
        .and_then(|(_, block)| block.instructions.last())
        .is_some_and(|last| address < last.address + u64::from(last.size))
}

impl State {
    /// What holds on both of two ways.
    fn meet(&self, other: &Self) -> Self {
        let both = |one: Option<Linear>, other: Option<Linear>| {
            let (one, other) = (one?, other?);
            (one == other).then(|| one.resting_on(other))
        };
        Self {
            registers: std::array::from_fn(|index| {
                both(self.registers[index], other.registers[index])
            }),
            words: self
                .words
                .iter()
                .zip(&other.words)
                .map(|(&one, &other)| both(one, other))
                .collect(),
        }
    }

    /// Whether the two know the same, and it rests on the same.
    fn same(&self, other: &Self) -> bool {
        let same = |one: &Option<Linear>, other: &Option<Linear>| {
            one == other && one.map(|one| one.rests) == other.map(|other| other.rests)
        };
        let words = self.words.iter().zip(&other.words);
        let mut parts = self.registers.iter().zip(&other.registers).chain(words);
        parts.all(|(one, other)| same(one, other))
    }
}
