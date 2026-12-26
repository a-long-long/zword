//! Import stubs (PLT call stubs) of PowerPC ELF images.
//!
//! A linker gives a call of an imported function a stub that loads the
//! function's address from a slot of the procedure linkage table and jumps
//! there. In 64-bit code the stub names the slot by its distance from the TOC
//! pointer in `r2`:
//!
//! ```text
//! std r2,24(r1)        saves the caller's TOC pointer; left out for some calls
//! addis r12,r2,high    left out where 16 bits reach the slot
//! ld r12,low(r12)
//! mtctr r12
//! bctr
//! ```
//!
//! That is the form of ELFv2 (little-endian). A slot of ELFv1 (big-endian)
//! holds the function's descriptor, so its stub goes on to load the callee's
//! TOC pointer, and with some linker options its environment pointer, before
//! it jumps, and saves `r2` at 40 instead of 24. In a library that is bound
//! lazily it ends in `cmpldi r2,0; bnectr+; b lazy` instead of `bctr`: a
//! descriptor of which the loader has written only the first half yet goes
//! through the entry that binds the same slot. A Power10 linker also writes
//! a form that names the slot by its distance from the stub itself, `pld
//! r12,offset; mtctr r12; bctr`. (Power Architecture 64-Bit ELF V2 ABI,
//! "Procedure Linkage Table"; 64-bit PowerPC ELF ABI Supplement 1.9.)
//!
//! A 32-bit stub is `lwz r11,n(r11)`, `mtctr r11`, `bctr`, with `lis
//! r11,high` before it in a program linked for one address. In
//! position-independent code it names the slot by its distance from the table
//! its callers have in `r30`: `lwz r11,n(r30)`, or `addis r11,r30,high` first.
//! That table is another one for each object file the linker put together, so
//! the stub alone does not say which slot is meant, and neither does the
//! image: its callers do ([`Table`]). (Power Architecture 32-bit ABI
//! Supplement 1.0, "Procedure Linkage Table", secure PLT.)
//!
//! The stub says which slot it jumps through; only the slot's relocation says
//! whose it is (`Image::loader_slots`).

use crate::power::Variant;

/// The bytes of the longest stub.
pub(crate) const MAX_STUB_BYTES: usize = 36;

const MTCTR_R12: u32 = 0x7d89_03a6;
pub(crate) const BCTR: u32 = 0x4e80_0420;
/// `bnectr+`: a jump through CTR where the comparison before it found a
/// difference.
pub(crate) const BNECTR: u32 = 0x4ce2_0420;

/// The slot the 64-bit stub that starts with `bytes` at `address` jumps
/// through, in an image whose TOC pointer is `toc`. `elfv1` says that a slot
/// holds a descriptor.
pub(crate) fn stub_slot(
    variant: Variant,
    elfv1: bool,
    toc: Option<u64>,
    address: u64,
    bytes: &[u8],
) -> Option<u64> {
    if !variant.wide() {
        return None;
    }
    let word = |index: usize| {
        let raw = bytes.get(index * 4..index * 4 + 4)?;
        Some(variant.word(raw.try_into().ok()?))
    };
    // The displacement of `ld register,displacement(base)`.
    let load = |index: usize, register: u32, base: u32| {
        let word = word(index)?;
        (word & 0xffff_0003 == 0xe800_0000 | register << 21 | base << 16)
            .then_some(i64::from(word as u16 as i16))
    };
    if !elfv1
        && let (Some(prefix), Some(suffix)) = (word(0), word(1))
        && prefix & 0xfffc_0000 == 0x0410_0000
        && suffix & 0xffff_0000 == 0xe580_0000
    {
        // The two halves of a signed displacement of 34 bits.
        let raw = u64::from(prefix & 0x3_ffff) << 16 | u64::from(suffix & 0xffff);
        let distance = (raw << 30) as i64 >> 30;
        return (word(2)? == MTCTR_R12 && word(3)? == BCTR)
            .then(|| address.wrapping_add_signed(distance));
    }
    let save = if elfv1 { 0xf841_0028 } else { 0xf841_0018 };
    let mut at = usize::from(word(0)? == save);
    let (mut base, mut high) = (2, 0);
    for register in [11, 12] {
        if word(at)? & 0xffff_0000 == 0x3c02_0000 | register << 21 {
            high = i64::from(word(at)? as u16 as i16) << 16;
            base = register;
            at += 1;
            // GNU ld puts the save after it where the two are scheduled so.
            if at == 1 && word(1)? == save {
                at = 2;
            }
            break;
        }
    }
    let low = load(at, 12, base)?;
    if word(at + 1)? != MTCTR_R12 {
        return None;
    }
    at += 2;
    if elfv1 {
        // The callee's TOC pointer is the second word of the descriptor,
        // its environment pointer the third.
        if load(at, 2, base)? != low + 8 {
            return None;
        }
        at += 1;
        if load(at, 11, base) == Some(low + 16) {
            at += 1;
        }
    }
    let jumps = word(at)? == BCTR
        || elfv1
            // cmpldi r2,0; bnectr+; b
            && word(at)? == 0x2822_0000
            && word(at + 1)? == BNECTR
            && word(at + 2)? & 0xfc00_0003 == 0x4800_0000;
    jumps.then_some(toc?.wrapping_add_signed(high + low))
}

/// Whether `bytes` start with one of the stubs [`stub_slot`] and [`stub_32`]
/// know.
pub(crate) fn is_stub(variant: Variant, elfv1: bool, bytes: &[u8]) -> bool {
    if variant.wide() {
        return stub_slot(variant, elfv1, Some(0), 0, bytes).is_some();
    }
    let mut words = [0; 5];
    for (word, raw) in words[1..].iter_mut().zip(bytes.chunks_exact(4)) {
        *word = variant.word(raw.try_into().expect("four bytes"));
    }
    // One of three instructions, or one of four.
    let [_, first, second, third, fourth] = words;
    stub_32([0, first, second, third]).is_some()
        || stub_32([first, second, third, fourth]).is_some_and(|(count, _)| count == 4)
}

/// Whether the first two instructions at `address` are what an ELFv2 function
/// starts with, which gives `r2` the TOC pointer, and the pointer they give:
/// `addis r2,r12,high; addi r2,r2,low` with its own address in `r12`, `lis`
/// instead of `addis` in a program linked for one address, or `ld r2,-8(r12);
/// add r2,r2,r12` where the distance may have more than 32 bits. That one is in
/// the doubleword in front of the function, which `before` reads: the inner
/// value is none where it cannot.
pub(crate) fn entry_toc(
    variant: Variant,
    address: u64,
    bytes: &[u8],
    before: impl FnOnce() -> Option<[u8; 8]>,
) -> Option<Option<u64>> {
    let words = [
        variant.word(bytes.get(..4)?.try_into().ok()?),
        variant.word(bytes.get(4..8)?.try_into().ok()?),
    ];
    let half = |word: u32| i64::from(word as u16 as i16);
    let base = match words[0] & 0xffff_0000 {
        0x3c4c_0000 => address,
        0x3c40_0000 => 0,
        _ if words == [0xe84c_fff8, 0x7c42_6214] => {
            return Some(before().map(|distance| {
                address.wrapping_add(match variant {
                    Variant::Ppc64Le => u64::from_le_bytes(distance),
                    _ => u64::from_be_bytes(distance),
                })
            }));
        }
        _ => return None,
    };
    (words[1] & 0xffff_0000 == 0x3842_0000)
        .then(|| Some(base.wrapping_add_signed((half(words[0]) << 16) + half(words[1]))))
}

/// The slot a 32-bit stub names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot32 {
    At(u32),
    /// At this distance from the table its callers have in `r30`.
    FromTable(u32),
}

/// The 32-bit stub whose last word is the last of `words`, four that follow
/// each other: how many of them it has, and its slot.
pub(crate) fn stub_32(words: [u32; 4]) -> Option<(usize, Slot32)> {
    const MTCTR_R11: u32 = 0x7d69_03a6;
    let [first, load, move_, jump] = words;
    if jump != BCTR || move_ != MTCTR_R11 {
        return None;
    }
    let low = load as u16 as i16 as u32;
    match (load >> 16, first >> 16) {
        // lwz r11,n(r30)
        (0x817e, _) => Some((3, Slot32::FromTable(low))),
        // lwz r11,low(r11) behind lis r11,high or addis r11,r30,high
        (0x816b, 0x3d60) => Some((4, Slot32::At((first << 16).wrapping_add(low)))),
        (0x816b, 0x3d7e) => Some((4, Slot32::FromTable((first << 16).wrapping_add(low)))),
        _ => None,
    }
}

/// What `r30` holds in 32-bit position-independent code: the table through
/// which a function calls the stubs.
///
/// Such a function saves `r30` in its frame and gives it the address of the
/// table, which it computes from its own: `bcl 20,31,$+4; mflr r30; addis
/// r30,r30,high; addi r30,r30,low`, with other instructions between them.
/// Clang, and GCC in its older versions, keep the distance in a word of the
/// code instead: `bl .+4; mflr r30; lwz r4,-32(r30); add r30,r4,r30`. A
/// function that computes the address another way has none here.
///
/// The code is read in the order of its addresses, and that order alone does
/// not say where a function ends: the part a compiler splits off (`f.cold`)
/// may stand behind the last call of any other function, and has neither a
/// frame nor such code of its own, because its `r30` is that of `f`. So there
/// are two cases. The range that a table of the image declares for a function
/// is code of one object file, which has one table. There the value counts for
/// every call behind the code that computes it, if nothing in the range gives
/// `r30` another one ([`Table::holds`], asked at the end); that the function
/// reads its caller's value back from the frame before it returns says
/// nothing against it. Elsewhere the value ends at the first instruction that
/// may leave the function, a call included, and at any other write of `r30`.
#[derive(Default)]
pub(crate) struct Table {
    declared: bool,
    r30: Option<u32>,
    chain: Option<Chain>,
    /// `r30` has a part of the address, and the rest has not been added.
    part: bool,
    spoiled: bool,
}

/// The address `bcl` left in the link register, on its way to `r30`.
struct Chain {
    /// None while it is in the link register.
    register: Option<u32>,
    value: u32,
    /// Instructions that are looked at yet.
    left: u8,
    /// The register that a word in the code was loaded into, at a distance
    /// from this address, and the word.
    distance: Option<(u32, u32)>,
}

/// What an instruction does to `r30`.
enum Step {
    Keeps,
    Sets(u32),
    /// Gives it a part of the address of the table.
    Part,
    /// Reads it back from the frame.
    Restores,
    Writes,
}

impl Table {
    /// Instructions that may stand from the `bcl` to the last one.
    const MAX_CHAIN: u8 = 64;

    /// At the start of a function whose range is `declared`, or of other code.
    pub(crate) fn at_start(declared: bool) -> Self {
        Self {
            declared,
            ..Self::default()
        }
    }

    /// The table a call has in `r30` that follows the instructions read so
    /// far. In a declared range that is so only if the value
    /// [holds](Self::holds).
    pub(crate) fn r30(&self) -> Option<u32> {
        self.r30
    }

    /// Whether nothing read since the start gives `r30` a second value.
    pub(crate) fn holds(&self) -> bool {
        !self.part && !self.spoiled
    }

    /// Take the next instruction. `read` gives the word at an address of code
    /// that nothing writes.
    pub(crate) fn step(
        &mut self,
        address: u32,
        word: u32,
        read: &mut dyn FnMut(u32) -> Option<u32>,
    ) {
        let step = self.effect(address, word, read);
        if self.declared {
            match step {
                Step::Keeps | Step::Restores => {}
                Step::Part => self.part = true,
                Step::Sets(value) => {
                    self.spoiled |= self.r30.is_some_and(|known| known != value);
                    self.r30 = Some(value);
                    self.part = false;
                }
                Step::Writes => self.spoiled = true,
            }
            return;
        }
        match step {
            Step::Keeps => {}
            Step::Sets(value) => self.r30 = Some(value),
            Step::Part | Step::Restores | Step::Writes => self.r30 = None,
        }
        if !reads_address(word) && may_leave(word) {
            self.r30 = None;
            self.chain = None;
        }
    }

    fn effect(
        &mut self,
        address: u32,
        word: u32,
        read: &mut dyn FnMut(u32) -> Option<u32>,
    ) -> Step {
        if reads_address(word) {
            self.chain = Some(Chain {
                register: None,
                value: address.wrapping_add(4),
                left: Self::MAX_CHAIN,
                distance: None,
            });
            return Step::Keeps;
        }
        let (to, from) = (word >> 21 & 31, word >> 16 & 31);
        let low = word as u16 as i16;
        if let Some(mut chain) = self.chain.take() {
            chain.left -= 1;
            let next = match chain.register {
                // mflr rN
                None if word & 0xfc1f_ffff == 0x7c08_02a6 => Some(chain.value),
                // addis rN,rM,high
                Some(register) if word >> 26 == 15 && from == register => {
                    Some(chain.value.wrapping_add(word << 16))
                }
                // addi r30,rM,low
                Some(register) if word >> 26 == 14 && from == register && to == 30 => {
                    return Step::Sets(chain.value.wrapping_add_signed(low.into()));
                }
                // add r30,rN,rM or add r30,rM,rN
                Some(register) if word & 0xfc00_07ff == 0x7c00_0214 && to == 30 => {
                    let other = word >> 11 & 31;
                    if let Some((loaded, distance)) = chain.distance
                        && ((from, other) == (loaded, register)
                            || (from, other) == (register, loaded))
                    {
                        return Step::Sets(chain.value.wrapping_add(distance));
                    }
                    None
                }
                _ => None,
            };
            match chain.register {
                // lwz rN,low(rM)
                Some(register) if word >> 26 == 32 && from == register && to != register => {
                    let word = read(chain.value.wrapping_add_signed(low.into()));
                    chain.distance = word.map(|word| (to, word));
                }
                _ => {
                    let kept = |&(loaded, _): &(u32, u32)| !writes(address, word, loaded);
                    chain.distance = chain
                        .distance
                        .filter(|loaded| next.is_none() && kept(loaded));
                }
            }
            let ends = next.is_none()
                && match chain.register {
                    // Any other call, and mtlr.
                    None => {
                        matches!(word >> 26, 16 | 18 | 19) && word & 1 != 0
                            || word & 0xfc1f_ffff == 0x7c08_03a6
                    }
                    Some(register) => writes(address, word, register),
                };
            if let Some(value) = next {
                (chain.register, chain.value) = (Some(to), value);
            }
            if !ends && chain.left != 0 {
                self.chain = Some(chain);
            }
            if next.is_some() {
                return if to == 30 { Step::Part } else { Step::Keeps };
            }
        }
        if !writes(address, word, 30) {
            return Step::Keeps;
        }
        // lwz r30,n(r1) and lmw rN,n(r1), or below the caller's frame, whose
        // address r11 has there.
        let load = to == 30 && word >> 26 == 32 || word >> 26 == 46;
        if load && (from == 1 && low > 0 || from == 11 && low < 0) {
            return Step::Restores;
        }
        Step::Writes
    }
}

/// Whether this instruction only leaves the address behind it in the link
/// register. Where a function is declared there, `bl .+4` is a call of it, and
/// the code in front of it ends.
fn reads_address(word: u32) -> bool {
    matches!(word, crate::power::BCL_NEXT | crate::power::BL_NEXT)
}

/// Whether control may go elsewhere at this instruction and not come back to
/// the one behind it: every branch but one that is only taken under a
/// condition, and every call.
fn may_leave(word: u32) -> bool {
    match word >> 26 {
        18 => true,
        16 | 19 if word & 1 != 0 => true,
        // bclr and bcctr where BO says always.
        19 => matches!(word >> 1 & 0x3ff, 16 | 528) && word >> 21 & 0x14 == 0x14,
        _ => false,
    }
}

/// Whether a 32-bit instruction may write the general register `register`. So
/// does one that the decoder does not know.
fn writes(address: u32, word: u32, register: u32) -> bool {
    use crate::power::{Op, decode_words};
    let (to, from) = (word >> 21 & 31, word >> 16 & 31);
    match word >> 26 {
        // lmw
        46 => return to <= register,
        // lswx and lswi, which load as many registers as they have bytes for.
        31 if matches!(word >> 1 & 0x3ff, 533 | 597) => return true,
        // One of the two fields names each register that another one writes.
        _ if to != register && from != register => return false,
        _ => {}
    }
    let Some(instruction) = decode_words(Variant::Ppc32, word, None, address.into()) else {
        return true;
    };
    let mnemonic = instruction.mnemonic;
    let first = matches!(
        instruction.operands().first(),
        Some(&Op::R(first)) if u32::from(first) == register
    );
    let stores = mnemonic.starts_with("st");
    // Those read their first operand.
    let reads = stores || mnemonic.starts_with("cmp") || mnemonic.starts_with("mt");
    let updates = (stores || mnemonic.starts_with('l'))
        && from == register
        && (mnemonic.ends_with('u') || mnemonic.ends_with("ux"));
    first && !reads || updates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_32_bit_stub_names_its_slot() {
        let end = [0x7d69_03a6, BCTR];
        let stub = |first: u32, load: u32| stub_32([first, load, end[0], end[1]]);
        // lwz r11,-32(r30); lis r11,0x100a / lwz r11,-4(r11); addis r11,r30,1.
        assert_eq!(
            stub(0, 0x817e_ffe0),
            Some((3, Slot32::FromTable(0xffff_ffe0)))
        );
        assert_eq!(
            stub(0x3d60_100a, 0x816b_fffc),
            Some((4, Slot32::At(0x1009_fffc)))
        );
        assert_eq!(
            stub(0x3d7e_0001, 0x816b_0010),
            Some((4, Slot32::FromTable(0x1_0010)))
        );
        // Another base, another register, a call.
        assert_eq!(stub(0, 0x817d_ffe0), None);
        assert_eq!(stub(0x3d80_100a, 0x816b_fffc), None);
        assert_eq!(stub_32([0, 0x817e_ffe0, 0x7d69_03a6, 0x4e80_0421]), None);
        // The form alone, read from its first instruction.
        let is = |words: &[u32]| is_stub(Variant::Ppc32, false, &bytes(Variant::Ppc32, words));
        assert!(is(&[0x817e_ffe0, end[0], end[1]]));
        assert!(is(&[0x3d7e_0001, 0x816b_0010, end[0], end[1]]));
        assert!(!is(&[0x6000_0000, 0x817e_ffe0, end[0], end[1]]));
        assert!(!is(&[0x817e_ffe0, end[0]]));
    }

    /// stwu r1,-32(r1); mflr r0; bcl 20,31,$+4; stw r30,24(r1);
    /// mflr r30; stw r0,36(r1); addis r30,r30,8; addi r30,r30,-0x100
    const SETS: [u32; 8] = [
        0x9421_ffe0,
        0x7c08_02a6,
        0x429f_0005,
        0x93c1_0018,
        0x7fc8_02a6,
        0x9001_0024,
        0x3fde_0008,
        0x3bde_ff00,
    ];
    const SET: Option<u32> = Some(0x100c + 0x8_0000 - 0x100);

    /// The word at 0x1000 - 24 is 0x2_0000, and no other is known.
    fn run(table: &mut Table, words: &[u32]) -> Option<u32> {
        let mut read = |at: u32| (at == 0x1000 - 24).then_some(0x2_0000);
        for (index, &word) in words.iter().enumerate() {
            table.step(0x1000 + index as u32 * 4, word, &mut read);
        }
        table.r30()
    }

    /// `bl .+4; mflr r30; lwz r4,n(r30); add r30,r4,r30`, with the distance in
    /// a word of the code.
    #[test]
    fn a_distance_in_the_code_gives_the_table() {
        let load = |at: i32| 0x809e_0000 | (at - 0x1004) as u32 & 0xffff;
        let clang = [0x4800_0005, 0x7fc8_02a6, load(0x1000 - 24), 0x7fc4_f214];
        for declared in [false, true] {
            let value = |words: &[u32]| {
                let mut table = Table::at_start(declared);
                run(&mut table, words).filter(|_| table.holds())
            };
            let table = Some(0x1004 + 0x2_0000);
            assert_eq!(value(&clang), table);
            // The two registers in the other order, bcl, and other
            // instructions between them: cmplwi r3,0; mr r29,r3.
            let mut other = clang;
            other[3] = 0x7fde_2214;
            assert_eq!(value(&other), table);
            other[0] = 0x429f_0005;
            assert_eq!(value(&other), table);
            let far = [
                &clang[..2],
                &[0x2803_0000],
                &clang[2..3],
                &[0x7c7d_1b78],
                &clang[3..],
            ];
            assert_eq!(value(&far.concat()), table);
            // A word that is not known, li r4,0 behind the load, another
            // register, another operation, and no load.
            for (index, word) in [
                (2, load(0x1000 - 20)),
                (3, 0x7fc5_f214),
                (3, 0x7fc4_f050),
                (2, 0x6000_0000),
            ] {
                let mut other = clang;
                other[index] = word;
                assert_eq!(value(&other), None, "{word:x}");
            }
            let written = [&clang[..3], &[0x3880_0000], &clang[3..]].concat();
            assert_eq!(value(&written), None);
        }
    }

    #[test]
    fn a_function_sets_its_table() {
        for declared in [false, true] {
            let value = |words: &[u32]| run(&mut Table::at_start(declared), words);
            assert_eq!(value(&SETS), SET);
            // Through another register, as start code does.
            let start = [
                0x429f_0005,
                0x7da8_02a6,
                0x3fcd_0009,
                0x3d0d_0009,
                0x3bde_4a1c,
            ];
            assert_eq!(value(&start), Some(0x1004 + 0x9_4a1c));
            // A call or mtlr before the address is read, a distance from
            // memory (lwz r0,-8(r30); add r30,r0,r30), another value in the
            // register on the way (li r13,0), and one that comes too late.
            for other in [0x4800_0101, 0x7c08_03a6] {
                let mut words = SETS;
                words[3] = other;
                assert_eq!(value(&words), None, "{other:x}");
            }
            let loaded = [0x429f_0005, 0x7fc8_02a6, 0x801e_fff8, 0x7fc0_f214];
            assert_eq!(value(&loaded), None);
            let mut words = start.to_vec();
            words.insert(2, 0x39a0_0000);
            assert_eq!(value(&words), None);
            let mut late = vec![0x429f_0005, 0x7fc8_02a6];
            late.extend([0x6000_0000; 64]);
            late.extend([0x3fde_0008, 0x3bde_ff00]);
            assert_eq!(value(&late), None);
        }
    }

    /// Where no table of the image says how far a function goes, its value
    /// is not that of code that may be another one's.
    #[test]
    fn outside_a_declared_range_the_table_ends_where_the_function_may() {
        let after = |words: &[u32]| {
            let mut table = Table::at_start(false);
            run(&mut table, &SETS);
            run(&mut table, words)
        };
        // stw r3,8(r1); cmpwi r3,0; beq +8; beqlr; mr r3,r30; stw r30,0(r3)
        let within = [
            0x9061_0008,
            0x2c03_0000,
            0x4182_0008,
            0x4d82_0020,
            0x7fc3_f378,
            0x93c3_0000,
        ];
        assert_eq!(after(&within), SET);
        // bl; bctrl; blr; b; bctr; lwz r30,24(r1); mr r30,r3; add r30,r3,r4;
        // lwzu r3,4(r30); lmw r29,20(r1); li r30,0; an unknown word.
        for word in [
            0x4800_0101,
            0x4e80_0421,
            0x4e80_0020,
            0x4800_0100,
            0x4e80_0420,
            0x83c1_0018,
            0x7c7e_1b78,
            0x7fc3_2214,
            0x847e_0004,
            0xbba1_0014,
            0x3bc0_0000,
            0x03de_0000,
        ] {
            assert_eq!(after(&[word]), None, "{word:x}");
        }
        // Nor does a part of the address go on behind a return.
        let mut table = Table::at_start(false);
        run(&mut table, &SETS[..6]);
        assert_eq!(run(&mut table, &[0x4e80_0020, SETS[6], SETS[7]]), None);
    }

    /// In a declared range it counts for the whole function, behind an early
    /// return too, unless something gives `r30` another value.
    #[test]
    fn in_a_declared_range_the_table_holds_unless_r30_is_written() {
        let after = |words: &[u32]| {
            let mut table = Table::at_start(true);
            run(&mut table, &SETS);
            run(&mut table, words).filter(|_| table.holds())
        };
        // bl; lwz r30,24(r1); blr, lmw r29,-12(r11); b
        let returns = [0x4800_0101, 0x83c1_0018, 0x4e80_0020];
        assert_eq!(after(&returns), SET);
        assert_eq!(after(&[0xbbab_fff4, 0x4800_0100]), SET);
        // The same address again, and another one.
        let again = |low: u32| {
            let table = [0x429f_0005, 0x7fc8_02a6, 0x3fde_0008, low];
            after(&table)
        };
        assert_eq!(again(0x3bde_ff08), SET);
        assert_eq!(again(0x3bde_ff00), None);
        // A part of an address; mr r30,r3; lwz r30,0(r3); lwz r30,8(r11);
        // lwzu r3,4(r30).
        assert_eq!(after(&[0x429f_0005, 0x7fc8_02a6]), None);
        for word in [0x7c7e_1b78, 0x83c3_0000, 0x83cb_0008, 0x847e_0004] {
            assert_eq!(after(&[word]), None, "{word:x}");
        }
    }

    const TOC: u64 = 0xc_7e00;

    fn bytes(variant: Variant, words: &[u32]) -> Vec<u8> {
        words
            .iter()
            .flat_map(|word| match variant {
                Variant::Ppc64Le => word.to_le_bytes(),
                _ => word.to_be_bytes(),
            })
            .collect()
    }

    fn slot(variant: Variant, words: &[u32]) -> Option<u64> {
        let elfv1 = variant == Variant::Ppc64;
        stub_slot(variant, elfv1, Some(TOC), 0x1_0000, &bytes(variant, words))
    }

    #[test]
    fn a_stub_names_its_slot() {
        // std r2,24(r1); addis r12,r2,-1; ld r12,-32104(r12); mtctr r12; bctr
        let full = [0xf841_0018, 0x3d82_ffff, 0xe98c_8298, MTCTR_R12, BCTR];
        let expected = TOC - 0x1_0000 - 0x7d68;
        assert_eq!(slot(Variant::Ppc64Le, &full), Some(expected));
        // A call that keeps no TOC pointer.
        assert_eq!(slot(Variant::Ppc64Le, &full[1..]), Some(expected));
        // A slot that 16 bits reach.
        let near = [0xf841_0018, 0xe982_8020, MTCTR_R12, BCTR];
        assert_eq!(slot(Variant::Ppc64Le, &near), Some(TOC - 0x7fe0));
        // pld r12,0x20038 (pc-relative); mtctr r12; bctr, and a slot below.
        let own = [0x0410_0002, 0xe580_0038, MTCTR_R12, BCTR];
        assert_eq!(slot(Variant::Ppc64Le, &own), Some(0x3_0038));
        let below = [0x0413_ffff, 0xe580_fff8, MTCTR_R12, BCTR];
        assert_eq!(slot(Variant::Ppc64Le, &below), Some(0xfff8));
        // ELFv1: std r2,40(r1); addis r11,r2,1; ld r12,-32104(r11); mtctr
        // r12; ld r2,-32096(r11); ld r11,-32088(r11); bctr.
        let descriptor = [
            0xf841_0028,
            0x3d62_0001,
            0xe98b_8298,
            MTCTR_R12,
            0xe84b_82a0,
            0xe96b_82a8,
            BCTR,
        ];
        let expected = TOC + 0x1_0000 - 0x7d68;
        assert_eq!(slot(Variant::Ppc64, &descriptor), Some(expected));
        // One that is bound lazily: cmpldi r2,0; bnectr+; b +0x3d42c.
        let mut lazy = descriptor[..6].to_vec();
        lazy.extend([0x2822_0000, 0x4ce2_0420, 0x4803_d42c]);
        assert_eq!(bytes(Variant::Ppc64, &lazy).len(), MAX_STUB_BYTES);
        assert_eq!(slot(Variant::Ppc64, &lazy), Some(expected));
        // Its last branch is a call; the comparison is of another register.
        for (index, word) in [(8, 0x4803_d42d), (6, 0x282b_0000)] {
            let mut other = lazy.clone();
            other[index] = word;
            assert_eq!(slot(Variant::Ppc64, &other), None, "{word:x}");
        }
        // The save after the first instruction, and no environment pointer.
        let mut other = descriptor.to_vec();
        other.swap(0, 1);
        other.remove(5);
        assert_eq!(slot(Variant::Ppc64, &other), Some(expected));
    }

    #[test]
    fn other_code_names_none() {
        let full = [0xf841_0018, 0x3d82_ffff, 0xe98c_8298, MTCTR_R12, BCTR];
        for length in 0..full.len() {
            assert_eq!(slot(Variant::Ppc64Le, &full[..length]), None, "{length}");
        }
        let changed = |index: usize, word: u32| {
            let mut words = full;
            words[index] = word;
            slot(Variant::Ppc64Le, &words)
        };
        // Another base (addis r12,r3); a load that writes its base (ldu); one
        // of another register (ld r11); a call (bctrl).
        for (index, word) in [
            (1, 0x3d83_ffff),
            (2, 0xe98c_8299),
            (2, 0xe96c_8298),
            (4, 0x4e80_0421),
        ] {
            assert_eq!(changed(index, word), None, "{word:x}");
        }
        // The descriptor's second word from elsewhere.
        let elsewhere = [0x3d62_0001, 0xe98b_8298, MTCTR_R12, 0xe84b_82a8, BCTR];
        assert_eq!(slot(Variant::Ppc64, &elsewhere), None);
        // Without the image's TOC pointer, and in 32-bit code.
        let raw = bytes(Variant::Ppc64Le, &full);
        assert_eq!(stub_slot(Variant::Ppc64Le, false, None, 0, &raw), None);
        assert_eq!(stub_slot(Variant::Ppc32, false, Some(TOC), 0, &raw), None);
    }

    #[test]
    fn a_function_start_gives_the_toc_pointer() {
        let read = |words: [u32; 2], before: Option<[u8; 8]>| {
            let bytes = bytes(Variant::Ppc64Le, &words);
            entry_toc(Variant::Ppc64Le, 0x4000, &bytes, || before)
        };
        let toc = |words| read(words, None);
        assert_eq!(
            toc([0x3c4c_000c, 0x3842_8100]),
            Some(Some(0x4000 + 0xc_0000 - 0x7f00))
        );
        assert_eq!(
            toc([0x3c40_100c, 0x3842_8100]),
            Some(Some(0x100c_0000 - 0x7f00))
        );
        // ld r2,-8(r12); add r2,r2,r12
        let large = [0xe84c_fff8, 0x7c42_6214];
        let distance = 0x1_2345_6000_u64.to_le_bytes();
        assert_eq!(read(large, Some(distance)), Some(Some(0x1_2345_a000)));
        assert_eq!(read(large, None), Some(None));
        assert_eq!(toc([large[0], 0x7c42_5a14]), None);
        assert_eq!(toc([0x3c4c_000c, 0x3863_8100]), None);
        assert_eq!(toc([0x7c08_02a6, 0x3842_8100]), None);
        assert_eq!(entry_toc(Variant::Ppc64Le, 0, &[0; 7], || None), None);
    }
}
