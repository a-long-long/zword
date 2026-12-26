use super::*;

const RET: u32 = 0xd65f_03c0;
const NOP: u32 = 0xd503_201f;
/// `mov x8, #1`.
const WRITES: u32 = 0xd280_0028;
/// `str x0, [x8]`.
const STORES: u32 = 0xf900_0100;
/// `mov x0, x8`.
const COPIES: u32 = 0xaa08_03e0;

/// `b` and `bl` by a number of words.
fn b(words: i32) -> u32 {
    0x1400_0000 | (words as u32 & 0x03ff_ffff)
}

fn bl(words: i32) -> u32 {
    b(words) | 1 << 31
}

/// `cbz x0` by a number of words.
fn cbz(words: i32) -> u32 {
    0xb400_0000 | (words as u32 & 0x7_ffff) << 5
}

fn unread(words: &[u32]) -> bool {
    leaves_unread(0x1000, |address| {
        let at = usize::try_from(address.checked_sub(0x1000)? / 4).ok()?;
        words.get(at).map(|word| word.to_le_bytes())
    })
}

#[test]
fn a_register_that_every_path_writes_first_is_not_read() {
    assert!(unread(&[RET]));
    assert!(unread(&[NOP, WRITES, STORES, RET]));
    assert!(unread(&[cbz(3), WRITES, b(2), RET, STORES]));
    // Round a loop, and one that never ends.
    assert!(unread(&[NOP, cbz(-1), RET]));
    assert!(unread(&[b(0)]));
    // brk #0xc471 ends a path, as behind a pointer that is not authentic.
    assert!(unread(&[cbz(2), 0xd438_8e20, RET]));
    assert!(unread(&[0xd438_8e20, STORES]));
    // A call of one that writes it, or that leaves it alone.
    assert!(unread(&[bl(3), WRITES, RET, WRITES, RET]));
    assert!(unread(&[bl(2), RET, NOP, RET]));
}

#[test]
fn a_read_on_any_path_counts() {
    for reads in [STORES, COPIES] {
        assert!(!unread(&[reads, RET]));
        assert!(!unread(&[cbz(2), RET, reads, RET]));
        assert!(!unread(&[cbz(2), reads, RET]));
        assert!(!unread(&[b(2), RET, reads, RET]));
        // In a function it calls, and behind the call.
        assert!(!unread(&[bl(2), RET, reads, RET]));
        assert!(!unread(&[bl(3), reads, RET, NOP, RET]));
        assert!(!unread(&[bl(3), reads, RET, WRITES, RET]));
    }
}

/// What is not known is no answer: a word that is not there or no
/// instruction, a jump and a call through a register, and too many words.
#[test]
fn code_that_is_not_followed_says_nothing() {
    assert!(!unread(&[]));
    assert!(!unread(&[NOP]));
    assert!(!unread(&[b(-1)]));
    assert!(!unread(&[0x0200_0000, RET]));
    // br x1; blr x1.
    assert!(!unread(&[0xd61f_0020]));
    assert!(!unread(&[0xd63f_0020, RET]));
    let long = |length: usize| {
        let mut words = vec![NOP; length - 1];
        words.push(RET);
        unread(&words)
    };
    assert!(long(MAX_WORDS));
    assert!(!long(MAX_WORDS + 1));
}

fn fragment(words: &[u32]) -> bool {
    is_fragment(0x1000, |address| {
        let at = usize::try_from(address.checked_sub(0x1000)? / 4).ok()?;
        words.get(at).map(|word| word.to_le_bytes())
    })
}

/// `rev x11, x11`; `str x11, [x8]`.
const TURNS: u32 = 0xdac0_0d6b;
const STORES_11: u32 = 0xf900_010b;
/// `str x23, [x8]`; `mov x23, x0`; `ldr x23, [sp]`.
const STORES_23: u32 = 0xf900_0117;
const COPIES_TO_23: u32 = 0xaa00_03f7;
const RESTORES_23: u32 = 0xf940_03f7;
/// `stp x23, x24, [sp, #-16]!`.
const SAVES: u32 = 0xa9bf_63f7;

/// A register that AAPCS64 gives no meaning at an entry, one that belongs to
/// the caller, and the memory of a result that holds nothing yet: only code
/// that was moved out of other code uses these.
#[test]
fn a_fragment_uses_what_the_code_around_it_left() {
    assert!(fragment(&[TURNS, STORES_11, RET]));
    assert!(fragment(&[NOP, STORES_11, RET]));
    assert!(fragment(&[STORES_23, RET]));
    assert!(fragment(&[COPIES_TO_23, STORES, RET]));
    // mov x9, #-1; ldaddl x9, x8, [x8]. ldr x9, [x8]; cas x0, x1, [x8].
    assert!(fragment(&[0x9280_0009, 0xf869_0108, RET]));
    assert!(fragment(&[0xf940_0109, STORES, RET]));
    assert!(fragment(&[0xc8a0_7d01, RET]));
}

#[test]
fn a_function_saves_and_writes_what_it_uses() {
    assert!(!fragment(&[STORES, RET]));
    assert!(!fragment(&[SAVES, COPIES_TO_23, STORES_23, RET]));
    // Loaded back at the end of a function that starts elsewhere.
    assert!(!fragment(&[STORES, RESTORES_23, RET]));
    // mov x9, x0; str x9, [x8]; ldr x9, [x8]: read back what it stored.
    assert!(!fragment(&[0xaa00_03e9, 0xf900_0109, 0xf940_0109, RET]));
    // mov x8, x0 in front of a load: not the x8 it received.
    assert!(!fragment(&[0xaa00_03e8, 0xf940_0109, RET]));
    // Behind the first branch or call nothing is looked at.
    for flow in [cbz(2), bl(2), b(1), RET] {
        assert!(!fragment(&[flow, STORES_11, STORES_23, RET]));
    }
    // ldr q0, [x20]; str q0, [x8]: a method of Swift, whose object is there.
    // str x21, [x8]; mov x22, x0: the error and the async context.
    assert!(!fragment(&[0x3dc0_0280, 0x3d80_0100, RET]));
    assert!(!fragment(&[0xf900_0115, 0xaa00_03f6, RET]));
    // A word that is no instruction, and none.
    assert!(!fragment(&[0x0200_0000, STORES_11, RET]));
    assert!(!fragment(&[]));
}

#[test]
fn a_load_a_store_and_what_does_both() {
    for (word, expected) in [
        (STORES, Some((8, false))),
        (SAVES, Some((31, false))),
        (RESTORES_23, Some((31, true))),
        // ldp x0, x1, [x8]; ldr w0, [x8, x1]; str w0, [x8, x1].
        (0xa940_0500, Some((8, true))),
        (0xb861_6900, Some((8, true))),
        (0xb821_6900, Some((8, false))),
        // ldrsw x0, [x8]; ldur x0, [x8, #-8]; ldar x0, [x8]; stlr x0, [x8].
        (0xb980_0100, Some((8, true))),
        (0xf85f_8100, Some((8, true))),
        (0xc8df_fd00, Some((8, true))),
        (0xc89f_fd00, Some((8, false))),
        // ldxr x0, [x8]; stxr w0, x1, [x8]; swp x0, x1, [x8].
        (0xc85f_7d00, Some((8, true))),
        (0xc800_7d01, Some((8, false))),
        (0xf820_8101, Some((8, true))),
        // ldr q0, [x8]; str q0, [x8]; str d0, [x8].
        (0x3dc0_0100, Some((8, true))),
        (0x3d80_0100, Some((8, false))),
        (0xfd00_0100, Some((8, false))),
        // ldapur x0, [x8]; stlur x0, [x8].
        (0xd940_0100, Some((8, true))),
        (0xd900_0100, Some((8, false))),
        // ld1 {v0.16b}, [x8]; st1 {v0.16b}, [x8].
        (0x4c40_7100, Some((8, true))),
        (0x4c00_7100, Some((8, false))),
        // ldr x8, 0x1000 further on; prfm pldl1keep, [x8]; add x0, x8, #8.
        (0x5800_8008, None),
        (0xf980_0100, None),
        (0x9100_2100, None),
        (NOP, None),
        (RET, None),
    ] {
        assert_eq!(memory_access(word), expected, "{word:#010x}");
    }
}
