use super::*;
use crate::decompile::float_look::tests::program;

/// What the code at 0x1000 may read; each of `functions` starts at such a word.
fn of(words: &[u32], functions: &[usize]) -> u8 {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let symbols: Vec<(u64, u64)> = (functions.iter())
        .map(|&at| (0x1000 + 4 * at as u64, 4))
        .collect();
    may_read(&program(&code, 183, &symbols), 0x1000)
}

const RET: u32 = 0xd65f_03c0;

#[test]
fn an_instruction_reads_and_writes_these_argument_registers() {
    let next = |word, reads, writes| {
        let expected = Step {
            reads,
            writes,
            kept: 0,
            then: Then::Next,
        };
        assert_eq!(Step::of(word), expected, "{word:#x}");
    };
    // With constants: adr x1; add x0, x1, #4; movz x2, #1; movk x2, #1, lsl #16;
    // ubfx x3, x2, #1, #2; bfi x3, x2, #1, #2; extr x0, x1, x2, #4.
    next(0x1000_0001, 0, 1 << 1);
    next(0x9100_1020, 1 << 1, 1 << 0);
    next(0xd280_0022, 0, 1 << 2);
    next(0xf2a0_0022, 1 << 2, 0);
    next(0xd341_0843, 1 << 2, 1 << 3);
    next(0xb37f_0443, 0b1100, 0);
    next(0x93c2_1020, 0b110, 1 << 0);
    // With registers: mov x19, x1; madd x0, x1, x2, x3; ccmp x1, x2, #0, eq;
    // ccmp x1, #2, #0, eq; csel x0, x1, x2, eq; rbit x0, x1; autda x0, x1.
    next(0xaa01_03f3, 1 << 1, 0);
    next(0x9b02_0c20, 0b1110, 1 << 0);
    next(0xfa42_0020, 0b110, 0);
    next(0xfa42_0820, 0b10, 0);
    next(0x9a82_0020, 0b110, 1 << 0);
    next(0xdac0_0020, 1 << 1, 1 << 0);
    next(0xdac1_1820, 0b11, 0);
    // Memory: ldr x0, [x1, x2]; str x0, [x1]; stp x2, x3, [x1]; ldp x2, x3,
    // [x1]; str q0, [x1]; prfm [x1]; ldr x0, beside the code.
    next(0xf862_6820, 0b110, 1 << 0);
    next(0xf900_0020, 0b11, 0);
    next(0xa900_0c22, 0b1110, 0);
    next(0xa940_0c22, 0b10, 0b1100);
    next(0x3d80_0020, 0b10, 0);
    next(0xf980_0020, 0b10, 0);
    next(0x5800_0040, 0, 1 << 0);
    // ldadd x1, x0, [x2]; ldxr x0, [x1], whose fields all count as read.
    next(0xf821_0040, 0b110, 1 << 0);
    assert_eq!(Step::of(0xc85f_7c20).reads & 0b10, 0b10);
    // Into the frame: str x2, [sp, #8]; stp x2, x3, [x29, #16]; stp x29, x30,
    // [sp].
    assert_eq!(Step::of(0xf900_07e2).kept, 0b100);
    assert_eq!(Step::of(0xa901_0fa2).kept, 0b1100);
    next(0xa900_7bfd, 0, 0);
    // fmov d0, x1; fmov x1, d0; scvtf d0, x1; fcvtzs x1, d0; fadd d0, d1, d2;
    // umov w1, v0.s[1]; dup v0.4s, w1.
    next(0x9e67_0020, 0b10, 0);
    next(0x9e66_0001, 0, 0b10);
    next(0x9e62_0020, 0b10, 0);
    next(0x9e78_0001, 0, 0b10);
    next(0x1e62_2820, 0, 0);
    next(0x0e0c_3c01, 0, 0b10);
    next(0x4e04_0c20, 0b10, 0);
    // mrs x1, tpidr_el0; msr tpidr_el0, x1; nop.
    next(0xd53b_d041, 0, 0b10);
    next(0xd51b_d041, 0b10, 0);
    next(0xd503_201f, 0, 0);
}

#[test]
fn a_branch_goes_there() {
    let goes = |word, reads, then| {
        let expected = Step {
            reads,
            writes: 0,
            kept: 0,
            then,
        };
        assert_eq!(Step::of(word), expected, "{word:#x}");
    };
    // b +8; b -4; bl +8; b.eq +8; cbz x1, +8; tbnz w1, #0, -4.
    goes(0x1400_0002, 0, Then::Jump(8));
    goes(0x17ff_ffff, 0, Then::Jump(-4));
    goes(0x9400_0002, 0, Then::Call(8));
    goes(0x5400_0040, 0, Then::Branch(8));
    goes(0xb400_0041, 0b10, Then::Branch(8));
    goes(0x3707_ffe1, 0b10, Then::Branch(-4));
    // ret; svc #0; blr x1; br x16; br x3; and no instruction.
    goes(RET, 0, Then::End);
    goes(0xd400_0001, 0, Then::End);
    goes(0xd63f_0020, 0b10, Then::End);
    goes(0xd61f_0200, 0, Then::End);
    goes(0xd61f_0060, 0b1000, Then::Through(3));
    goes(0, 0, Then::Unknown);
}

/// What is written before it can be read is gone, on the way where it is.
#[test]
fn the_look_follows_the_ways_and_the_calls() {
    // mov x1, x0; ret.
    assert_eq!(of(&[0xaa00_03e1, RET], &[]), 0b1);
    // cbz x0, +12; mov x1, #1; ret; cmp x1, #0; ret.
    let ways = [0xb400_0060, 0xd280_0021, RET, 0xf100_003f, RET];
    assert_eq!(of(&ways, &[]), 0b11);
    // mov x2, #1; bl +8; cmp x3, #0 (behind the call); the function there:
    // cmp x1, x2; ret. It gets X1 as it came, and X2 not.
    let calls = [0xd280_0022, 0x9400_0003, 0xf100_007f, RET, 0xeb02_003f, RET];
    assert_eq!(of(&calls, &[0, 4]), 0b10);
    // b 0: a loop of nothing; bl 0: a function that calls itself.
    assert_eq!(of(&[0x1400_0000], &[]), 0);
    assert_eq!(of(&[0x9400_0000], &[]), 0);
    // cmp x0, #0; str x1, [sp, #8]; cmp x1, x2; ret: neither of the last two.
    // mov x1, #1 in front: another value goes there, and X2 is still read.
    let keeps = [0xf100_001f, 0xf900_07e1, 0xeb02_003f, RET];
    assert_eq!(of(&keeps, &[]), 0b1);
    assert_eq!(of(&[&[0xd280_0021], &keeps[..]].concat(), &[]), 0b101);
    // ldr x4, [x0]; br x4: a call through a pointer. With add x4, x4, x5 or with
    // ldr x4, [x0, x5, lsl #3] it can be a `switch`, and all is open behind it.
    let (load, jump) = (0xf940_0004, 0xd61f_0080);
    assert_eq!(of(&[load, jump], &[]), 0b1);
    assert_eq!(of(&[load, 0x8b05_0084, jump], &[]), 0xff & !0b1_0000);
    assert_eq!(of(&[0xf865_7804, jump], &[]), 0xff & !0b1_0000);
    // cbz x0, 8; bl f; bl f; and f: ret in the end of a long function. It is
    // looked at once for the same registers.
    let long = vec![0xd503_201f; MAX_INSTRUCTIONS / 2 + 8];
    let twice = [&[0xb400_0040, 0x9400_0002, 0x9400_0001], &long[..], &[RET]].concat();
    assert_eq!(of(&twice, &[0, 3]), 0b1);
    // Where the code ends, and behind the bound, everything is open.
    assert_eq!(of(&[0xaa00_03e1], &[]), 0xff & !0b10);
    let nops = vec![0xd503_201f; MAX_INSTRUCTIONS];
    assert_eq!(of(&[&nops[1..], &[RET]].concat(), &[]), 0);
    assert_eq!(of(&[&nops[..], &[RET]].concat(), &[]), 0xff);
}
