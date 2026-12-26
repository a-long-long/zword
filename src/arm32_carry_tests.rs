//! The effects of `arm32_carry_ir` against a model of the shifter and the
//! adder written from the Arm Architecture Reference Manual (`Shift_C`,
//! `AddWithCarry`), for every operation, shift and incoming C and V.

use super::*;
use crate::decompile::eval::{self, FlagsValue};
use crate::ir::Location;

/// Registers with the values that make a shift or a sum go wrong, and
/// counts of 0, 1, 31, 32, 33 and 255 with a high part to be ignored.
const VALUES: [u32; 8] = [
    0,
    1,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x8000_0001,
    0x1234_5678,
    0xdead_beef,
];
const COUNTS: [u32; 9] = [0, 1, 7, 31, 32, 33, 64, 255, 0xffff_ff00];

struct Machine {
    registers: [u32; 16],
    c: bool,
    v: bool,
}

/// What a lifted value is on the machine before the instruction.
fn value(value: &Value, machine: &Machine) -> u32 {
    let result = match value {
        Value::Constant { value, .. } => *value,
        Value::Read { location } => {
            let Location::Register { slice } = location.as_ref() else {
                panic!("{location:?}");
            };
            let number: usize = slice.root.strip_prefix("arm_r").unwrap().parse().unwrap();
            return machine.registers[number];
        }
        Value::Binary {
            op,
            left,
            right,
            bits: 32,
        } => {
            let operand = |side| u128::from(self::value(side, machine));
            return u32::try_from(eval::binary(*op, operand(left), operand(right), 32)).unwrap();
        }
        Value::Select {
            condition: SelectCondition::Arm32 { code: 2 },
            when_true,
            when_false,
            bits: 32,
        } => {
            return self::value(if machine.c { when_true } else { when_false }, machine);
        }
        other => panic!("{other:?}"),
    };
    u32::try_from(result).unwrap()
}

/// The register written, its value and NZCV after the effects.
type After = (Option<(u32, u32)>, [bool; 4]);

fn run(lifted: &Lifted, machine: &Machine, before: [bool; 4]) -> After {
    assert_eq!(lifted.0, LiftStatus::Exact);
    let (mut write, mut nzcv) = (None, before);
    for effect in &lifted.1 {
        match effect {
            Effect::Write {
                destination: Location::Register { slice },
                value: written,
                ..
            } => {
                let number = slice.root.strip_prefix("arm_r").unwrap().parse().unwrap();
                assert_eq!(write.replace((number, value(written, machine))), None);
            }
            Effect::Flags {
                op,
                rule,
                left,
                right,
                bits: 32,
            } => {
                let previous = FlagsValue {
                    n: Some(before[0]),
                    z: Some(before[1]),
                    c: Some(before[2]),
                    v: Some(before[3]),
                    ..FlagsValue::default()
                };
                let operand = |side| Some(u128::from(value(side, machine)));
                let flags = eval::flags(
                    *rule,
                    *op,
                    operand(left),
                    operand(right),
                    32,
                    Some(&previous),
                )
                .unwrap();
                nzcv = [flags.n, flags.z, flags.c, flags.v].map(Option::unwrap);
            }
            other => panic!("{other:?}"),
        }
    }
    (write, nzcv)
}

/// `Shift_C` of the manual, with RRX as kind 4.
fn shift(value: u32, kind: u32, amount: u32, carry: bool) -> (u32, bool) {
    let wide = u64::from(value);
    match (kind, amount) {
        (4, _) => (value >> 1 | u32::from(carry) << 31, value & 1 != 0),
        (_, 0) => (value, carry),
        (0, 1..=32) => ((wide << amount) as u32, wide << amount >> 32 & 1 != 0),
        (1, 1..=32) => ((wide >> amount) as u32, wide >> (amount - 1) & 1 != 0),
        (0 | 1, _) => (0, false),
        (2, _) => {
            let wide = i64::from(value as i32);
            let amount = amount.min(32);
            ((wide >> amount) as u32, wide >> (amount - 1) & 1 != 0)
        }
        (3, _) => {
            let result = value.rotate_right(amount % 32);
            (result, result >> 31 != 0)
        }
        _ => unreachable!(),
    }
}

fn add_with_carry(left: u32, right: u32, carry: bool) -> (u32, bool, bool) {
    let sum = u64::from(left) + u64::from(right) + u64::from(carry);
    let signed = i64::from(left as i32) + i64::from(right as i32) + i64::from(carry);
    let result = sum as u32;
    (result, sum >> 32 != 0, signed != i64::from(result as i32))
}

/// The A32 operation `opcode` on `left` and a shifted operand.
fn model(opcode: u32, left: u32, right: (u32, bool), before: [bool; 4]) -> (u32, [bool; 4]) {
    let [_, _, c, v] = before;
    let (right, shifted) = right;
    let (result, carry, overflow) = match opcode {
        0 | 8 => (left & right, shifted, v),
        1 | 9 => (left ^ right, shifted, v),
        2 | 10 => add_with_carry(left, !right, true),
        3 => add_with_carry(!left, right, true),
        4 | 11 => add_with_carry(left, right, false),
        5 => add_with_carry(left, right, c),
        6 => add_with_carry(left, !right, c),
        7 => add_with_carry(!left, right, c),
        12 => (left | right, shifted, v),
        13 => (right, shifted, v),
        14 => (left & !right, shifted, v),
        _ => (!right, shifted, v),
    };
    (result, [result >> 31 != 0, result == 0, carry, overflow])
}

/// Compare the lift with the model on every machine state of the test. The
/// instruction reads R1 and the operand `shifter` gives from R2 and R3, and
/// writes R0.
fn agree(
    name: &str,
    lifted: &Lifted,
    opcode: u32,
    sets_flags: bool,
    shifter: impl Fn(u32, u32, bool) -> (u32, bool),
) {
    for left in VALUES {
        for operand in VALUES {
            for count in COUNTS {
                for flags in 0..16u32 {
                    let before = [8, 4, 2, 1].map(|bit| flags & bit != 0);
                    let mut machine = Machine {
                        registers: [0x5555_5555; 16],
                        c: before[2],
                        v: before[3],
                    };
                    machine.registers[1..4].copy_from_slice(&[left, operand, count]);
                    let right = shifter(operand, count, machine.c);
                    let (result, after) = model(opcode, left, right, before);
                    let compares = (8..=11).contains(&opcode);
                    let expected = (
                        (!compares).then_some((0, result)),
                        if sets_flags { after } else { before },
                    );
                    assert_eq!(
                        run(lifted, &machine, before),
                        expected,
                        "{name}: {left:#x} {operand:#x} {count:#x} {before:?} v={}",
                        machine.v
                    );
                }
            }
        }
    }
}

#[test]
fn a32_data_processing_is_what_the_manual_says() {
    let mut forms = 0;
    for opcode in 0..16u32 {
        for sets_flags in [false, true] {
            let compares = (8..=11).contains(&opcode);
            let rn = u32::from(!matches!(opcode, 13 | 15));
            let head = 0xe000_0000 | opcode << 21 | u32::from(sets_flags) << 20 | rn << 16;
            let mut check = |operand: u32, shifter: &dyn Fn(u32, u32, bool) -> (u32, bool)| {
                let word = head | operand;
                let Some(lifted) = a32(word) else {
                    assert!(compares && !sets_flags, "{word:#x}");
                    return;
                };
                assert!(!compares || sets_flags, "{word:#x}");
                forms += 1;
                agree(&format!("{word:#x}"), &lifted, opcode, sets_flags, shifter);
            };
            for kind in 0..4u32 {
                for amount in [0, 1, 8, 31] {
                    let (model_kind, model_amount) = match (kind, amount) {
                        (1 | 2, 0) => (kind, 32),
                        (3, 0) => (4, 1),
                        _ => (kind, amount),
                    };
                    check(amount << 7 | kind << 5 | 2, &|rm, _, c| {
                        shift(rm, model_kind, model_amount, c)
                    });
                }
                check(3 << 8 | kind << 5 | 0x12, &|rm, rs, c| {
                    shift(rm, kind, rs & 0xff, c)
                });
            }
            for (rotation, byte) in [(0u32, 0xffu32), (4, 0xff), (1, 2), (15, 0x21)] {
                check(0x0200_0000 | rotation << 8 | byte, &|_, _, c| {
                    let value = byte.rotate_right(rotation * 2);
                    (value, if rotation == 0 { c } else { value >> 31 != 0 })
                });
            }
        }
    }
    // 12 operations with and without flags and 4 that only compare, each with
    // 24 operands.
    assert_eq!(forms, (12 * 2 + 4) * 24);
}

#[test]
fn a32_words_that_are_no_data_processing_stay_open() {
    for word in [
        0xe001_0392, // mul r1, r2, r3
        0xe1d1_00b2, // ldrh r0, [r1, #2]
        0xe12f_ff12, // bx r2
        0xe10f_0000, // mrs r0, apsr
        0xe1a0_f002, // mov pc, r2
        0xe091_f002, // adds pc, r1, r2
        0xe081_031f, // add r0, r1, pc, lsl r3
        0xe081_0f12, // add r0, r1, r2, lsl pc
        0xe08f_0312, // add r0, pc, r2, lsl r3
        0xf081_0002,
        0xe591_0000, // ldr r0, [r1]
    ] {
        assert_eq!(a32(word), None, "{word:#x}");
    }
}

#[test]
fn thumb_data_processing_is_what_the_manual_says() {
    // The T32 opcode, the A32 one of the same operation, and whether the
    // operand is inverted first.
    let operations = [
        (0u16, 0u32, false),
        (1, 14, false),
        (2, 12, false),
        (3, 12, true),
        (4, 1, false),
        (8, 4, false),
        (10, 5, false),
        (11, 6, false),
        (13, 2, false),
        (14, 3, false),
    ];
    let mut forms = 0;
    for (thumb, arm, inverted) in operations {
        for sets_flags in [false, true] {
            let mut check =
                |family: u16, second: u16, shifter: &dyn Fn(u32, u32, bool) -> (u32, bool)| {
                    // Rn is 15 in the moves; Rd is 15 in the comparisons.
                    let moves = matches!(thumb, 2 | 3);
                    let compares = matches!(thumb, 0 | 4 | 8 | 13) && sets_flags;
                    for (rn, rd) in [(1u16, 0u16), (15, 0), (1, 15)] {
                        let first = family | thumb << 5 | u16::from(sets_flags) << 4 | rn;
                        let second = second | rd << 8;
                        let lifted = t32(first, second);
                        let known = (rn == 1 || moves) && (rd == 0 || compares);
                        assert_eq!(lifted.is_some(), known, "{first:#x} {second:#x}");
                        let Some(lifted) = lifted else { continue };
                        let opcode = match (rn, rd) {
                            (15, _) => 13,
                            (_, 15) => [8, 0, 0, 0, 9, 0, 0, 0, 11, 0, 0, 0, 0, 10][thumb as usize],
                            _ => arm,
                        };
                        forms += 1;
                        agree(
                            &format!("{first:#x} {second:#x}"),
                            &lifted,
                            opcode,
                            sets_flags,
                            |rm, rs, c| {
                                let (value, carry) = shifter(rm, rs, c);
                                (if inverted { !value } else { value }, carry)
                            },
                        );
                    }
                };
            for kind in 0..4u16 {
                for amount in [0u16, 1, 8, 31] {
                    let (model_kind, model_amount) = match (kind, amount) {
                        (1 | 2, 0) => (kind, 32),
                        (3, 0) => (4, 1),
                        _ => (kind, amount),
                    };
                    let second = (amount & 0x1c) << 10 | (amount & 3) << 6 | kind << 4 | 2;
                    check(0xea00, second, &|rm, _, c| {
                        shift(rm, model_kind.into(), model_amount.into(), c)
                    });
                }
            }
            // #0xff, #0x00ff00ff, #0x80000000 and #0x01000000.
            for (second, i, value, rotated) in [
                (0x00ffu16, 0u16, 0xffu32, false),
                (0x10ff, 0, 0x00ff_00ff, false),
                (0x4000, 0, 0x8000_0000, true),
                (0x7080, 0, 0x0100_0000, true),
            ] {
                check(0xf000 | i << 10, second, &|_, _, c| {
                    (value, if rotated { value >> 31 != 0 } else { c })
                });
            }
        }
    }
    // Ten operations with a result, and beside them the two moves without
    // flags and with them and the four comparisons, each with 20 operands.
    assert_eq!(forms, (10 * 2 + 2 * 2 + 4) * 20);

    for kind in 0..4u16 {
        for sets_flags in [false, true] {
            // R0 = R2 shifted by R3.
            let first = 0xfa00 | kind << 5 | u16::from(sets_flags) << 4 | 2;
            let lifted = t32(first, 0xf003).unwrap();
            agree("shift", &lifted, 13, sets_flags, |rm, rs, c| {
                shift(rm, kind.into(), rs & 0xff, c)
            });
        }
    }
}

#[test]
fn thumb16_carry_forms_read_and_write_the_carry() {
    // Rdn is R0: the model's left operand is R1, so the machine of these
    // forms is set by hand.
    for (halfword, opcode) in [(0x4158u16, 5u32), (0x4198, 6), (0x41d8, 13)] {
        let lifted = t16(halfword).unwrap();
        for left in VALUES {
            for right in VALUES.into_iter().chain(COUNTS) {
                for flags in 0..16u32 {
                    let before = [8, 4, 2, 1].map(|bit| flags & bit != 0);
                    let mut machine = Machine {
                        registers: [0x5555_5555; 16],
                        c: before[2],
                        v: before[3],
                    };
                    machine.registers[0] = left;
                    machine.registers[3] = right;
                    let operand = if opcode == 13 {
                        shift(left, 3, right & 0xff, machine.c)
                    } else {
                        (right, machine.c)
                    };
                    let (result, after) = model(opcode, left, operand, before);
                    assert_eq!(
                        run(&lifted, &machine, before),
                        (Some((0, result)), after),
                        "{halfword:#x} {left:#x} {right:#x} {before:?}"
                    );
                }
            }
        }
    }
    // cmp r0, r3; bics r0, r3 have lifts of their own.
    assert_eq!(t16(0x4298), None);
    assert_eq!(t16(0x4398), None);
}

/// `sbc r1, r1, r1` is 0 or -1 by the carry, whatever R1 was, and no register
/// is read for it. Other operands and `adc` read theirs.
#[test]
fn a_register_less_itself_and_the_borrow_is_not_read() {
    let reads = |lifted: &Lifted| format!("{lifted:?}").contains("Read");
    for (name, lifted, sets_flags) in [
        ("sbc r1, r1, r1", a32(0xe0c1_1001), false),
        ("sbcs r1, r1, r1", a32(0xe0d1_1001), true),
        ("rsc r1, r1, r1", a32(0xe0e1_1001), false),
        ("rscs r1, r1, r1", a32(0xe0f1_1001), true),
        ("sbc.w r1, r1, r1", t32(0xeb61, 0x0101), false),
        ("sbcs.w r1, r1, r1", t32(0xeb71, 0x0101), true),
        ("sbcs r1, r1", t16(0x4189), true),
    ] {
        let lifted = lifted.unwrap();
        assert!(!reads(&lifted), "{name} {lifted:?}");
        for held in VALUES {
            for flags in 0..16u32 {
                let before = [8, 4, 2, 1].map(|bit| flags & bit != 0);
                let machine = Machine {
                    registers: [held; 16],
                    c: before[2],
                    v: before[3],
                };
                let (result, after) = model(6, held, (held, machine.c), before);
                assert_eq!(result, if machine.c { 0 } else { u32::MAX });
                assert_eq!(
                    run(&lifted, &machine, before),
                    (Some((1, result)), if sets_flags { after } else { before }),
                    "{name} {held:#x} {before:?}"
                );
            }
        }
    }
    for word in [
        0xe0c1_0002, // sbc r0, r1, r2
        0xe0c1_1081, // sbc r1, r1, r1, lsl #1
        0xe0a1_1001, // adc r1, r1, r1
    ] {
        assert!(reads(&a32(word).unwrap()), "{word:#x}");
    }
}
