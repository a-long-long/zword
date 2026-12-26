//! Reference evaluator against results worked out by hand from the IR's
//! documented semantics and the instruction-set manuals.

use super::*;
use crate::analysis::{AnalysisStatus, BoundaryConfidence};
use crate::ir::{EffectiveAddressParts, IrBlock, X86BitUpdate};

const T: Option<bool> = Some(true);
const F: Option<bool> = Some(false);
const U: Option<bool> = None;

/// CF, PF, AF, ZF, SF, OF.
fn x86(flags: [Option<bool>; 6]) -> FlagsValue {
    FlagsValue {
        cf: flags[0],
        pf: flags[1],
        af: flags[2],
        zf: flags[3],
        sf: flags[4],
        of: flags[5],
        ..FlagsValue::default()
    }
}

/// N, Z, C, V.
fn nzcv(flags: [Option<bool>; 4]) -> FlagsValue {
    FlagsValue {
        n: flags[0],
        z: flags[1],
        c: flags[2],
        v: flags[3],
        ..FlagsValue::default()
    }
}

#[test]
fn binary_operators_match_hand_computed_results_at_every_width() {
    use BinaryOp::*;
    let cases: &[(BinaryOp, u128, u128, u16, u128)] = &[
        (Add, 0xff, 0x02, 8, 0x01),
        (Add, 0xffff, 0x0002, 16, 0x0001),
        (Add, 0xffff_fffe, 5, 32, 3),
        (Add, 0xffff_ffff_ffff_ffff, 1, 64, 0),
        (Subtract, 0x00, 0x01, 8, 0xff),
        (Subtract, 0x0100, 0x0001, 16, 0x00ff),
        (Subtract, 5, 7, 32, 0xffff_fffe),
        (Subtract, 0, 1, 64, 0xffff_ffff_ffff_ffff),
        (Multiply, 0x10, 0x10, 8, 0x00),
        (Multiply, 0x0101, 0x0100, 16, 0x0100),
        (Multiply, 0x1_0000, 0x1_0000, 32, 0),
        (
            Multiply,
            0xffff_ffff_ffff_ffff,
            2,
            64,
            0xffff_ffff_ffff_fffe,
        ),
        (Xor, 0xf0, 0x3c, 8, 0xcc),
        (Xor, 0xff00, 0x0ff0, 16, 0xf0f0),
        (Xor, 0xdead_beef, 0xffff_ffff, 32, 0x2152_4110),
        (Xor, 0x0123_4567_89ab_cdef, 0x0123_4567_89ab_cdef, 64, 0),
        (And, 0xf0, 0x3c, 8, 0x30),
        (And, 0xff00, 0x0ff0, 16, 0x0f00),
        (And, 0xdead_beef, 0x0000_ffff, 32, 0xbeef),
        (
            And,
            0xffff_0000_ffff_0000,
            0x0f0f_0f0f_0f0f_0f0f,
            64,
            0x0f0f_0000_0f0f_0000,
        ),
        (Or, 0xf0, 0x3c, 8, 0xfc),
        (Or, 0xff00, 0x0ff0, 16, 0xfff0),
        (Or, 0x8000_0000, 1, 32, 0x8000_0001),
        (Or, 0xffff_0000_0000_0000, 0xffff, 64, 0xffff_0000_0000_ffff),
        // Width-limited shifts: a count at or above the width gives zero,
        // or all sign bits for the arithmetic shift.
        (ShiftLeft, 0x81, 1, 8, 0x02),
        (ShiftLeft, 0x81, 8, 8, 0),
        (ShiftLeft, 0x8001, 4, 16, 0x0010),
        (ShiftLeft, 1, 31, 32, 0x8000_0000),
        (ShiftLeft, 1, 63, 64, 0x8000_0000_0000_0000),
        (ShiftLeft, 1, 64, 64, 0),
        (ShiftRight, 0x81, 1, 8, 0x40),
        (ShiftRight, 0x8001, 4, 16, 0x0800),
        (ShiftRight, 0x8000_0000, 31, 32, 1),
        (ShiftRight, 0x8000_0000, 32, 32, 0),
        (ShiftRight, 0x8000_0000_0000_0000, 63, 64, 1),
        (ShiftArithmeticRight, 0x81, 1, 8, 0xc0),
        (ShiftArithmeticRight, 0x40, 9, 8, 0),
        (ShiftArithmeticRight, 0x8000, 15, 16, 0xffff),
        (ShiftArithmeticRight, 0x8000_0000, 31, 32, 0xffff_ffff),
        (ShiftArithmeticRight, 0x8000_0000, 40, 32, 0xffff_ffff),
        (ShiftArithmeticRight, 0x4000_0000_0000_0000, 62, 64, 1),
        // Rotations take the count modulo the width.
        (RotateRight, 0x81, 1, 8, 0xc0),
        (RotateRight, 0x0001, 4, 16, 0x1000),
        (RotateRight, 1, 33, 32, 0x8000_0000),
        (RotateRight, 1, 1, 64, 0x8000_0000_0000_0000),
        (RotateLeft, 0x81, 1, 8, 0x03),
        (RotateLeft, 0x8001, 4, 16, 0x0018),
        (RotateLeft, 0x8000_0000, 1, 32, 1),
        (RotateLeft, 0x8000_0000_0000_0001, 4, 64, 0x18),
        // x86 shifts mask the count to 5 bits, or 6 for 64-bit operands.
        (X86ShiftLeft, 0x81, 1, 8, 0x02),
        (X86ShiftLeft, 0xff, 9, 8, 0),
        (X86ShiftLeft, 0xff, 33, 8, 0xfe),
        (X86ShiftLeft, 0x1234, 17, 16, 0),
        (X86ShiftLeft, 1, 32, 32, 1),
        (X86ShiftLeft, 1, 63, 64, 0x8000_0000_0000_0000),
        (X86ShiftLeft, 1, 64, 64, 1),
        (X86ShiftRight, 0x81, 1, 8, 0x40),
        (X86ShiftRight, 0x8000, 15, 16, 1),
        (X86ShiftRight, 0x8000_0000, 32, 32, 0x8000_0000),
        (
            X86ShiftRight,
            0x8000_0000_0000_0000,
            65,
            64,
            0x4000_0000_0000_0000,
        ),
        (X86ShiftArithmeticRight, 0x80, 7, 8, 0xff),
        (X86ShiftArithmeticRight, 0x80, 20, 8, 0xff),
        (X86ShiftArithmeticRight, 0x7fff, 20, 16, 0),
        (X86ShiftArithmeticRight, 0x8000_0000, 1, 32, 0xc000_0000),
        (
            X86ShiftArithmeticRight,
            0x8000_0000_0000_0000,
            63,
            64,
            0xffff_ffff_ffff_ffff,
        ),
        // BEXTR: START in bits 7:0 and LEN in bits 15:8 of the control.
        (X86BitFieldExtract, 0xa5, 0x0301, 8, 2),
        (X86BitFieldExtract, 0xabcd, 0x0404, 16, 0xc),
        (X86BitFieldExtract, 0xdead_beef, 0x0808, 32, 0xbe),
        (X86BitFieldExtract, 0xdead_beef, 0x0820, 32, 0),
        (X86BitFieldExtract, 0xdead_beef, 0x0004, 32, 0),
        (
            X86BitFieldExtract,
            0x0123_4567_89ab_cdef,
            0x1010,
            64,
            0x89ab,
        ),
        // BZHI: clear bits at and above the index.
        (X86ZeroHighBits, 0xff, 0, 8, 0),
        (X86ZeroHighBits, 0xabcd, 12, 16, 0x0bcd),
        (X86ZeroHighBits, 0xdead_beef, 8, 32, 0xef),
        (X86ZeroHighBits, 0xdead_beef, 32, 32, 0xdead_beef),
        (X86ZeroHighBits, 0xffff_ffff_ffff_ffff, 1, 64, 1),
        // PDEP scatters low source bits to the mask's set positions.
        (BitDeposit, 0b101, 0b0110_1010, 8, 0b0010_0010),
        (BitDeposit, 0xff, 0xf0f0, 16, 0xf0f0),
        (BitDeposit, 0x3, 0x8000_0001, 32, 0x8000_0001),
        (
            BitDeposit,
            0b10,
            0x8000_0000_0000_0001,
            64,
            0x8000_0000_0000_0000,
        ),
        // PEXT gathers the source bits at the mask's set positions.
        (BitExtract, 0x6a, 0x6a, 8, 0x0f),
        (BitExtract, 0x22, 0x6a, 8, 0b0101),
        (BitExtract, 0xabcd, 0xf0f0, 16, 0xac),
        (BitExtract, 0x8000_0001, 0x8000_0001, 32, 3),
        (
            BitExtract,
            0x8000_0000_0000_0000,
            0x8000_0000_0000_0001,
            64,
            2,
        ),
    ];
    let mut widths = std::collections::BTreeMap::<String, Vec<u16>>::new();
    for &(op, left, right, bits, expected) in cases {
        assert_eq!(
            binary(op, left, right, bits),
            expected,
            "{op:?}({left:#x}, {right:#x}) at {bits} bits"
        );
        widths.entry(format!("{op:?}")).or_default().push(bits);
    }
    // Every operator is covered at 8, 16, 32 and 64 bits.
    assert_eq!(widths.len(), 18);
    for (op, seen) in widths {
        for bits in [8, 16, 32, 64] {
            assert!(seen.contains(&bits), "{op} at {bits} bits");
        }
    }
}

#[test]
fn x86_flag_rules_match_hand_computed_tuples() {
    use BinaryOp::*;
    use FlagRule::*;
    // A previous tuple with every flag defined, to see what a rule keeps.
    let carry_set = x86([T, F, T, F, T, F]);
    let carry_clear = x86([F, T, F, T, F, T]);
    type Case = (
        FlagRule,
        BinaryOp,
        u128,
        u128,
        u16,
        Option<FlagsValue>,
        [Option<bool>; 6],
    );
    let cases: &[Case] = &[
        // rule, operator, left, right, bits, previous -> CF PF AF ZF SF OF
        (X86Add, Add, 0xff, 0x01, 8, None, [T, T, T, T, F, F]),
        (X86Add, Add, 0x7fff, 0x0001, 16, None, [F, T, T, F, T, T]),
        (
            X86Add,
            Add,
            0x8000_0000,
            0x8000_0000,
            32,
            None,
            [T, T, F, T, F, T],
        ),
        (X86Add, Add, 1, 2, 64, None, [F, T, F, F, F, F]),
        (
            X86Subtract,
            Subtract,
            0x00,
            0x01,
            8,
            None,
            [T, T, T, F, T, F],
        ),
        (
            X86Subtract,
            Subtract,
            0x8000,
            0x0001,
            16,
            None,
            [F, T, T, F, F, T],
        ),
        (X86Subtract, Subtract, 5, 5, 32, None, [F, T, F, T, F, F]),
        (
            X86Subtract,
            Subtract,
            0x10,
            0x01,
            64,
            None,
            [F, T, T, F, F, F],
        ),
        (
            X86AddCarry,
            Add,
            0xff,
            0x00,
            8,
            Some(carry_set),
            [T, T, T, T, F, F],
        ),
        (
            X86AddCarry,
            Add,
            0xffff,
            0xffff,
            16,
            Some(carry_set),
            [T, T, T, F, T, F],
        ),
        (
            X86AddCarry,
            Add,
            0x7fff_ffff,
            0,
            32,
            Some(carry_set),
            [F, T, T, F, T, T],
        ),
        (
            X86AddCarry,
            Add,
            1,
            1,
            64,
            Some(carry_clear),
            [F, F, F, F, F, F],
        ),
        (
            X86SubtractBorrow,
            Subtract,
            0,
            0,
            8,
            Some(carry_set),
            [T, T, T, F, T, F],
        ),
        (
            X86SubtractBorrow,
            Subtract,
            0x8000,
            0,
            16,
            Some(carry_set),
            [F, T, T, F, F, T],
        ),
        (
            X86SubtractBorrow,
            Subtract,
            5,
            4,
            32,
            Some(carry_set),
            [F, T, F, T, F, F],
        ),
        (
            X86SubtractBorrow,
            Subtract,
            0,
            0xffff_ffff_ffff_ffff,
            64,
            Some(carry_set),
            [T, T, T, T, F, F],
        ),
        // Logic: CF and OF clear, AF undefined.
        (X86Logic, And, 0xf0, 0x0f, 8, None, [F, T, U, T, F, F]),
        (X86Logic, Or, 0x8000, 0x0001, 16, None, [F, F, U, F, T, F]),
        (
            X86Logic,
            Xor,
            0xffff_ffff,
            0x0000_ffff,
            32,
            None,
            [F, T, U, F, T, F],
        ),
        (X86Logic, And, 3, 1, 64, None, [F, F, U, F, F, F]),
        // INC and DEC keep the incoming CF.
        (
            X86Increment,
            Add,
            0x7f,
            1,
            8,
            Some(carry_set),
            [T, F, T, F, T, T],
        ),
        (
            X86Increment,
            Add,
            0xffff,
            1,
            16,
            Some(carry_clear),
            [F, T, T, T, F, F],
        ),
        (
            X86Increment,
            Add,
            1,
            1,
            32,
            Some(carry_set),
            [T, F, F, F, F, F],
        ),
        (
            X86Increment,
            Add,
            0x7fff_ffff_ffff_ffff,
            1,
            64,
            Some(carry_clear),
            [F, T, T, F, T, T],
        ),
        (
            X86Decrement,
            Subtract,
            0x80,
            1,
            8,
            Some(carry_clear),
            [F, F, T, F, F, T],
        ),
        (
            X86Decrement,
            Subtract,
            0,
            1,
            16,
            Some(carry_clear),
            [F, T, T, F, T, F],
        ),
        (
            X86Decrement,
            Subtract,
            1,
            1,
            32,
            Some(carry_set),
            [T, T, F, T, F, F],
        ),
        (
            X86Decrement,
            Subtract,
            2,
            1,
            64,
            Some(carry_set),
            [T, F, F, F, F, F],
        ),
        // Shifts: CF is the last bit out; OF only at count one; AF undefined.
        (
            X86Shift,
            X86ShiftLeft,
            0x81,
            1,
            8,
            Some(carry_clear),
            [T, F, U, F, F, T],
        ),
        (
            X86Shift,
            X86ShiftRight,
            0x8001,
            1,
            16,
            Some(carry_clear),
            [T, T, U, F, F, T],
        ),
        (
            X86Shift,
            X86ShiftArithmeticRight,
            0x8000_0003,
            2,
            32,
            Some(carry_clear),
            [T, T, U, F, T, U],
        ),
        // A masked count of zero keeps every flag.
        (
            X86Shift,
            X86ShiftLeft,
            5,
            64,
            64,
            Some(carry_set),
            [T, F, T, F, T, F],
        ),
        // SHL by at least the width: CF undefined.
        (
            X86Shift,
            X86ShiftLeft,
            0xff,
            9,
            8,
            Some(carry_clear),
            [U, T, U, T, F, U],
        ),
        (
            X86Shift,
            X86ShiftArithmeticRight,
            0x80,
            1,
            8,
            Some(carry_set),
            [F, T, U, F, T, F],
        ),
        // IMUL: CF and OF report signed overflow, the rest is undefined.
        (
            X86SignedMultiply,
            Multiply,
            0x10,
            0x10,
            8,
            None,
            [T, U, U, U, U, T],
        ),
        (
            X86SignedMultiply,
            Multiply,
            0xffff,
            0x0002,
            16,
            None,
            [F, U, U, U, U, F],
        ),
        (
            X86SignedMultiply,
            Multiply,
            0x1_0000,
            0x1_0000,
            32,
            None,
            [T, U, U, U, U, T],
        ),
        (
            X86SignedMultiply,
            Multiply,
            3,
            4,
            64,
            None,
            [F, U, U, U, U, F],
        ),
        // Rotates change only CF and, at count one, OF.
        (
            X86Rotate,
            RotateLeft,
            0x81,
            1,
            8,
            Some(carry_clear),
            [T, T, F, T, F, T],
        ),
        (
            X86Rotate,
            RotateRight,
            0x0001,
            1,
            16,
            Some(carry_clear),
            [T, T, F, T, F, T],
        ),
        (
            X86Rotate,
            RotateLeft,
            0xf000_0000,
            4,
            32,
            Some(carry_clear),
            [T, T, F, T, F, U],
        ),
        (
            X86Rotate,
            RotateRight,
            7,
            64,
            64,
            Some(carry_set),
            [T, F, T, F, T, F],
        ),
        // BMI: CF per rule, OF clear, AF and PF undefined.
        (X86Andn, And, 0xff, 0xff, 8, None, [F, U, U, T, F, F]),
        (X86Andn, And, 0x00ff, 0xff00, 16, None, [F, U, U, F, T, F]),
        (
            X86Andn,
            And,
            0xffff_0000,
            0x1234_5678,
            32,
            None,
            [F, U, U, F, F, F],
        ),
        (
            X86Andn,
            And,
            0,
            0x8000_0000_0000_0000,
            64,
            None,
            [F, U, U, F, T, F],
        ),
        (X86Blsi, And, 0x80, 0, 8, None, [T, U, U, F, T, F]),
        (X86Blsi, And, 0x0006, 0, 16, None, [T, U, U, F, F, F]),
        (X86Blsi, And, 0x18, 0, 32, None, [T, U, U, F, F, F]),
        (X86Blsi, And, 0, 0, 64, None, [F, U, U, T, F, F]),
        (X86Blsr, And, 0x80, 0, 8, None, [F, U, U, T, F, F]),
        (X86Blsr, And, 0x8001, 0, 16, None, [F, U, U, F, T, F]),
        (X86Blsr, And, 0x18, 0, 32, None, [F, U, U, F, F, F]),
        (X86Blsr, And, 0, 0, 64, None, [T, U, U, T, F, F]),
        (X86Blsmsk, Xor, 0x80, 0, 8, None, [F, U, U, F, T, F]),
        (X86Blsmsk, Xor, 1, 0, 16, None, [F, U, U, F, F, F]),
        (X86Blsmsk, Xor, 0x18, 0, 32, None, [F, U, U, F, F, F]),
        (X86Blsmsk, Xor, 0, 0, 64, None, [T, U, U, F, T, F]),
        (
            X86Bextr,
            X86BitFieldExtract,
            0xa5,
            0x0301,
            8,
            None,
            [F, U, U, F, U, F],
        ),
        (
            X86Bextr,
            X86BitFieldExtract,
            0xabcd,
            0x0410,
            16,
            None,
            [F, U, U, T, U, F],
        ),
        (
            X86Bextr,
            X86BitFieldExtract,
            0xdead_beef,
            0x0808,
            32,
            None,
            [F, U, U, F, U, F],
        ),
        (
            X86Bextr,
            X86BitFieldExtract,
            0xff,
            0x0810,
            64,
            None,
            [F, U, U, T, U, F],
        ),
        (
            X86Bzhi,
            X86ZeroHighBits,
            0xff,
            7,
            8,
            None,
            [F, U, U, F, F, F],
        ),
        (
            X86Bzhi,
            X86ZeroHighBits,
            0x8000,
            16,
            16,
            None,
            [T, U, U, F, T, F],
        ),
        (
            X86Bzhi,
            X86ZeroHighBits,
            0xdead_beef,
            8,
            32,
            None,
            [F, U, U, F, F, F],
        ),
        (
            X86Bzhi,
            X86ZeroHighBits,
            0xdead_beef,
            32,
            32,
            None,
            [T, U, U, F, T, F],
        ),
        (
            X86Bzhi,
            X86ZeroHighBits,
            0xffff,
            0,
            64,
            None,
            [F, U, U, T, F, F],
        ),
        // SAHF: SF:ZF:0:AF:0:PF:1:CF from AH, OF kept.
        (
            X86StoreAh,
            Or,
            0xd5,
            0,
            8,
            Some(carry_clear),
            [T, T, T, T, T, T],
        ),
        (
            X86StoreAh,
            Or,
            0x2a,
            0,
            8,
            Some(carry_set),
            [F, F, F, F, F, F],
        ),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for &(rule, op, left, right, bits, previous, expected) in cases {
        assert_eq!(rule.reads_previous(), previous.is_some(), "{rule:?}");
        let actual = flags(rule, op, Some(left), Some(right), bits, previous.as_ref()).unwrap();
        assert_eq!(
            actual,
            x86(expected),
            "{rule:?} {op:?}({left:#x}, {right:#x}) at {bits} bits"
        );
        seen.insert((format!("{rule:?}"), bits));
    }
    // Every x86 rule is covered at each width it exists at.
    for rule in [
        X86Add,
        X86Subtract,
        X86AddCarry,
        X86SubtractBorrow,
        X86Logic,
        X86Increment,
        X86Decrement,
        X86Shift,
        X86SignedMultiply,
        X86Rotate,
        X86Andn,
        X86Blsi,
        X86Blsr,
        X86Blsmsk,
        X86Bextr,
        X86Bzhi,
    ] {
        for bits in [8, 16, 32, 64] {
            assert!(
                seen.contains(&(format!("{rule:?}"), bits)),
                "{rule:?} {bits}"
            );
        }
    }
    assert!(seen.contains(&("X86StoreAh".to_owned(), 8)));

    // Poison in an operand, or in a flag a rule needs, leaves the result
    // undefined rather than guessed.
    assert_eq!(
        flags(X86Add, Add, None, Some(1), 32, None).unwrap(),
        FlagsValue::default()
    );
    let unknown_carry = x86([U, T, T, T, T, T]);
    assert_eq!(
        flags(X86AddCarry, Add, Some(1), Some(1), 32, Some(&unknown_carry)).unwrap(),
        FlagsValue::default()
    );
    assert_eq!(
        flags(
            X86Increment,
            Add,
            Some(1),
            Some(1),
            32,
            Some(&unknown_carry)
        )
        .unwrap()
        .cf,
        None
    );
    assert!(flags(X86Add, Add, Some(1), Some(1), 24, None).is_err());
}

#[test]
fn nzcv_flag_rules_match_hand_computed_tuples() {
    use BinaryOp::*;
    use FlagRule::*;
    let c_set_v_set = nzcv([F, F, T, T]);
    let c_clear_v_clear = nzcv([T, T, F, F]);
    type Case = (
        FlagRule,
        BinaryOp,
        u128,
        u128,
        u16,
        Option<FlagsValue>,
        [Option<bool>; 4],
    );
    let cases: &[Case] = &[
        // rule, operator, left, right, bits, previous -> N Z C V
        (Aarch64Add, Add, 0x80, 0x80, 8, None, [F, T, T, T]),
        (Aarch64Add, Add, 1, 2, 16, None, [F, F, F, F]),
        (Aarch64Add, Add, 0x7fff_ffff, 1, 32, None, [T, F, F, T]),
        (
            Aarch64Add,
            Add,
            0xffff_ffff_ffff_ffff,
            1,
            64,
            None,
            [F, T, T, F],
        ),
        // Subtraction sets C when there is no borrow.
        (Aarch64Subtract, Subtract, 3, 5, 8, None, [T, F, F, F]),
        (
            Aarch64Subtract,
            Subtract,
            0x8000,
            0x8000,
            16,
            None,
            [F, T, T, F],
        ),
        (Aarch64Subtract, Subtract, 5, 5, 32, None, [F, T, T, F]),
        (
            Aarch64Subtract,
            Subtract,
            0x8000_0000,
            1,
            32,
            None,
            [F, F, T, T],
        ),
        (Aarch64Subtract, Subtract, 0, 1, 64, None, [T, F, F, F]),
        (
            Aarch64AddCarry,
            Add,
            0xffff_ffff,
            0,
            32,
            Some(c_set_v_set),
            [F, T, T, F],
        ),
        (
            Aarch64AddCarry,
            Add,
            1,
            1,
            64,
            Some(c_clear_v_clear),
            [F, F, F, F],
        ),
        // SBC adds the complement and the incoming carry.
        (
            Aarch64SubtractCarry,
            Subtract,
            5,
            5,
            32,
            Some(c_set_v_set),
            [F, T, T, F],
        ),
        (
            Aarch64SubtractCarry,
            Subtract,
            5,
            5,
            32,
            Some(c_clear_v_clear),
            [T, F, F, F],
        ),
        (
            Aarch64SubtractCarry,
            Subtract,
            0,
            0,
            64,
            Some(c_set_v_set),
            [F, T, T, F],
        ),
        (
            Aarch64Logic,
            And,
            0x8000_0000,
            0xffff_ffff,
            32,
            None,
            [T, F, F, F],
        ),
        (Aarch64Logic, And, 1, 2, 64, None, [F, T, F, F]),
        (Arm32Add, Add, 0xffff_ffff, 1, 32, None, [F, T, T, F]),
        (Arm32Subtract, Subtract, 1, 2, 32, None, [T, F, F, F]),
        // ARM logic rules keep V, and keep, clear or set C.
        (
            Arm32LogicKeepCv,
            And,
            0xf0,
            0x0f,
            32,
            Some(c_set_v_set),
            [F, T, T, T],
        ),
        (
            Arm32LogicClearC,
            And,
            0xf0,
            0x0f,
            32,
            Some(c_set_v_set),
            [F, T, F, T],
        ),
        (
            Arm32LogicSetC,
            Or,
            0x8000_0000,
            1,
            32,
            Some(c_clear_v_clear),
            [T, F, T, F],
        ),
    ];
    for &(rule, op, left, right, bits, previous, expected) in cases {
        assert_eq!(rule.reads_previous(), previous.is_some(), "{rule:?}");
        let actual = flags(rule, op, Some(left), Some(right), bits, previous.as_ref()).unwrap();
        assert_eq!(
            actual,
            nzcv(expected),
            "{rule:?} {op:?}({left:#x}, {right:#x}) at {bits} bits"
        );
    }
}

#[test]
fn condition_codes_read_the_documented_flags() {
    // CF=1 PF=1 AF=0 ZF=0 SF=1 OF=0.
    let tuple = x86([T, T, F, F, T, F]);
    let expected = [
        ("o", false),
        ("no", true),
        ("b", true),
        ("ae", false),
        ("e", false),
        ("ne", true),
        ("be", true),
        ("a", false),
        ("s", true),
        ("ns", false),
        ("p", true),
        ("np", false),
        ("l", true),
        ("ge", false),
        ("le", true),
        ("g", false),
    ];
    for (code, value) in expected {
        let cc = CondCode::X86(X86Cc::parse(code).unwrap());
        assert_eq!(condition(cc, &tuple).unwrap(), Some(value), "{code}");
        assert_eq!(X86Cc::parse(code).unwrap().name(), code);
    }
    assert_eq!(X86Cc::parse("z"), None);
    // A condition is poison exactly when a flag it reads is undefined.
    let no_zero = x86([T, T, F, U, T, F]);
    assert_eq!(condition(CondCode::X86(X86Cc::E), &no_zero).unwrap(), None);
    assert_eq!(condition(CondCode::X86(X86Cc::Be), &no_zero).unwrap(), None);
    assert_eq!(
        condition(CondCode::X86(X86Cc::B), &no_zero).unwrap(),
        Some(true)
    );

    // N=1 Z=0 C=1 V=0 under the A64 ConditionHolds encoding.
    let tuple = nzcv([T, F, T, F]);
    let expected = [
        false, // EQ
        true,  // NE
        true,  // CS
        false, // CC
        true,  // MI
        false, // PL
        false, // VS
        true,  // VC
        true,  // HI
        false, // LS
        false, // GE
        true,  // LT
        false, // GT
        true,  // LE
    ];
    for (code, value) in expected.into_iter().enumerate() {
        for cc in [CondCode::Aarch64(code as u8), CondCode::Arm32(code as u8)] {
            assert_eq!(condition(cc, &tuple).unwrap(), Some(value), "{code}");
        }
    }
    assert!(condition(CondCode::Aarch64(14), &tuple).is_err());
    assert_eq!(
        condition(CondCode::Aarch64(10), &nzcv([U, F, T, F])).unwrap(),
        None
    );
}

#[test]
fn comparisons_distinguish_signed_from_unsigned() {
    // 0x01 against 0xff: 1 and 255 unsigned, 1 and -1 signed.
    assert!(compare(Pred::Ult, 0x01, 0xff, 8));
    assert!(!compare(Pred::Slt, 0x01, 0xff, 8));
    assert!(compare(Pred::Sgt, 0x01, 0xff, 8));
    assert!(compare(Pred::Ule, 0xff, 0xff, 8) && compare(Pred::Sge, 0xff, 0xff, 8));
    assert!(compare(Pred::Ugt, 0x8000_0000, 1, 32) && compare(Pred::Sle, 0x8000_0000, 1, 32));
    assert!(compare(Pred::Uge, 5, 5, 64) && compare(Pred::Eq, 5, 5, 64));
    // Bits above the width do not take part.
    assert!(compare(Pred::Eq, 0x1ff, 0xff, 8) && !compare(Pred::Ne, 0x1ff, 0xff, 8));
}

fn slice(root: &str, low_bit: u8, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: root.into(),
        low_bit,
        bits,
    }
}

fn register(root: &str, low_bit: u8, bits: u8) -> Location {
    Location::Register {
        slice: slice(root, low_bit, bits),
    }
}

fn absolute(address: u64, bits: u16) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            linear_bits: None,
            base: None,
            index: None,
            index_signed: false,
            scale: 1,
            displacement: 0,
            address_bits: 64,
            absolute: Some(address),
        }),
        bits,
    }
}

fn read(location: Location) -> Value {
    Value::Read {
        location: Box::new(location),
    }
}

fn write(destination: Location, value: Value, zero_extend_upper: bool) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper,
    }
}

fn straight_line(instructions: Vec<(LiftStatus, Vec<Effect>)>) -> FunctionIr {
    FunctionIr {
        schema_version: crate::ir::IR_SCHEMA_VERSION,
        source_schema_version: 1,
        entry: 0x100,
        status: AnalysisStatus::Partial,
        boundary_confidence: BoundaryConfidence::Unknown,
        blocks: vec![IrBlock {
            start: 0x100,
            successors: Vec::new(),
            instructions: instructions
                .into_iter()
                .enumerate()
                .map(|(offset, (status, effects))| InstructionIr {
                    address: 0x100 + offset as u64,
                    size: 1,
                    bytes: "90".into(),
                    status,
                    effects,
                    pe_import: None,
                })
                .collect(),
        }],
        exact_count: 0,
        partial_count: 0,
        opaque_count: 0,
        lift_coverage: Vec::new(),
    }
}

#[test]
fn r5900_select_tests_preinstruction_low_bits_and_preserves_high_bits() {
    use crate::decompile::ssa_build::{self, BuildOptions};

    const DESTINATION: &str = "r5900_r4";
    const DESTINATION_HIGH: u64 = 0x1122_3344_5566_7788;
    const SOURCE: &str = "r5900_r6";
    const SOURCE_LOW: u64 = 0x8899_aabb_ccdd_eeff;
    let scalar = |root, lo, value| {
        write(
            register(root, lo, 64),
            Value::Constant { value, bits: 64 },
            false,
        )
    };
    let options = BuildOptions {
        observe_all_exits: true,
        ..BuildOptions::default()
    };
    // r5 always has an upper-half bit set. An earlier effect of the select
    // instruction writes its low half, which must not change the predicate.
    for (condition, nonzero, old_low, r5_low, takes_source) in [
        (5, false, 7, 0, true),
        (5, true, 7, 0, false),
        (5, true, 7, 1 << 63, true),
        (4, true, 0, 1, false),
        (4, true, 7, 0, true),
        (0, false, 7, 1, true),
        (0, true, 7, 1, false),
    ] {
        let selection = Value::Select {
            condition: SelectCondition::R5900 {
                register: condition,
                nonzero,
            },
            when_true: Box::new(read(register(SOURCE, 0, 64))),
            when_false: Box::new(read(register(DESTINATION, 0, 64))),
            bits: 64,
        };
        let ir = straight_line(vec![
            (
                LiftStatus::Exact,
                vec![scalar(DESTINATION, 64, DESTINATION_HIGH)],
            ),
            (LiftStatus::Exact, vec![scalar(DESTINATION, 0, old_low)]),
            (LiftStatus::Exact, vec![scalar("r5900_r5", 64, 1)]),
            (LiftStatus::Exact, vec![scalar("r5900_r5", 0, r5_low)]),
            (LiftStatus::Exact, vec![scalar(SOURCE, 0, SOURCE_LOW)]),
            (
                LiftStatus::Exact,
                vec![
                    scalar("r5900_r5", 0, 0),
                    write(register(DESTINATION, 0, 64), selection, false),
                ],
            ),
            (
                LiftStatus::Exact,
                vec![Effect::Return { stack_pop_bytes: 0 }],
            ),
        ]);
        let expected = Some(
            u128::from(DESTINATION_HIGH) << 64
                | u128::from(if takes_source { SOURCE_LOW } else { old_low }),
        );
        let source = run_ir(&ir, 7, 16).unwrap();
        assert_eq!(source.machine.register(DESTINATION), expected);
        let hir = ssa_build::build(&ir, &options).unwrap().function;
        let rebuilt = run_hir(&hir, 7, 16).unwrap();
        assert!(rebuilt.observed.iter().any(|(variable, value)| {
            matches!(variable, Variable::Register { root } if root == DESTINATION)
                && matches!(value, V::Int(value) if *value == expected)
        }));
        check_refines(&source, &rebuilt).unwrap();
    }
}

#[test]
fn r5900_cop1_word_moves_track_a_full_fpr_and_copy_little_endian_bytes() {
    use crate::decompile::ssa_build::{self, BuildOptions};
    use crate::ssa::build_ssa;

    const FPR: &str = "r5900_f0";
    const SOURCE: u64 = 0xffff_fffc;
    const DESTINATION: u64 = 4;
    const BYTES: [u8; 4] = [0x45, 0x23, 0xc1, 0xff];
    let constant = |value, bits| Value::Constant { value, bits };
    let memory = |base, displacement| Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            linear_bits: None,
            base: Some(r5900_gpr_slice(base, 32)),
            index: None,
            index_signed: false,
            scale: 1,
            displacement,
            address_bits: 32,
            absolute: None,
        }),
        bits: 32,
    };
    let mut instructions = vec![(
        LiftStatus::Exact,
        vec![
            write(
                register("r5900_r2", 0, 64),
                constant(0xbeef_dead_0000_0010, 64),
                false,
            ),
            write(
                register("r5900_r3", 0, 64),
                constant(0x0123_4567_ffff_fffc, 64),
                false,
            ),
        ],
    )];
    for (index, byte) in BYTES.into_iter().enumerate() {
        instructions.push((
            LiftStatus::Exact,
            vec![write(
                absolute(SOURCE + index as u64, 8),
                constant(u64::from(byte), 8),
                false,
            )],
        ));
    }
    let load_index = instructions.len();
    let fpr = register(FPR, 0, 32);
    // LWC1 and SWC1 express only their nonfaulting continuation.
    instructions.extend([
        (
            LiftStatus::Partial,
            vec![write(fpr.clone(), read(memory(2, -20)), false)],
        ),
        (
            LiftStatus::Partial,
            vec![write(memory(3, 8), read(fpr), false)],
        ),
        (
            LiftStatus::Exact,
            vec![Effect::Return { stack_pop_bytes: 0 }],
        ),
    ]);
    let mut ir = straight_line(instructions);
    ir.schema_version = crate::ir::R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION;
    for (index, instruction) in ir.blocks[0].instructions.iter_mut().enumerate() {
        instruction.address = ir.entry + index as u64 * 4;
    }
    for (instruction, bytes) in ir.blocks[0].instructions[load_index..][..2]
        .iter_mut()
        .zip(["ecff40c4", "080060e4"])
    {
        instruction.size = 4;
        instruction.bytes = bytes.into();
        assert!(crate::ir::r5900_float_memory_partial(instruction));
    }
    let old_ssa = build_ssa(&ir);
    let load = &old_ssa.blocks[0].instructions[load_index].effects[0];
    let store = &old_ssa.blocks[0].instructions[load_index + 1].effects[0];
    let variable = |id: crate::ssa::DefinitionId| &old_ssa.definitions[id as usize].variable;
    let reads: Vec<_> = load.reads.iter().copied().map(variable).collect();
    assert_eq!(reads.len(), 2); // address base and memory, with no incoming FPR
    assert!(reads.contains(&&Variable::Memory));
    assert!(
        reads
            .iter()
            .any(|read| matches!(read, Variable::Register { root } if root == "r5900_r2"))
    );
    assert_eq!(load.writes.len(), 1);
    assert!(matches!(variable(load.writes[0]), Variable::Register { root } if root == FPR));
    assert!(store.reads.contains(&load.writes[0]));

    let word = u128::from(u32::from_le_bytes(BYTES));
    let source = run_ir(&ir, 7, 16).unwrap();
    assert_eq!(source.machine.register(FPR), Some(word));
    for (index, byte) in BYTES.into_iter().enumerate() {
        assert_eq!(
            source.machine.load(DESTINATION + index as u64, 8),
            Some(u128::from(byte))
        );
    }
    let hir = ssa_build::build(&ir, &BuildOptions::default())
        .unwrap()
        .function;
    let rebuilt = run_hir(&hir, 7, 16).unwrap();
    assert_eq!(
        rebuilt.events.last(),
        Some(&Event::Store {
            address: DESTINATION,
            bits: 32,
            value: Some(word),
        })
    );
    check_refines(&source, &rebuilt).unwrap();

    let invalid = &mut ir.blocks[0].instructions[load_index];
    let Effect::Write {
        value: Value::Read { location },
        ..
    } = &mut invalid.effects[0]
    else {
        unreachable!("fixture load effect");
    };
    let Location::Memory { bits, .. } = location.as_mut() else {
        unreachable!("fixture load source");
    };
    *bits = 16;
    assert!(!crate::ir::r5900_float_memory_partial(invalid));
    let invalid_address = invalid.address;
    let rejected = run_ir(&ir, 7, 16).unwrap();
    assert!(rejected.events.contains(&Event::Opaque {
        instruction: invalid_address
    }));
    assert_eq!(rejected.machine.register(FPR), None);
}

#[test]
fn r5900_quadwords_wrap_align_and_transfer_full_gprs_in_prestate() {
    use crate::decompile::ssa_build::{self, BuildOptions};
    use crate::ir::R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;

    const ROOT: &str = "r5900_r4";
    const LOW: u64 = 0xaabb_ccdd_0000_0003;
    const HIGH: u64 = 0x8123_4567_89ab_cdef;
    const WRAPPED: u64 = 0xffff_fff0;
    let input = (u128::from(HIGH) << 64) | u128::from(LOW);
    let set = |low_bit, value| {
        write(
            register(ROOT, low_bit, 64),
            Value::Constant { value, bits: 64 },
            false,
        )
    };
    let quad = |displacement, register, store| Effect::R5900Quadword {
        address: Box::new(Value::Binary {
            op: BinaryOp::And,
            left: Box::new(Value::Address {
                address: EffectiveAddress::from(EffectiveAddressParts {
                    segment: None,
                    linear_bits: None,
                    base: Some(r5900_gpr_slice(4, 32)),
                    index: None,
                    index_signed: false,
                    scale: 1,
                    displacement,
                    address_bits: 32,
                    absolute: None,
                }),
                bits: 32,
            }),
            right: Box::new(Value::Constant {
                value: WRAPPED,
                bits: 32,
            }),
            bits: 32,
        }),
        register,
        store,
    };
    let mut ir = straight_line(vec![
        (LiftStatus::Exact, vec![set(0, LOW)]),
        (LiftStatus::Exact, vec![set(64, HIGH)]),
        // Both the source and the base are the old r4. 3 - 8 wraps
        // to 0xfffffffb, whose containing quadword starts at 0xfffffff0.
        (
            LiftStatus::Exact,
            vec![set(0, 0x7654_3210_0000_0127), quad(-8, 4, true)],
        ),
        (LiftStatus::Exact, vec![quad(0, 0, true)]),
        // The LQ destination is also its address register.
        (LiftStatus::Exact, vec![quad(-0x12f, 4, false)]),
        (LiftStatus::Exact, vec![quad(-8, 0, false)]),
        (
            LiftStatus::Exact,
            vec![Effect::Return { stack_pop_bytes: 0 }],
        ),
    ]);
    ir.schema_version = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;

    let ssa = crate::ssa::build_ssa(&ir);
    let effects = &ssa.blocks[0].instructions;
    let variable = |id: crate::ssa::DefinitionId| &ssa.definitions[id as usize].variable;
    let memory = &Variable::Memory;
    let r4 = &Variable::Register { root: ROOT.into() };
    let store = &effects[2].effects[1];
    assert_eq!(store.reads.len(), 2);
    assert!(
        store
            .reads
            .iter()
            .copied()
            .map(variable)
            .any(|var| var == memory)
    );
    assert!(
        store
            .reads
            .iter()
            .copied()
            .map(variable)
            .any(|var| var == r4)
    );
    assert_eq!(
        store
            .writes
            .iter()
            .copied()
            .map(variable)
            .collect::<Vec<_>>(),
        [memory]
    );
    let load = &effects[4].effects[0];
    assert_eq!(load.reads.len(), 2);
    assert_eq!(
        load.writes
            .iter()
            .copied()
            .map(variable)
            .collect::<Vec<_>>(),
        [r4]
    );
    let discarded = &effects[5].effects[0];
    assert_eq!(discarded.reads.len(), 2);
    assert!(discarded.reads.contains(&load.writes[0]));
    assert!(discarded.writes.is_empty());

    let seed = 7;
    let source = run_ir(&ir, seed, 16).unwrap();
    assert_eq!(source.machine.register(ROOT), Some(input));
    assert_eq!(
        source.machine.register("r5900_r0"),
        Machine::new(seed).register("r5900_r0")
    );
    for (index, byte) in input.to_le_bytes().into_iter().enumerate() {
        assert_eq!(
            source.machine.load(WRAPPED + index as u64, 8),
            Some(u128::from(byte))
        );
        assert_eq!(source.machine.load(0x120 + index as u64, 8), Some(0));
    }
    assert_eq!(
        source.events,
        [
            Event::Store {
                address: WRAPPED,
                bits: 128,
                value: Some(input)
            },
            Event::Store {
                address: 0x120,
                bits: 128,
                value: Some(0)
            },
        ]
    );

    let hir = ssa_build::build(
        &ir,
        &BuildOptions {
            observe_all_exits: true,
            ..BuildOptions::default()
        },
    )
    .unwrap()
    .function;
    let loads: Vec<_> = hir
        .values
        .iter()
        .filter(|value| matches!(value.op, Op::Load { .. }))
        .collect();
    assert_eq!(loads.len(), 2);
    assert!(loads.iter().all(|load| load.bits == 128));
    assert!(
        !hir.vars
            .iter()
            .any(|var| matches!(&var.variable, Variable::Register { root } if root == "r5900_r0"))
    );
    let rebuilt = run_hir(&hir, seed, 16).unwrap();
    assert!(rebuilt.observed.contains(&(
        Variable::Register { root: ROOT.into() },
        V::Int(Some(input))
    )));
    check_refines(&source, &rebuilt).unwrap();

    // A well-formed modern effect cannot be replayed under the old schema.
    ir.schema_version -= 1;
    assert!(run_ir(&ir, seed, 16).is_err());
    let legacy = ssa_build::build(&ir, &BuildOptions::default())
        .unwrap()
        .function;
    assert!(
        !legacy
            .values
            .iter()
            .any(|value| matches!(value.op, Op::Load { .. } | Op::Store { .. }))
    );
}

#[test]
fn r5900_quadwords_reject_malformed_registers_and_addresses() {
    use crate::decompile::ssa_build::{self, BuildOptions};
    use crate::ir::R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;

    for (register, value, bits) in [(32, 32, 32), (1, 32, 64), (1, 33, 32), (1, 1 << 32, 32)] {
        let mut ir = straight_line(vec![(
            LiftStatus::Exact,
            vec![Effect::R5900Quadword {
                address: Box::new(Value::Constant { value, bits }),
                register,
                store: true,
            }],
        )]);
        ir.schema_version = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        assert!(run_ir(&ir, 7, 16).is_err());
        let hir = ssa_build::build(&ir, &BuildOptions::default())
            .unwrap()
            .function;
        let rebuilt = run_hir(&hir, 7, 16).unwrap();
        assert_eq!(
            rebuilt.events,
            [Event::Opaque {
                instruction: ir.entry
            }]
        );
    }
}

fn hand_traced_program() -> FunctionIr {
    use LiftStatus::Exact;
    let constant = |value: u64, bits: u16| Value::Constant { value, bits };
    straight_line(vec![
        // mov rax, 5
        (
            Exact,
            vec![write(register("rax", 0, 64), constant(5, 64), false)],
        ),
        // mov [0x1000], rax
        (
            Exact,
            vec![write(
                absolute(0x1000, 64),
                read(register("rax", 0, 64)),
                false,
            )],
        ),
        // mov ah, 0x12
        (
            Exact,
            vec![write(register("rax", 8, 8), constant(0x12, 8), false)],
        ),
        // mov ecx, eax
        (
            Exact,
            vec![write(
                register("rcx", 0, 32),
                read(register("rax", 0, 32)),
                true,
            )],
        ),
        // mov [0x1004], cx
        (
            Exact,
            vec![write(
                absolute(0x1004, 16),
                read(register("rcx", 0, 16)),
                false,
            )],
        ),
        // xchg rax, rbx as two writes of one instruction
        (
            Exact,
            vec![
                write(register("rax", 0, 64), read(register("rbx", 0, 64)), false),
                write(register("rbx", 0, 64), read(register("rax", 0, 64)), false),
            ],
        ),
        // cmp rbx, 0x1205 ; then stc
        (
            Exact,
            vec![Effect::Flags {
                op: BinaryOp::Subtract,
                rule: FlagRule::X86Subtract,
                left: read(register("rbx", 0, 64)),
                right: constant(0x1205, 64),
                bits: 64,
            }],
        ),
        (
            Exact,
            vec![Effect::X86FlagUpdate {
                flag: X86Flag::Carry,
                update: X86BitUpdate::Set,
            }],
        ),
        (Exact, vec![Effect::Return { stack_pop_bytes: 8 }]),
    ])
}

#[test]
fn ir_evaluation_matches_a_hand_traced_program() {
    let ir = hand_traced_program();
    let seed = 7;
    let trace = run_ir(&ir, seed, 16).unwrap();
    assert_eq!(
        trace.events,
        [
            Event::Store {
                address: 0x1000,
                bits: 64,
                value: Some(5),
            },
            Event::Store {
                address: 0x1004,
                bits: 16,
                value: Some(0x1205),
            },
        ]
    );
    assert_eq!(
        trace.exit,
        Exit::Return {
            target: None,
            stack_pop_bytes: 8,
        }
    );
    // rax was 0x1205 before the exchange and rbx its initial value.
    assert_eq!(
        trace.machine.register("rax"),
        Some(initial_register(seed, "rbx"))
    );
    assert_eq!(trace.machine.register("rbx"), Some(0x1205));
    assert_eq!(trace.machine.register("rcx"), Some(0x1205));
    // Untouched state is the seeded initial state.
    assert_eq!(
        trace.machine.register("rdx"),
        Some(initial_register(seed, "rdx"))
    );
    assert_ne!(
        initial_register(seed, "rdx"),
        initial_register(seed + 1, "rdx")
    );
    // 05 00 00 00 from the first store, then 05 12 over bytes 4 and 5.
    assert_eq!(trace.machine.load(0x1000, 64), Some(0x0000_1205_0000_0005));
    // The compare found equal operands, then STC set the carry.
    let V::Flags(flags) = trace.machine.variable(&Variable::Flags) else {
        panic!("flags are a flag tuple");
    };
    assert_eq!(flags, x86([T, T, F, T, F, F]));
}

#[test]
fn unmodeled_state_is_poison_and_stops_the_trace_where_it_decides() {
    use LiftStatus::{Exact, Opaque, Partial};
    let constant = |value: u64| Value::Constant { value, bits: 64 };
    let call = Effect::AbiCall {
        target: ControlTarget::Direct { address: 0x9000 },
        convention: CallConvention::SysvAmd64,
        link_address: None,
        go_evidence: None,
    };
    let ir = straight_line(vec![
        (
            Exact,
            vec![write(register("rbx", 0, 64), constant(3), false)],
        ),
        (
            Exact,
            vec![write(register("rdi", 0, 64), constant(4), false)],
        ),
        (Exact, vec![write(absolute(0x2000, 64), constant(9), false)]),
        (Partial, vec![call]),
        // rbx survives the call under the System V convention.
        (
            Exact,
            vec![write(
                absolute(0x2008, 64),
                read(register("rbx", 0, 64)),
                false,
            )],
        ),
        // rax and memory do not.
        (
            Exact,
            vec![write(
                register("rsi", 0, 64),
                read(absolute(0x2000, 64)),
                false,
            )],
        ),
        (
            Exact,
            vec![write(
                Location::Memory {
                    address: EffectiveAddress::from(EffectiveAddressParts {
                        segment: None,
                        linear_bits: None,
                        base: Some(slice("rax", 0, 64)),
                        index: None,
                        index_signed: false,
                        scale: 1,
                        displacement: 0,
                        address_bits: 64,
                        absolute: None,
                    }),
                    bits: 64,
                },
                constant(1),
                false,
            )],
        ),
        (Exact, vec![Effect::Return { stack_pop_bytes: 0 }]),
    ]);
    let trace = run_ir(&ir, 3, 16).unwrap();
    assert_eq!(trace.events.len(), 3);
    let Event::Call {
        instruction,
        target,
        args,
    } = &trace.events[1]
    else {
        panic!("expected the call: {:?}", trace.events);
    };
    assert_eq!((*instruction, *target), (0x103, Some(0x9000)));
    assert!(args.contains(&("rdi".to_owned(), Some(4))));
    assert_eq!(
        trace.events[2],
        Event::Store {
            address: 0x2008,
            bits: 64,
            value: Some(3),
        }
    );
    // The store through the clobbered rax has no defined address.
    assert_eq!(trace.exit, Exit::Stop(StopReason::PoisonAddress));
    assert_eq!(trace.machine.register("rsi"), None);
    assert_eq!(trace.machine.register("rbx"), Some(3));
    assert_eq!(trace.machine.register("rdi"), None);

    // An effect outside the modeled subset is reported, not skipped: here a
    // repeated move whose seeded RCX exceeds the iterations the evaluator
    // runs (string instructions are otherwise modeled).
    assert!(initial_register(1, "rcx") > MAX_STRING_ITERATIONS);
    let unmodeled = straight_line(vec![(
        Exact,
        vec![Effect::X86String {
            op: crate::ir::X86StringOp::Move,
            element_bits: 8,
            repeat: crate::ir::X86Repeat::Count,
            ia32: false,
            registers: None,
        }],
    )]);
    assert_eq!(
        run_ir(&unmodeled, 1, 4).unwrap_err(),
        Unmodeled("string repeat count".to_owned())
    );
    // An opaque instruction is observable and leaves everything poison.
    let opaque = straight_line(vec![
        (
            Opaque,
            vec![Effect::Opaque {
                reason: "unknown".to_owned(),
            }],
        ),
        (Exact, vec![Effect::Return { stack_pop_bytes: 0 }]),
    ]);
    let trace = run_ir(&opaque, 1, 4).unwrap();
    assert_eq!(trace.events, [Event::Opaque { instruction: 0x100 }]);
    assert_eq!(trace.machine.register("rbx"), None);
    assert_eq!(trace.machine.load(0x10, 8), None);
}

#[test]
fn hir_evaluation_reproduces_the_hand_traced_program() {
    use crate::decompile::ssa_build::{BuildOptions, build};

    let ir = hand_traced_program();
    let options = BuildOptions {
        observe_all_exits: true,
        ..BuildOptions::default()
    };
    let function = build(&ir, &options).unwrap().function;
    let seed = 7;
    let trace = run_hir(&function, seed, 16).unwrap();
    // The same stores, by hand: 5 at 0x1000 and 0x1205 at 0x1004.
    assert_eq!(
        trace.events,
        [
            Event::Store {
                address: 0x1000,
                bits: 64,
                value: Some(5),
            },
            Event::Store {
                address: 0x1004,
                bits: 16,
                value: Some(0x1205),
            },
        ]
    );
    assert_eq!(
        trace.exit,
        Exit::Return {
            target: None,
            stack_pop_bytes: 8,
        }
    );
    let observed = |root: &str| {
        trace
            .observed
            .iter()
            .find(|(variable, _)| *variable == Variable::Register { root: root.into() })
            .map(|(_, value)| value.clone())
    };
    assert_eq!(
        observed("rax"),
        Some(V::Int(Some(initial_register(seed, "rbx"))))
    );
    assert_eq!(observed("rbx"), Some(V::Int(Some(0x1205))));
    assert_eq!(observed("rcx"), Some(V::Int(Some(0x1205))));
    let flags = trace
        .observed
        .iter()
        .find(|(variable, _)| *variable == Variable::Flags)
        .map(|(_, value)| value.clone());
    assert_eq!(flags, Some(V::Flags(x86([T, T, F, T, F, F]))));
    // A step bound stops both evaluators at the same place.
    assert_eq!(
        run_hir(&function, seed, 0).unwrap().exit,
        Exit::Stop(StopReason::StepLimit)
    );
    assert_eq!(
        run_ir(&ir, seed, 0).unwrap().exit,
        Exit::Stop(StopReason::StepLimit)
    );
}

fn constant(value: u64, bits: u16) -> Value {
    Value::Constant { value, bits }
}

fn set(root: &str, value: u64) -> (LiftStatus, Vec<Effect>) {
    (LiftStatus::Exact, {
        let bits = root_bits(root);
        let whole = register(root, 0, bits as u8);
        vec![write(whole, constant(value, bits), false)]
    })
}

fn exact(effects: Vec<Effect>) -> (LiftStatus, Vec<Effect>) {
    (LiftStatus::Exact, effects)
}

/// Run `body` after `setup` and a return, and give the final machine.
fn run_program(mut program: Vec<(LiftStatus, Vec<Effect>)>) -> IrTrace {
    program.push(exact(vec![Effect::Return { stack_pop_bytes: 0 }]));
    let ir = straight_line(program);
    run_ir(&ir, 3, 64).unwrap()
}

fn flags_of(trace: &IrTrace) -> FlagsValue {
    let V::Flags(flags) = trace.machine.variable(&Variable::Flags) else {
        panic!("flags are a flag tuple");
    };
    flags
}

fn nzcv_of(trace: &IrTrace) -> FlagsValue {
    let V::Flags(flags) = trace.machine.variable(&Variable::Nzcv) else {
        panic!("NZCV is a flag tuple");
    };
    flags
}

/// The same effects of 32-bit code, whose IR names the registers EAX and EDX.
#[test]
fn implicit_operands_of_32_bit_code_are_its_own_registers() {
    let divide = |bits, signed, divisor| {
        exact(vec![Effect::X86Divide {
            divisor: constant(divisor, bits),
            bits,
            signed,
            ia32: true,
            dividend_low: None,
            dividend_high: None,
        }])
    };
    let multiply = |bits, signed, multiplier| {
        exact(vec![Effect::X86WideMultiply {
            multiplier: constant(multiplier, bits),
            bits,
            signed,
            ia32: true,
            accumulator: None,
            product_high: None,
        }])
    };
    for (edx, eax, instruction, results) in [
        // 2^32 + 5 = 2 * 2147483650 + 1.
        (1, 5, divide(32, false, 2), (0x8000_0002, 1)),
        // -7 / 2 = -3 remainder -1.
        (
            0xffff_ffff,
            0xffff_fff9,
            divide(32, true, 2),
            (0xffff_fffd, 0xffff_ffff),
        ),
        (
            0xabcd_0000,
            0x1234_0064,
            divide(16, false, 7),
            (0x1234_000e, 0xabcd_0002),
        ),
        (7, 0x1234_0064, divide(8, false, 7), (0x1234_020e, 7)),
        (7, 0x8000_0000, multiply(32, false, 4), (0, 2)),
        (
            7,
            0xffff_ffff,
            multiply(32, true, 4),
            (0xffff_fffc, 0xffff_ffff),
        ),
        (
            0xabcd_0000,
            0x1234_8000,
            multiply(16, false, 4),
            (0x1234_0000, 0xabcd_0002),
        ),
        (7, 0x1234_0080, multiply(8, false, 4), (0x1234_0200, 7)),
    ] {
        let trace = run_program(vec![set("edx", edx), set("eax", eax), instruction]);
        let got = |root| trace.machine.register(root);
        assert_eq!((got("eax"), got("edx")), (Some(results.0), Some(results.1)));
        // The registers of 64-bit code keep what they held at the start.
        let kept = |root| got(root) == Some(initial_register(3, root));
        assert!(kept("rax") && kept("rdx"));
    }
}

#[test]
fn x86_division_follows_the_manual_and_faults_before_writing() {
    let divide = |bits, signed, divisor| {
        exact(vec![Effect::X86Divide {
            divisor: constant(divisor, bits),
            bits,
            signed,
            ia32: false,
            dividend_low: None,
            dividend_high: None,
        }])
    };
    // DIV r64: 100 / 7 = 14 remainder 2.
    let trace = run_program(vec![set("rdx", 0), set("rax", 100), divide(64, false, 7)]);
    assert_eq!(trace.machine.register("rax"), Some(14));
    assert_eq!(trace.machine.register("rdx"), Some(2));
    // DIV r32: EDX:EAX = 2^32, / 2 = 2^31 remainder 0; the upper halves clear.
    let trace = run_program(vec![
        set("rdx", 0xffff_ffff_0000_0001),
        set("rax", 0xffff_ffff_0000_0000),
        divide(32, false, 2),
    ]);
    assert_eq!(trace.machine.register("rax"), Some(0x8000_0000));
    assert_eq!(trace.machine.register("rdx"), Some(0));
    // The same dividend over 1 does not fit 32 bits: #DE, no writes.
    let trace = run_program(vec![set("rdx", 1), set("rax", 0), divide(32, false, 1)]);
    assert_eq!(trace.exit, Exit::Stop(StopReason::Fault));
    assert_eq!(trace.machine.register("rdx"), Some(1));
    // IDIV r/m8: AX = -7 over -2 is 3 remainder -1: AL = 3, AH = 0xff.
    let trace = run_program(vec![set("rax", 0x1234_fff9), divide(8, true, 0xfe)]);
    assert_eq!(trace.machine.register("rax"), Some(0x1234_ff03));
    // A zero divisor faults.
    let trace = run_program(vec![set("rax", 9), divide(8, false, 0)]);
    assert_eq!(trace.exit, Exit::Stop(StopReason::Fault));
}

#[test]
fn x86_bit_instructions_follow_the_manual() {
    // BT rax, 3 on 0b1010: CF = 1, ZF preserved (set by the compare).
    let compare_equal = exact(vec![Effect::Flags {
        op: BinaryOp::Subtract,
        rule: FlagRule::X86Subtract,
        left: constant(1, 64),
        right: constant(1, 64),
        bits: 64,
    }]);
    let test = |update, index| {
        exact(vec![Effect::X86BitTest {
            target: register("rax", 0, 64),
            index: constant(index, 64),
            update,
            bits: 64,
        }])
    };
    let trace = run_program(vec![set("rax", 0b1010), compare_equal, test(None, 3)]);
    assert_eq!((flags_of(&trace).cf, flags_of(&trace).zf), (T, T));
    // BTS at index 64 + 0 sets bit 0 (index modulo the width); CF was 0.
    let trace = run_program(vec![set("rax", 0b1010), test(Some(X86BitUpdate::Set), 64)]);
    assert_eq!(trace.machine.register("rax"), Some(0b1011));
    assert_eq!(flags_of(&trace).cf, F);
    // BSF, BSR, TZCNT, LZCNT and POPCNT at 32 bits.
    let count = |op, source| {
        exact(vec![Effect::X86BitCount {
            op,
            destination: slice("rcx", 0, 32),
            source: constant(source, 32),
        }])
    };
    for (op, source, result, cf, zf) in [
        (X86BitCountOp::ForwardScan, 0x18, Some(3), U, F),
        (X86BitCountOp::ReverseScan, 0x18, Some(4), U, F),
        (X86BitCountOp::ForwardScan, 0, None, U, T),
        (X86BitCountOp::TrailingZeros, 0, Some(32), T, F),
        (X86BitCountOp::LeadingZeros, 1, Some(31), F, F),
        (X86BitCountOp::LeadingZeros, 0x8000_0000, Some(0), F, T),
        (X86BitCountOp::Population, 0xff, Some(8), F, F),
    ] {
        let trace = run_program(vec![set("rcx", u64::MAX), count(op, source)]);
        assert_eq!(trace.machine.register("rcx"), result, "{op:?} {source:#x}");
        assert_eq!((flags_of(&trace).cf, flags_of(&trace).zf), (cf, zf));
    }
}

#[test]
fn x86_exchange_rotate_shift_and_flag_load_follow_the_manual() {
    let exchange = exact(vec![Effect::X86CompareExchange {
        destination: register("rbx", 0, 64),
        source: read(register("rcx", 0, 64)),
        bits: 64,
        ia32: false,
    }]);
    // Equal: the destination takes the source and ZF is set.
    let trace = run_program(vec![
        set("rax", 5),
        set("rbx", 5),
        set("rcx", 9),
        exchange.clone(),
    ]);
    assert_eq!(trace.machine.register("rbx"), Some(9));
    assert_eq!(trace.machine.register("rax"), Some(5));
    assert_eq!(flags_of(&trace).zf, T);
    // Different: the accumulator takes the destination.
    let trace = run_program(vec![set("rax", 5), set("rbx", 6), set("rcx", 9), exchange]);
    assert_eq!(trace.machine.register("rbx"), Some(6));
    assert_eq!(trace.machine.register("rax"), Some(6));
    assert_eq!(flags_of(&trace).zf, F);

    let clear_carry = exact(vec![Effect::X86FlagUpdate {
        flag: X86Flag::Carry,
        update: X86BitUpdate::Reset,
    }]);
    let set_carry = exact(vec![Effect::X86FlagUpdate {
        flag: X86Flag::Carry,
        update: X86BitUpdate::Set,
    }]);
    let rotate = |left| {
        exact(vec![Effect::X86RotateCarry {
            destination: register("rax", 0, 8),
            count: constant(1, 8),
            left,
            bits: 8,
        }])
    };
    // RCL al, 1 with AL = 0x80, CF = 0: AL = 0, CF = 1, OF = 0 xor 1.
    let trace = run_program(vec![set("rax", 0x80), clear_carry, rotate(true)]);
    assert_eq!(trace.machine.register("rax"), Some(0));
    assert_eq!((flags_of(&trace).cf, flags_of(&trace).of), (T, T));
    // RCR al, 1 with AL = 1, CF = 1: AL = 0x80, CF = 1, OF = 0 xor 1.
    let trace = run_program(vec![set("rax", 1), set_carry, rotate(false)]);
    assert_eq!(trace.machine.register("rax"), Some(0x80));
    assert_eq!((flags_of(&trace).cf, flags_of(&trace).of), (T, T));

    let shift = |left| {
        exact(vec![Effect::X86DoubleShift {
            destination: register("rax", 0, 32),
            source: read(register("rbx", 0, 32)),
            count: Box::new(constant(4, 8)),
            left,
            bits: 32,
        }])
    };
    // SHLD eax, ebx, 4: 0x23456789, CF = bit 28 of 0x12345678 = 1.
    let trace = run_program(vec![
        set("rax", 0x12345678),
        set("rbx", 0x9abc_def0),
        shift(true),
    ]);
    assert_eq!(trace.machine.register("rax"), Some(0x2345_6789));
    assert_eq!(flags_of(&trace).cf, T);
    // SHRD eax, ebx, 4: 0x01234567, CF = bit 3 of 0x12345678 = 1.
    let trace = run_program(vec![
        set("rax", 0x12345678),
        set("rbx", 0x9abc_def0),
        shift(false),
    ]);
    assert_eq!(trace.machine.register("rax"), Some(0x0123_4567));
    assert_eq!(flags_of(&trace).cf, T);

    // LAHF after CMP 1, 2 (8-bit): CF = 1, PF of 0xff = 1, AF = 1, ZF = 0,
    // SF = 1, so AH = 0x80 | 0x10 | 0x04 | 0x02 | 0x01 = 0x97.
    let trace = run_program(vec![
        set("rax", 0),
        exact(vec![Effect::Flags {
            op: BinaryOp::Subtract,
            rule: FlagRule::X86Subtract,
            left: constant(1, 8),
            right: constant(2, 8),
            bits: 8,
        }]),
        exact(vec![Effect::X86LoadAh {
            ia32: false,
            ah: None,
        }]),
    ]);
    assert_eq!(trace.machine.register("rax"), Some(0x9700));
}

/// The same of 32-bit code: its registers, and addresses that wrap at 32 bits.
#[test]
fn string_instructions_of_32_bit_code_use_its_registers() {
    use crate::ir::{X86Repeat, X86StringOp};
    let direction = |update| {
        exact(vec![Effect::X86FlagUpdate {
            flag: X86Flag::Direction,
            update,
        }])
    };
    let string = |op, element_bits| {
        exact(vec![Effect::X86String {
            op,
            element_bits,
            repeat: X86Repeat::Count,
            ia32: true,
            registers: None,
        }])
    };
    let trace = run_program(vec![
        direction(X86BitUpdate::Reset),
        set("edi", 0xffff_fffe),
        set("ecx", 4),
        set("eax", 0xab),
        string(X86StringOp::Store, 8),
        set("esi", 1),
        set("edi", 0x2003),
        set("ecx", 3),
        direction(X86BitUpdate::Set),
        string(X86StringOp::Move, 8),
    ]);
    // STOSB wrote 0xfffffffe, 0xffffffff, 0 and 1. MOVSB read 1, 0 and
    // 0xffffffff.
    assert_eq!(trace.machine.load(0x2001, 16), Some(0xabab));
    assert_eq!(trace.machine.load(0x2003, 8), Some(0xab));
    let got = |root| trace.machine.register(root);
    assert_eq!(got("esi"), Some(0xffff_fffe));
    assert_eq!((got("edi"), got("ecx")), (Some(0x2000), Some(0)));
}

#[test]
fn repeated_string_instructions_run_to_completion() {
    use crate::ir::{X86Repeat, X86StringOp};
    let clear_direction = exact(vec![Effect::X86FlagUpdate {
        flag: X86Flag::Direction,
        update: X86BitUpdate::Reset,
    }]);
    // REP STOSB of AL = 0xab at 0x2000, three times.
    let trace = run_program(vec![
        clear_direction.clone(),
        set("rdi", 0x2000),
        set("rcx", 3),
        set("rax", 0xab),
        exact(vec![Effect::X86String {
            op: X86StringOp::Store,
            element_bits: 8,
            repeat: X86Repeat::Count,
            ia32: false,
            registers: None,
        }]),
    ]);
    assert_eq!(
        trace
            .machine
            .load(0x2000, 32)
            .map(|value| value & 0xff_ffff),
        Some(0xab_abab)
    );
    assert_eq!(trace.machine.register("rdi"), Some(0x2003));
    assert_eq!(trace.machine.register("rcx"), Some(0));
    // REPE CMPSB over "abc" and "abd" stops after the third byte with
    // ZF clear and CF set ('c' < 'd').
    let trace = run_program(vec![
        clear_direction,
        exact(vec![write(
            absolute(0x3000, 32),
            constant(0x00_63_62_61, 32),
            false,
        )]),
        exact(vec![write(
            absolute(0x4000, 32),
            constant(0x00_64_62_61, 32),
            false,
        )]),
        set("rsi", 0x3000),
        set("rdi", 0x4000),
        set("rcx", 4),
        exact(vec![Effect::X86String {
            op: X86StringOp::Compare,
            element_bits: 8,
            repeat: X86Repeat::WhileEqual,
            ia32: false,
            registers: None,
        }]),
    ]);
    assert_eq!(trace.machine.register("rcx"), Some(1));
    assert_eq!(trace.machine.register("rsi"), Some(0x3003));
    assert_eq!((flags_of(&trace).zf, flags_of(&trace).cf), (F, T));
}

#[test]
fn sixteen_bit_string_instructions_wrap_at_sixteen_bits() {
    use crate::ir::{X86Repeat, X86StringOp, X86StringRegisters};
    let trace = run_program(vec![
        exact(vec![Effect::X86FlagUpdate {
            flag: X86Flag::Direction,
            update: X86BitUpdate::Reset,
        }]),
        set("di", 0xfffe),
        set("cx", 4),
        set("ax", 0x12ab),
        exact(vec![Effect::X86String {
            op: X86StringOp::Store,
            element_bits: 8,
            repeat: X86Repeat::Count,
            ia32: false,
            registers: Some(X86StringRegisters::flat_16()),
        }]),
    ]);
    assert_eq!(trace.machine.load(0xfffe, 16), Some(0xabab));
    assert_eq!(trace.machine.load(0, 16), Some(0xabab));
    assert_eq!(trace.machine.register("di"), Some(2));
    assert_eq!(trace.machine.register("cx"), Some(0));
    assert_eq!(trace.machine.register("ax"), Some(0x12ab));
}

#[test]
fn nested_enter_builds_a_display_chain_and_frame() {
    let trace = run_program(vec![
        set("bp", 0x2000),
        set("sp", 0x1000),
        exact(vec![Effect::X86Enter { alloc: 8, level: 3 }]),
    ]);
    assert_eq!(trace.machine.register("bp"), Some(0x0ffe));
    // 2 pushes for BP/display + 4 for 2 display iterations + alloc 8.
    assert_eq!(trace.machine.register("sp"), Some(0x0fee));
    let base = crate::decompile::eval::initial_segment(3, "ss");
    let at = |offset: u64| ((base + u128::from(offset)) & 0xffff_ffff) as u64;
    // push bp at SP - 2
    assert_eq!(trace.machine.load(at(0x0ffe), 16), Some(0x2000));
    // First display-chain iteration: BP = 0x1ffe, push [BP], push frame_temp.
    assert_eq!(
        trace.machine.load(at(0x0ffc), 16),
        trace.machine.load(at(0x1ffe), 16)
    );
    assert_eq!(trace.machine.load(at(0x0ffa), 16), Some(0x0ffe));
    // Second iteration: BP = 0x1ffc, push [BP], push frame_temp.
    assert_eq!(
        trace.machine.load(at(0x0ff8), 16),
        trace.machine.load(at(0x1ffc), 16)
    );
    assert_eq!(trace.machine.load(at(0x0ff6), 16), Some(0x0ffe));
}

#[test]
fn value_forms_follow_their_definitions() {
    let swap = Value::ByteSwap {
        value: Box::new(constant(0x0102_0304_0506_0708, 64)),
        bits: 64,
        lane_bits: 32,
    };
    let leading = Value::CountLeadingZeros {
        value: Box::new(constant(0x0000_8000, 32)),
        bits: 32,
    };
    let high = Value::MultiplyHigh {
        left: Box::new(constant(u64::MAX, 64)),
        right: Box::new(constant(u64::MAX, 64)),
        signed: true,
    };
    let repeat = Value::RepeatLane {
        value: Box::new(constant(0xab, 16)),
        bits: 32,
        lane_bits: 8,
    };
    let machine = Machine::new(1);
    assert_eq!(machine.value(&swap), Ok(Some(0x0403_0201_0807_0605)));
    assert_eq!(machine.value(&leading), Ok(Some(16)));
    // -1 * -1 = 1: the high half is zero.
    assert_eq!(machine.value(&high), Ok(Some(0)));
    assert_eq!(machine.value(&repeat), Ok(Some(0xabab_abab)));
}

#[test]
fn aarch64_aes_nist_round_values_and_pre_instruction_aliases() {
    use crate::decompile::ssa_build::{self, BuildOptions};

    let block = |hex: &str| u128::from_str_radix(hex, 16).unwrap().swap_bytes();
    // NIST AES Core128, first plaintext, key and round-one intermediates.
    let plaintext = block("6bc1bee22e409f96e93d7e117393172a");
    let key = block("2b7e151628aed2a6abf7158809cf4f3c");
    let shifted = block("09287f476f746abf2c4a6204da08e3ee");
    let mixed = block("529f16c2978615cae01aae54ba1a2659");
    let set_vector = |name, low, high| {
        [
            exact(vec![write(register(name, 0, 64), constant(low, 64), false)]),
            exact(vec![write(
                register(name, 64, 64),
                constant(high, 64),
                false,
            )]),
        ]
    };
    let options = BuildOptions {
        observe_all_exits: true,
        ..BuildOptions::default()
    };
    for (op, source, key_value, alias, expected) in [
        (Aarch64AesOp::EncryptRound, plaintext, key, false, shifted),
        (Aarch64AesOp::MixColumns, shifted, 0, false, mixed),
        (Aarch64AesOp::InverseMixColumns, mixed, 0, false, shifted),
        (
            Aarch64AesOp::DecryptRound,
            shifted ^ key,
            key,
            false,
            plaintext ^ key,
        ),
        (
            Aarch64AesOp::EncryptRound,
            plaintext,
            key,
            true,
            u128::from_le_bytes([0x63; 16]),
        ),
        (
            Aarch64AesOp::DecryptRound,
            plaintext,
            key,
            true,
            u128::from_le_bytes([0x52; 16]),
        ),
    ] {
        let mut instructions = Vec::new();
        let input = if op.keyed() { "v0" } else { "v1" };
        instructions.extend(set_vector(input, source as u64, (source >> 64) as u64));
        if op.keyed() && !alias {
            instructions.extend(set_vector("v1", key_value as u64, (key_value >> 64) as u64));
        }
        let value = Value::Aarch64Aes {
            op,
            state: slice(input, 0, 128),
            round_key: op
                .keyed()
                .then(|| Box::new(slice(if alias { "v0" } else { "v1" }, 0, 128))),
        };
        instructions.extend([
            exact(vec![write(register("v0", 0, 128), value, false)]),
            exact(vec![Effect::Return { stack_pop_bytes: 0 }]),
        ]);
        let mut ir = straight_line(instructions);
        ir.schema_version = crate::ir::AARCH64_AES_IR_SCHEMA_VERSION;
        let original = run_ir(&ir, 7, 16).unwrap();
        let hir = ssa_build::build(&ir, &options).unwrap().function;
        let rebuilt = run_hir(&hir, 7, 16).unwrap();
        assert_eq!(original.machine.register("v0"), Some(expected), "{op:?}");
        assert!(
            rebuilt.observed.iter().any(|(variable, value)| {
                matches!(variable, Variable::Register { root } if root == "v0")
                    && matches!(value, V::Int(Some(value)) if *value == expected)
            }),
            "{op:?}"
        );
        check_refines(&original, &rebuilt).unwrap();
    }
}

#[test]
fn aarch64_aes_evaluator_rejects_invalid_register_width_and_arity() {
    let machine = Machine::new(1);
    for (op, state, round_key) in [
        (Aarch64AesOp::EncryptRound, slice("v0", 0, 128), None),
        (
            Aarch64AesOp::DecryptRound,
            slice("v0", 0, 64),
            Some(slice("v1", 0, 128)),
        ),
        (
            Aarch64AesOp::MixColumns,
            slice("v0", 0, 128),
            Some(slice("v1", 0, 128)),
        ),
        (Aarch64AesOp::InverseMixColumns, slice("x0", 0, 128), None),
    ] {
        assert!(
            machine
                .value(&Value::Aarch64Aes {
                    op,
                    state,
                    round_key: round_key.map(Box::new),
                })
                .is_err()
        );
    }
}

#[test]
fn aarch64_packed_compare_and_pair_add_keep_lane_semantics_in_hir() {
    use crate::decompile::ssa_build::{self, BuildOptions};

    let left = [255, 1, 2, 3, 255, 21, 7, 30];
    let right = [49, 1, 2, 5, 255, 19, 8, 30];
    let v0 = || register("v0", 0, 128);
    let v1 = || register("v1", 0, 128);
    let low = |root| read(register(root, 0, 64));
    let wide = |value| Value::Extend {
        value: Box::new(value),
        bits: 128,
        signed: false,
    };
    let packed = |op| {
        wide(Value::PackedBinary {
            op,
            left: Box::new(low("v0")),
            right: Box::new(low("v1")),
            bits: 64,
            lane_bits: 8,
        })
    };
    let mut ir = straight_line(vec![
        exact(vec![write(
            v0(),
            wide(constant(u64::from_le_bytes(left), 64)),
            false,
        )]),
        exact(vec![write(
            v1(),
            wide(constant(u64::from_le_bytes(right), 64)),
            false,
        )]),
        exact(vec![write(
            register("v2", 0, 128),
            packed(PackedBinaryOp::CompareEqual),
            false,
        )]),
        // The left operand overlaps the destination and must read its old lanes.
        exact(vec![write(v0(), packed(PackedBinaryOp::AddPairs), false)]),
        exact(vec![Effect::Return { stack_pop_bytes: 0 }]),
    ]);
    ir.schema_version = crate::ir::AARCH64_VECTOR_COMPARE_ADD_IR_SCHEMA_VERSION;
    let expected_cmp = Some(u128::from(u64::from_le_bytes([
        0, 255, 255, 0, 255, 0, 0, 255,
    ])));
    let expected_add = Some(u128::from(u64::from_le_bytes([
        0, 5, 20, 37, 50, 7, 18, 38,
    ])));
    let source = run_ir(&ir, 7, 16).unwrap();
    let options = BuildOptions {
        observe_all_exits: true,
        ..BuildOptions::default()
    };
    let hir = ssa_build::build(&ir, &options).unwrap().function;
    let rebuilt = run_hir(&hir, 7, 16).unwrap();
    for (register, expected) in [("v2", expected_cmp), ("v0", expected_add)] {
        assert_eq!(source.machine.register(register), expected);
        assert!(rebuilt.observed.iter().any(|(variable, value)| {
            matches!(variable, Variable::Register { root } if root == register)
                && matches!(value, V::Int(value) if *value == expected)
        }));
    }
    check_refines(&source, &rebuilt).unwrap();
}

#[test]
fn aarch64_packed_compare_and_pair_add_reject_invalid_shapes() {
    for op in [PackedBinaryOp::CompareEqual, PackedBinaryOp::AddPairs] {
        let machine = Machine::new(1);
        for (bits, lane_bits, operand_bits) in [(64, 64, 64), (128, 128, 128), (128, 8, 64)] {
            let value = Value::PackedBinary {
                op,
                left: Box::new(constant(1, operand_bits)),
                right: Box::new(constant(2, operand_bits)),
                bits,
                lane_bits,
            };
            assert!(machine.value(&value).is_err());
        }
    }
}

#[test]
fn aarch64_schema_33_effects_follow_the_architecture() {
    let divide = |signed, dividend, divisor, bits: u16| {
        exact(vec![Effect::Aarch64Divide {
            destination: slice("x0", 0, bits as u8),
            dividend: constant(dividend, bits),
            divisor: Box::new(constant(divisor, bits)),
            bits,
            signed,
        }])
    };
    for (signed, dividend, divisor, bits, quotient) in [
        (false, 7_u64, 2_u64, 64_u16, 3_u64),
        (false, 7, 0, 64, 0),
        // -7 / 2 = -3 in 32 bits, zero-extended into X0.
        (true, 0xffff_fff9, 2, 32, 0xffff_fffd),
        // The most negative value over -1 is itself.
        (true, 1 << 63, u64::MAX, 64, 1 << 63),
    ] {
        let trace = run_program(vec![
            set("x0", u64::MAX),
            divide(signed, dividend, divisor, bits),
        ]);
        assert_eq!(
            trace.machine.register("x0"),
            Some(u128::from(quotient as u64))
        );
    }
    // CMP 5, 5 sets Z and C. CCMP 1, 2, #4, NE then fails its condition and
    // loads #4 (Z only); CCMP 1, 2, #4, EQ compares: 1 - 2 sets N only.
    let compare = exact(vec![Effect::Flags {
        op: BinaryOp::Subtract,
        rule: FlagRule::Aarch64Subtract,
        left: constant(5, 64),
        right: constant(5, 64),
        bits: 64,
    }]);
    let conditional = |code| {
        exact(vec![Effect::Aarch64ConditionalCompare {
            code,
            op: BinaryOp::Subtract,
            left: constant(1, 64),
            right: constant(2, 64),
            bits: 64,
            fallback: 4,
        }])
    };
    let trace = run_program(vec![compare.clone(), conditional(1)]);
    assert_eq!(nzcv_of(&trace), nzcv([F, T, F, F]));
    let trace = run_program(vec![compare, conditional(0)]);
    assert_eq!(nzcv_of(&trace), nzcv([T, F, F, F]));
    // CAS W1, W2, [X3]: memory holds 5 and W1 = 5, so 9 is stored.
    let memory = Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            linear_bits: None,
            base: Some(slice("x3", 0, 64)),
            index: None,
            index_signed: false,
            scale: 1,
            displacement: 0,
            address_bits: 64,
            absolute: None,
        }),
        bits: 32,
    };
    let Location::Memory { address, .. } = memory.clone() else {
        unreachable!()
    };
    let swap = exact(vec![Effect::Aarch64CompareAndSwap {
        compare: slice("x1", 0, 32),
        value: read(register("x2", 0, 32)),
        address: address.clone(),
        bits: 32,
    }]);
    let store_five = exact(vec![write(memory, constant(5, 32), false)]);
    let trace = run_program(vec![
        set("x3", 0x5000),
        store_five.clone(),
        set("x1", 5),
        set("x2", 9),
        swap.clone(),
    ]);
    assert_eq!(trace.machine.load(0x5000, 32), Some(9));
    assert_eq!(trace.machine.register("x1"), Some(5));
    // W1 = 6 differs: memory keeps 5 and W1 receives it.
    let trace = run_program(vec![
        set("x3", 0x5000),
        store_five,
        set("x1", 6),
        set("x2", 9),
        swap,
    ]);
    assert_eq!(trace.machine.load(0x5000, 32), Some(5));
    assert_eq!(trace.machine.register("x1"), Some(5));
    // An exclusive store's outcome and status are not determined.
    let trace = run_program(vec![
        set("x3", 0x5000),
        set("x0", 7),
        exact(vec![Effect::Aarch64StoreExclusive {
            status: slice("x2", 0, 32),
            value: read(register("x0", 0, 64)),
            address,
            bits: 64,
        }]),
    ]);
    assert_eq!(trace.machine.register("x2"), None);
    assert_eq!(trace.machine.load(0x5000, 64), None);
    // RBIT W0 of 1 is bit 31.
    let trace = run_program(vec![exact(vec![Effect::Aarch64ReverseBits {
        destination: slice("x0", 0, 32),
        source: constant(1, 32),
        bits: 32,
    }])]);
    assert_eq!(trace.machine.register("x0"), Some(0x8000_0000));
    // A signed pointer is not determined by the IR; a trap ends the trace.
    let trace = run_program(vec![
        set("x30", 0x1234),
        exact(vec![Effect::Aarch64PointerAuth {
            op: crate::ir::Aarch64PacOp::Sign,
            key: crate::ir::Aarch64PacKey::Ib,
            pointer: read(register("x30", 0, 64)),
            modifier2: None,
            modifier: None,
            destination: Some(slice("x30", 0, 64)),
        }]),
    ]);
    assert_eq!(trace.machine.register("x30"), None);
    let trace = run_program(vec![exact(vec![Effect::Aarch64Trap {
        trap: crate::ir::Aarch64TrapKind::Breakpoint,
        immediate: 1,
    }])]);
    assert_eq!(trace.exit, Exit::Trap);
}

#[test]
fn hir_lowering_of_schema_33_effects_refines_the_ir() {
    use crate::decompile::ssa_build::{self, BuildOptions};
    let memory = Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            linear_bits: None,
            base: Some(slice("x3", 0, 64)),
            index: None,
            index_signed: false,
            scale: 1,
            displacement: 8,
            address_bits: 64,
            absolute: None,
        }),
        bits: 64,
    };
    let Location::Memory { address, .. } = memory.clone() else {
        unreachable!()
    };
    let mut program = vec![
        exact(vec![Effect::Aarch64Divide {
            destination: slice("x0", 0, 64),
            dividend: read(register("x1", 0, 64)),
            divisor: Box::new(read(register("x2", 0, 64))),
            bits: 64,
            signed: true,
        }]),
        exact(vec![Effect::Aarch64ConditionalCompare {
            code: 1,
            op: BinaryOp::Add,
            left: read(register("x0", 0, 64)),
            right: read(register("x4", 0, 64)),
            bits: 64,
            fallback: 9,
        }]),
        exact(vec![Effect::Aarch64CompareAndSwap {
            compare: slice("x5", 0, 64),
            value: read(register("x0", 0, 64)),
            address,
            bits: 64,
        }]),
        exact(vec![Effect::Aarch64ReverseBits {
            destination: slice("x6", 0, 64),
            source: read(register("x5", 0, 64)),
            bits: 64,
        }]),
        exact(vec![write(memory, read(register("x6", 0, 64)), false)]),
        exact(vec![Effect::X86BitCount {
            op: X86BitCountOp::Population,
            destination: slice("rcx", 0, 64),
            source: read(register("rdx", 0, 64)),
        }]),
    ];
    program.push(exact(vec![Effect::Return { stack_pop_bytes: 0 }]));
    let ir = straight_line(program);
    let options = BuildOptions {
        observe_all_exits: true,
        ..BuildOptions::default()
    };
    let function = ssa_build::build(&ir, &options).unwrap().function;
    for seed in 1..8 {
        let expected = run_ir(&ir, seed, 16).unwrap();
        let actual = run_hir(&function, seed, 16).unwrap();
        check_refines(&expected, &actual).unwrap();
    }
}

#[test]
fn the_store_log_judges_loads_read_after_later_stores() {
    let mut machine = Machine::new(7);
    machine.store(0x1000, 64, Some(1));
    let loaded_at = machine.memory_version;
    machine.store(0x2000, 32, Some(2));
    // A load of other bytes, or of bytes nobody knows, survives a plain store.
    assert!(machine.unchanged_since(loaded_at, Some((0x1000, 8))));
    assert!(machine.unchanged_since(loaded_at, None));
    // A load of the stored bytes does not, nor one overlapping them.
    assert!(!machine.unchanged_since(loaded_at, Some((0x2000, 4))));
    assert!(!machine.unchanged_since(loaded_at, Some((0x1ffc, 8))));
    // A store to an unknown address is not logged: every load then fails.
    machine.memory_version += 1;
    assert!(!machine.unchanged_since(loaded_at, Some((0x1000, 8))));
    assert!(!machine.unchanged_since(loaded_at, None));
    let after = machine.memory_version;
    machine.store(0x3000, 8, Some(3));
    assert!(machine.unchanged_since(after, None));
    // A call clobbers memory: nothing read before it survives.
    machine.clobber_memory();
    assert!(!machine.unchanged_since(after, None));
}

#[test]
fn a_full_store_log_forgets_only_its_oldest_stores() {
    let mut machine = Machine::new(7);
    let start = machine.memory_version;
    for _ in 0..MAX_LOGGED_WRITES + 5 {
        machine.store(0x3000, 64, Some(9));
    }
    // A load from ten stores ago is still judged by the log, even though
    // the log filled up and dropped five entries in between.
    let recent = machine.memory_version - 10;
    assert!(machine.unchanged_since(recent, Some((0x1000, 8))));
    assert!(machine.unchanged_since(recent, None));
    assert!(!machine.unchanged_since(recent, Some((0x3000, 8))));
    // The oldest versions left the log: a load from before them fails.
    assert!(!machine.unchanged_since(start, Some((0x1000, 8))));
    assert!(!machine.unchanged_since(start + 4, None));
    assert!(machine.unchanged_since(start + 5, Some((0x1000, 8))));
}

/// The readable-structure layer lifts CCMP and CCMN as the flags they
/// select (`BuildOptions::aarch64_ccmp_flags`): for every condition, every
/// fallback and both widths the HIR refines the IR, flags included.
#[test]
fn conditional_compare_flags_refine_the_ir() {
    use crate::decompile::ssa_build::{self, BuildOptions};
    let options = BuildOptions {
        observe_all_exits: true,
        aarch64_ccmp_flags: true,
        ..BuildOptions::default()
    };
    for bits in [32u16, 64] {
        let width = bits as u8;
        for code in 0..14u8 {
            for fallback in 0..16u8 {
                for op in [BinaryOp::Subtract, BinaryOp::Add] {
                    let program = vec![
                        exact(vec![Effect::Flags {
                            op: BinaryOp::Subtract,
                            rule: FlagRule::Aarch64Subtract,
                            left: read(register("x1", 0, width)),
                            right: read(register("x2", 0, width)),
                            bits,
                        }]),
                        exact(vec![Effect::Aarch64ConditionalCompare {
                            code,
                            op,
                            left: read(register("x3", 0, width)),
                            right: read(register("x4", 0, width)),
                            bits,
                            fallback,
                        }]),
                        exact(vec![Effect::Return { stack_pop_bytes: 0 }]),
                    ];
                    let ir = straight_line(program);
                    let function = ssa_build::build(&ir, &options).unwrap().function;
                    for seed in 1..6 {
                        let expected = run_ir(&ir, seed, 16).unwrap();
                        let actual = run_hir(&function, seed, 16).unwrap();
                        check_refines(&expected, &actual).unwrap_or_else(|error| {
                            panic!("{bits} {code} {fallback} {op:?}: {error:?}")
                        });
                    }
                }
            }
        }
    }
}
