//! Every recipe against the flag formulas of the reference evaluator.
//!
//! The expected value of a condition is never taken from the recipe table:
//! it is the condition code evaluated on the tuple `eval::flags` computes
//! for the same operands. A recipe is accepted only if it equals that on
//! every 8-bit operand pair and every state of the previous flags, and on
//! seeded random operands at 16, 32 and 64 bits.

use super::*;
use crate::decompile::dom::tests::Rng;
use crate::decompile::eval::{self, FlagsValue};

const OPS: [BinaryOp; 18] = [
    BinaryOp::Add,
    BinaryOp::Subtract,
    BinaryOp::Multiply,
    BinaryOp::Xor,
    BinaryOp::And,
    BinaryOp::Or,
    BinaryOp::ShiftLeft,
    BinaryOp::ShiftRight,
    BinaryOp::ShiftArithmeticRight,
    BinaryOp::RotateRight,
    BinaryOp::X86ShiftLeft,
    BinaryOp::X86ShiftRight,
    BinaryOp::X86ShiftArithmeticRight,
    BinaryOp::RotateLeft,
    BinaryOp::X86BitFieldExtract,
    BinaryOp::X86ZeroHighBits,
    BinaryOp::BitDeposit,
    BinaryOp::BitExtract,
];

const X86_RULES: [FlagRule; 17] = [
    FlagRule::X86Add,
    FlagRule::X86Subtract,
    FlagRule::X86AddCarry,
    FlagRule::X86SubtractBorrow,
    FlagRule::X86Logic,
    FlagRule::X86Increment,
    FlagRule::X86Decrement,
    FlagRule::X86Shift,
    FlagRule::X86SignedMultiply,
    FlagRule::X86Rotate,
    FlagRule::X86Andn,
    FlagRule::X86Blsi,
    FlagRule::X86Blsr,
    FlagRule::X86Blsmsk,
    FlagRule::X86Bextr,
    FlagRule::X86Bzhi,
    FlagRule::X86StoreAh,
];

const NZCV_RULES: [FlagRule; 11] = [
    FlagRule::Aarch64Add,
    FlagRule::Aarch64Subtract,
    FlagRule::Aarch64AddCarry,
    FlagRule::Aarch64SubtractCarry,
    FlagRule::Aarch64Logic,
    FlagRule::Arm32Add,
    FlagRule::Arm32Subtract,
    FlagRule::Arm32LogicKeepCv,
    FlagRule::Arm32LogicClearC,
    FlagRule::Arm32LogicSetC,
    FlagRule::Arm32Shifter,
];

const X86_CODES: [X86Cc; 16] = [
    X86Cc::O,
    X86Cc::No,
    X86Cc::B,
    X86Cc::Ae,
    X86Cc::E,
    X86Cc::Ne,
    X86Cc::Be,
    X86Cc::A,
    X86Cc::S,
    X86Cc::Ns,
    X86Cc::P,
    X86Cc::Np,
    X86Cc::L,
    X86Cc::Ge,
    X86Cc::Le,
    X86Cc::G,
];

const FLAGS: [Flag; 7] = [
    Flag::Carry,
    Flag::Parity,
    Flag::Adjust,
    Flag::Zero,
    Flag::Sign,
    Flag::Overflow,
    Flag::Negative,
];

/// The operators a rule is lifted with. The addition and subtraction rules
/// ignore the operator, the logic rules apply whichever they are given, and
/// the rotate rule is defined for the two rotations only.
fn operators(rule: FlagRule) -> Vec<BinaryOp> {
    match rule {
        FlagRule::X86Logic
        | FlagRule::Aarch64Logic
        | FlagRule::Arm32LogicKeepCv
        | FlagRule::Arm32LogicClearC
        | FlagRule::Arm32LogicSetC => OPS.to_vec(),
        FlagRule::X86Rotate => vec![BinaryOp::RotateLeft, BinaryOp::RotateRight],
        FlagRule::X86Shift => vec![
            BinaryOp::X86ShiftLeft,
            BinaryOp::X86ShiftRight,
            BinaryOp::X86ShiftArithmeticRight,
        ],
        FlagRule::X86Subtract
        | FlagRule::X86SubtractBorrow
        | FlagRule::X86Decrement
        | FlagRule::Aarch64Subtract
        | FlagRule::Aarch64SubtractCarry
        | FlagRule::Arm32Subtract => vec![BinaryOp::Subtract],
        _ => vec![BinaryOp::Add],
    }
}

/// Every state of the previous tuple a rule can read: one "absent" state
/// for a rule that reads nothing, otherwise all defined combinations.
fn previous_states(rule: FlagRule) -> Vec<Option<FlagsValue>> {
    if !rule.reads_previous() {
        return vec![None];
    }
    if rule.uses_nzcv() {
        (0..16u32)
            .map(|bits| {
                let bit = |index: u32| Some((bits >> index) & 1 == 1);
                Some(FlagsValue {
                    n: bit(0),
                    z: bit(1),
                    c: bit(2),
                    v: bit(3),
                    ..FlagsValue::default()
                })
            })
            .collect()
    } else {
        (0..64u32)
            .map(|bits| {
                let bit = |index: u32| Some((bits >> index) & 1 == 1);
                Some(FlagsValue {
                    cf: bit(0),
                    pf: bit(1),
                    af: bit(2),
                    zf: bit(3),
                    sf: bit(4),
                    of: bit(5),
                    ..FlagsValue::default()
                })
            })
            .collect()
    }
}

/// What a form says for concrete operands. `on_previous` is the same
/// question asked of the previous tuple. `None` is an undefined result.
fn form_value(
    form: Form,
    result_op: Option<BinaryOp>,
    a: u128,
    b: u128,
    bits: u16,
    on_previous: Option<bool>,
) -> Option<bool> {
    let result = |op: Option<BinaryOp>| eval::binary(op.expect("form needs a result"), a, b, bits);
    match form {
        Form::Compare(pred) => Some(eval::compare(pred, a, b, bits)),
        Form::ResultZero(pred) => Some(eval::compare(pred, result(result_op), 0, bits)),
        Form::LeftZero(pred) => Some(eval::compare(pred, a, 0, bits)),
        Form::RightSet(set) => Some((b != 0) == set),
        Form::SumCarry { set } => {
            let sum = eval::binary(BinaryOp::Add, a, b, bits);
            Some(eval::compare(
                if set { Pred::Ult } else { Pred::Uge },
                sum,
                a,
                bits,
            ))
        }
        Form::Constant(value) => Some(value),
        Form::Previous => on_previous,
        Form::Undefined => None,
    }
}

/// Debug builds are an order of magnitude slower. They check every left
/// operand against every fifth right operand; release builds, which the
/// suite runs in, check every pair.
const RIGHT_STEP: usize = if cfg!(debug_assertions) { 5 } else { 1 };

/// Check one condition recipe on every 8-bit operand pair and every
/// previous state. Returns the number of inputs compared.
fn check_condition(rule: FlagRule, op: BinaryOp, cc: CondCode, form: Form) -> u64 {
    let result_op = result_op(rule, op);
    let mut compared = 0;
    for previous in previous_states(rule) {
        let on_previous = previous
            .as_ref()
            .and_then(|previous| eval::condition(cc, previous).unwrap());
        for a in 0..256u128 {
            for b in (0..256u128).step_by(RIGHT_STEP) {
                let tuple = eval::flags(rule, op, Some(a), Some(b), 8, previous.as_ref()).unwrap();
                let expected = eval::condition(cc, &tuple).unwrap();
                let actual = form_value(form, result_op, a, b, 8, on_previous);
                assert_eq!(
                    actual, expected,
                    "{rule:?} {op:?} {cc:?} as {form:?}: a={a:#x} b={b:#x} previous={previous:?}"
                );
                compared += 1;
            }
        }
    }
    compared
}

fn check_condition_wide(
    rule: FlagRule,
    op: BinaryOp,
    cc: CondCode,
    form: Form,
    rng: &mut Rng,
    vectors: usize,
) {
    let result_op = result_op(rule, op);
    let states = previous_states(rule);
    for bits in [16u16, 32, 64] {
        for index in 0..vectors {
            let (a, b) = (operand(rng, bits, index), operand(rng, bits, index / 5));
            let previous = &states[rng.below(states.len() as u64) as usize];
            let on_previous = previous
                .as_ref()
                .and_then(|previous| eval::condition(cc, previous).unwrap());
            let tuple = eval::flags(rule, op, Some(a), Some(b), bits, previous.as_ref()).unwrap();
            assert_eq!(
                form_value(form, result_op, a, b, bits, on_previous),
                eval::condition(cc, &tuple).unwrap(),
                "{rule:?} {op:?} {cc:?} as {form:?} at {bits} bits: a={a:#x} b={b:#x} \
                 previous={previous:?}"
            );
        }
    }
}

/// A random operand, with the boundary values every fifth draw.
pub(crate) fn operand(rng: &mut Rng, bits: u16, index: usize) -> u128 {
    let all = eval::mask(bits);
    let sign = 1u128 << (bits - 1);
    let random = ((u128::from(rng.next()) << 64) | u128::from(rng.next())) & all;
    match index % 25 {
        0 => 0,
        5 => 1,
        10 => all,
        15 => sign,
        20 => sign - 1,
        _ => random,
    }
}

/// Whether the reference evaluator leaves the condition undefined for some
/// 8-bit operands with every previous flag defined.
fn sometimes_undefined(rule: FlagRule, op: BinaryOp, cc: CondCode) -> bool {
    previous_states(rule).iter().any(|previous| {
        (0..256u128).step_by(3).any(|a| {
            (0..256u128).step_by(7).any(|b| {
                let tuple = eval::flags(rule, op, Some(a), Some(b), 8, previous.as_ref()).unwrap();
                eval::condition(cc, &tuple).unwrap().is_none()
            })
        })
    })
}

#[test]
fn every_x86_recipe_equals_the_flag_formula_on_all_8_bit_operands() {
    let mut rows = 0;
    let mut compared = 0;
    let mut kept = 0;
    for rule in X86_RULES {
        if rule == FlagRule::X86Shift {
            // Its flags depend on the count; see the shift test.
            assert!(X86_CODES.iter().all(|&cc| x86_recipe(rule, cc).is_none()));
            continue;
        }
        for op in operators(rule) {
            for code in X86_CODES {
                let cc = CondCode::X86(code);
                match recipe(rule, cc) {
                    Some(form) => {
                        rows += 1;
                        compared += check_condition(rule, op, cc, form);
                    }
                    None => {
                        // Kept exact. Nothing may be claimed about it.
                        kept += 1;
                    }
                }
                // A condition the evaluator can leave undefined has no
                // relational form, whatever the table says.
                if sometimes_undefined(rule, op, cc) {
                    assert!(
                        !recipe(rule, cc).is_some_and(Form::is_relational),
                        "{rule:?} {code:?}"
                    );
                }
            }
        }
    }
    // Subtract 12, Decrement 10, Add 6, Increment 6, Logic 14 for each of
    // 18 operators, SignedMultiply 12, Rotate 6 for each of 2, StoreAh 2,
    // Andn 6, Blsi 4, Blsr 4, Bzhi 4, Blsmsk 6, Bextr 12.
    assert_eq!(
        rows,
        12 + 10 + 6 + 6 + 14 * 18 + 12 + 6 * 2 + 2 + 6 + 4 + 4 + 4 + 6 + 12
    );
    assert!(kept > 0);
    assert!(compared > 10_000_000 / (RIGHT_STEP as u64), "{compared}");
}

#[test]
fn every_nzcv_recipe_equals_the_flag_formula_on_all_8_bit_operands() {
    let mut rows = 0;
    let mut compared = 0;
    for rule in NZCV_RULES {
        for op in operators(rule) {
            for code in 0..14u8 {
                for cc in [CondCode::Aarch64(code), CondCode::Arm32(code)] {
                    if let Some(form) = recipe(rule, cc) {
                        rows += 1;
                        compared += check_condition(rule, op, cc, form);
                    }
                    if sometimes_undefined(rule, op, cc) {
                        assert!(!recipe(rule, cc).is_some_and(Form::is_relational));
                    }
                }
            }
        }
    }
    // Two encodings of: Subtract 12 and Add 6 for A64 and for Arm, A64
    // logic 14, and 8, 10 and 10 codes of the three Arm logic rules, each
    // for 18 operators, and 8 codes of the rule with the shifter's carry.
    assert_eq!(rows, 2 * (2 * 12 + 2 * 6 + 18 * (14 + 8 + 10 + 10) + 8));
    assert!(compared > 10_000_000 / (RIGHT_STEP as u64), "{compared}");
    // Codes 14 and 15 are not conditions on the flags.
    assert_eq!(nzcv_recipe(FlagRule::Aarch64Subtract, 14), None);
    assert_eq!(nzcv_recipe(FlagRule::Aarch64Subtract, 15), None);
}

fn check_aarch64_signed_add(a: u128, constant: u128, bits: u16) {
    let tuple = eval::flags(
        FlagRule::Aarch64Add,
        BinaryOp::Add,
        Some(a),
        Some(constant),
        bits,
        None,
    )
    .unwrap();
    for code in 10..=13 {
        let (form, threshold) = aarch64_signed_add_recipe(code, constant, bits).unwrap();
        let expected = eval::condition(CondCode::Aarch64(code), &tuple).unwrap();
        assert_eq!(
            form_value(form, None, a, threshold, bits, None),
            expected,
            "AArch64 ADD at {bits} bits, condition {code}: a={a:#x} constant={constant:#x} \
             as {form:?} with threshold {threshold:#x}"
        );
    }
}

#[test]
fn aarch64_signed_add_recipes_equal_nzcv_for_every_8_bit_pair() {
    for a in 0..256u128 {
        for constant in 0..256u128 {
            check_aarch64_signed_add(a, constant, 8);
        }
    }
}

#[test]
fn aarch64_signed_add_recipes_handle_wide_boundaries_and_overflow() {
    let mut rng = Rng(0xa64a_ddcc);
    for bits in [32, 64] {
        let all = eval::mask(bits);
        let sign = 1u128 << (bits - 1);
        let edges = [0, 1, 2, sign - 1, sign, sign + 1, all - 1, all];
        for constant in edges {
            // Includes MAX + 1, MIN + (-1), and MIN + MIN, which sets both V and Z.
            for a in edges {
                check_aarch64_signed_add(a, constant, bits);
            }
            let threshold = 0u128.wrapping_sub(constant) & all;
            for a in [
                threshold.wrapping_sub(1) & all,
                threshold,
                threshold.wrapping_add(1) & all,
            ] {
                check_aarch64_signed_add(a, constant, bits);
            }
        }
        for index in 0..512 {
            let a = operand(&mut rng, bits, index);
            let constant = operand(&mut rng, bits, index / 5);
            check_aarch64_signed_add(a, constant, bits);
        }
    }
}

#[test]
fn aarch64_signed_add_recipes_respect_code_and_width_bounds() {
    for code in (0..10).chain(14..=u8::MAX) {
        assert_eq!(aarch64_signed_add_recipe(code, 1, 64), None);
    }
    for code in 10..=13 {
        for bits in [0, 129, u16::MAX] {
            assert_eq!(aarch64_signed_add_recipe(code, 1, bits), None);
        }
        // The reference flag evaluator supports up to 64 bits. Check the
        // recipe's wider supported boundary directly.
        assert_eq!(
            aarch64_signed_add_recipe(code, 1, 128).unwrap().1,
            u128::MAX
        );
        assert_eq!(
            aarch64_signed_add_recipe(code, 1u128 << 127, 128)
                .unwrap()
                .0,
            Form::Constant(matches!(code, 11 | 13))
        );
    }
}

#[test]
fn every_recipe_holds_on_random_wide_operands() {
    let mut rng = Rng(0x5eed_c0de);
    let mut rows = 0;
    for rule in X86_RULES.into_iter().chain(NZCV_RULES) {
        for op in operators(rule) {
            let codes: Vec<CondCode> = if rule.uses_nzcv() {
                (0..14).map(CondCode::Aarch64).collect()
            } else {
                X86_CODES.into_iter().map(CondCode::X86).collect()
            };
            for cc in codes {
                if let Some(form) = recipe(rule, cc) {
                    // The store-AH rule exists at 8 bits only.
                    if rule == FlagRule::X86StoreAh {
                        continue;
                    }
                    rows += 1;
                    check_condition_wide(rule, op, cc, form, &mut rng, 400);
                }
            }
        }
    }
    assert!(rows > 600, "{rows}");
}

#[test]
fn shift_recipes_equal_the_flag_formula_for_every_count() {
    let mut relational = 0;
    let mut undefined = 0;
    let mut previous = 0;
    for op in operators(FlagRule::X86Shift) {
        for raw in 0..256u128 {
            let count = (raw & 31) as u32;
            let states = if count == 0 {
                previous_states(FlagRule::X86Shift)
            } else {
                // A nonzero count overwrites or undefines every flag a
                // recipe reads; one defined previous state is enough.
                vec![previous_states(FlagRule::X86Shift)[0b101010]]
            };
            for code in X86_CODES {
                let cc = CondCode::X86(code);
                let form = x86_shift_recipe(op, count, 8, code);
                for state in &states {
                    let on_previous = eval::condition(cc, state.as_ref().unwrap()).unwrap();
                    for a in 0..256u128 {
                        let tuple = eval::flags(
                            FlagRule::X86Shift,
                            op,
                            Some(a),
                            Some(raw),
                            8,
                            state.as_ref(),
                        )
                        .unwrap();
                        let expected = eval::condition(cc, &tuple).unwrap();
                        match form {
                            Some(form) => assert_eq!(
                                form_value(form, Some(op), a, raw, 8, on_previous),
                                expected,
                                "{op:?} count {raw} {code:?} as {form:?}: a={a:#x}"
                            ),
                            // Kept exact: allowed whether or not defined.
                            None => {}
                        }
                    }
                }
                match form {
                    Some(Form::Undefined) => undefined += 1,
                    Some(Form::Previous) => previous += 1,
                    Some(_) => relational += 1,
                    None => {}
                }
            }
        }
    }
    // Per operator: 8 raw counts mask to zero; every other count has the
    // four result conditions.
    assert_eq!(previous, 3 * 8 * 16);
    assert_eq!(relational, 3 * 248 * 4);
    assert!(undefined > 3 * 200 * 6, "{undefined}");
    // Any other operator has no recipe.
    assert_eq!(x86_shift_recipe(BinaryOp::ShiftLeft, 1, 8, X86Cc::E), None);
    assert_eq!(x86_shift_recipe(BinaryOp::RotateLeft, 1, 8, X86Cc::E), None);

    // Wider operands, random values, every count.
    let mut rng = Rng(0x0005_41f7);
    for bits in [16u16, 32, 64] {
        let mask = if bits == 64 { 63 } else { 31 };
        for op in operators(FlagRule::X86Shift) {
            let vectors = if cfg!(debug_assertions) {
                10_000usize
            } else {
                100_000
            };
            for index in 0..vectors {
                let a = operand(&mut rng, bits, index);
                let raw = u128::from(rng.below(256));
                let count = (raw & mask) as u32;
                if count == 0 {
                    continue;
                }
                let code = X86_CODES[index % 16];
                let Some(form) = x86_shift_recipe(op, count, bits, code) else {
                    continue;
                };
                let tuple =
                    eval::flags(FlagRule::X86Shift, op, Some(a), Some(raw), bits, None).unwrap();
                assert_eq!(
                    form_value(form, Some(op), a, raw, bits, None),
                    eval::condition(CondCode::X86(code), &tuple).unwrap(),
                    "{op:?} count {raw} {code:?} at {bits} bits: a={a:#x}"
                );
            }
        }
    }
}

#[test]
fn every_flag_recipe_equals_the_flag_formula_on_all_8_bit_operands() {
    let mut rows = 0;
    for rule in X86_RULES.into_iter().chain(NZCV_RULES) {
        if rule == FlagRule::X86Shift {
            assert!(
                FLAGS
                    .iter()
                    .all(|&which| flag_recipe(rule, which).is_none())
            );
            continue;
        }
        for op in operators(rule) {
            for which in FLAGS {
                let Some(form) = flag_recipe(rule, which) else {
                    continue;
                };
                rows += 1;
                let result_op = result_op(rule, op);
                for previous in previous_states(rule) {
                    let on_previous = previous.as_ref().and_then(|previous| previous.bit(which));
                    for a in 0..256u128 {
                        for b in (0..256u128).step_by(RIGHT_STEP) {
                            let tuple =
                                eval::flags(rule, op, Some(a), Some(b), 8, previous.as_ref())
                                    .unwrap();
                            assert_eq!(
                                form_value(form, result_op, a, b, 8, on_previous),
                                tuple.bit(which),
                                "{rule:?} {op:?} {which:?} as {form:?}: a={a:#x} b={b:#x} \
                                 previous={previous:?}"
                            );
                        }
                    }
                }
            }
        }
    }
    assert!(rows > 150, "{rows}");
}

#[test]
fn undefined_flags_never_match_a_relational_form() {
    use X86Cc::{A, Ae, B, Be, E, G, Ge, L, Le, Ne, No, Np, Ns, O, P, S};
    // Intel SDM, IMUL: "The SF, ZF, AF, and PF flags are undefined."
    for cc in [E, Ne, S, Ns, P, Np, L, Ge, Le, G, Be, A] {
        assert_eq!(
            x86_recipe(FlagRule::X86SignedMultiply, cc),
            Some(Form::Undefined)
        );
    }
    // CF and OF are defined after IMUL: kept exact, not claimed.
    for cc in [O, No, B, Ae] {
        assert_eq!(x86_recipe(FlagRule::X86SignedMultiply, cc), None);
    }
    for which in [Flag::Zero, Flag::Sign, Flag::Parity, Flag::Adjust] {
        assert_eq!(
            flag_recipe(FlagRule::X86SignedMultiply, which),
            Some(Form::Undefined)
        );
    }
    // AND, OR, XOR, TEST: "The state of the AF flag is undefined."
    assert_eq!(
        flag_recipe(FlagRule::X86Logic, Flag::Adjust),
        Some(Form::Undefined)
    );
    // Shifts: OF is defined only for a count of one; AF is undefined; CF
    // is undefined for SHL and SHR when the count reaches the width.
    for op in [
        BinaryOp::X86ShiftLeft,
        BinaryOp::X86ShiftRight,
        BinaryOp::X86ShiftArithmeticRight,
    ] {
        for cc in [O, No, L, Ge, Le, G] {
            assert_eq!(x86_shift_recipe(op, 2, 32, cc), Some(Form::Undefined));
            assert_eq!(x86_shift_recipe(op, 31, 32, cc), Some(Form::Undefined));
            // With a count of one they are defined, and kept exact.
            assert_eq!(x86_shift_recipe(op, 1, 32, cc), None);
        }
        for cc in [B, Ae, Be, A] {
            let reaches = x86_shift_recipe(op, 9, 8, cc);
            if op == BinaryOp::X86ShiftArithmeticRight {
                assert_eq!(reaches, None);
            } else {
                assert_eq!(reaches, Some(Form::Undefined));
            }
            assert_eq!(x86_shift_recipe(op, 7, 8, cc), None);
        }
    }
    // A shift whose count is not a constant has no row at all.
    for cc in X86_CODES {
        assert_eq!(x86_recipe(FlagRule::X86Shift, cc), None);
    }
    // BMI: AF and PF undefined; BEXTR also leaves SF undefined.
    for rule in [
        FlagRule::X86Andn,
        FlagRule::X86Blsi,
        FlagRule::X86Blsr,
        FlagRule::X86Blsmsk,
        FlagRule::X86Bextr,
        FlagRule::X86Bzhi,
    ] {
        for cc in [P, Np] {
            assert_eq!(x86_recipe(rule, cc), Some(Form::Undefined));
        }
        assert_eq!(flag_recipe(rule, Flag::Adjust), Some(Form::Undefined));
        assert_eq!(flag_recipe(rule, Flag::Parity), Some(Form::Undefined));
    }
    for cc in [S, Ns, L, Ge, Le, G] {
        assert_eq!(x86_recipe(FlagRule::X86Bextr, cc), Some(Form::Undefined));
    }
    // Overflow and parity of a subtraction or sum have no relational form
    // here; they keep the exact condition.
    for rule in [
        FlagRule::X86Subtract,
        FlagRule::X86Add,
        FlagRule::X86Decrement,
    ] {
        for cc in [O, No, P, Np] {
            assert_eq!(x86_recipe(rule, cc), None);
        }
    }
    // Rules that add the incoming carry have no row for any condition.
    for rule in [FlagRule::X86AddCarry, FlagRule::X86SubtractBorrow] {
        assert!(X86_CODES.iter().all(|&cc| x86_recipe(rule, cc).is_none()));
    }
    for rule in [FlagRule::Aarch64AddCarry, FlagRule::Aarch64SubtractCarry] {
        assert!((0..16).all(|code| nzcv_recipe(rule, code).is_none()));
    }
    // A condition code of one architecture says nothing about the flags
    // of the other.
    assert_eq!(recipe(FlagRule::Aarch64Subtract, CondCode::X86(E)), None);
    assert_eq!(recipe(FlagRule::X86Subtract, CondCode::Aarch64(0)), None);
    assert_eq!(recipe(FlagRule::X86Subtract, CondCode::Arm32(0)), None);
    // Unsigned "below" after TEST is a constant, not undefined: CF is
    // cleared, which is defined behaviour.
    assert_eq!(
        x86_recipe(FlagRule::X86Logic, B),
        Some(Form::Constant(false))
    );
}

/// How two floating-point operands compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FloatOrder {
    Equal,
    Less,
    Greater,
    Unordered,
}

/// The definition of each relation: an ordered relation is false for
/// unordered operands and an unordered relation true.
fn float_holds(pred: FloatPred, order: FloatOrder) -> bool {
    use FloatOrder::{Equal, Greater, Less, Unordered};
    match pred {
        FloatPred::Oeq => order == Equal,
        FloatPred::Olt => order == Less,
        FloatPred::Ole => matches!(order, Less | Equal),
        FloatPred::Ogt => order == Greater,
        FloatPred::Oge => matches!(order, Greater | Equal),
        FloatPred::Ord => order != Unordered,
        FloatPred::Une => order != Equal,
        FloatPred::Ult => matches!(order, Less | Unordered),
        FloatPred::Ule => order != Greater,
        FloatPred::Ugt => matches!(order, Greater | Unordered),
        FloatPred::Uge => order != Less,
        FloatPred::Uno => order == Unordered,
    }
}

#[test]
fn float_recipes_match_the_nzcv_a_compare_produces() {
    // Arm ARM, FPCompare: equal 0110, less than 1000, greater than 0010,
    // unordered 0011, as N, Z, C, V.
    let outcomes = [
        (FloatOrder::Equal, [false, true, true, false]),
        (FloatOrder::Less, [true, false, false, false]),
        (FloatOrder::Greater, [false, false, true, false]),
        (FloatOrder::Unordered, [false, false, true, true]),
    ];
    for code in 0..14u8 {
        let pred = float_recipe(code).expect("every condition has a relation");
        for (order, [n, z, c, v]) in outcomes {
            let tuple = FlagsValue {
                n: Some(n),
                z: Some(z),
                c: Some(c),
                v: Some(v),
                ..FlagsValue::default()
            };
            assert_eq!(
                Some(float_holds(pred, order)),
                eval::condition(CondCode::Aarch64(code), &tuple).unwrap(),
                "code {code} as {pred:?} on {order:?}"
            );
        }
    }
    assert_eq!(float_recipe(14), None);
    assert_eq!(float_recipe(15), None);
    // LT must not be read as "less than": it also holds for unordered
    // operands.
    assert_eq!(float_recipe(11), Some(FloatPred::Ult));
    assert_eq!(float_recipe(4), Some(FloatPred::Olt));
}
