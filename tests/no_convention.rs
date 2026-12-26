//! Code of a processor whose calling convention this program does not know.
//! What it uses its registers for is not known, and the text says so. The code
//! and how it is built is in tests/fixtures/no_convention.

#[path = "common/both_answers.rs"]
mod both_answers;

/// `int add3(int a, int b, int c)` makes its result with four instructions, and
/// none of them is in a text that shows no result.
#[test]
fn a_function_with_parameters_and_a_result_is_not_an_empty_one() {
    let found = both_answers::answers("no_convention/r5900.elf", &["add3", "nothing"]);
    let [(add3, reasons), (nothing, none)] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!(add3["status"], "partial", "{add3}");
    let expected = "the calling convention of this code is not known: parameters and a result are \
                    not shown";
    assert!(
        reasons.iter().any(|reason| reason == expected),
        "{reasons:?}"
    );

    assert_eq!(nothing["status"], "complete", "{none:?} {nothing}");
    assert_eq!(nothing["pseudocode"], "void nothing() {\n}\n", "{nothing}");
}
