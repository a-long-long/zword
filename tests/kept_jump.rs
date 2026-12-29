//! Jumps to functions that return nothing, with a value in the result register in
//! front of them (`tests/fixtures/kept_jump`). Where the code behind the jump may
//! leave the register alone, that value can be the result: the text shows the call
//! as the result, as it did up to 0.2.6, and does not say that nothing is returned.
//! `decompile` and a sweep answer alike.

#[path = "common/both_answers.rs"]
mod both_answers;

/// The line that declares the function, and the text.
fn texts<const N: usize>(file: &str, names: [&str; N]) -> [(String, String); N] {
    let found = both_answers::answers(file, &names);
    let texts: Vec<_> = (found.into_iter())
        .map(|(answer, _)| {
            let text = answer["pseudocode"].as_str().expect("a text").to_owned();
            let declared = text.lines().find(|line| line.ends_with(") {"));
            (declared.expect("a declaration").to_owned(), text)
        })
        .collect();
    let Ok(texts) = texts.try_into() else {
        panic!("an answer for each name");
    };
    texts
}

const LINUX: &str = "kept_jump/jumps.x64";
const WINDOWS: &str = "kept_jump/jumps.pe";

fn the_call_is_shown_as_the_result<const N: usize>(file: &str, names: [&str; N]) {
    for (name, (declared, text)) in names.iter().zip(texts(file, names)) {
        assert!(!declared.starts_with("void "), "{name}: {text}");
        assert!(!text.contains("returns nothing"), "{name}: {text}");
        let mut jumps = text.lines().filter(|line| line.contains("/* tail call"));
        assert!(
            jumps.all(|line| line.trim_start().starts_with("return ")),
            "{name}: {text}"
        );
        assert!(text.contains("/* tail call"), "{name}: {text}");
    }
}

#[test]
fn a_value_in_front_of_such_a_jump_is_not_denied() {
    the_call_is_shown_as_the_result(
        LINUX,
        [
            "number",
            "number_by_stub",
            "argument_in_front",
            "word_in_front",
            "result_in_front",
            "either_number",
            "number_on_one_path",
            "pair_in_front",
            "byte_in_front",
        ],
    );
    the_call_is_shown_as_the_result(WINDOWS, ["number", "word_in_front"]);
}

/// Nor where the function has no return instruction, or where what is in front of
/// the jump is only what an earlier call left: the text does not tell the two apart.
#[test]
fn nor_where_the_text_cannot_tell_whether_there_is_one() {
    the_call_is_shown_as_the_result(LINUX, ["number_beside_a_jump", "leftover_in_front"]);
    the_call_is_shown_as_the_result(LINUX, ["result_behind"]);
}

/// The code behind the jump is not asked what becomes of XMM0.
#[test]
fn nor_in_a_function_that_returns_a_floating_point_number() {
    the_call_is_shown_as_the_result(LINUX, ["double_in_front", "number_beside_a_double"]);
}

#[test]
fn a_value_that_is_lost_behind_the_jump_is_no_result() {
    for file in [LINUX, WINDOWS] {
        let [(declared, text)] = texts(file, ["number_lost"]);
        assert!(!declared.starts_with("void "), "{text}");
        assert!(text.contains("; return; /* tail call */"), "{text}");
        assert!(text.contains(" returns nothing */"), "{text}");
    }
}

/// The register was used to copy a word, and no way out returns anything.
#[test]
fn a_function_that_returns_nothing_does_not_get_a_result() {
    for (declared, text) in texts(LINUX, ["word_copied", "word_copied_or_not"]) {
        assert!(declared.starts_with("void "), "{text}");
        assert!(!text.contains("return "), "{text}");
    }
}
