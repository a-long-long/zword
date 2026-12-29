//! Behind the arguments that a function set for a call stand those that it only
//! received, in the same registers, where the called function reads them (see
//! `fixtures/received_arguments`).

#[path = "common/both_answers.rs"]
mod both_answers;

/// The text of the function `name` and its status.
fn text(name: &str) -> (String, String) {
    let (answer, _) = both_answers::answers("received_arguments/aarch64.so", &[name]).remove(0);
    let field = |name: &str| answer[name].as_str().expect("a string").to_owned();
    (field("pseudocode"), field("status"))
}

/// The arguments of the last call of `callee` in `text`, or its parameters.
fn list<'a>(text: &'a str, callee: &str) -> Vec<&'a str> {
    let start = text
        .rfind(&format!("{callee}("))
        .unwrap_or_else(|| panic!("no {callee} in {text}"));
    let list = &text[start + callee.len() + 1..];
    let (mut depth, mut from, mut items) = (0, 0, Vec::new());
    for (at, letter) in list.char_indices() {
        match letter {
            '(' => depth += 1,
            ')' if depth == 0 => {
                items.push(list[from..at].trim());
                return items;
            }
            ')' => depth -= 1,
            ',' if depth == 0 => {
                items.push(list[from..at].trim());
                from = at + 1;
            }
            _ => {}
        }
    }
    panic!("{callee}: no end in {text}")
}

/// The arguments in front of the note that there are more, and whether there is
/// one.
fn list_and_note<'a>(text: &'a str, callee: &str) -> (Vec<&'a str>, bool) {
    let mut items = list(text, callee);
    let open = items.last() == Some(&"more arguments unknown */");
    if open {
        items.pop();
        let last = items.pop().expect("an argument in front of the note");
        items.push(last.trim_end_matches("/*").trim());
    }
    (items, open)
}

/// `hashes(seed, bytes, count)` calls `adds(&sum, bytes, count)` and sets only
/// the first register.
#[test]
fn what_the_function_received_goes_on_a_list() {
    let calls = [
        ("hashes", "adds"),
        ("hashes_any", "adds"),
        ("adds_next", "adds"),
        ("asks_next", "adds_next"),
        ("writes", "adds"),
    ];
    for (name, callee) in calls {
        let (text, status) = text(name);
        let passed = list(&text, callee);
        assert_eq!(passed.len(), 3, "{text}");
        assert!(!passed.concat().contains("/*"), "{text}");
        assert_eq!(passed[2], "x2", "{text}");
        assert_eq!(list(&text, name).len(), 3, "{text}");
        assert_eq!(status, "complete", "{text}");
    }
}

/// `resets_other` reads its second argument by moving it to the first register
/// for a call of its own.
#[test]
fn what_the_callee_moves_for_a_call_is_an_argument() {
    let (text, _) = text("resets_second");
    let passed = list(&text, "resets_other");
    assert_eq!(passed[1..], ["x1"], "{text}");
    assert_eq!(list(&text, "resets_second").len(), 2, "{text}");
}

/// The parameters stay as few as the call shows, and the text says nothing more.
#[track_caller]
fn passes_alone(name: &str, callee: &str, arguments: usize) {
    let (text, status) = text(name);
    let (passed, open) = list_and_note(&text, callee);
    assert_eq!((passed.len(), open), (arguments, false), "{text}");
    assert!(list(&text, name).len() <= arguments, "{text}");
    assert_eq!(status, "complete", "{text}");
}

/// `clears` reads one argument, and `resets` hands its second one on to it.
#[test]
fn what_the_callee_does_not_read_is_no_argument() {
    passes_alone("starts", "clears", 1);
    passes_alone("resets_all", "resets", 1);
}

/// `skips` reads its first argument and its third. The second has a mark, and is
/// no parameter of the function for certain.
#[test]
fn a_register_that_the_callee_leaves_out_has_a_mark() {
    let (text, _) = text("passes");
    assert_eq!(list(&text, "skips")[1..], ["/*?*/ x1", "x2"], "{text}");
}

/// `loses` calls another function on one path, which may change X2.
#[test]
fn a_list_says_that_the_callee_reads_more() {
    let (text, status) = text("loses");
    let (passed, open) = list_and_note(&text, "adds");
    assert_eq!((passed.len(), open), (2, true), "{text}");
    assert_eq!(status, "partial", "{text}");
}

/// A register that the callee stores in its own frame is no certain argument, nor
/// is one behind it: it can be kept for `va_arg`, all of them (`totals`) or the
/// one that is needed (`opens`), and code that is not optimized puts everything
/// there.
#[test]
fn what_the_callee_stores_in_its_frame_is_not_shown() {
    passes_alone("asks_puts_away", "puts_away", 1);
    passes_alone("wraps_all", "wraps", 1);
    passes_alone("nothing", "totals", 1);
    passes_alone("opens_two", "opens", 2);
    passes_alone("asks_late", "late", 2);
}

/// `spills` computes with its second and third argument before it keeps them in
/// its frame over a call. A variable argument is stored first.
#[test]
fn an_argument_that_is_kept_over_a_call_is_shown() {
    let (text, status) = text("asks_spills");
    let passed = list(&text, "spills");
    assert_eq!(passed[1..], ["x1", "x2"], "{text}");
    assert_eq!(list(&text, "asks_spills").len(), 3, "{text}");
    assert_eq!(status, "complete", "{text}");
}

/// `fails(kind, more)` reads `more` where `kind` is not zero. `asks_fails` passes
/// zero and leaves the second register alone, so neither it nor the function that
/// calls it has a second parameter.
#[test]
fn a_register_behind_a_number_is_not_shown() {
    passes_alone("asks_fails", "fails", 1);
    passes_alone("asks_twice", "asks_fails", 1);
}

/// `takes(to, from, kind, more)` reads `more` for one kind. `asks_kind(from, kind)`
/// moves both that it received and has no third parameter, so what stands in the
/// fourth register is none either. Nor does `hands_kind` show one to a caller.
#[test]
fn a_register_behind_one_that_is_not_used_is_not_shown() {
    let (text, status) = text("asks_kind");
    let (passed, open) = list_and_note(&text, "takes");
    assert_eq!((passed.len(), open), (3, false), "{text}");
    assert_eq!(list(&text, "asks_kind").len(), 2, "{text}");
    assert_eq!(status, "complete", "{text}");
    passes_alone("asks_hands_kind", "hands_kind", 2);
}

/// `sums` reads X3 in a loop that sets it at its end, and does not use it in the
/// first turn. It has one parameter.
#[test]
fn a_variable_without_a_first_value_is_no_argument() {
    passes_alone("asks_sums", "sums", 1);
}

/// `moves_to` makes a system call. The lift lists six registers for one, and this
/// one takes three. In `counts` the registers reach it on one of two paths as
/// they were received.
#[test]
fn what_only_a_system_call_takes_is_not_shown() {
    passes_alone("moves_all", "moves_to", 1);
    passes_alone("asks_counts", "counts", 1);
}

/// `saves_state` stores all argument registers, whatever they hold.
#[test]
fn a_function_that_saves_all_registers_shows_no_argument() {
    passes_alone("asks_saves_state", "saves_state", 1);
}

/// The third argument is the second word of what `cuts` returned. It is no
/// argument that the function received, and the list still ends in front of it.
#[test]
fn a_second_result_is_not_looked_for() {
    let (text, _) = text("measures");
    let (passed, open) = list_and_note(&text, "adds");
    assert_eq!((passed.len(), open), (2, false), "{text}");
}
