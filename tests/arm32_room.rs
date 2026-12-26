//! Pushes of ARM32 code that only make room on the stack (`made_room`): `push
//! {r3, lr}` keeps the stack pointer a multiple of eight, and the function has
//! no fourth parameter for that.

#[path = "common/both_answers.rs"]
mod both_answers;

/// The argument registers the header of `name` names, without those it only
/// hands on to a call that may not take them (`/*?*/`).
fn parameters(text: &str, name: &str) -> Vec<String> {
    let start = format!(" {name}(");
    let header = text
        .lines()
        .find(|line| line.contains(&start) && line.ends_with('{'))
        .unwrap_or_else(|| panic!("no header of {name} in {text}"));
    let registers = (0..4).map(|number| format!("arm_r{number}"));
    registers
        .filter(|register| {
            let mut listed = header.split(['(', ',']);
            listed.any(|one| one.contains(register.as_str()) && !one.contains("/*?*/"))
        })
        .collect()
}

#[test]
fn a_push_that_only_makes_room_is_no_parameter() {
    // Each with the number of its parameters, from R0. The callers hand on what
    // the function they call reads.
    let functions = [
        ("call", 0),
        ("jump", 0),
        ("jump_with_three", 0),
        ("leave_early", 0),
        ("three_words", 0),
        ("through_pointer", 1),
        ("mixed", 2),
        ("calls_three_words", 0),
        ("calls_through_pointer", 1),
        ("calls_call", 0),
        ("calls_mixed", 2),
        ("calls_jump", 0),
        ("calls_jump_with_three", 0),
        ("jump_with_four", 4),
        ("calls_jump_with_four", 4),
        ("read_back", 4),
        ("calls_read_back", 4),
        ("pointer_below", 4),
        ("calls_pointer_below", 4),
        ("on_the_stack", 4),
        // The fourth one has a mark (below).
        ("calls_on_the_stack", 3),
        ("put_back", 3),
        ("returned", 1),
        ("variadic", 4),
        ("variadic_of_two", 4),
        ("calls_variadic_of_two", 4),
        ("block", 4),
        ("calls_block", 4),
    ];
    let mut wrong = Vec::new();
    for file in ["room.arm", "room.thumb", "room.soft"] {
        let names = functions.map(|(name, _)| name);
        let answers = both_answers::answers(&format!("made_room/{file}"), &names);
        for ((name, count), (answer, reasons)) in functions.iter().zip(&answers) {
            let text = answer["pseudocode"].as_str().unwrap();
            let named = text.contains("the stack-alignment push");
            let makes_room = (*count < 2 && *name != "returned" || *name == "mixed")
                && !name.starts_with("calls_");
            if parameters(text, name).len() != *count || named != makes_room {
                wrong.push(format!("{file} {name}: {reasons:?} {text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `on_the_stack` pushes R3 for `takes_five`, which looks like a push that makes
/// room: the callers pass it with a mark, in the call and in the header. Where
/// the code has the word back for a use, it is an argument like any other.
#[test]
fn a_pushed_word_that_a_call_may_take_is_marked_at_the_callers() {
    let first = "/*?*/ arm_r0, /*?*/ arm_r1, /*?*/ arm_r2, arm_r3";
    let calls = [
        ("calls_on_the_stack", "arm_r0, arm_r1, arm_r2, /*?*/ arm_r3"),
        ("calls_jump_with_four", first),
        ("calls_read_back", first),
    ];
    for file in ["room.arm", "room.thumb", "room.soft"] {
        let answers =
            both_answers::answers(&format!("made_room/{file}"), &calls.map(|(name, _)| name));
        for ((name, list), (answer, reasons)) in calls.iter().zip(&answers) {
            let text = answer["pseudocode"].as_str().unwrap();
            let callee = name.strip_prefix("calls_").unwrap();
            assert!(
                text.contains(&format!(" {callee}({list})")),
                "{file} {name}: {reasons:?} {text}"
            );
            let header = text
                .lines()
                .find(|line| line.contains(&format!(" {name}(")));
            let last = header.unwrap().rsplit(',').next().unwrap();
            assert!(last.contains("arm_r3"), "{file} {name}: {text}");
            assert_eq!(
                last.contains("/*?*/"),
                *name == "calls_on_the_stack",
                "{file} {name}: {text}"
            );
        }
    }
}

#[test]
fn what_a_push_for_room_leaves_reaches_only_a_callee_that_reads_it() {
    let calls = [
        ("jump_with_three", "takes_three("),
        ("jump_with_four", "takes_four("),
        ("put_back", "takes_three("),
        ("on_the_stack", "takes_five("),
    ];
    for file in ["room.arm", "room.thumb", "room.soft"] {
        let answers =
            both_answers::answers(&format!("made_room/{file}"), &calls.map(|(name, _)| name));
        for ((name, callee), (answer, reasons)) in calls.iter().zip(&answers) {
            let text = answer["pseudocode"].as_str().unwrap();
            let call = text.lines().find(|line| {
                line.contains(callee) && !line.ends_with('{') && !line.starts_with("//")
            });
            let last = match *name {
                "jump_with_three" => ", 2, 3)",
                "jump_with_four" => "1, 2, 3, arm_r3)",
                "put_back" => "1, 2, arm_r2)",
                _ => "1, arm_r0, arm_r1, arm_r2, /*?*/ arm_r3)",
            };
            assert!(
                call.is_some_and(|call| call.contains(last)),
                "{file} {name}: {reasons:?} {text}"
            );
        }
    }
}
