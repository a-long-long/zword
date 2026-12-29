//! Values that stay in RAX over calls of functions that leave it alone
//! (`tests/fixtures/kept_rax`). Behind such a call the text shows what the
//! caller had there, and no result of the callee. `decompile` and a sweep
//! answer alike.

#[path = "common/both_answers.rs"]
mod both_answers;

const FILE: &str = "kept_rax/kept.x64";

/// The answer for one function.
struct Shown {
    status: String,
    header: String,
    /// The statements behind the header, without a comment.
    body: Vec<String>,
    /// The registers that the header marks, each with the reason.
    marked: Vec<(String, String)>,
    /// All of it, to print.
    context: String,
}

impl Shown {
    /// What the statement `return` hands back, wherever there is one.
    fn returned(&self) -> Vec<&str> {
        let statements = self.body.iter();
        let values =
            statements.filter_map(|line| line.split_once("return ").map(|(_, value)| value));
        values.map(|value| value.trim_end_matches(';')).collect()
    }

    /// The statements that use what a function of the file returns.
    fn results(&self) -> Vec<&String> {
        let uses = |line: &&String| {
            let line = line.replace("(uint64_t)", "").replace("(uint32_t)", "");
            line.contains("return sub_") || line.contains("= sub_") || line.contains("(sub_")
        };
        self.body.iter().filter(uses).collect()
    }
}

fn shown(names: &[&str]) -> Vec<Shown> {
    let answers = both_answers::answers(FILE, names);
    let shown = names.iter().zip(answers).map(|(name, (answer, reasons))| {
        let text = answer["pseudocode"].as_str().unwrap();
        let status = answer["status"].as_str().unwrap().to_owned();
        let context = format!("{name}, {status} {reasons:?}: {text}");
        let header = text
            .lines()
            .find(|line| line.contains(&format!("{name}(")) && line.ends_with('{'))
            .unwrap_or_else(|| panic!("no signature: {context}"));
        let (_, body) = text.split_once(header).unwrap();
        let statement = |line: &str| line.split("/*").next().unwrap().trim().to_owned();
        let marked = answer["decompilation"]["confidence"]["uncertain_parameters"].as_array();
        let marked = marked.into_iter().flatten().map(|one| {
            let word = |key: &str| one[key].as_str().unwrap().to_owned();
            (word("register"), word("reason"))
        });
        Shown {
            marked: marked.collect(),
            status,
            header: header.to_owned(),
            body: body.lines().map(statement).collect(),
            context,
        }
    });
    shown.collect()
}

/// `mov rax, rsi; call fifth; ret`: nothing that the call runs writes RAX, so
/// the function returns its second argument. `over_forty` calls more functions
/// than the texts of which are looked at: the code of each says it.
#[test]
fn an_argument_kept_over_a_call_is_returned() {
    let names = [
        "kept_over_one",
        "kept_over_five",
        "kept_over_two_calls",
        "kept_narrow",
        "over_keeps",
        "over_jumps",
        "over_forty",
    ];
    for shown in shown(&names) {
        let context = &shown.context;
        assert_eq!(shown.status, "complete", "{context}");
        assert_eq!(shown.returned(), ["rsi"], "{context}");
        assert!(shown.results().is_empty(), "{context}");
    }
    // `mov rax, rsi` is in front of the loop, and the call in it.
    let shown = &shown(&["kept_in_a_loop"])[0];
    let context = &shown.context;
    let returned = shown.returned();
    assert_eq!(returned.len(), 1, "{context}");
    let set = format!("{} = rsi;", returned[0]);
    let set: Vec<_> = shown
        .body
        .iter()
        .filter(|line| line.ends_with(&set))
        .collect();
    assert_eq!(set.len(), 1, "{context}");
    let writes = format!("{} = ", returned[0]);
    let writes = shown.body.iter().filter(|line| line.contains(&writes));
    assert_eq!(writes.count(), 1, "{context}");
    assert!(shown.results().is_empty(), "{context}");
}

/// The value is computed in front of the call, or read behind it: as a pointer,
/// and as a number for a callee that takes a floating-point value, whose own
/// text is partial.
#[test]
fn a_value_kept_over_a_call_is_used_behind_it() {
    for shown in shown(&["computed_before", "swapped", "counted"]) {
        assert!(shown.results().is_empty(), "{}", shown.context);
    }
    let shown = &shown(&["swapped"])[0];
    let places = shown.body.iter().filter(|line| line.contains("(rsi"));
    assert_eq!(places.count(), 3, "{}", shown.context);
}

/// The value goes into another register behind the call, and the next call takes
/// it from there.
#[test]
fn a_value_kept_over_a_call_is_an_argument_of_the_next() {
    let shown = &shown(&["formatted"])[0];
    let context = &shown.context;
    assert_eq!(shown.status, "complete", "{context}");
    // `format(&writer, object, way, 0, way[2])`.
    let calls = shown.body.iter().filter(|line| line.contains(", rdi, "));
    assert_eq!(calls.count(), 1, "{context}");
    assert!(
        !shown.body.iter().any(|line| line.contains("= sub_")),
        "{context}"
    );
}

/// A function that has nothing of its own in RAX still returns nothing.
#[test]
fn a_function_without_a_value_there_returns_nothing() {
    let shown = &shown(&["nothing_twice"])[0];
    assert!(shown.header.starts_with("void "), "{}", shown.context);
    assert!(shown.returned().is_empty(), "{}", shown.context);
}

/// The callee writes AL, or RAX on one of its paths, calls itself, or ends in a
/// function that was not read, or the call goes to one: that RAX holds what was
/// there in front is not known. No compiler counts on it.
#[test]
fn a_callee_that_may_write_the_register_does_not_keep_it() {
    for shown in shown(&["over_sets_al", "over_leaves", "over_import", "over_pointer"]) {
        let returned = shown.returned();
        assert_eq!(returned.len(), 1, "{}", shown.context);
        assert!(returned[0].contains('('), "{}", shown.context);
    }
    for shown in shown(&["over_on_one_path", "over_circle"]) {
        assert!(!shown.returned().contains(&"rsi"), "{}", shown.context);
    }
}

/// One path hands back the argument, the other the result of its call.
#[test]
fn each_path_returns_its_own_value() {
    let shown = &shown(&["on_two_ways"])[0];
    let returned = shown.returned();
    assert_eq!(returned.len(), 2, "{}", shown.context);
    let argument = returned.iter().filter(|value| **value == "rsi").count();
    assert_eq!(argument, 1, "{}", shown.context);
    assert_eq!(shown.results().len(), 1, "{}", shown.context);
}

/// The function returns an argument that it reads, behind the call, from the
/// register it came in. The callee keeps that, and so do all the functions that
/// are called below it, on more levels than the graph of the caller looks at.
#[test]
fn an_argument_is_read_behind_a_deep_call() {
    let expected: [(&str, &[&str]); 3] = [
        ("constructed", &["rdi"]),
        ("behind_deep", &["rsi"]),
        ("both_behind", &["rsi * rdx", "rdx * rsi"]),
    ];
    for ((_, values), shown) in expected.iter().zip(shown(&expected.map(|(name, _)| name))) {
        let context = &shown.context;
        assert_eq!(shown.status, "complete", "{context}");
        let returned = shown.returned();
        assert_eq!(returned.len(), 1, "{context}");
        assert!(values.contains(&returned[0]), "{context}");
    }
}

/// One path has RSI from in front of a call that leaves it alone, and the other
/// sets it for what follows: a store, and another call. A callee whose code reads
/// RSI gets it. For one whose code does not, and for one of another file, nothing
/// says that it takes an argument there, and none is shown.
#[test]
fn a_register_held_over_a_call_on_one_path_is_an_argument_if_it_is_read() {
    let names = ["two_ways_one", "two_ways_two", "two_ways_import"];
    for (name, shown) in names.iter().zip(shown(&names)) {
        let context = &shown.context;
        let is_call = |line: &&String| line.contains("sub_") || line.contains("outside(");
        let calls: Vec<_> = shown.body.iter().filter(is_call).collect();
        assert_eq!(calls.len(), 2, "{context}");
        assert_eq!(
            calls[1].contains(", "),
            *name == "two_ways_two",
            "{context}"
        );
        // The store has the value of both paths.
        assert!(!context.contains("unknown_rsi"), "{context}");
    }
}

/// Below the callee the register is written, or it is not known what happens
/// to it: a function that calls itself, one of another file, and one behind a
/// pointer. The function returns what was left there, so it is not `void`, and
/// the text says that the value is not known.
#[test]
fn what_a_deep_call_may_have_changed_is_not_known() {
    let names = [
        "behind_counts",
        "behind_circle",
        "behind_import",
        "behind_pointer",
    ];
    for shown in shown(&names) {
        let context = &shown.context;
        assert_eq!(shown.status, "partial", "{context}");
        assert!(!shown.header.starts_with("void "), "{context}");
        let returned = shown.returned();
        assert_eq!(returned.len(), 1, "{context}");
        assert!(returned[0].contains("unknown_rcx"), "{context}");
    }
}

/// Behind a call that leaves R8 alone the function stores it, and does nothing else
/// with it. That may be its fifth argument, or what happened to be there: a byte
/// of padding, or a register pushed to align the stack. The header has it, with
/// the mark, and the text names it where it is stored.
#[test]
fn a_register_only_stored_behind_a_call_is_marked() {
    let places = ["rsi", "rdx", "rcx"].map(|name| (name, "position"));
    let shown_all = shown(&["fifth_stored", "padding", "aligned"]);
    for (shown, name) in shown_all.iter().zip(["r8", "r8", "r9"]) {
        let context = &shown.context;
        let (last, before) = shown.marked.split_last().expect(context);
        assert_eq!(last, &(name.to_owned(), "stored".to_owned()), "{context}");
        assert!(
            before.iter().all(|(_, reason)| reason == "position"),
            "{context}"
        );
        let mark = format!("/*?*/ uint64_t {name}");
        assert!(shown.header.contains(&mark), "{context}");
        let named = |line: &&String| {
            line.contains(&format!("= {name}")) || line.contains(&format!("){name}"))
        };
        assert!(shown.body.iter().any(|line| named(&line)), "{context}");
    }
    let stored = &shown_all[0];
    assert_eq!(stored.status, "complete", "{}", stored.context);
    let before: Vec<_> = stored.marked.iter().take(3).collect();
    let before: Vec<_> = before
        .iter()
        .map(|(name, reason)| (&**name, &**reason))
        .collect();
    assert_eq!(before, places, "{}", stored.context);
}

/// An address, a result, a comparison, a calculation and an argument are uses that
/// only an argument has. So is a store in front of the call.
#[test]
fn a_register_with_another_use_behind_a_call_is_a_parameter() {
    let names = [
        "fifth_read",
        "fifth_returned",
        "fifth_compared",
        "fifth_added",
        "fifth_passed",
        "fifth_first",
    ];
    for shown in shown(&names) {
        let context = &shown.context;
        assert!(shown.marked.is_empty(), "{context}");
        assert!(shown.header.contains("r8) {"), "{context}");
        assert!(!shown.header.contains("/*?*/"), "{context}");
    }
}

/// A caller that sets the marked register in front of the call shows it there.
#[test]
fn a_caller_passes_the_marked_register() {
    let shown = shown(&["calls_with_five", "calls_with_one"]);
    let call = |shown: &Shown| {
        let context = shown.context.lines();
        let mut calls =
            context.filter(|line| line.contains("fifth_stored(") || line.contains("sub_"));
        calls
            .next_back()
            .unwrap_or_else(|| panic!("{}", shown.context))
            .to_owned()
    };
    let five = call(&shown[0]);
    assert!(
        five.contains(", 0xb, 0xc, 0xd, 0xe)"),
        "{}",
        shown[0].context
    );
    assert!(!call(&shown[1]).contains("r8"), "{}", shown[1].context);
}
