//! Results that only one path of a function sets
//! (`tests/fixtures/dropped_results`), and functions without a result that
//! leave a value in the register of one. `decompile` and a sweep answer alike.

#[path = "common/both_answers.rs"]
mod both_answers;

/// Why a function with such a result is `partial`.
const ON_ONE_PATH: &str = "only some paths set the value returned";

/// The answer for one function.
struct Shown {
    status: String,
    reasons: Vec<String>,
    header: String,
    /// The lines behind the header.
    body: Vec<String>,
    /// All of it, to print.
    context: String,
}

impl Shown {
    fn is_void(&self) -> bool {
        self.header.starts_with("void ")
    }

    /// The returns that hand back a value, without `return` and the semicolon,
    /// each with the comment behind it.
    fn returned(&self) -> Vec<(&str, &str)> {
        let returns = self.body.iter().filter_map(|line| {
            let (_, rest) = line.split_once("return ")?;
            let (value, comment) = rest.split_once("/*").unwrap_or((rest, ""));
            let comment = comment.trim_end().trim_end_matches("*/");
            Some((value.trim().trim_end_matches(';'), comment.trim()))
        });
        returns.collect()
    }
}

fn shown(file: &str, names: &[&str]) -> Vec<Shown> {
    let answers = both_answers::answers(&format!("dropped_results/{file}"), names);
    let shown = names.iter().zip(answers).map(|(name, (answer, reasons))| {
        let text = answer["pseudocode"].as_str().unwrap();
        let status = answer["status"].as_str().unwrap().to_owned();
        let context = format!("{file} {name}, {status} {reasons:?}: {text}");
        let header = text
            .lines()
            .find(|line| line.contains(&format!("{name}(")) && line.ends_with('{'))
            .unwrap_or_else(|| panic!("no signature: {context}"));
        let (_, body) = text.split_once(header).unwrap();
        Shown {
            status,
            reasons,
            header: header.to_owned(),
            body: body.lines().map(|line| line.trim().to_owned()).collect(),
            context,
        }
    });
    shown.collect()
}

/// `area_if_even` is the shape of the report: `mov rax, rdx; imul rax, rdi` on
/// one path, nothing on the other.
#[test]
fn a_product_that_one_path_computes_is_shown() {
    let [shown] = &shown("shapes.x64", &["area_if_even"])[..] else {
        unreachable!()
    };
    let context = &shown.context;
    assert!(!shown.is_void(), "{context}");
    let product = |line: &String| line.contains("rdx * rdi") || line.contains("rdi * rdx");
    assert!(shown.body.iter().any(product), "{context}");
    assert_eq!(shown.status, "partial", "{context}");
}

/// One path of each computes the result, and the other leaves RAX as it came.
/// The text shows the value and says so, and the function is never `complete`:
/// a value that was thrown away can look the same.
#[test]
fn a_result_that_one_path_sets_is_shown() {
    let names = ["loaded", "stored_too"];
    let shapes = ["area_if_even", "last_of_list", "end_of_chain"];
    let shapes = shown("shapes.x64", &shapes);
    for shown in shown("one_path.x64", &names).iter().chain(&shapes) {
        let context = &shown.context;
        assert_eq!(shown.status, "partial", "{context}");
        let reason = |reason: &String| reason.contains(ON_ONE_PATH);
        assert!(shown.reasons.iter().any(reason), "{context}");
        assert!(!shown.is_void(), "{context}");
        // The comment stands where the register may be as it came.
        let left = "rax as the function received it";
        let returned = shown.returned();
        let said = shown.body.iter().any(|line| line.contains(left));
        assert!(said && !returned.is_empty(), "{context}");
    }
}

/// Their callers take what they return, or hand it on.
#[test]
fn a_caller_gets_the_result() {
    let [uses, hands_on] = &shown("one_path.x64", &["uses_loaded", "hands_on"])[..] else {
        unreachable!()
    };
    for shown in [uses, hands_on] {
        let context = &shown.context;
        assert_eq!(shown.status, "complete", "{context}");
        assert!(!shown.is_void(), "{context}");
        let calls = shown.body.iter().filter(|line| line.contains("loaded("));
        assert_eq!(calls.count(), 1, "{context}");
    }
    let [(value, _)] = hands_on.returned()[..] else {
        panic!("{}", hands_on.context)
    };
    assert!(value.starts_with("loaded("), "{}", hands_on.context);
}

/// A read of a device whose value is thrown away has the instructions of
/// `loaded`. The text is the same, and true for both: it says what stands in
/// RAX on either path.
#[test]
fn a_read_for_its_effect_looks_like_a_result() {
    let [loaded, device] = &shown("one_path.x64", &["loaded", "reads_a_device"])[..] else {
        unreachable!()
    };
    assert_eq!(loaded.returned(), device.returned(), "{}", device.context);
    assert_eq!(loaded.status, device.status, "{}", device.context);
}

/// These return nothing. What one path leaves in RAX was needed for something
/// else, or came with an instruction that does more.
#[test]
fn a_value_that_was_thrown_away_is_no_result() {
    let of_c = ["copies", "swaps", "compares_and_swaps", "calls"];
    let shapes = ["call_in_a_loop", "fills", "doubles", "adds_and_drops"];
    for shown in shown("one_path.x64", &of_c)
        .iter()
        .chain(&shown("shapes.x64", &shapes))
    {
        let context = &shown.context;
        assert_eq!(shown.status, "complete", "{context}");
        assert!(shown.is_void(), "{context}");
        assert!(shown.returned().is_empty(), "{context}");
    }
}

/// The loop of `call_in_a_loop` with a result of its own behind it.
#[test]
fn a_result_behind_such_a_loop_is_shown() {
    let shown = &shown("shapes.x64", &["call_in_a_loop_counted"])[0];
    let context = &shown.context;
    assert_eq!(shown.status, "complete", "{context}");
    assert!(!shown.is_void(), "{context}");
    // Zero without a round, and the sum behind the loop.
    let [(none, _), (sum, _)] = shown.returned()[..] else {
        panic!("{context}")
    };
    assert_eq!(none, "0", "{context}");
    assert!(context.contains(&format!("{sum} = {sum} + ")), "{context}");
}

/// The rule is one of RAX. Behind the calls of `kept_or_called` nobody knows what
/// XMM0 holds, and one path leaves that as it came as well: no result.
#[test]
fn a_value_kept_over_a_call_is_the_result_and_not_xmm0() {
    let shown = &shown("shapes.x64", &["kept_or_called"])[0];
    let context = &shown.context;
    assert_eq!(shown.status, "partial", "{context}");
    assert!(shown.header.starts_with("uint64_t "), "{context}");
    assert!(!context.contains("xmm0"), "{context}");
    // The note stands where RAX is as it came, and nowhere else.
    let returns = || shown.body.iter().filter(|line| line.contains("return "));
    let note = "/* rax as the function received it */";
    for line in returns() {
        assert_eq!(
            line.ends_with(note),
            line.contains("return rax;"),
            "{context}"
        );
        assert!(!line.contains("on one path"), "{context}");
    }
    for value in ["return rax;", "return moves("] {
        assert!(returns().any(|line| line.contains(value)), "{context}");
    }
}

/// A return of two registers shows both anyway, and what RAX is on that path. It is
/// as complete as without the rule.
#[test]
fn a_pair_that_one_path_leaves_open_stays_as_it_was() {
    let shown = &shown("shapes.x64", &["pair_or_none"])[0];
    let context = &shown.context;
    assert_eq!(shown.status, "complete", "{context}");
    assert!(context.contains("return zw_pair("), "{context}");
    assert!(context.contains("v1 = rax;"), "{context}");
    assert!(
        !context.contains("as the function received it */"),
        "{context}"
    );
}

/// `free` returns nothing. What it left in RAX is no result of its callers, on
/// a path of its own, in a join with the other two or behind a jump to it.
#[test]
fn what_a_called_function_left_is_no_result() {
    let names = ["loads_or_frees", "loads_frees_or_leaves", "loads_or_jumps"];
    let shown = shown("shapes.x64", &names);
    for shown in &shown {
        let context = &shown.context;
        for (value, _) in shown.returned() {
            assert!(!value.contains("free("), "{context}");
            assert!(!value.contains("unknown_"), "{context}");
        }
        let calls = |line: &&String| line.starts_with("free(");
        assert_eq!(shown.body.iter().filter(calls).count(), 1, "{context}");
    }
    // The value of the other path is still there.
    let [first, _, last] = &shown[..] else {
        unreachable!()
    };
    for shown in [first, last] {
        assert!(!shown.returned().is_empty(), "{}", shown.context);
    }
    assert_eq!(last.status, "partial", "{}", last.context);
}
