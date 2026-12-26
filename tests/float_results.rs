//! Functions that leave a value in RAX and one in XMM0
//! (`tests/fixtures/float_results`): the pseudocode returns the one their
//! callers read, and says so where XMM1 may hold a second half. `decompile`
//! and a sweep answer alike.

#[path = "common/both_answers.rs"]
mod both_answers;

const READ: &str = "a caller reads a floating-point result in xmm0, which is not shown";
const REASON: &str = "xmm1 may hold the second half of the floating-point result";
const BESIDE: &str = "a value the function wrote is left in rax beside the floating-point result";
const LEFT: &str = "floating-point return value is not rendered";
/// A value in XMM0 at a call whose callee nothing declares.
const ARGUMENT: &str = "floating-point call argument is not rendered";

/// The header of the function and the reasons an answer gives, in one string
/// to print.
fn header(name: &str, answer: &serde_json::Value, reasons: &[String]) -> (String, String) {
    let text = answer["pseudocode"].as_str().unwrap();
    let context = format!("{name} {} {reasons:?}: {text}", answer["status"]);
    let line = text
        .lines()
        .find(|line| line.contains(&format!("{name}(")) && line.ends_with('{'))
        .unwrap_or_else(|| panic!("no signature: {context}"));
    (line.to_owned(), context)
}

const DOUBLE: &str = "/*double*/ uint64_t ";
const FLOAT: &str = "/*float*/ uint32_t ";
const INTEGER: &str = "uint64_t ";

/// The functions whose result is not of the type given, or that are not
/// complete, or not partial for the reason given, in the files.
fn unlike(files: &[&str], functions: &[(&str, &str, Option<&str>)]) -> Vec<String> {
    let mut wrong = Vec::new();
    let names: Vec<&str> = functions.iter().map(|function| function.0).collect();
    for file in files {
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        for (&(name, returns, open), (answer, reasons)) in functions.iter().zip(&answers) {
            let (line, context) = header(name, answer, reasons);
            let given = |reason: &str| reasons.iter().any(|given| given.contains(reason));
            let status = if open.is_some() {
                "partial"
            } else {
                "complete"
            };
            let known = [READ, REASON, BESIDE, ARGUMENT];
            if !line.starts_with(returns)
                || answer["status"] != status
                || known.iter().any(|&one| given(one) != (open == Some(one)))
                || open.is_some_and(|open| !given(open))
            {
                wrong.push(format!("{file}, not {returns}{status} {open:?}: {context}"));
            }
        }
    }
    wrong
}

fn expect(files: &[&str], functions: &[(&str, &str, Option<&str>)]) {
    let wrong = unlike(files, functions);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

const BOTH_FILES: [&str; 2] = ["float_results.x64", "float_results_plt.x64"];

/// `struct { double value; long count; }` comes back in XMM0 and RAX. Callers
/// that use one half do not show the other, so the function says that there may
/// be one, whichever half they use.
#[test]
fn an_integer_beside_the_value_is_said_to_be_a_possible_part_of_the_result() {
    for order in ["measured", "counted"] {
        for end in ["", "_inner"] {
            let names = ["value", "count", "pair"].map(|half| format!("{order}_{half}{end}"));
            expect(
                &BOTH_FILES,
                &[
                    (&names[0], DOUBLE, Some(BESIDE)),
                    (&names[1], INTEGER, Some(LEFT)),
                    (&names[2], INTEGER, Some(READ)),
                ],
            );
        }
    }
    expect(
        &BOTH_FILES,
        &[
            ("measured_zero", DOUBLE, Some(BESIDE)),
            // AL is zero for a call here, and the check of a stack protector
            // is there for its flags.
            ("traced", DOUBLE, None),
        ],
    );
}

/// `vldreq d0, [sp]; bne 1f`: at the place behind the branch D0 is the number
/// from the stack, because the branch asks what the load asked.
#[test]
fn a_number_loaded_under_the_condition_of_the_next_branch_is_the_result() {
    let answers = both_answers::answers("arm32_predicated/ways.elf", &["b_double"]);
    for (answer, reasons) in &answers {
        let (line, context) = header("b_double", answer, reasons);
        assert!(line.contains("double"), "{context}");
        for reason in [READ, LEFT] {
            assert!(
                !reasons.iter().any(|given| given.contains(reason)),
                "{context}"
            );
        }
        assert!(!context.contains("unknown_arm_d0"), "{context}");
    }
}

/// A caller that hands XMM0 straight to a call, or on to its own callers, reads
/// it as much as one that computes with it.
#[test]
fn a_result_handed_on_is_a_result() {
    expect(
        &BOTH_FILES,
        &[
            ("guarded_sunk", DOUBLE, Some(ARGUMENT)),
            ("guarded_import", DOUBLE, Some(ARGUMENT)),
            ("guarded_printed", DOUBLE, Some(ARGUMENT)),
            ("guarded_far", DOUBLE, Some(ARGUMENT)),
            // The check of the stack protector leaves 0 in RAX.
            ("guards_on", INTEGER, Some(READ)),
            ("guarded_alone", DOUBLE, Some(ARGUMENT)),
            ("many", "double ", None),
            ("ladder", "double ", None),
        ],
    );
}

/// A function that ends in a jump returns what the function there does: by its
/// code, by the declaration of an import, or by nothing that is known.
#[test]
fn a_tail_call_gives_the_function_its_type() {
    expect(
        &BOTH_FILES,
        &[
            ("ends_in_number", DOUBLE, None),
            ("ends_in_import", DOUBLE, None),
            ("ends_in_float", FLOAT, None),
            ("ends_in_integer", INTEGER, None),
            // A pointer: a caller of the first reads XMM0, and the second
            // has none.
            ("ends_in_pointer", DOUBLE, None),
            ("ends_in_unread", INTEGER, None),
            ("number_or_next", DOUBLE, None),
        ],
    );
}

/// A function that calls another one last returns what that one does, with a
/// stack to clean up behind the call.
#[test]
fn a_last_call_gives_the_function_its_type() {
    expect(
        &BOTH_FILES,
        &[
            ("calls_number", DOUBLE, None),
            ("calls_deeper", DOUBLE, None),
            ("calls_import", DOUBLE, None),
            ("calls_float", FLOAT, None),
            ("calls_either", DOUBLE, None),
            ("calls_itself", DOUBLE, None),
            ("calls_both", DOUBLE, Some(REASON)),
            ("calls_integer", INTEGER, None),
            ("calls_or_counts", INTEGER, None),
            ("calls_and_counts", INTEGER, None),
            ("calls_pointer", INTEGER, None),
        ],
    );
    for file in BOTH_FILES {
        let names = ["calls_number", "calls_import"];
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        for ((answer, _), shown) in answers
            .iter()
            .zip(["return /*double*/ number(", "return /*double*/ exp("])
        {
            let text = answer["pseudocode"].as_str().unwrap();
            assert!(text.contains(shown), "{file} {text}");
        }
    }
}

/// The width of a result that is shown as a call left it: the one the function
/// called last writes, or the one the callers use. It stays open where neither
/// shows one.
#[test]
fn a_result_has_the_width_its_last_write_or_its_readers_show() {
    expect(
        &["widths.x64"],
        &[
            ("read_as_double", DOUBLE, None),
            ("read_as_float", FLOAT, None),
            ("unread", "/*xmm0*/ uint128_t ", None),
            ("passes_first", DOUBLE, None),
        ],
    );
}

/// Other modules can call an exported function, so the text says it where the
/// calls in the image decided. The code of these two decides alone.
#[test]
fn a_function_whose_code_decides_names_no_calls() {
    for file in BOTH_FILES {
        let names = ["guarded", "ends_in_number"];
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        for (answer, _) in &answers {
            let text = answer["pseudocode"].as_str().unwrap();
            assert!(!text.contains("known call"), "{file} {text}");
        }
    }
}

/// The same question in a PE image for x64.
#[test]
fn a_pe_function_returns_what_its_callers_read() {
    expect(
        &["float_results_pe.x64"],
        &[
            ("number", DOUBLE, None),
            // One of its two returns has the value as a call left it.
            ("guarded", DOUBLE, None),
            ("read_both", INTEGER, Some(READ)),
        ],
    );
}

#[test]
fn a_function_with_two_result_registers_returns_the_one_its_callers_read() {
    let functions = [
        ("number", true),
        ("number_below", true),
        ("both", true),
        ("guarded", true),
        ("guarded_below", true),
        ("guarded_inner", true),
        ("guarded_both", true),
        ("guarded_status", true),
        ("guarded_unknown", true),
        ("rounded", false),
        ("read_both", false),
        ("merged_only", false),
        ("zeroed", false),
        ("on_one_path", false),
        ("by_switch", false),
        ("unread", false),
    ];
    let names = functions.map(|(name, _)| name);
    let mut answers = Vec::new();
    // The second file calls its own exports through its PLT.
    for file in ["float_results.x64", "float_results_plt.x64"] {
        let of_file = both_answers::answers(&format!("float_results/{file}"), &names);
        answers.extend(functions.iter().zip(of_file).map(|answer| (file, answer)));
    }
    for (file, ((name, float), (answer, reasons))) in &answers {
        let text = answer["pseudocode"].as_str().unwrap();
        let context = format!("{file} {} {reasons:?}: {text}", answer["status"]);
        let signature = text
            .lines()
            .find(|line| line.contains(&format!("{name}(")) && line.ends_with('{'))
            .unwrap_or_else(|| panic!("no signature: {context}"));
        assert_eq!(signature.starts_with("/*double*/"), *float, "{context}");
        let two = name.ends_with("both") && *float;
        assert_eq!(
            reasons.iter().any(|reason| reason.contains(REASON)),
            two,
            "{context}"
        );
        // A caller reads XMM0, and something else keeps the question open.
        let read = *name == "read_both";
        assert_eq!(
            reasons.iter().any(|reason| reason.contains(READ)),
            read,
            "{context}"
        );
        if two || read {
            assert_eq!(answer["status"], "partial", "{context}");
        }
    }
}

/// An integer result of ARM32 code.
const WORD: &str = "uint32_t ";
/// The register as a call left it, where nothing tells the width.
const WHOLE: &str = "/*v0*/ uint128_t ";
const WHOLE_ARM: &str = "/*arm_d0*/ uint64_t ";
/// A function that takes both kinds of parameters.
const ORDER: &str = "the order between integer and floating-point parameters is not determined";

/// AArch64 and ARM32 functions that end in a jump, or in a call with the return
/// behind it, return what the function they call leaves: by its code, or by the
/// declaration of an import.
#[test]
fn an_arm_function_returns_what_the_one_it_calls_last_leaves() {
    let mut wrong = Vec::new();
    for file in ["handed_on.a64", "handed_on.a32", "handed_on.t32"] {
        let a64 = file == "handed_on.a64";
        let integer = if a64 { INTEGER } else { WORD };
        // A push of R3 that aligns the stack still counts as a read of it.
        let pushes = (file == "handed_on.t32").then_some(ORDER);
        let (whole, second) = if a64 {
            (WHOLE, "a value is left in v1 at the return")
        } else {
            (WHOLE_ARM, "s1 or d1 may hold the second half")
        };
        let functions = [
            ("jumps_exported", DOUBLE, None),
            ("jumps_inner", DOUBLE, None),
            ("jumps_import", DOUBLE, None),
            // What the loop leaves in V1 may be a second half there.
            (
                "jumps_power",
                if a64 { whole } else { DOUBLE },
                Some(if a64 { second } else { ORDER }),
            ),
            ("jumps_partly", integer, Some(OPEN)),
            ("jumps_integer", integer, None),
            ("calls_exported", DOUBLE, pushes),
            ("calls_inner", DOUBLE, pushes),
            ("calls_float", FLOAT, pushes),
            ("calls_import", DOUBLE, pushes),
            ("calls_import_float", FLOAT, pushes),
            ("calls_deeper", DOUBLE, pushes),
            ("calls_either", DOUBLE, Some(ORDER)),
            ("calls_itself", DOUBLE, Some(ORDER)),
            ("calls_pair", whole, Some(second)),
            ("jumps_or_argument", DOUBLE, Some(ORDER)),
            ("calls_and_returns_argument", DOUBLE, Some(ORDER)),
            ("calls_integer", integer, None),
            ("calls_and_counts", integer, None),
        ];
        wrong.extend(unlike(&[file], &functions));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `double keep(double x) { double r = g(x); calls++; return r; }` leaves the
/// address of the counter in R0 and the value of `g` in D0. The code does not
/// say which one it returns, and the text names both. `keep2` puts the value
/// back into D0 behind another call, which is the result.
#[test]
fn a_counter_beside_a_double_is_no_result() {
    let answers = both_answers::answers("float_results/beside.a32", &["keep", "keep2"]);
    let texts = [
        "\
/*double*/ uint64_t keep(uint64_t arm_d0) {
    extern uint32_t g_301dc;
    uint64_t v1 = g(/*double*/ arm_d0) /* arguments inferred */;
    g_301dc = g_301dc + 1;
    return /*double*/ v1;
}
",
        "\
/*double*/ uint64_t keep2(uint32_t arm_r0, uint64_t arm_d0) {
    extern uint32_t g_301e0;
    uint64_t v1 = g(/*double*/ arm_d0) /* arguments inferred */;
    uint32_t v2 = h(arm_r0) /* arguments inferred */;
    g_301e0 = g_301e0 + v2;
    return /*double*/ v1;
}
",
    ];
    let open = "whether it returns the floating-point result of the call at 0x20184 is not decided";
    for (index, ((answer, reasons), expected)) in answers.iter().zip(texts).enumerate() {
        let text = answer["pseudocode"].as_str().unwrap();
        let context = format!("{} {reasons:?}: {text}", answer["status"]);
        let (first, body) = text.split_once('\n').unwrap();
        assert_eq!(body.trim_end(), expected.trim_end(), "{context}");
        assert_eq!(first.contains(open), index == 0, "{context}");
        // `keep2` takes an integer and a double, in an order its code does not
        // show.
        let status = ["complete", "partial"][index];
        assert_eq!(answer["status"], status, "{context}");
        assert_eq!(reasons.len(), index, "{context}");
        assert!(reasons.iter().all(|one| one.starts_with(ORDER)));
    }
}

/// `double f(double value) { count = next(); return value; }` keeps the value in
/// D8 and saves that register first. The save is named and not shown.
#[test]
fn a_save_of_d8_is_no_statement() {
    for (file, register) in [
        ("handed_on.a64", "v8"),
        ("handed_on.a32", "arm_d8"),
        ("handed_on.t32", "arm_d8"),
    ] {
        let name = "calls_and_returns_argument";
        let answers = both_answers::answers(&format!("float_results/{file}"), &[name]);
        let (answer, reasons) = &answers[0];
        let (_, context) = header(name, answer, reasons);
        let text = answer["pseudocode"].as_str().unwrap();
        let named: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(register))
            .collect();
        let [line] = named[..] else {
            panic!("{file}: {context}");
        };
        assert!(line.starts_with("// assumes:"), "{file}: {context}");
        assert!(line.contains("saves of "), "{file}: {context}");
    }
}

/// `sum = sin(given(from));` in ARM32 code: the value stays in D0 between the
/// calls, and nothing says that `given` leaves one: the argument is unknown.
#[test]
fn an_import_that_takes_a_number_nothing_is_known_of_is_a_reason() {
    for file in ["pointers.a32", "pointers.t32"] {
        let answers = both_answers::answers(&format!("float_results/{file}"), &["use_given"]);
        let (answer, reasons) = &answers[0];
        let (_, context) = header("use_given", answer, reasons);
        assert_eq!(answer["status"], "partial", "{file}: {context}");
        let unknown = |reason: &String| reason.ends_with("unknown values are read");
        assert!(reasons.iter().any(unknown), "{file}: {context}");
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(text.contains(" = __result_arm_d0();"), "{file}: {context}");
        let argument = "sin(/*double*/ unknown_arm_d0_";
        assert!(text.contains(argument), "{file}: {context}");
    }
}

/// `pushed(state, sin(checked(state, 1)))`: every number goes from call to
/// call in D0. Each is the result of the call in front of it, and the text is
/// complete with it.
#[test]
fn a_number_that_goes_from_call_to_call_is_shown_at_each() {
    let functions: [(&str, usize, &[&str]); 3] = [
        (
            "push_sine",
            2,
            &[" sin(/*double*/ ", "pushed(arm_r0, /*double*/ "],
        ),
        (
            "push_sine_single",
            2,
            &[" sinf(/*float*/ ", "pushed_single(arm_r0, /*float*/ "],
        ),
        (
            "push_power",
            3,
            &[" pow(/*double*/ ", "pushed(arm_r0, /*double*/ "],
        ),
    ];
    let names = functions.map(|function| function.0);
    let mut wrong = Vec::new();
    for file in ["nested.a32", "nested.t32"] {
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        for (&(name, results, calls), (answer, reasons)) in functions.iter().zip(&answers) {
            let (_, context) = header(name, answer, reasons);
            let text = answer["pseudocode"].as_str().unwrap();
            if answer["status"] != "complete"
                || text.matches("__result_arm_d0()").count() != results
                || !calls.iter().all(|call| text.contains(call))
                || (name == "push_power" && text.matches(", /*double*/ ").count() != 2)
                || text.contains("/*?*/")
            {
                wrong.push(format!("{file}: {context}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `double r = twice(x); count(); return r;`: `count` does not touch the register
/// of the result, and GCC leaves the value there over the call. The text shows
/// what the last call left in the integer register, and says that a number is
/// missing. `counted` has the same calls and no number.
#[test]
fn a_result_that_stays_in_its_register_over_a_call_is_said_to_be_missing() {
    for (file, integer) in [
        ("over_a_call.x64", INTEGER),
        ("over_a_call.a64", INTEGER),
        ("over_a_call.a32", WORD),
    ] {
        expect(
            &[file],
            &[
                ("kept", integer, Some(LEFT)),
                ("kept_over_two", integer, Some(LEFT)),
                ("counted", integer, None),
            ],
        );
    }
    // The value is a product of its own.
    expect(&["over_a_call.a64"], &[("kept_own", INTEGER, Some(LEFT))]);
    expect(
        &["over_a_call.x64"],
        &[("kept_own", "void ", Some(ARGUMENT))],
    );
}

/// `r = twice(x); scale(to); return r;`: `scale` needs the register of the
/// result, so GCC keeps the value in XMM1 or D2, which `scale` does not touch.
/// It returns nothing there: the value is not known behind the call. The text of
/// x86-64 has no name for it and says that a result is missing.
#[test]
fn a_register_behind_no_result_is_no_result() {
    for (file, wrong, missing) in [
        ("over_a_call.x64", "/*xmm0*/ scale(", LEFT),
        (
            "over_a_call.a64",
            "__result_v2()",
            "unknown values are read",
        ),
    ] {
        let answers = both_answers::answers(&format!("float_results/{file}"), &["saved"]);
        let (answer, reasons) = &answers[0];
        let (_, context) = header("saved", answer, reasons);
        assert_eq!(answer["status"], "partial", "{file}: {context}");
        let said = |reason: &String| reason.ends_with(missing);
        assert!(reasons.iter().any(said), "{file}: {context}");
        assert!(!context.contains(wrong), "{file}: {context}");
    }
}

/// `double r = twice(x); count(); return r * 3.0;`: the number behind `count` is
/// the one that `twice` returned, and `count` returns none. That of `add` is its
/// result, although `add` stores it itself.
#[test]
fn a_number_read_behind_a_call_that_leaves_it_alone_is_no_result_of_that_call() {
    let names = ["used", "used_own", "used_result"];
    for (file, result) in [
        ("over_a_call.x64", "__result_xmm0()"),
        ("over_a_call.a64", "__result_v0()"),
        ("over_a_call.a32", "__result_arm_d0()"),
    ] {
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        for (name, (answer, reasons)) in names.iter().zip(&answers) {
            let (_, context) = header(name, answer, reasons);
            let of_the_call = *name == "used_result";
            let status = if of_the_call { "complete" } else { "partial" };
            assert_eq!(answer["status"], status, "{file}: {context}");
            let unknown = |reason: &String| reason.ends_with("unknown values are read");
            assert_eq!(
                reasons.iter().any(unknown),
                !of_the_call,
                "{file}: {context}"
            );
            let named = context.contains("__result_");
            assert_eq!(named, of_the_call, "{file}: {context}");
            assert!(!named || context.contains(result), "{file}: {context}");
        }
    }
}

/// A call takes what the declaration of the import says, or what the code of
/// the function can read. The registers in which the caller counted the call
/// (`count++`) are no arguments, and make no parameters of the caller.
#[test]
fn an_arm_call_shows_no_register_its_callee_does_not_take() {
    let arm: &[(&str, &[&str])] = &[
        ("jumps_import", &["sin(/*double*/ arm_d0)"]),
        ("calls_import", &["sin(/*double*/ arm_d0)"]),
        ("calls_import_float", &["sinf(/*float*/ (uint32_t)arm_d0)"]),
        ("calls_exported", &["twice(/*double*/ arm_d0)"]),
        ("calls_inner", &["twice_inner(/*double*/ arm_d0)"]),
        ("calls_float", &["twice_float(/*float*/ (uint32_t)arm_d0)"]),
        ("calls_deeper", &["calls_inner(/*double*/ arm_d0)"]),
        (
            "calls_either",
            &["twice_inner(/*double*/ arm_d0)", "sin(/*double*/ arm_d0)"],
        ),
        (
            "calls_pair",
            &["turned(/*double*/ arm_d0, /*double*/ arm_d1)"],
        ),
    ];
    let a64: &[(&str, &[&str])] = &[
        ("calls_exported", &["twice(/*double*/ (uint64_t)v0)"]),
        ("calls_inner", &["twice_inner(/*double*/ (uint64_t)v0)"]),
        ("calls_float", &["twice_float(/*float*/ (uint32_t)v0)"]),
        ("calls_pair", &["turned(/*v0*/ v0, /*v1*/ v1)"]),
    ];
    let mut wrong = Vec::new();
    for (file, functions) in [
        ("handed_on.a32", arm),
        ("handed_on.t32", arm),
        ("handed_on.a64", a64),
    ] {
        let names: Vec<&str> = functions.iter().map(|function| function.0).collect();
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        for (&(name, calls), (answer, reasons)) in functions.iter().zip(&answers) {
            let (_, context) = header(name, answer, reasons);
            let shown = calls.iter().all(|call| context.contains(call));
            // Known defect: `push {r3, lr}` aligns the stack in the function and
            // in `calls_inner`. There the word may be an argument on the stack
            // of the next call, so that nobody says that `calls_inner` reads no
            // integer register. What the four hold stands there, each with a
            // mark, and none on the stack behind them.
            let right = if (file, name) == ("handed_on.t32", "calls_deeper") {
                let four = "calls_inner(/*?*/ arm_r0, /*?*/ arm_r1, /*?*/ v1, /*?*/ v2, ";
                context.contains(&format!("{four}/*double*/ arm_d0)"))
                    && answer["status"] == "partial"
            } else {
                shown && !context.contains("/*?*/")
            };
            if !right {
                wrong.push(format!("{file}: {context}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `return *to = value;` has the code of a function that returns nothing, so
/// the type of the result is not decided here. The store stays in the text,
/// and the call still stands in the return of the function that ends in it.
#[test]
fn a_function_that_stores_its_result_keeps_the_store_and_the_return_of_the_call() {
    for file in ["handed_on.a64", "handed_on.a32", "handed_on.t32"] {
        let names = ["store", "jumps_store"];
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        let text = |index: usize| answers[index].0["pseudocode"].as_str().unwrap();
        let stores = |line: &str| line.trim_start().starts_with("*(") && line.contains(" = ");
        assert!(text(0).lines().any(stores), "{file}: {}", text(0));
        let returned = |line: &str| line.contains("return") && line.contains("store(");
        assert!(text(1).lines().any(returned), "{file}: {}", text(1));
    }
}

/// In A32 code an instruction can run under a condition in front of the last
/// call or the return, and the result is what every path leaves.
#[test]
fn a_condition_in_front_of_the_last_call_or_the_return_is_followed() {
    expect(
        &["conditions.a32"],
        &[
            ("scaled", DOUBLE, None),
            // What it computes for the integer register is an argument.
            ("power", DOUBLE, Some(ORDER)),
            // The result of a call on one path, and a load on the other.
            ("over", WORD, Some(OPEN)),
            // One path returns with the registers as they were received, and
            // the other with the result of `scaled` in d0.
            (
                "perhaps",
                "void ",
                Some("a value is left in d0 at the return"),
            ),
            ("early", DOUBLE, None),
        ],
    );
}

/// The CPUs whose text shows no floating-point result register: a function is
/// partial where the one it calls last leaves a value there, and complete
/// where that one returns an integer, or nothing.
#[test]
fn a_function_is_not_complete_with_a_result_its_text_cannot_show() {
    let open = [
        "jumps",
        "calls",
        "calls_float",
        "calls_loaded",
        "calls_deeper",
        "calls_either",
    ];
    let complete = [
        "jumps_integer",
        "calls_integer",
        "calls_and_counts",
        "counts_and_calls",
    ];
    const POINTER: &str = "calls_pointer";
    let names: Vec<&str> = open.iter().chain(&complete).copied().collect();
    let mut wrong = Vec::new();
    for cpu in ["mips32", "mips64le", "ppc", "ppc64", "ppc64le", "sparcv9"] {
        let file = format!("float_results/handed_down.{cpu}");
        let answers = both_answers::answers(&file, &names);
        for (name, (answer, reasons)) in names.iter().zip(&answers) {
            let text = answer["pseudocode"].as_str().unwrap();
            let context = format!("{cpu} {name} {} {reasons:?}: {text}", answer["status"]);
            let named = reasons.iter().any(|reason| reason.contains(LEFT));
            let status = if open.contains(name) {
                "partial"
            } else {
                "complete"
            };
            if named != open.contains(name) || answer["status"] != status {
                wrong.push(context);
            }
        }
        // Nothing tells what the pointer leads to. The SPARC function shows
        // no result at all, and is partial.
        let answers = both_answers::answers(&file, &[POINTER]);
        let (answer, reasons) = &answers[0];
        let text = answer["pseudocode"].as_str().unwrap();
        let line = text.contains("the result is what the call through a pointer left in");
        let none = cpu == "sparcv9" && answer["status"] == "partial";
        if !line && !none || reasons.iter().any(|reason| reason.contains(LEFT)) {
            wrong.push(format!(
                "{cpu} {POINTER} {} {reasons:?}: {text}",
                answer["status"]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

const DISAGREE: &str = "the callers do not agree";
/// The lift leaves the way out of a Thumb jump through a register open.
const NOT_MODELED: &str = "instruction is not modeled";
/// Only some paths are known to return a floating-point value.
const OPEN: &str = "floating-point return value is not rendered";

/// What a call through a pointer returned, by what the callers do with it: they
/// compute with it, hand it to a function that takes one, only store it, or
/// return it to a caller that computes. Where none says anything the text names
/// the register it does not show.
#[test]
fn the_callers_tell_what_a_call_through_a_pointer_returned() {
    let functions = |integer| {
        [
            ("computed", DOUBLE, None),
            ("computed_single", FLOAT, None),
            ("given", DOUBLE, None),
            ("stored", DOUBLE, None),
            ("stored_single", FLOAT, None),
            ("passed", DOUBLE, None),
            ("passes", DOUBLE, None),
            ("jumped", DOUBLE, None),
            ("jumps", DOUBLE, None),
            ("whole", integer, None),
            ("disputed", integer, Some(DISAGREE)),
            ("widths", integer, Some(DISAGREE)),
            ("alone", integer, None),
            ("ends", integer, None),
            ("passes_ends", integer, None),
            ("saved_whole", integer, None),
            ("saved_two", integer, None),
            ("lost", integer, None),
            ("either", integer, None),
        ]
    };
    let names = functions(INTEGER).map(|function| function.0);
    let mut wrong = Vec::new();
    let open = ["alone", "ends", "saved_whole", "saved_two", "lost"];
    for (file, word, integer, float) in [
        ("pointers.x64", INTEGER, "rax", "xmm0"),
        ("pointers.a64", INTEGER, "x0", "v0"),
        ("pointers.a32", WORD, "arm_r0", "arm_d0"),
        ("pointers.t32", WORD, "arm_r0", "arm_d0"),
    ] {
        let mut functions = functions(word);
        for (name, _, open) in &mut functions {
            if file == "pointers.t32" && !name.starts_with("passes") && *name != "jumps" {
                open.get_or_insert(NOT_MODELED);
            }
        }
        wrong.extend(unlike(&[file], &functions));
        let line = format!(
            "the result is what the call through a pointer left in {integer}; a floating-point result in {float} would not be shown"
        );
        let passed = format!(
            "the result is what a call through a pointer, in a function called last, left in {integer}; a floating-point result in {float} would not be shown"
        );
        let answers = both_answers::answers(&format!("float_results/{file}"), &names);
        for (name, (answer, _)) in names.iter().zip(&answers) {
            let text = answer["pseudocode"].as_str().unwrap();
            if text.contains(&line) != open.contains(name) {
                wrong.push(format!("{file}, {name}, the line of the call: {text}"));
            }
            if text.contains(&passed) != (*name == "passes_ends") {
                wrong.push(format!(
                    "{file}, {name}, the line of a call further on: {text}"
                ));
            }
            // The lift has no `vst1`. The callers written in assembly have no
            // unwind record on x86-64, and nothing says where the function
            // around the call begins; they return with the register as it was.
            let not_followed = match *name {
                "lost" => true,
                "saved_whole" => file != "pointers.a64",
                "saved_two" => file == "pointers.x64",
                _ => false,
            };
            if text.contains("not every caller was followed") != not_followed {
                wrong.push(format!(
                    "{file}, {name}, whether every caller was followed: {text}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
