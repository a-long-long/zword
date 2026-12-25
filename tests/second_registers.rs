//! What a 32-bit ARM caller reads in r1 after a call
//! (`tests/fixtures/second_registers`): a result of the callee, or its own
//! value. `decompile` and a sweep answer alike.

#[path = "common/both_answers.rs"]
mod both_answers;

const RESULT: &str = "__result_arm_r1()";
const REASON: &str = "the second result register is read after the call";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Expect {
    /// The caller's own r1, a parameter it has.
    Own,
    /// The second half of the callee's result, with nothing open.
    Result,
    /// The same of a callee that takes the caller's own r1 as an argument.
    ResultForBoth,
    /// The same text, and partial because the callee's code is not known.
    Open,
    /// The same of a callee that may read all four registers, as one with a
    /// system call does.
    OpenForAll,
    /// The caller's own r1 goes into the next call only. An argument a
    /// function hands through unchanged is not inferred, so neither the
    /// parameter nor a result shows.
    HandedThrough,
}

#[test]
fn a_callee_that_never_writes_r1_leaves_the_caller_s_value() {
    use Expect::{HandedThrough, Open, OpenForAll, Own, Result, ResultForBoth};
    for mode in ["arm", "thumb"] {
        compare(
            mode,
            &[
                // By GCC.
                ("set_width", Own),
                ("through_two", Own),
                ("over_two", Own),
                ("as_argument", HandedThrough),
                ("high_half", Result),
                // `vmov r0, r1, d7`.
                ("sign_of_ratio", ResultForBoth),
                // By hand: `ldrd`, `ldm`, `pop`.
                ("by_loads_two", Result),
                ("by_loads_many", Result),
                ("by_pops", Result),
                ("by_on_one_path", Result),
                ("by_by_pointer", Result),
                ("by_jumps_on", Result),
                ("by_jumps_if", Result),
                ("by_jumps_to_import", Result),
                ("by_jumps_by_pointer", Result),
                ("by_jumps_unknown", Open),
                ("by_unheard_of", Result),
                ("by_round", Own),
                ("by_jumps_away", Own),
                ("by_asks_kernel", OpenForAll),
                ("by_too_long", Open),
                // Behind a second call, which keeps r1.
                ("by_two_with_result", Result),
                ("by_two_unknown", Open),
                ("by_two_too_long", Open),
                ("by_loop", Own),
            ],
        );
    }
}

/// A value in r1 that is kept over a call, and that nothing but the next call
/// could take, is not shown as an argument of that call: in the first function
/// the callee has no such parameter. In the second it has one, and the call says
/// that an argument is missing. At the call in front, which finds the value where
/// the function put it, it has the mark of one that the callee does not use.
#[test]
fn a_value_that_only_the_next_call_could_take_is_not_shown() {
    for mode in ["arm", "thumb"] {
        let file = format!("second_registers/second.{mode}");
        let answers = both_answers::answers(&file, &["by_the_next", "by_the_next_of_two"]);
        for ((answer, _), second) in answers.iter().zip(["round(", "takes_two("]) {
            let text = answer["pseudocode"].as_str().unwrap();
            let bare = text.replace(" /* arguments inferred */", "");
            let short = bare.contains(" /* , more arguments unknown */)");
            assert_eq!(short, second == "takes_two(", "{mode}: {text}");
            let calls = if short { 1 } else { 2 };
            assert_eq!(text.len() - bare.len(), calls * 25, "{mode}: {text}");
            assert_eq!(
                bare.matches("round(arm_r0, /*?*/ 7)").count(),
                1,
                "{mode}: {text}"
            );
            assert_eq!(bare.matches(" 7").count(), 1, "{mode}: {text}");
            // `second(v1)` or `second(round(arm_r0, /*?*/ 7))`.
            let last = bare.rsplit(second).next().unwrap();
            assert!(!last.contains(", v"), "{mode}: {text}");
            assert!(
                last.starts_with('v') || last.starts_with("round("),
                "{mode}: {text}"
            );
        }
    }
}

/// A call under a condition. In A32 code the value behind it is the caller's
/// own where the call does not run, and what the callee says where it does. A
/// Thumb IT block with a call is not modeled: no result is named.
#[test]
fn a_call_under_a_condition_is_asked_about_as_well() {
    let names = ["by_if_round", "by_if_loads_two", "by_if_unknown"];
    let answers = both_answers::answers("second_registers/second.arm", &names);
    for ((name, results), (answer, reasons)) in names.iter().zip([0, 1, 1]).zip(&answers) {
        let text = answer["pseudocode"].as_str().unwrap();
        let context = format!("{name}: {reasons:?} {text}");
        assert_eq!(text.matches(RESULT).count(), results, "{context}");
        assert!(
            text.contains("(uint32_t arm_r0, uint32_t arm_r1)"),
            "{context}"
        );
        assert!(text.contains("if (arm_r1 == 0)"), "{context}");
        let open = reasons.iter().any(|reason| reason.contains(REASON));
        assert_eq!(open, *name == "by_if_unknown", "{context}");
    }
    for (answer, reasons) in both_answers::answers("second_registers/second.thumb", &names) {
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(!text.contains(RESULT), "{reasons:?} {text}");
        assert!(text.contains("unknown_arm_r1_"), "{reasons:?} {text}");
        assert_eq!(answer["status"], "partial", "{reasons:?} {text}");
    }
}

/// A32 and Thumb functions that call each other, with symbols and stripped.
/// A stripped file does not say which set the code at an address is in; the
/// call does, also for the calls behind it and through a linker's stub.
#[test]
fn a_call_says_which_instruction_set_its_callee_is_in() {
    use Expect::{Open, Own, Result};
    use object::{Object, ObjectSymbol};
    // Named by the caller's set, then the callee's.
    let functions = [
        ("a_by_a_keeps", Own),
        ("a_by_t_keeps", Own),
        ("a_by_t_through_a", Own),
        ("a_by_a_jumps_t", Own),
        ("a_by_a_writes", Result),
        ("a_by_t_writes", Result),
        ("t_by_t_keeps", Own),
        ("t_by_a_keeps", Own),
        ("t_by_a_through_t", Own),
        ("t_by_t_jumps_a", Own),
        ("t_by_t_writes", Result),
        ("t_by_a_writes", Result),
    ];
    // The file says Thumb where the call says A32: neither is taken.
    compare_in("modes", &functions);
    compare_in("modes", &[("a_by_named_thumb", Open)]);

    let named = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/second_registers/modes"
    ))
    .unwrap();
    let file = object::File::parse(&*named).unwrap();
    let address = |name: &str| {
        let mut symbols = file.symbols();
        let symbol = symbols.find(|symbol| symbol.name() == Ok(name)).unwrap();
        format!("0x{:x}", symbol.address() & !1)
    };
    let functions = functions.into_iter().chain([("a_by_named_thumb", Own)]);
    let stripped: Vec<(String, Expect)> = functions
        .map(|(name, expected)| (address(name), expected))
        .collect();
    let stripped: Vec<(&str, Expect)> = stripped
        .iter()
        .map(|(address, expected)| (address.as_str(), *expected))
        .collect();
    compare_in("modes.stripped", &stripped);
}

/// Behind one word an argument of 8 bytes is in r2 and r3, and nothing is
/// passed in r1. Where the callee is known not to read it, what the caller had
/// there is marked and makes no parameter. Where it reads it, or may, and where
/// its code is not in the file, it is an argument like the others.
///
/// `used_*` stores the 8 bytes itself before the call. That alone is no evidence
/// of an argument (`calls::settled_arguments`), so all four registers of the
/// import are marked for that reason. `reads_behind_a_call` hands r0, r2 and r3
/// on to a function that reads them, and reads r1 itself.
#[test]
fn what_stands_in_the_gap_before_eight_bytes_is_no_argument() {
    const MARK: &str = "/*?*/ ";
    let callees = [
        ("writes_first", true),
        ("writes_on_each_path", true),
        ("never_names_it", true),
        ("jumps_to_it", true),
        ("reads_it", false),
        ("reads_on_one_path", false),
        ("jumps_to_a_reader", false),
        ("reads_behind_a_call", false),
        ("unheard_of", false),
    ];
    let mut wrong = Vec::new();
    for mode in ["arm", "thumb"] {
        for (callee, gap) in callees {
            let names = ["kept", "wide", "used"].map(|caller| format!("{caller}_{callee}"));
            let names = names.each_ref().map(String::as_str);
            let file = format!("second_registers/gaps.{mode}");
            let answers = both_answers::answers(&file, &names);
            for (name, (answer, reasons)) in names.iter().zip(&answers) {
                let text = answer["pseudocode"].as_str().unwrap();
                let marked = match *name {
                    "used_unheard_of" => [true; 4],
                    _ => [false, gap, false, false],
                };
                let call = text.lines().find_map(|line| {
                    let line = line.split(") /* arguments inferred */").next()?;
                    let at = line.find("(arm_r0, ").or(line.find("(/*?*/ arm_r0, "))?;
                    Some(line[at + 1..].split(", ").map(|one| one.starts_with(MARK)))
                });
                let shown: Vec<bool> = call.into_iter().flatten().collect();
                // In `wide_*` r1 is passed as the low half of the 8 bytes.
                let one = marked[1] && !name.starts_with("wide_");
                let start = format!(" {name}(");
                let header = text.lines().find(|line| line.contains(&start));
                // Where only the call reads r0, it has the type of the parameter.
                let r0 = |header: &str| {
                    header.contains("(uint32_t arm_r0, ") || header.contains("(void *arm_r0, ")
                };
                let right = shown == marked
                    // No name for what r1 holds on both paths of `kept_*`.
                    && text.contains("= arm_r1;") == (!gap && name.starts_with("kept_"))
                    && header.is_some_and(|header| {
                        r0(header)
                            && header.contains("arm_r1")
                            && header.contains("/*?*/ uint32_t arm_r1") == one
                    });
                if !right {
                    wrong.push(format!("{mode} {name}: {shown:?} {reasons:?} {text}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `double loop_unheard_of(double x, double least)` calls `unheard_of(x)` in a
/// loop. In r0 is what the caller had there, or what the last call left: no
/// argument, and no parameter. Where the function reads r0, sets it or passes
/// another argument behind it, the text is what it was.
///
/// The code of `halve` and `add_count` says more: the result is in d0, and
/// nothing writes r0. So the loops around them have there what they received,
/// `halve` does not take it, and `add_count` does, each time.
///
/// What each function goes on with is the result of the call, in d0. No compiler
/// can have seen the code of an import. Where the text reads r0 behind the call
/// as well, one of the two is a leftover, and a reason says so. The loops keep
/// `least` in d8, and the save of that register is named, not shown.
///
/// A loop that is not entered returns `x` as it came, so the text does not say
/// what the function returns: the reason names d0. The calls leave nothing in d1
/// to d3 that is the function's own.
#[test]
fn what_stands_in_r0_beside_a_double_is_no_argument() {
    const BOTH: &str = "an integer and a floating-point result are both read";
    const MARKED: &str = "(/*?*/ arm_r0) /* arguments inferred */";
    // The call as the text has it, or what it does not say of it.
    let functions = [
        ("loop_halve", "halve(/*double*/ ", true),
        ("loop_unheard_of", MARKED, true),
        ("loop_add_count", "add_count(arm_r0, /*double*/ ", true),
        ("saved_unheard_of", MARKED, false),
        ("two_unheard_of", MARKED, false),
        ("given_or_made", MARKED, false),
        ("one_or_received", MARKED, false),
        ("ninth_unheard_of", MARKED, true),
    ];
    let mut wrong = Vec::new();
    for mode in ["arm", "thumb"] {
        let file = format!("second_registers/floats.{mode}");
        let answers = both_answers::answers(&file, &functions.map(|(name, ..)| name));
        for ((name, list, listed), (answer, reasons)) in functions.iter().zip(&answers) {
            let text = answer["pseudocode"].as_str().unwrap();
            let start = format!(" {name}(");
            let header = text.lines().find(|line| line.contains(&start));
            // A function with stack arguments declares every register.
            let declared = *name == "loop_unheard_of";
            let both = ["saved_unheard_of", "two_unheard_of"].contains(name);
            let saves = !["given_or_made", "one_or_received"].contains(name);
            let open = saves && *name != "saved_unheard_of";
            let left = |register: &str| {
                let reason = format!("a value is left in {register} at");
                reasons.iter().any(|one| one.contains(&reason))
            };
            let right = text.contains(*list) == *listed
                && left("d0") == open
                && !["d1", "d2", "d3"].into_iter().any(left)
                && text.contains("arm_d8 not shown") == saves
                && text.matches("arm_d8").count() == usize::from(saves)
                && text.matches("__result_arm_d0()").count() == 1
                && !text.contains("unknown_arm_d0")
                && reasons.iter().any(|reason| reason.contains(BOTH)) == both
                && header.is_some_and(|header| {
                    header.contains("(/*?*/ uint32_t arm_r0") == declared
                        && header.matches("arm_r0").count() == usize::from(*name != "loop_halve")
                });
            if !right {
                wrong.push(format!("{mode} {name}: {reasons:?} {text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn compare(mode: &str, functions: &[(&str, Expect)]) {
    compare_in(&format!("second.{mode}"), functions);
}

/// `functions` are names, or addresses where the file has no names.
fn compare_in(file: &str, functions: &[(&str, Expect)]) {
    let names: Vec<&str> = functions.iter().map(|&(name, _)| name).collect();
    let answers = both_answers::answers(&format!("second_registers/{file}"), &names);
    for (&(asked, expected), (answer, reasons)) in functions.iter().zip(&answers) {
        let text = answer["pseudocode"].as_str().unwrap();
        let context = format!("{file} {asked}: {} {reasons:?} {text}", answer["status"]);
        let name = asked.replace("0x", "sub_");
        let shown = !matches!(expected, Expect::Own | Expect::HandedThrough);
        assert_eq!(text.contains(RESULT), shown, "{context}");
        // `f(arm_r0, arm_r1)`: the parameter is back in the signature, and the
        // body uses it. A signature alone may name R1 for a later register.
        let mine = text.replace(RESULT, "");
        let names_r1 = |line: &&str| {
            line.split(|letter: char| !letter.is_alphanumeric() && letter != '_')
                .any(|word| word == "arm_r1")
        };
        let uses: Vec<&str> = mine.lines().filter(names_r1).collect();
        let declares = |line: &&str| line.contains(&format!("{name}("));
        if expected == Expect::Own {
            assert!(uses.iter().any(declares) && uses.len() > 1, "{context}");
        } else if matches!(expected, Expect::ResultForBoth | Expect::OpenForAll) {
            let list = match expected {
                Expect::OpenForAll => "(arm_r0, arm_r1, arm_r2, arm_r3)",
                _ => "(arm_r0, arm_r1)",
            };
            let passes = |line: &&&str| line.contains(list);
            assert_eq!(uses.iter().filter(passes).count(), 1, "{context}");
            assert_eq!(uses.len(), 2, "{context}");
        } else if expected != Expect::HandedThrough {
            assert!(uses.iter().all(declares), "{context}");
        }
        let open = matches!(expected, Expect::Open | Expect::OpenForAll);
        if open {
            assert_eq!(answer["status"], "partial", "{context}");
        }
        assert_eq!(
            reasons.iter().any(|reason| reason.contains(REASON)),
            open,
            "{context}"
        );
    }
}
