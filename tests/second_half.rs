//! Results of 64 bits in two registers of 32 (`tests/fixtures/second_half`): the
//! pseudocode shows both halves where a caller reads the second, and names the
//! register where nothing says whether it is part of the result. `decompile`
//! and a sweep answer alike.

#[path = "common/both_answers.rs"]
mod both_answers;

/// The files, with the second register of a result.
const FILES: [(&str, &str); 7] = [
    ("i386", "edx"),
    ("mips32", "v1"),
    ("mipsel", "v1"),
    ("ppc", "r4"),
    ("a32", "r1"),
    ("t32", "r1"),
    ("soft", "r1"),
];

/// How a return joins two halves.
const PAIR: &str = " << 32 | (uint32_t)";

/// Whether the file has calls that are not modeled: 32-bit x86 ELF code. A
/// function with one is partial and says so, and shows nothing of the result.
fn has_opaque_calls(context: &str) -> bool {
    context.starts_with("i386 ")
}

/// `read_join` of 32-bit PowerPC: its arguments arrive where the result goes, so
/// `void f(int, int) { sink = 4; }` is the same code.
fn sets_no_result(context: &str) -> bool {
    context.starts_with("ppc read_join ")
}

/// The answer for each of `names` in every file: a line to print, the
/// signature, the status, the text and whether the second register is a reason.
fn each(names: &[&str], check: impl Fn(&str, &str, &str, &str, bool)) {
    for (cpu, register) in FILES {
        let left = format!("a value is left in {register} at the return");
        let answers = both_answers::answers(&format!("second_half/halves.{cpu}"), names);
        for (name, (answer, reasons)) in names.iter().zip(&answers) {
            let text = answer["pseudocode"].as_str().unwrap();
            let status = answer["status"].as_str().unwrap();
            let context = format!("{cpu} {name} {status} {reasons:?}: {text}");
            let mut lines = text.lines();
            let signature = lines
                .find(|line| line.contains(&format!("{name}(")) && line.ends_with('{'))
                .unwrap_or_else(|| panic!("no signature: {context}"));
            let named = reasons.iter().any(|reason| reason.contains(&left));
            check(&context, signature, status, text, named);
        }
    }
}

#[test]
fn a_value_in_the_second_register_is_named_where_no_caller_is_known() {
    let names = [
        "open_pair",
        "open_loaded",
        "open_product",
        "open_signed",
        "wide_join",
    ];
    each(&names, |context, _, status, text, named| {
        // PowerPC gets both halves where it returns them: nothing is left to do.
        if context.starts_with("ppc wide_join ") {
            return;
        }
        assert!(named, "{context}");
        assert_eq!(status, "partial", "{context}");
        assert!(!text.contains(PAIR), "{context}");
    });
}

/// A function that hands on what another one returned in both registers.
#[test]
fn a_half_that_a_call_left_is_named() {
    each(
        &["hands_on", "hands_back"],
        |context, _, status, _, named| {
            assert!(named || has_opaque_calls(context), "{context}");
            assert_eq!(status, "partial", "{context}");
        },
    );
    each(&["hands_one"], |context, _, status, _, named| {
        assert!(!named, "{context}");
        assert_eq!(status == "partial", has_opaque_calls(context), "{context}");
    });
}

#[test]
fn both_halves_are_shown_where_a_caller_reads_the_second() {
    let names = ["read_pair", "read_loaded", "read_product", "read_join"];
    each(&names, |context, signature, status, text, named| {
        assert!(!named, "{context}");
        assert_eq!(status, "complete", "{context}");
        if sets_no_result(context) {
            return;
        }
        assert!(signature.starts_with("uint64_t "), "{context}");
        assert!(text.contains(PAIR), "{context}");
    });
}

/// The caller of a function that sets neither register may use what it passed
/// itself (GCC's `-fipa-ra`), so its text says that the result is open, and which
/// call uses the second register.
#[test]
fn a_result_that_is_the_arguments_in_their_places_is_open() {
    each(
        &["read_join", "none"],
        |context, signature, status, text, _| {
            let open = "whether it returns its arguments is not decided: ";
            let uses = " uses ppc32_r4, the second register of a 64-bit result";
            let says = text.contains(open) && text.contains(uses);
            assert_eq!(says, sets_no_result(context), "{context}");
            if says {
                assert_eq!(status, "complete", "{context}");
                assert!(signature.starts_with("void "), "{context}");
            }
        },
    );
}

/// The type of the result says that there are 64 bits, and the cast that the
/// upper ones are 0.
#[test]
fn a_high_half_of_zero_is_left_out() {
    each(
        &["read_small"],
        |context, signature, status, text, named| {
            assert!(!named, "{context}");
            assert_eq!(status, "complete", "{context}");
            assert!(signature.starts_with("uint64_t "), "{context}");
            assert!(text.contains("return (uint32_t)"), "{context}");
            assert!(!text.contains(PAIR), "{context}");
        },
    );
}

/// `read_join` returns its two arguments, the second one as the low half. A
/// text with one of them has lost the other.
#[test]
fn both_arguments_are_in_a_result_that_joins_them() {
    each(&["read_join"], |context, signature, _, text, _| {
        if sets_no_result(context) {
            return;
        }
        // A header of this code lists no words of the stack.
        if context.starts_with("i386 ") {
            for word in ["(esp + 4)", "(esp + 8)"] {
                assert!(text.contains(word), "{context}");
            }
            return;
        }
        let parameters = signature.split_once('(').unwrap().1;
        let parameters = parameters.rsplit_once(')').unwrap().0;
        let names: Vec<_> = parameters
            .split(", ")
            .map(|one| one.rsplit([' ', '*']).next().unwrap())
            .collect();
        let [high, low] = names[..] else {
            panic!("two parameters: {context}");
        };
        let joined = format!("return (uint64_t){high} << 32 | (uint32_t){low};");
        assert!(text.contains(&joined), "{context}");
    });
}

/// Each half in its place, on a CPU with the high half in the first register and
/// on one with the low half there.
#[test]
fn the_halves_are_told_apart_in_either_byte_order() {
    each(&["read_loaded"], |context, _, _, text, _| {
        let big_endian = context.starts_with("mips32 ") || context.starts_with("ppc ");
        let returned = text.lines().find(|line| line.contains(PAIR)).unwrap();
        let (high, low) = returned.split_once(PAIR).unwrap();
        // A half that has a variable of its own is what that was given.
        let given = |half: &str| {
            let name = half
                .trim_end_matches(';')
                .rsplit([')', ' '])
                .next()
                .unwrap();
            let set = format!(" {name} = ");
            let line = text.lines().find(|line| line.contains(&set));
            line.unwrap_or(half).to_owned()
        };
        let (high, low) = (given(high), given(low));
        // The second element of the array: its low word is at 8 in
        // little-endian code and at 12 in big-endian code.
        let at = |half: &str| ["12", "0xc", "[3]"].iter().any(|word| half.contains(word));
        assert_eq!(at(&low), big_endian, "{context}");
        assert_eq!(at(&high), !big_endian, "{context}");
    });
}

#[test]
fn a_result_of_one_register_stays_as_it_is() {
    let names = ["one_high", "one_third", "one_loaded", "one_loop", "none"];
    each(&names, |context, _, status, text, named| {
        assert!(!named, "{context}");
        // The division by 3 is an `smmul` on ARM, which is not modeled.
        let arm = context.starts_with("a32 one_third ") || context.starts_with("t32 one_third ");
        let opaque = arm && context.contains("instruction is not modeled");
        assert_eq!(status == "partial", opaque, "{context}");
        assert!(!text.contains(PAIR), "{context}");
    });
}

/// `reads` returns nothing, but both halves of what its last call returned are
/// still in the registers of a result at its return. The text shows the first, as
/// for `hands_back`, whose code has the same shape, so it names the second.
#[test]
fn what_the_last_call_left_in_both_registers_is_named() {
    each(&["reads"], |context, _, status, text, named| {
        assert!(named || has_opaque_calls(context), "{context}");
        assert_eq!(status, "partial", "{context}");
        assert!(!text.contains(PAIR), "{context}");
    });
}

/// A register that the code behind a call names is not always one the call
/// returned a value in.
#[test]
fn only_a_read_of_what_the_call_left_says_that_there_is_a_half() {
    for cpu in ["a32", "t32"] {
        let names = ["guarded", "joined", "sometimes", "last", "other", "taken"];
        let answers = both_answers::answers(&format!("second_half/behind.{cpu}"), &names);
        for (name, (answer, reasons)) in names.iter().zip(&answers) {
            let context = format!("{cpu} {name} {reasons:?}: {}", answer["pseudocode"]);
            let named = reasons
                .iter()
                .any(|one| one.contains("a value is left in r1"));
            assert_eq!(named, *name == "taken", "{context}");
            let status = if named { "partial" } else { "complete" };
            assert_eq!(answer["status"], status, "{context}");
        }
    }
}

/// A division of i386 leaves the rest in EDX.
#[test]
fn a_quotient_is_not_half_of_a_result() {
    let names = ["one_quotient", "one_rest"];
    let answers = both_answers::answers("second_half/halves.i386", &names);
    for (name, (answer, reasons)) in names.iter().zip(&answers) {
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(answer["status"], "complete", "{name} {reasons:?}: {text}");
        assert!(!text.contains(PAIR), "{name}: {text}");
    }
}
