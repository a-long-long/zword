//! Calls of functions that return nothing. What the register of a result holds
//! behind such a call is no value: not of the callee, not of a caller that
//! returns it, and no argument of the next call.

#[path = "common/both_answers.rs"]
mod both_answers;

/// The libraries whose calls are modeled, and the register each returns an
/// integer in.
const FILES: [(&str, &str); 5] = [
    ("aarch64", "x0"),
    ("arm", "arm_r0"),
    ("powerpc", "ppc32_r3"),
    ("riscv64", "a0"),
    ("x86_64", "rax"),
];

struct Answer {
    status: String,
    text: String,
    reasons: Vec<String>,
}

/// What Zword answers for functions of a file, asked alone and in a sweep.
fn answers<const N: usize>(file: &str, names: [&str; N]) -> [Answer; N] {
    let kind = if file == "mips" { "elf" } else { "so" };
    let found = both_answers::answers(&format!("void_callees/{file}.{kind}"), &names);
    let answers: Vec<Answer> = found
        .into_iter()
        .map(|(answer, reasons)| {
            let part = |key: &str| answer[key].as_str().expect("a text").to_owned();
            Answer {
                status: part("status"),
                text: part("pseudocode"),
                reasons,
            }
        })
        .collect();
    answers.try_into().ok().expect("an answer for each name")
}

impl Answer {
    /// The type that function `name` is declared with.
    fn result(&self, name: &str) -> &str {
        let named = format!(" {name}(");
        let line = self.text.lines().find(|line| line.ends_with(") {"));
        let line = line.unwrap_or_else(|| panic!("no declaration: {}", self.text));
        let at = line
            .find(&named)
            .unwrap_or_else(|| panic!("{name}: {}", self.text));
        &line[..at]
    }

    fn is_complete(&self) -> &Self {
        assert_eq!(self.status, "complete", "{:?} {}", self.reasons, self.text);
        self
    }

    /// The text reads something that is not known, and says so.
    fn is_open(&self) -> &Self {
        assert_eq!(self.status, "partial", "{}", self.text);
        let unknown = |reason: &String| reason.contains("unknown value");
        assert!(self.reasons.iter().any(unknown), "{:?}", self.reasons);
        self
    }

    fn has(&self, part: &str) -> &Self {
        assert!(self.text.contains(part), "no {part}: {}", self.text);
        self
    }

    fn has_no(&self, part: &str) -> &Self {
        assert!(!self.text.contains(part), "{part}: {}", self.text);
        self
    }
}

/// `free` is declared without a result. The code of a function that ends in it
/// shows that it has none either, and so on up the callers.
#[test]
fn a_function_that_ends_in_such_a_call_returns_nothing() {
    let returns_nothing = |file: &str, name: &str, answer: &Answer| {
        answer.is_complete().has_no("return ").has_no("unknown");
        assert_eq!(answer.result(name), "void", "{file}: {}", answer.text);
    };
    for (file, _) in FILES {
        let [frees, calls] = answers(file, ["frees_field", "calls_it"]);
        returns_nothing(file, "frees_field", &frees);
        returns_nothing(file, "calls_it", &calls);
        // Position-independent PowerPC code cannot jump to an import.
        if file != "powerpc" {
            let [jumps] = answers(file, ["jumps_there"]);
            returns_nothing(file, "jumps_there", &jumps);
        }
    }
}

/// Calls in 32-bit x86 code of an ELF file are not modeled, and what is in eax
/// behind one is not known. The text says so, and takes nothing for a result.
#[test]
fn a_file_whose_calls_are_not_modeled_says_so() {
    let names = ["frees_field", "calls_it", "picks", "loads_number"];
    let found = answers("i686", names);
    for (name, answer) in names.iter().zip(&found) {
        assert_eq!(answer.status, "partial", "{name}: {}", answer.text);
        let not_modeled = |reason: &String| reason.contains("not modeled");
        assert!(
            answer.reasons.iter().any(not_modeled),
            "{:?}",
            answer.reasons
        );
        answer
            .has("32-bit call stack and ABI effects are not modeled")
            .has_no("return free(")
            .has_no("return frees_field(")
            .has_no("= free(");
    }
    let [_, _, picks, loads_number] = found;
    picks.has("return 7;");
    // The number is on the x87 stack, which is not modeled there either.
    loads_number.has("__opaque(");
}

/// Where another path has a value the function has a result, and the text says
/// where it gives none.
#[test]
fn a_function_with_a_value_on_one_path_says_where_it_has_none() {
    for (file, register) in FILES {
        let [picks] = answers(file, ["picks"]);
        assert_ne!(picks.result("picks"), "void", "{file}: {}", picks.text);
        let note = format!("{register} holds only what free left there */");
        picks.is_complete().has(&note).has("7");
    }
    let [takes] = answers("aarch64", ["takes_number"]);
    assert_ne!(takes.result("takes_number"), "void", "{}", takes.text);
    takes
        .is_complete()
        .has("return; /* x0 holds only what frees_field left there */")
        .has_no("= frees_field(");
}

/// What the code of a callee shows is read through 64 functions. A chain that
/// goes on, or that leads back to itself, gives no answer.
#[test]
fn a_chain_ends_at_a_bound_and_a_cycle_says_nothing() {
    let [near, far, ping, pong] = answers("aarch64", ["link_10", "link_0", "ping", "pong"]);
    assert_eq!(near.is_complete().result("link_10"), "void");
    assert_ne!(far.result("link_0"), "void", "{}", far.text);
    assert_ne!(ping.result("ping"), "void", "{}", ping.text);
    assert_ne!(pong.result("pong"), "void", "{}", pong.text);
}

/// The files whose CPU passes an argument in the register of a result.
const SHARED: [&str; 4] = ["aarch64", "arm", "powerpc", "riscv64"];

/// The callee does not touch the register. Behind the call it holds what the
/// caller had there, which is no result of the callee.
#[test]
fn a_callee_that_keeps_the_register_leaves_the_value_of_the_caller() {
    for file in SHARED {
        let [clears, number, stores] =
            answers(file, ["clears_second", "number_behind", "stores_own"]);
        assert_eq!(clears.is_complete().result("clears_second"), "void");
        number.is_complete().has("return 5;").has_no("unknown");
        number.has_no("return clears_second(");
        stores.is_complete().has("clears_second(").has_no("unknown");
        stores.has_no("= clears_second(");
    }
}

/// Every file whose calls are modeled, `mips.elf` too.
const ALL: [&str; 6] = ["aarch64", "arm", "mips", "powerpc", "riscv64", "x86_64"];

/// `int x = counted(p); sets_shared(); return x;` with `x` in the register of a
/// result all the time, as a compiler keeps it that sees what `sets_shared`
/// touches (`-fipa-ra`). "Does not touch it" is not "leaves nothing": the
/// function has the result.
#[test]
fn a_result_stays_over_the_call_of_a_function_that_does_not_touch_it() {
    for file in ALL {
        let names = ["counts_then_sets", "sets_if_none", "only_sets"];
        let [counts, sets, only] = answers(file, names);
        println!("== {file}\n{}\n{}\n{}", counts.text, sets.text, only.text);
        // The kept result stands in the first argument's register at the call,
        // and nothing at the call tells it from an argument.
        counts.is_complete().has("sets_shared(").has_no("unknown");
        sets.is_complete().has("sets_shared(").has_no("unknown");
        only.is_complete().has_no("unknown");
        // In ARM code nothing at the call tells what the registers hold from
        // arguments: they are listed, and marked.
        only.has(match file {
            "arm" => "sets_shared(/*?*/ arm_r0, ",
            _ => "sets_shared();",
        });
        for (name, answer) in [(names[0], &counts), (names[1], &sets)] {
            assert_ne!(answer.result(name), "void", "{file}: {}", answer.text);
            answer.has(" = counted(").has("return v1;");
        }
        assert_eq!(only.result("only_sets"), "void", "{file}: {}", only.text);
    }
    // The value is set in the delay slot of the call.
    let [five] = answers("mips", ["sets_then_five"]);
    five.is_complete().has("sets_shared();").has("return 5;");
    // Another path ends in a jump to a function with a result.
    let [either] = answers("x86_64", ["sets_or_counts"]);
    either.is_complete().has_no("= sets_shared(");
    either.has_no("return sets_shared(");
}

/// A function that jumps to such a callee leaves the register as well. Where a
/// caller uses it, the text says that the result is open, as `memset` returns
/// its argument.
#[test]
fn a_function_that_leaves_its_argument_in_the_register_may_return_it() {
    let names = ["calls_filler", "calls_mover", "jumps_to_it"];
    let [filler, mover, jumps] = answers("aarch64", names);
    assert_eq!(filler.is_complete().result("calls_filler"), "void");
    assert_eq!(mover.is_complete().result("calls_mover"), "void");
    jumps
        .is_complete()
        .has("whether it returns its argument is not decided");
    let [stores] = answers("aarch64", ["stores_behind_jump"]);
    stores.is_complete().has_no("= jumps_to_it(");
}

/// What a function writes there and what it puts back is a result, on a path
/// that never returns as well.
#[test]
fn a_function_that_writes_the_register_may_have_a_result() {
    let [puts, takes] = answers("aarch64", ["puts_back", "takes_back"]);
    assert_ne!(puts.is_complete().result("puts_back"), "void");
    takes.is_complete().has("puts_back(").has("= puts_back(");
    let [stops, stores] = answers("aarch64", ["stops_or_keeps", "stores_behind_stop"]);
    assert_ne!(stops.result("stops_or_keeps"), "void", "{}", stops.text);
    stores.has("= stops_or_keeps(");
}

/// Whatever reads the register behind a function that is declared without a
/// result reads something unknown. Where only the code of the function says so,
/// the reader is evidence that it has a result.
#[test]
fn what_is_read_behind_such_a_call_is_not_known() {
    let [stores, there] = answers("aarch64", ["stores_it", "stores_what_is_there"]);
    stores.is_open().has("unknown_x0_").has_no("= free(");
    there.has("= frees_second(").has_no("unknown_x0_");
}

/// The register is no argument of the next call, unless that function reads it
/// or another argument was set behind it.
#[test]
fn the_next_call_does_not_get_what_was_left() {
    let names = ["then_asks", "then_calls_out"];
    let [asks, out] = answers("aarch64", names);
    asks.is_complete().has("reads_none()");
    out.is_complete().has("from_outside()");
    let [second, one] = answers("aarch64", ["then_passes_second", "then_passes_one"]);
    second.is_open().has("from_outside(unknown_x0_").has(", 5)");
    one.is_open().has("reads_one(unknown_x0_");
}

/// Where another path sets the argument it is one, and unknown on the first
/// path, unless the whole code of the callee reads no argument.
#[test]
fn an_argument_that_one_path_sets_is_one() {
    let names = ["may_pass", "may_pass_to_many", "may_pass_to_none"];
    let [out, many, none] = answers("aarch64", names);
    out.is_open().has_no("from_outside()").has("unknown_x0_");
    many.is_open().has_no("reads_many()").has("unknown_x0_");
    none.is_complete().has("reads_none()").has_no("unknown");
}

/// A callee that does not touch x0 leaves the caller's own value there.
#[test]
fn a_value_that_a_callee_does_not_touch_stays_an_argument() {
    let [passes] = answers("aarch64", ["passes_it_on"]);
    passes.is_complete().has_no("free()").has_no("unknown");
    assert_eq!(passes.result("passes_it_on"), "void");
}

/// Its result is in other registers, which the text says or leaves open. It is
/// not `void`.
#[test]
fn a_floating_point_result_is_not_lost() {
    let [polar] = answers("aarch64", ["polar"]);
    assert_ne!(polar.result("polar"), "void", "{}", polar.text);
}

/// C++ declares `operator delete` without a result. A destructor returns `this`
/// on ARM32, and one that deletes the object as well does not.
#[test]
fn an_operator_delete_returns_nothing() {
    let [deletes] = answers("aarch64", ["deletes"]);
    assert_eq!(deletes.is_complete().result("deletes"), "void");
    let [complete, deleting] = answers("arm", ["_ZN1AD1Ev", "_ZN1AD0Ev"]);
    assert!(!complete.text.contains("\nvoid "), "{}", complete.text);
    complete.is_complete().has("return ");
    deleting.is_complete().has_no("return ").has("\nvoid ");
}

/// The rest of the register is what the callee left, and the byte is the
/// result.
#[test]
fn a_byte_above_such_a_call_is_a_result() {
    let [says] = answers("x86_64", ["says_yes"]);
    assert_ne!(says.is_complete().result("says_yes"), "void");
}

/// Libraries with results of which a function sets the second register alone, and the
/// two registers of a wide result.
const HALVES: [(&str, &str, &str); 3] = [
    ("half_aarch64", "x0", "x1"),
    ("half_arm", "arm_r0", "arm_r1"),
    ("half_powerpc", "ppc32_r3", "ppc32_r4"),
];

/// The argument in the first register may be the other half of such a result, so a
/// caller has what the call returns there, and not a 5 of its own.
#[test]
fn a_callee_that_sets_the_second_register_alone_may_have_a_result() {
    for (file, first, second) in HALVES {
        let names = ["sets_second", "passes_five", "jumps_to_it"];
        let [sets, passes, jumps] = answers(file, names);
        assert_eq!(sets.status, "partial", "{file}: {}", sets.text);
        let named = format!("a value is left in {}", &second[second.len() - 2..]);
        let reasons = sets.reasons.join("; ");
        assert!(reasons.contains(&named), "{file}: {reasons}");
        sets.has(&format!("return {first};"))
            .has(&format!("/* {second} = "));
        passes.has("return sets_second(5, ").has_no("return 5");
        jumps.has("return sets_second(");
    }
}

/// `sync` of the C library returns nothing. What a function of that name in the file
/// itself does not touch is still the value of its caller.
#[test]
fn a_function_of_the_file_does_what_its_code_does_whatever_its_name_is() {
    for (file, ..) in HALVES {
        let [named, other] = answers(file, ["counts_then_sync", "counts_then_sets"]);
        assert_ne!(named.result("counts_then_sync"), "void", "{file}");
        named.is_complete().has("return ");
        let renamed = named.text.replace("counts_then_sync(", "counts_then_sets(");
        assert_eq!(
            renamed.replace("sync(", "sets_shared("),
            other.text,
            "{file}"
        );
    }
}
