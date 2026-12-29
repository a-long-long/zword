//! The arguments of a call through the PLT stub of a function of the same
//! library are those the function reads (see `fixtures/stub_reads`).

#[path = "common/both_answers.rs"]
mod both_answers;

const FILES: [&str; 2] = ["x86_64.so", "aarch64.so"];

/// The texts of the functions `names` of a fixture, all of them complete.
fn texts<const N: usize>(file: &str, names: [&str; N]) -> [String; N] {
    let found = both_answers::answers(&format!("stub_reads/{file}"), &names);
    let texts: Vec<_> = (found.into_iter())
        .map(|(answer, reasons)| {
            let text = answer["pseudocode"].as_str().expect("a text").to_owned();
            assert_eq!(answer["status"], "complete", "{file}: {reasons:?} {text}");
            text
        })
        .collect();
    texts.try_into().expect("an answer for each name")
}

/// The list behind `callee(` in `text`, a string in it without its letters.
fn list(text: &str, callee: &str) -> Vec<String> {
    let start = text.find(&format!("{callee}(")).unwrap_or_else(|| {
        panic!("no {callee} in {text}");
    });
    let (mut depth, mut quoted, mut items) = (0, false, vec![String::new()]);
    for letter in text[start + callee.len() + 1..].chars() {
        match letter {
            '"' => quoted = !quoted,
            _ if quoted => continue,
            '(' | '[' => depth += 1,
            ')' if depth == 0 => {
                let items = items.iter().map(|item| item.trim().to_owned());
                return items.filter(|item| !item.is_empty()).collect();
            }
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                items.push(String::new());
                continue;
            }
            _ => {}
        }
        items.last_mut().unwrap().push(letter);
    }
    panic!("{callee}: a list without an end in {text}")
}

/// `fits` compares two values of its own in front of the call, and at least one
/// of them stands in a register behind the two arguments. The function does not
/// say that it takes no third one, because it calls another one through a
/// pointer, so the value stays, with a mark.
#[test]
fn a_value_that_the_function_is_not_seen_to_read_has_a_mark() {
    for file in FILES {
        let [text] = texts(file, ["fits"]);
        let arguments = list(&text, "warns");
        let (known, others) = arguments.split_at(2);
        assert!(known[0].starts_with("\"\""), "{file}: {text}");
        assert_eq!(known[1], "0xd", "{file}: {text}");
        assert!(!others.is_empty(), "{file}: {text}");
        let marked = |argument: &String| argument.starts_with("/*?*/ ");
        assert!(others.iter().all(marked), "{file}: {text}");
    }
}

/// `warns` hands both of its arguments on as they came, through the stub of
/// `reports`, which hands one of them on through a pointer.
#[test]
fn a_function_has_the_arguments_that_it_hands_on_through_a_stub() {
    for (file, registers) in FILES.into_iter().zip([["rdi", "rsi"], ["x0", "x1"]]) {
        let [text] = texts(file, ["warns"]);
        let parameters = registers.map(|register| format!("uint64_t {register}"));
        assert_eq!(list(&text, " warns"), parameters, "{file}: {text}");
        let handed = list(&text, "reports");
        assert!(handed[0].ends_with(registers[0]), "{file}: {text}");
        assert!(handed[1].starts_with(registers[1]), "{file}: {text}");
        // Nothing says that there is no third one.
        let open = text.contains("more arguments unknown") || handed[2].starts_with("/*?*/ ");
        assert!(open, "{file}: {text}");
    }
}

/// `encrypts` stores its result through its third argument, behind an AES
/// instruction. What stands behind that is the caller's own value.
#[test]
fn an_argument_that_is_read_behind_an_aes_instruction_has_no_mark() {
    let [text] = texts("aarch64.so", ["asks_encryption"]);
    let arguments = list(&text, "encrypts");
    let (known, others) = arguments.split_at(3);
    assert!(!known.concat().contains("/*"), "{text}");
    assert!(
        others.iter().all(|other| other.starts_with("/*?*/ ")),
        "{text}"
    );
}

/// What the caller sets for the call alone is an argument, whatever the function
/// does with it.
#[test]
fn an_argument_that_the_function_ignores_stays() {
    for file in FILES {
        let [square, structures] = texts(file, ["is_square", "asks_structures"]);
        assert_eq!(list(&square, "ignores")[1..], ["9"], "{file}: {square}");
        for (callee, count) in [("takes_pair", 3), ("takes_low", 3)] {
            let arguments = list(&structures, callee);
            assert_eq!(arguments.len(), count, "{file}: {structures}");
            assert!(
                !arguments.concat().contains("/*?*/"),
                "{file}: {structures}"
            );
        }
    }
}

/// The code of an IFUNC chooses the function that is called, a weak function is
/// there to be replaced, and one with a variable argument list does not say what
/// it is given: none of them is asked, and no argument loses its place.
#[test]
fn a_function_that_cannot_say_what_it_takes_is_not_asked() {
    for file in FILES {
        let [chosen, weak, variadic] = texts(file, ["asks_chosen", "asks_weakly", "asks_variadic"]);
        for (text, callee, count) in [
            (&chosen, "chosen", 3),
            (&weak, "weakly", 1),
            (&variadic, "logs", 5),
            (&variadic, "adds", 4),
            (&variadic, "opens", 3),
        ] {
            let start = text.rfind(&format!("{callee}(")).unwrap();
            let arguments = list(&text[start..], callee);
            assert_eq!(arguments.len(), count, "{file} {callee}: {text}");
            assert!(
                !arguments.concat().contains("/*?*/"),
                "{file} {callee}: {text}"
            );
        }
    }
}
