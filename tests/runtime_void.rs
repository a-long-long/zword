//! Functions that end in a call of a runtime function whose public header
//! declares it `void` (issue #191).

#[path = "common/both_answers.rs"]
mod both_answers;

/// The status, the line that declares the function, and the text.
fn texts<const N: usize>(file: &str, names: [&str; N]) -> [(String, String, String); N] {
    // Mach-O puts an underscore in front of a C name.
    let mach_o = file.ends_with(".dylib");
    let shown = names.map(|name| format!("{}{name}", if mach_o { "_" } else { "" }));
    let asked = shown.each_ref().map(String::as_str);
    let found = both_answers::answers(&format!("runtime_void/{file}"), &asked);
    let texts: Vec<_> = (found.into_iter())
        .map(|(answer, _)| {
            let part = |key: &str| answer[key].as_str().expect("a text").to_owned();
            let text = part("pseudocode");
            let declared = text.lines().find(|line| line.ends_with(") {"));
            let declared = declared.expect("a declaration").to_owned();
            (part("status"), declared, text)
        })
        .collect();
    let Ok(texts) = texts.try_into() else {
        panic!("an answer for each name");
    };
    texts
}

const FILES: [&str; 4] = ["arm64.dylib", "x86_64.dylib", "aarch64.so", "x86_64.so"];

#[test]
fn a_function_that_ends_in_such_a_call_returns_nothing() {
    let names = [
        "releases_field",
        "releases_swift",
        "ends_catch",
        "releases_two",
        "calls_it",
        "passes_on",
        "calls_passes_on",
        "calls_both",
        "frees_first",
        "calls_frees",
    ];
    for file in FILES {
        for (name, (status, declared, text)) in names.iter().zip(texts(file, names)) {
            assert_eq!(status, "complete", "{file} {name}: {text}");
            assert!(declared.starts_with("void "), "{file} {name}: {text}");
            assert!(!text.contains("return "), "{file} {name}: {text}");
        }
    }
}

/// The other path of `logs` hands on what `os_log_type_enabled` returned, which
/// the machine code does not tell from a result. The call at the end is a
/// statement, and the text says that nothing of the function is left there.
#[test]
fn such_a_call_beside_a_value_is_a_statement() {
    for file in FILES {
        let [(status, declared, text)] = texts(file, ["logs"]);
        assert_eq!(status, "complete", "{file}: {text}");
        assert!(!declared.starts_with("void "), "{file}: {text}");
        assert!(text.contains("return v1;"), "{file}: {text}");
        assert!(!text.contains("return _os_log"), "{file}: {text}");
        let end = "; return; /* tail call */ /* _os_log_error_impl returns nothing */";
        assert!(text.contains(end), "{file}: {text}");
    }
}

/// The functions of a Linux library that it calls through its own PLT.
#[test]
fn a_function_behind_a_stub_of_its_own_file_is_asked_too() {
    let file = "x86_64.so";
    for (name, (status, declared, text)) in ["marks_second", "marks_all"]
        .iter()
        .zip(texts(file, ["marks_second", "marks_all"]))
    {
        assert_eq!(status, "complete", "{name}: {text}");
        assert!(declared.starts_with("void "), "{name}: {text}");
        assert!(!text.contains("return marks("), "{name}: {text}");
    }
    let names = ["counts_second", "marks_and_counts", "counts_or_marks"];
    for (name, (status, declared, text)) in names.iter().zip(texts(file, names)) {
        assert_eq!(status, "complete", "{name}: {text}");
        assert!(!declared.starts_with("void "), "{name}: {text}");
        assert!(text.contains("return counts("), "{name}: {text}");
    }
}

#[test]
fn a_result_stays_a_result() {
    let expected = [
        ("retains_field", "return objc_retain("),
        ("stores_weak", "return objc_storeWeak("),
        ("number_behind", "return 5;"),
        ("retains_behind", "return objc_retain("),
        // The file has a function of its own with this name.
        ("calls_own", "return CFRelease("),
        ("CFRelease", "return "),
        ("measures_first", "return strlen("),
        ("calls_measures", "return measures_first("),
        ("calls_retains", "return retains_one("),
        ("calls_or_not", "return retains_or_not("),
    ];
    for file in FILES {
        let names = expected.map(|(name, _)| name);
        for ((name, result), (status, declared, text)) in expected.iter().zip(texts(file, names)) {
            assert_eq!(status, "complete", "{file} {name}: {text}");
            assert!(!declared.starts_with("void "), "{file} {name}: {text}");
            assert!(text.contains(result), "{file} {name}: {text}");
        }
    }
}
