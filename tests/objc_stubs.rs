//! Calls of the Objective-C runtime through the stubs of a Mach-O library have
//! the arguments that the runtime declares.

#[path = "common/both_answers.rs"]
mod both_answers;

#[test]
fn a_call_through_a_plain_stub_has_all_its_arguments() {
    for (file, second) in [("arm64", "x1"), ("x86_64", "rsi")] {
        let names = ["_sets", "_sets_weak", "_keeps", "_gives"];
        let found = both_answers::answers(&format!("objc_stubs/{file}.dylib"), &names);
        let texts: Vec<&str> = (found.iter())
            .map(|(answer, _)| {
                assert_eq!(answer["status"], "complete", "{file}: {answer}");
                answer["pseudocode"].as_str().unwrap()
            })
            .collect();
        let [sets, sets_weak, keeps, gives] = texts[..] else {
            panic!("{file}: {texts:?}")
        };
        for (text, call) in [(sets, "objc_storeStrong("), (sets_weak, "objc_storeWeak(")] {
            let line = text.lines().find(|line| line.contains(call));
            let line = line.unwrap_or_else(|| panic!("no {call}: {text}"));
            assert!(line.contains(&format!(", {second})")), "{file}: {text}");
            assert!(!line.contains("arguments inferred"), "{file}: {text}");
        }
        let declared = |text: &str| {
            text.lines()
                .find(|line| line.ends_with(") {"))
                .unwrap()
                .to_owned()
        };
        assert!(declared(sets).starts_with("void "), "{file}: {sets}");
        assert!(
            sets_weak.contains("return objc_storeWeak("),
            "{file}: {sets_weak}"
        );
        assert!(!declared(keeps).starts_with("void "), "{file}: {keeps}");
        assert!(!keeps.contains("= objc_release("), "{file}: {keeps}");
        assert!(
            gives.contains("return objc_autoreleaseReturnValue("),
            "{file}: {gives}"
        );
    }
}
