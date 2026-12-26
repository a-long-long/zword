//! Calls of imported functions in ARM32 ELF images, through the CLI.
//!
//! The images in `tests/fixtures/arm32_plt` are GCC, GNU ld and LLD output
//! (see its README). Which stub is whose comes from the `readelf` and
//! `objdump` listings next to them.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

const ARM_LD: &[u8] = include_bytes!("fixtures/arm32_plt/arm-ld.so");
const THUMB_LD: &[u8] = include_bytes!("fixtures/arm32_plt/thumb-ld.so");
const IMAGES: [(&str, &[u8]); 6] = [
    ("arm-ld.so", ARM_LD),
    (
        "arm-ld-long.so",
        include_bytes!("fixtures/arm32_plt/arm-ld-long.so"),
    ),
    (
        "arm-lld.so",
        include_bytes!("fixtures/arm32_plt/arm-lld.so"),
    ),
    (
        "arm-lld-rela.so",
        include_bytes!("fixtures/arm32_plt/arm-lld-rela.so"),
    ),
    ("thumb-ld.so", THUMB_LD),
    ("m4-ld.so", include_bytes!("fixtures/arm32_plt/m4-ld.so")),
];
const FUNCTIONS: [&str; 5] = ["ends", "length", "unknown", "last", "conditional"];

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("zword-arm32-plt-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn zword(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "{error}: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn write(root: &Path, name: &str, bytes: &[u8]) -> String {
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

fn decompile(root: &Path, input: &str, function: &str) -> Value {
    let store = root.join("store");
    zword(&[
        "decompile",
        input,
        function,
        "--store",
        store.to_str().unwrap(),
        "--budget-ms",
        "600000",
    ])
}

fn text(reply: &Value) -> &str {
    reply["pseudocode"]
        .as_str()
        .unwrap_or_else(|| panic!("no pseudocode: {reply}"))
}

/// Why a decompiled function is partial: the reasons its saved diagnostics
/// give. The reply itself names none.
fn reasons(root: &Path, reply: &Value) -> Vec<String> {
    let store = root.join("store");
    let diagnostics = zword(&[
        "read-decompilation-diagnostics",
        reply["binary_id"].as_str().unwrap(),
        reply["address"].as_str().unwrap(),
        reply["decompilation"]["artifact_id"].as_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
    ]);
    diagnostics["unknowns"]
        .as_array()
        .unwrap_or_else(|| panic!("no reasons: {diagnostics}"))
        .iter()
        .map(|unknown| unknown["reason"].as_str().unwrap().to_owned())
        .collect()
}

/// The texts of all functions, as a sweep stores them.
fn exported(root: &Path, input: &str, name: &str) -> Vec<String> {
    let export = root.join(format!("{name}.c"));
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["sweep-export", input, "--store"])
        .arg(root.join("sweeps"))
        .arg("--output")
        .arg(&export)
        .args(["--workers", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    fs::read_to_string(&export)
        .unwrap()
        .lines()
        .filter_map(|row| STANDARD.decode(row.split('\t').nth(2)?).ok())
        .map(|text| String::from_utf8(text).unwrap().trim().to_owned())
        .collect()
}

/// Offset of the last place `pattern` stands in `bytes`.
fn last_place(bytes: &[u8], pattern: &[u8]) -> usize {
    bytes
        .windows(pattern.len())
        .rposition(|window| window == pattern)
        .unwrap()
}

/// Every linker's stub names its import at the call, the import's
/// declaration gives the arguments and the result, and `abort` and `exit`
/// end the path: before, `ends` ran from the call of `exit` into that of
/// `abort` and on into the next function's bytes.
#[test]
fn calls_of_import_stubs_have_the_imports_names_and_prototypes() {
    let root = scratch("names");
    for (name, bytes) in IMAGES {
        let input = write(&root, name, bytes);
        let whole = |function: &str| {
            let reply = decompile(&root, &input, function);
            assert_eq!(reply["status"], "complete", "{name} {function}: {reply}");
            let text = text(&reply).to_owned();
            for gap in ["sub_", "__unknown", "__jump"] {
                assert!(!text.contains(gap), "{name} {function}: {gap} in {text}");
            }
            text
        };
        let ends = whole("ends");
        for part in ["abort();", "exit(4);", "arm_r0 + 1"] {
            assert_eq!(ends.matches(part).count(), 1, "{name}: {part} in {ends}");
        }
        let length = whole("length");
        assert!(length.contains("strlen("), "{name}: {length}");
        assert!(length.contains("arm_r1"), "{name}: {length}");
        assert!(length.contains("const char"), "{name}: {length}");
        let last = whole("last");
        assert!(last.contains("return puts(arm_r0);"), "{name}: {last}");
        // No declaration: a name, and no more arguments than are shown.
        let unknown = decompile(&root, &input, "unknown");
        assert!(text(&unknown).contains("private_import("), "{unknown}");
        // `blne abort`: the path goes on after a call under a condition.
        let conditional = decompile(&root, &input, "conditional");
        let conditional = text(&conditional);
        assert!(
            !conditional.contains("__no_fallthrough") && conditional.contains(" + 1;"),
            "{name}: {conditional}"
        );
    }
    // The stub itself, as a function, shows whose it is.
    let input = write(&root, "arm-ld.so", ARM_LD);
    let stub = decompile(&root, &input, "0x298");
    assert!(text(&stub).starts_with("// name: exit\n"), "{stub}");
    fs::remove_dir_all(&root).unwrap();
}

/// The last instruction of `guarded` calls `__stack_chk_fail`. Its literal
/// pool and `after`, the next function, are no part of it, though the bytes
/// decode without a warning.
#[test]
fn a_function_ends_at_its_call_of_stack_chk_fail() {
    let root = scratch("guard");
    let input = write(
        &root,
        "guard-ld.so",
        include_bytes!("fixtures/arm32_plt/guard-ld.so"),
    );
    let reply = decompile(&root, &input, "guarded");
    assert_eq!(reply["status"], "complete", "{reply}");
    let text = text(&reply);
    assert_eq!(text.matches("__stack_chk_fail();").count(), 1, "{text}");
    assert!(text.contains("fill("), "{text}");
    // `after` returns a product plus 7.
    for foreign in [" + 7", "sub_", "__jump", "__unknown"] {
        assert!(!text.contains(foreign), "{foreign} in {text}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// `atof` and `strtod` return a `double`: in R0 and R1 under the base
/// variant, in D0 under the hard-float one. Neither register is the value of
/// the call, so no text shows it as that without a mark.
///
/// Under the base variant the text has both words, and a function that uses
/// them is complete. One that returns the `double` shows the low word of it
/// and is partial. Under the hard-float one D0 has a name, the result of the
/// call, and a function that reads it is complete.
///
/// `void f(s) { stored = atof(s); }` and `double f(s) { return stored =
/// atof(s); }` are the same code: both texts say that the result is not
/// decided, and neither gives a return as a reason. A function that puts the
/// value back into the register behind another call (`again`) returns it, not
/// what the other call left. Under the hard-float variant one that leaves it
/// there (`kept`, `tail`) returns what the call does.
#[test]
fn a_floating_point_result_is_not_shown_as_an_integer() {
    const MARK: &str = "/* tail call: the result handed on is floating point, not an integer */";
    const RETURNED: &str = "floating-point return value is not rendered";
    const OPEN: &str = "whether it returns a result is not decided: the floating-point result of";
    let root = scratch("floats");
    for variant in ["soft", "hard"] {
        let name = format!("floats-{variant}.so");
        let input = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/arm32_plt")
            .join(&name);
        let input = input.to_str().unwrap();
        let swept = exported(&root, input, &name);
        for import in ["atof", "strtod"] {
            let call = format!("{import}(");
            let mut stores = Vec::new();
            for case in [
                "int", "low", "high", "plus", "kept", "tail", "unused", "store", "both", "again",
            ] {
                let function = format!("{import}_{case}");
                let reply = decompile(&root, input, &function);
                let what = format!("{name} {function}: {reply}");
                let text = text(&reply);
                assert!(swept.iter().any(|swept| swept == text.trim()), "{what}");
                let shown: Vec<&str> = text
                    .lines()
                    .map(str::trim)
                    .filter(|line| line.contains(&call))
                    .collect();
                assert_eq!(shown.len(), 1, "{what}");
                let hard = variant == "hard";
                let handed = format!("return /*double*/ {call}");
                let taken = format!("(uint32_t)zw_bits64({call}");
                assert!(
                    match (case, variant) {
                        ("tail", "hard") => {
                            shown[0].starts_with(&handed) && shown[0].ends_with("; /* tail call */")
                        }
                        ("tail", _) => shown[0].starts_with("return ") && shown[0].ends_with(MARK),
                        ("kept", "hard") => shown[0].starts_with(&format!("uint64_t v1 = {call}")),
                        ("unused" | "high", _) | (_, "hard") =>
                            shown[0].starts_with(&call) && shown[0].ends_with(");"),
                        _ => shown[0].contains(&taken),
                    },
                    "{what}"
                );
                let reasons = reasons(&root, &reply);
                let what = format!("{what} {reasons:?}");
                let gives = |reason: &str| reasons.iter().any(|given| given == reason);
                let undecided = matches!(case, "store" | "both");
                assert_eq!(text.contains(OPEN), undecided, "{what}");
                assert!(!text.contains("unknown_arm_"), "{what}");
                let named = hard && !matches!(case, "kept" | "tail" | "unused");
                // `low` keeps the 32 bits it returns.
                let kind = if case == "low" {
                    "uint32_t "
                } else {
                    "uint64_t "
                };
                let result = text.lines().find_map(|line| {
                    let line = line.trim().strip_suffix(" = __result_arm_d0();")?;
                    line.strip_prefix(kind)
                });
                assert_eq!(result.is_some(), named, "{what}");
                assert_eq!(text.contains("__result_arm_d0()"), named, "{what}");
                let words =
                    variant == "soft" && matches!(case, "int" | "high" | "plus" | "store" | "both");
                // Both words are in the text, or the one that is used.
                let high = usize::from(words || (case, variant) == ("again", "soft"));
                assert_eq!(text.matches("__result_arm_r1()").count(), high, "{what}");
                if named || words {
                    assert_eq!(reply["status"], "complete", "{what}");
                    assert!(reasons.is_empty(), "{what}");
                }
                if words && !undecided {
                    let taker = match case {
                        "int" => "__aeabi_d2iz(",
                        "plus" => "__aeabi_dadd(",
                        _ => {
                            assert!(!text.contains("zw_bits64"), "{what}");
                            continue;
                        }
                    };
                    // `int` passes two words, `plus` those and the two of 1.0.
                    let arguments = text.split(taker).nth(1).expect("the call");
                    let arguments = &arguments[..arguments.find(" /*").unwrap()];
                    let one = arguments.ends_with(", 0, 0x3ff00000)");
                    assert_eq!(one, case == "plus", "{what}");
                    let list = if one { 4 } else { 2 };
                    assert_eq!(arguments.split(", ").count(), list, "{what}");
                    continue;
                }
                if undecided {
                    let confidence = &reply["decompilation"]["confidence"];
                    assert_eq!(confidence["undecided_result"], true, "{what}");
                    assert!(text.contains(&format!("void {function}(")), "{what}");
                    assert!(
                        !text
                            .lines()
                            .any(|line| line.trim_start().starts_with("return")),
                        "{what}"
                    );
                    stores.push(text.lines().filter(|line| line.contains(" = ")).count());
                    continue;
                }
                if case == "unused" {
                    assert_eq!(reply["status"], "complete", "{what}");
                    assert!(reasons.is_empty(), "{what}");
                    assert!(text.contains("return 5;"), "{what}");
                    continue;
                }
                if let Some(result) = result {
                    let returned = format!("return /*double*/ {result};");
                    assert_eq!(text.contains(&returned), case == "again", "{what}");
                    continue;
                }
                if hard {
                    let header = format!("/*double*/ uint64_t {function}(");
                    assert_eq!(reply["status"], "complete", "{what}");
                    assert!(text.contains(&header), "{what}");
                    let returned = text.contains("return /*double*/ v1;");
                    assert_eq!(returned, case == "kept", "{what}");
                    continue;
                }
                assert_eq!(reply["status"], "partial", "{what}");
                // `low` of the base variant is the code of a function that
                // returns the `double`.
                assert!(gives(RETURNED), "{what}");
            }
            assert!(
                matches!(stores[..], [store, both] if store > 0 && store == both),
                "{name} {import}: {stores:?}"
            );
        }
        // R1 is the high half of a 64-bit integer, and the text says that it
        // is the register, not another value of the call.
        let reply = decompile(&root, input, "atoll_high");
        let text = text(&reply);
        assert_eq!(reply["status"], "complete", "{name}: {reply}");
        assert_eq!(text.matches("atoll(").count(), 1, "{name}: {text}");
        assert_eq!(
            text.matches("__result_arm_r1()").count(),
            1,
            "{name}: {text}"
        );
    }
    fs::remove_dir_all(&root).unwrap();
}

/// What stands in R0 and R1 behind a call under the base standard: a `double`
/// goes on to an instruction and to another call, in the same registers or in
/// R2 and R3 behind a gap, and a `float` is its bits. In hard-float code a
/// variadic function and a helper of the compiler return there as well.
///
/// The hard-float `average(2, 1.0, 2.0)` brings the 2.0 to the stack through D7
/// (`vmov.f64 d7, #2.0; vstr d7, [sp]`). Nothing says that `average` has a
/// variable list, but one that takes D7 takes D0 to D3 as well, and the function
/// has nothing there.
#[test]
fn the_words_of_a_floating_point_result_go_on() {
    let root = scratch("words");
    let image = |name: &str| {
        let input = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/arm32_plt")
            .join(name);
        input.to_str().unwrap().to_owned()
    };
    for (name, function, status, wanted) in [
        (
            "words-softfp.so",
            // `vmov r0, r1, d7` in front of the return: both words.
            "twice",
            "complete",
            &[
                "(uint32_t)zw_bits64(sin(",
                "__result_arm_r1()",
                "uint64_t twice(",
            ][..],
        ),
        (
            "words-softfp.so",
            "nested",
            "complete",
            &["(uint32_t)zw_bits64(log(", "(uint32_t)zw_bits64(exp("],
        ),
        (
            "words-softfp.so",
            "pushed",
            "complete",
            &["(uint32_t)zw_bits64(sin(", "__result_arm_r1()", "take("],
        ),
        (
            "words-softfp.so",
            "single",
            "complete",
            &["zw_bits32(sinf("],
        ),
        (
            "words-softfp.so",
            "single_tail",
            "complete",
            &["return zw_bits32(sinf("],
        ),
        (
            "words-softfp.so",
            "single_kept",
            "complete",
            &["zw_bits32(sinf("],
        ),
        (
            "words-softfp.so",
            "from_long",
            "complete",
            &["__aeabi_l2d("],
        ),
        (
            "words-softfp.so",
            "variadic",
            "complete",
            &["average(", "__result_arm_r1()"],
        ),
        (
            "words-hard.so",
            "from_long",
            "complete",
            &["__aeabi_l2d(", "__result_arm_r1()"],
        ),
        (
            "words-hard.so",
            "variadic",
            "complete",
            &["average(", "__result_arm_r1()"],
        ),
    ] {
        let reply = decompile(&root, &image(name), function);
        let what = format!("{name} {function}: {reply}");
        let text = text(&reply);
        assert_eq!(reply["status"], status, "{what}");
        assert!(!text.contains("unknown_arm_r"), "{what}");
        for part in wanted {
            assert!(text.contains(part), "{part}: {what}");
        }
        if function == "nested" {
            assert_eq!(text.matches("__result_arm_r1()").count(), 2, "{what}");
        }
        if function == "pushed" {
            // take(to, low, high): R1 is empty.
            let list = text.split("take(").nth(1).unwrap();
            assert_eq!(
                list[..list.find(')').unwrap()].split(", ").count(),
                3,
                "{what}"
            );
        }
    }
    fs::remove_dir_all(&root).unwrap();
}

/// Under the base standard a `double` is two core registers and a `float` is
/// one: a declared import shows that many words, those the function only hands
/// on as well.
#[test]
fn a_declared_number_is_shown_in_its_words() {
    let root = scratch("declared");
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/arm32_plt")
        .join("words-softfp.so");
    for (function, call, header) in [
        (
            "twice",
            "sin(arm_r0, arm_r1)",
            "(uint32_t arm_r0, uint32_t arm_r1) {",
        ),
        (
            "nested",
            "log(arm_r0, arm_r1)",
            "(uint32_t arm_r0, uint32_t arm_r1) {",
        ),
        (
            "pushed",
            "sin(arm_r2, arm_r3)",
            "uint32_t arm_r2, uint32_t arm_r3) {",
        ),
        ("single", "sinf(arm_r0)", "single(uint32_t arm_r0) {"),
        (
            "single_tail",
            "sinf(arm_r0)",
            "single_tail(uint32_t arm_r0) {",
        ),
        (
            "single_kept",
            "sinf(arm_r0)",
            "single_kept(uint32_t arm_r0) {",
        ),
    ] {
        let reply = decompile(&root, input.to_str().unwrap(), function);
        let text = text(&reply);
        assert!(text.contains(call), "{function}: {text}");
        assert!(text.contains(header), "{function}: {text}");
        assert!(!text.contains("unknown arguments"), "{function}: {text}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// `atan2(number(from, 1), number(from, 2))` where nothing is known of `number`:
/// the text has the first word of the first `double`, and says that there is
/// more.
#[test]
fn a_part_of_a_declared_number_that_is_not_shown_is_a_reason() {
    let root = scratch("open");
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/arm32_plt")
        .join("words-softfp.so");
    let reply = decompile(&root, input.to_str().unwrap(), "angle");
    let text = text(&reply);
    assert!(
        text.contains("atan2(v1 /* , more arguments unknown */)"),
        "{reply}"
    );
    assert_eq!(reply["status"], "partial", "{reply}");
    let reasons = &reply["partial_reasons"]["decompilation"]["reasons"];
    assert_eq!(
        reasons[0]["reason"], "floating-point call argument is not rendered",
        "{reply}"
    );
    fs::remove_dir_all(&root).unwrap();
}

/// `double f(s) { double d = atof(s); calls++; return d; }` of the hard-float
/// variant. Where R0 holds the address of `calls`, or its new value, the text
/// returns D0, and says that this is not decided. An R0 that is set for the
/// return alone is the result, and one that nothing writes behind the call
/// leaves D0.
#[test]
fn a_leftover_in_r0_beside_a_floating_point_result_is_not_decided() {
    const OPEN: &str = "whether it returns the floating-point result of the call at 0x594 is not \
                        decided: nothing uses the value, and it is still in arm_d0 at a return, \
                        but arm_r0 holds one there too, which the code reads as well";
    let root = scratch("leftover");
    let hard = include_bytes!("fixtures/arm32_plt/floats-hard.so");
    // `atof_kept` from 0x598 on: ldr r2,[pc,#16]; add r2,pc,r2; ldr r3,[r2];
    // add r3,r3,#1; str r3,[r2]; pop {r4,pc}.
    let kept = [
        0xe59f_2010,
        0xe08f_2002,
        0xe592_3000,
        0xe283_3001,
        0xe582_3000,
    ];
    for (number, words, open) in [
        (0, kept, None),
        // r2 is r0.
        (
            1,
            [
                0xe59f_0010,
                0xe08f_0000,
                0xe590_3000,
                0xe283_3001,
                0xe580_3000,
            ],
            Some(true),
        ),
        // r3 is.
        (
            2,
            [
                0xe59f_2010,
                0xe08f_2002,
                0xe592_0000,
                0xe280_0001,
                0xe582_0000,
            ],
            Some(true),
        ),
        // mov r0,r3 behind the store, and no load of the literal's address
        (
            3,
            [
                0xe59f_2010,
                0xe08f_2002,
                0xe592_3000,
                0xe582_3004,
                0xe283_0001,
            ],
            Some(false),
        ),
    ] {
        let mut bytes = hard.to_vec();
        for (index, (word, old)) in words.into_iter().zip(kept).enumerate() {
            let place = &mut bytes[0x598 + index * 4..][..4];
            assert_eq!(*place, u32::to_le_bytes(old));
            place.copy_from_slice(&u32::to_le_bytes(word));
        }
        let input = write(&root, &format!("leftover-{number}.so"), &bytes);
        let reply = decompile(&root, &input, "atof_kept");
        let text = text(&reply);
        assert_eq!(text.contains(OPEN), open == Some(true), "{number}: {text}");
        let mut lines = text.lines().map(str::trim_start);
        assert!(
            lines.any(|line| line.starts_with("return ")),
            "{number}: {text}"
        );
        let double = text.contains("/*double*/ uint64_t atof_kept(");
        assert_eq!(double, open != Some(false), "{number}: {text}");
        // As for every result that is not decided, the text is whole and
        // `confidence` says it.
        assert_eq!(reply["status"], "complete", "{number}: {reply}");
        let undecided = &reply["decompilation"]["confidence"]["undecided_result"];
        assert_eq!(undecided == true, open == Some(true), "{number}: {reply}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// What is not proven has no name, and no call to it ends a path.
#[test]
fn an_unproven_stub_has_no_name_and_ends_no_path() {
    let root = scratch("unproven");
    // The row of `exit` in `.rel.plt`: slot 0x2014, JUMP_SLOT, symbol 3.
    let exit_row = [0x14, 0x20, 0, 0, 22, 3, 0, 0];
    let row = last_place(ARM_LD, &exit_row);
    let named = |edit: &dyn Fn(&mut Vec<u8>), which: usize| {
        let mut bytes = ARM_LD.to_vec();
        edit(&mut bytes);
        let input = write(&root, &format!("changed-{which}.so"), &bytes);
        let reply = decompile(&root, &input, "ends");
        let text = text(&reply);
        (text.contains("abort("), text.contains("exit("))
    };
    // The value of a row of the dynamic table at 0xf80, found by its tag.
    let dynamic = |bytes: &mut Vec<u8>, tag: u8, value: [u8; 4]| {
        let row = (0xf80..0x1000)
            .step_by(8)
            .find(|&row| bytes[row..row + 4] == [tag, 0, 0, 0])
            .unwrap();
        bytes[row + 4..row + 8].copy_from_slice(&value);
    };
    // Another table, at 0x1ff0: its tags and size in two unused rows of the
    // dynamic table, its bytes behind the row that ends it.
    let add = |bytes: &mut Vec<u8>, tags: [u32; 2], table: &[u8]| {
        for (row, value) in tags.into_iter().zip([0x1ff0, table.len() as u32]) {
            let at = bytes[..0xfe0].iter().rposition(|&byte| byte != 0).unwrap();
            let at = (at / 8 + 1) * 8;
            bytes[at..at + 4].copy_from_slice(&row.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes[0xff0..0xff0 + table.len()].copy_from_slice(table);
    };
    // One relocation of type R_ARM_RELATIVE for 0x2014, the slot of `exit`.
    let packed = b"APS2\x01\x00\x01\x00\x94\xc0\x00\x17";
    let packed_tags = [0x6000_000f, 0x6000_0010];
    let edits: [(&dyn Fn(&mut Vec<u8>), (bool, bool)); 14] = [
        (&|_| (), (true, true)),
        // A second row for the slot of `abort`; none is left for `exit`.
        (&|bytes| bytes[row] = 0x10, (false, false)),
        // The slot of `exit` moved out of the image.
        (&|bytes| bytes[row + 2] = 0x70, (true, false)),
        // Another relocation type, and a symbol row past the end.
        (&|bytes| bytes[row + 4] = 2, (true, false)),
        (&|bytes| bytes[row + 6] = 0x7f, (true, false)),
        // The stub of `exit` at 0x298 loads another register's word.
        (&|bytes| bytes[0x2a2] = 0xbd, (true, false)),
        // DT_PLTRELSZ ends within the third row, the one of `exit`.
        (&|bytes| dynamic(bytes, 2, [20, 0, 0, 0]), (true, false)),
        // It runs past the image: a second row could be missed.
        (&|bytes| dynamic(bytes, 2, [0, 0, 1, 0]), (false, false)),
        // DT_JMPREL (0x244) begins within a row.
        (&|bytes| dynamic(bytes, 23, [0x48, 2, 0, 0]), (false, false)),
        // DT_PLTREL calls the REL rows RELA.
        (&|bytes| dynamic(bytes, 20, [7, 0, 0, 0]), (false, false)),
        // DT_STRSZ leaves no names.
        (&|bytes| dynamic(bytes, 10, [1, 0, 0, 0]), (false, false)),
        // A second row for the slot of `exit` in Android's packed table, that
        // table cut short, and a RELR table: 0x2000 and the fifth word after it.
        (&|bytes| add(bytes, packed_tags, packed), (true, false)),
        (
            &|bytes| add(bytes, packed_tags, &packed[..11]),
            (false, false),
        ),
        (
            &|bytes| add(bytes, [36, 35], &[0, 0x20, 0, 0, 0x21, 0, 0, 0]),
            (true, false),
        ),
    ];
    for (which, (edit, expected)) in edits.into_iter().enumerate() {
        assert_eq!(named(edit, which), expected, "edit {which}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// The function index names the stubs, so that callers and searches of an
/// import find them, and a sweep stores what the one-function command
/// prints.
#[test]
fn the_index_and_the_sweep_have_the_names() {
    let root = scratch("sweep");
    for (name, bytes) in [("arm-ld.so", ARM_LD), ("thumb-ld.so", THUMB_LD)] {
        let input = write(&root, name, bytes);
        let store = root.join("sweeps");
        let store = store.to_str().unwrap();
        let callers = zword(&["callers", &input, "strlen", "--store", store]);
        assert!(callers.to_string().contains("\"length\""), "{callers}");
        let swept = exported(&root, &input, name);
        for function in FUNCTIONS {
            let reply = decompile(&root, &input, function);
            let text = text(&reply).trim();
            assert!(
                swept.iter().any(|swept| swept == text),
                "{name} {function}: {text}"
            );
        }
    }
    fs::remove_dir_all(&root).unwrap();
}
