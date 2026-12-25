//! APCS frames and `-pg` profiling calls of ARM32 ELF code through the CLI.
//!
//! The fixtures in `tests/fixtures/arm32_apcs` are GCC output in the frame
//! style of ARM Linux kernels built with `CONFIG_FRAME_POINTER` (see its
//! README). Expected expressions come from the C and assembly sources and
//! the reference disassembly next to them, never from zword's output.

use std::{fs, path::PathBuf, process::Command};

use serde_json::Value;

const LINKED: [(&str, &[u8]); 4] = [
    (
        "apcs-O0.elf",
        include_bytes!("fixtures/arm32_apcs/apcs-O0.elf"),
    ),
    (
        "apcs-O2.elf",
        include_bytes!("fixtures/arm32_apcs/apcs-O2.elf"),
    ),
    ("pg-O0.elf", include_bytes!("fixtures/arm32_apcs/pg-O0.elf")),
    ("pg-O2.elf", include_bytes!("fixtures/arm32_apcs/pg-O2.elf")),
];

const OBJECTS: [(&str, &[u8]); 4] = [
    ("apcs-O0.o", include_bytes!("fixtures/arm32_apcs/apcs-O0.o")),
    ("apcs-O2.o", include_bytes!("fixtures/arm32_apcs/apcs-O2.o")),
    ("pg-O0.o", include_bytes!("fixtures/arm32_apcs/pg-O0.o")),
    ("pg-O2.o", include_bytes!("fixtures/arm32_apcs/pg-O2.o")),
];

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("zword-arm32-apcs-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

/// One `zword` call; its JSON reply, whatever the exit status.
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

fn decompile(root: &PathBuf, input: &str, function: &str) -> Value {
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

fn write(root: &PathBuf, name: &str, bytes: &[u8]) -> String {
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

fn complete(reply: &Value) -> &str {
    assert_eq!(reply["status"], "complete", "{reply}");
    reply["pseudocode"]
        .as_str()
        .unwrap_or_else(|| panic!("no pseudocode: {reply}"))
}

/// Every function with an APCS frame decompiles whole, by name, with the
/// arguments its source declares and without a trace of the frame words or
/// of the profiling call. Before the APCS analyzer none of them did:
/// `push {..., fp, ip, lr, pc}` and `ldm sp, {..., fp, sp, pc}` were not
/// modeled.
#[test]
fn apcs_framed_functions_decompile_whole_with_their_arguments() {
    let root = scratch("linked");
    let mut whole = 0;
    for (name, bytes) in LINKED {
        let input = write(&root, name, bytes);
        let optimized = name.contains("O2");
        let text = |function: &str| {
            let reply = decompile(&root, &input, function);
            let text = complete(&reply).to_owned();
            for gap in ["arm_r13 -", "__unknown", "__opaque", "mcount"] {
                assert!(!text.contains(gap), "{name} {function}: {gap} in {text}");
            }
            text
        };

        // int add3(int a, int b, int c) { return a + b * 2 + c * 3; }
        let add3 = text("add3");
        assert!(
            add3.contains("add3(uint32_t arm_r0, uint32_t arm_r1, uint32_t arm_r2)"),
            "{name}: {add3}"
        );
        assert!(add3.contains("arm_r1 << 1"), "{name}: {add3}");

        // int sum_list(const struct node *n, int limit): value at +4,
        // next at +8.
        let sum = text("sum_list");
        assert!(
            sum.contains("+ 4)") && sum.contains("+ 8)"),
            "{name}: {sum}"
        );

        // int many_args(a, b, c, d, e, f) { return ext_sink(a + e, b + f) + c - d; }
        let many = text("many_args");
        assert!(
            many.contains("uint32_t arm_r3, uint32_t stack_0, uint32_t stack_4)"),
            "{name}: {many}"
        );
        assert!(
            many.contains("ext_sink(") && many.contains("+ arm_r2 - arm_r3"),
            "{name}: {many}"
        );

        // int early_out(int *p, int n): -22 without p, -1 for a negative
        // n, else ext_sink(*p, n) after g_counter += n. Optimized, the
        // call is a tail call after `ldm sp, {fp, sp, lr}`.
        let early = text("early_out");
        assert!(
            early.contains("early_out(uint32_t arm_r0, uint32_t arm_r1)"),
            "{name}: {early}"
        );
        assert!(
            early.contains("0xffffffea")
                && early.contains("ext_sink(")
                && early.contains("*(uint32_t*)"),
            "{name}: {early}"
        );
        if optimized {
            assert!(early.contains("tail call"), "{name}: {early}");
        }

        // void fill(char *dst, int n, char c)
        let fill = text("fill");
        assert!(fill.contains("uint8_t arm_r2)"), "{name}: {fill}");

        // int locals(int a, int b): buf[2] = a ^ b; buf[3] = ext_sink(a, b).
        let locals = text("locals");
        assert!(
            locals.contains("ext_sink(arm_r0, arm_r1") && locals.contains('^'),
            "{name}: {locals}"
        );

        // int old_frame(int a, int b) { return ext_sink(a, b) + b; }
        let old = text("old_frame");
        assert!(
            old.contains("ext_sink(arm_r0, arm_r1") && old.contains("+ arm_r1"),
            "{name}: {old}"
        );

        // int old_profiled(int a, int b) { return a ? a - b : 7; }
        let profiled = text("old_profiled");
        assert!(
            profiled.contains("arm_r0 - arm_r1") && profiled.contains("return 7"),
            "{name}: {profiled}"
        );
        whole += 8;

        // The switch of classify is a table of addresses after `ldrls pc,
        // [pc, r0, lsl #2]`, which is not resolved: partial, and said so.
        let classify = decompile(&root, &input, "classify");
        assert_eq!(classify["status"], "partial", "{name}: {classify}");
    }
    assert_eq!(whole, 32);
    let _ = fs::remove_dir_all(&root);
}

/// The relocatable objects the linked fixtures are made of are laid out
/// (`elf_rel`) and analyzed like the links: the same six framed functions
/// of apcs.c decompile whole, `ext_sink`, which no object defines, is a
/// named external call, and the `-pg` objects' calls of `__gnu_mcount_nc`
/// leave no trace. A sweep stores those six whole; `classify` is partial as
/// in the links (its table of addresses), and so are the synthesized import
/// stubs (`ext_sink`, and `__gnu_mcount_nc` under `-pg`), whose jump through
/// an import slot has no target in the object.
#[test]
fn arm32_relocatable_objects_are_laid_out_and_decompile_whole() {
    let root = scratch("objects");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    for (name, bytes) in OBJECTS {
        let input = write(&root, name, bytes);
        let optimized = name.contains("O2");
        let profiled = name.starts_with("pg");
        let text = |function: &str| {
            let reply = decompile(&root, &input, function);
            let text = complete(&reply).to_owned();
            for gap in ["arm_r13 -", "__unknown", "__opaque", "mcount", "sub_1"] {
                assert!(!text.contains(gap), "{name} {function}: {gap} in {text}");
            }
            text
        };
        let add3 = text("add3");
        assert!(
            add3.contains("add3(uint32_t arm_r0, uint32_t arm_r1, uint32_t arm_r2)")
                && add3.contains("arm_r1 << 1"),
            "{name}: {add3}"
        );
        let sum = text("sum_list");
        assert!(
            sum.contains("+ 4)") && sum.contains("+ 8)"),
            "{name}: {sum}"
        );
        let many = text("many_args");
        assert!(
            many.contains("uint32_t arm_r3, uint32_t stack_0, uint32_t stack_4)")
                && many.contains("ext_sink(")
                && many.contains("+ arm_r2 - arm_r3"),
            "{name}: {many}"
        );
        let early = text("early_out");
        assert!(
            early.contains("0xffffffea")
                && early.contains("ext_sink(")
                && early.contains("*(uint32_t*)"),
            "{name}: {early}"
        );
        if optimized {
            // The `b ext_sink` (R_ARM_JUMP24) after the frame is undone.
            assert!(early.contains("tail call"), "{name}: {early}");
        }
        let fill = text("fill");
        assert!(fill.contains("uint8_t arm_r2)"), "{name}: {fill}");
        let locals = text("locals");
        // Optimized code calls with a and b where they came in. In an object
        // nothing says what `ext_sink` takes, and what stands in the
        // registers may be left over from the computations: marked.
        let call = if optimized {
            "ext_sink(/*?*/ arm_r0, /*?*/ arm_r1, /*?*/ arm_r2, /*?*/ v1)"
        } else {
            "ext_sink(arm_r0, arm_r1, arm_r0, v1)"
        };
        assert!(
            locals.contains(call) && locals.contains('^'),
            "{name}: {locals}"
        );
        let classify = decompile(&root, &input, "classify");
        assert_eq!(classify["status"], "partial", "{name}: {classify}");

        let plan = zword(&["sweep-prepare", &input, "--store", store]);
        // The 7 functions of apcs.c and one stub per undefined function.
        let stubs = if profiled { 2 } else { 1 };
        assert_eq!(plan["candidate_count"], 7 + stubs, "{name}: {plan}");
        let (binary, sweep) = (
            plan["binary_id"].as_str().unwrap(),
            plan["sweep_id"].as_str().unwrap(),
        );
        let run = zword(&[
            "sweep-run",
            binary,
            sweep,
            "--store",
            store,
            "--all",
            "--workers",
            "1",
        ]);
        let progress = &run["progress"];
        assert_eq!(progress["pending"], 0, "{name}: {run}");
        assert_eq!(progress["failed"], 0, "{name}: {run}");
        assert_eq!(progress["unsupported"], 0, "{name}: {run}");
        assert_eq!(progress["complete"], 6, "{name}: {run}");
        assert_eq!(progress["partial"], 1 + stubs, "{name}: {run}");
    }
    let _ = fs::remove_dir_all(&root);
}

/// A sweep of a linked image takes the APCS analyzer: every framed
/// function is stored whole. The three partial candidates are `classify`
/// (the address table), `_start` (it ends in `svc`) and `__gnu_mcount_nc`
/// (it leaves by `bx ip`).
#[test]
fn a_sweep_stores_the_framed_functions_whole() {
    let root = scratch("sweep");
    let input = write(&root, "pg-O2.elf", LINKED[3].1);
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let plan = zword(&["sweep-prepare", &input, "--store", store]);
    assert_eq!(plan["candidate_count"], 13, "{plan}");
    let (binary, sweep) = (
        plan["binary_id"].as_str().unwrap(),
        plan["sweep_id"].as_str().unwrap(),
    );
    let run = zword(&[
        "sweep-run",
        binary,
        sweep,
        "--store",
        store,
        "--all",
        "--workers",
        "1",
    ]);
    let progress = &run["progress"];
    assert_eq!(progress["pending"], 0, "{run}");
    assert_eq!(progress["failed"], 0, "{run}");
    assert_eq!(progress["unsupported"], 0, "{run}");
    assert_eq!(progress["complete"], 10, "{run}");
    assert_eq!(progress["partial"], 3, "{run}");
    let _ = fs::remove_dir_all(&root);
}

/// `idiom.elf` has a function of its own named `mcount`, `int mcount(struct
/// list *)`, which `counts` calls after another call: `int s = ext_sink(k,
/// 1); return s + mcount(l);`. The call and its argument, the first
/// parameter, are printed. `with_nc` holds the compiler's `push {lr}; bl
/// __gnu_mcount_nc`, which is not; `reads_pc_word` reads the word the
/// frame push stored for the PC, which is unknown.
#[test]
fn a_user_function_named_mcount_stays_a_call_with_its_argument() {
    let root = scratch("idiom");
    let input = write(
        &root,
        "idiom.elf",
        include_bytes!("fixtures/arm32_apcs/idiom.elf"),
    );
    let reply = decompile(&root, &input, "counts");
    let text = complete(&reply);
    assert!(text.contains("mcount(arm_r0"), "{text}");
    assert!(text.contains("ext_sink(arm_r1, 1"), "{text}");
    // `mcount` writes no R1, where the compiler keeps the other sum: it is
    // no second result of `mcount`.
    assert!(!text.contains("__result_arm_r1"), "{text}");

    let reply = decompile(&root, &input, "with_nc");
    let text = complete(&reply);
    assert!(text.contains("with_nc(uint32_t arm_r0)"), "{text}");
    assert!(text.contains("return arm_r0 + 1;"), "{text}");
    assert!(
        !text.contains("mcount") && !text.contains("local_"),
        "{text}"
    );

    // `blne mcount`: a call under its condition, never dropped.
    let reply = decompile(&root, &input, "cond_plain");
    let text = complete(&reply);
    assert!(
        text.contains("if (arm_r1 == 0) return arm_r0 + 1;"),
        "{text}"
    );
    assert!(text.contains("return mcount("), "{text}");
    // `push {lr}; blne __gnu_mcount_nc`: the entry pops the word, so this is
    // no ordinary call: partial, never dropped.
    let reply = decompile(&root, &input, "cond_nc");
    assert_eq!(reply["status"], "partial", "{reply}");

    let reply = decompile(&root, &input, "reads_pc_word");
    assert_eq!(reply["status"], "partial", "{reply}");
    let text = reply["pseudocode"].as_str().unwrap();
    assert!(text.contains("unknown_arm_pc_store_"), "{text}");
}
