//! The explicit-returns layer (semantic profile bit 99, `explicit_returns`)
//! through the pipeline, over compiler output: the APCS fixtures of
//! `tests/fixtures/arm32_apcs` (ARM32) and `tests/fixtures/explicit_returns`
//! (x86-64 and AArch64; see its README). What each path returns is read
//! from the C sources and the reference disassembly next to them, never
//! from zword's output.

// These tests hold bit 99 against the dispatcher it is the last layer of,
// the one before the 0.2.5 outputs; `shared_returns_tests` holds bit 60.

use crate::analysis::{AnalysisProfile, FunctionGraph, Limits, analyze_function_with_profile};
use crate::decompile::DecompilationStatus;
use std::sync::Arc;

use crate::decompile::callees::{self, CalleeNames};
use crate::decompile::calls::NoCallees;
use crate::decompile::pipeline::{self, GraphSideInfo, Output, build_options, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::image::Image;
use crate::ir::lift_function_for_profile;
use crate::strings::fixtures::Scratch;

const APCS_O2: &[u8] = include_bytes!("../../tests/fixtures/arm32_apcs/apcs-O2.elf");
const PG_O2: &[u8] = include_bytes!("../../tests/fixtures/arm32_apcs/pg-O2.elf");
const APCS_O0: &[u8] = include_bytes!("../../tests/fixtures/arm32_apcs/apcs-O0.elf");
const IDIOM: &[u8] = include_bytes!("../../tests/fixtures/arm32_apcs/idiom.elf");
const X64: &[u8] = include_bytes!("../../tests/fixtures/explicit_returns/returns-gcc-O2.x64");
const A64: &[u8] = include_bytes!("../../tests/fixtures/explicit_returns/returns-clang-O2.a64");
const A64BE: &[u8] = include_bytes!("../../tests/fixtures/explicit_returns/returns-clang-O2.a64be");
const IGNORED: &[u8] = include_bytes!("../../tests/fixtures/explicit_returns/ignored-clang-O2.a64");

/// The functions of `returns.c` on both CPUs. `feature_bits` is x86-64
/// only.
const RETURNS: [&str; 12] = [
    "sum_list",
    "scale_or_keep",
    "report",
    "report_twice",
    "release",
    "pick",
    "bump",
    "hand_back",
    "hand_join",
    "settle_slot",
    "skip",
    "main",
];

/// The functions of `apcs.c` and `stubs.S` with a frame and no jump table.
const FRAMED: [&str; 8] = [
    "add3",
    "sum_list",
    "many_args",
    "early_out",
    "fill",
    "locals",
    "old_frame",
    "old_profiled",
];

fn open(bytes: &'static [u8]) -> Image {
    Image::open_snapshot_bytes("returns.elf".as_ref(), bytes.into()).unwrap()
}

fn graph(image: &Image, name: &str) -> FunctionGraph {
    let address = image
        .function_symbols(1 << 16)
        .unwrap()
        .entries
        .into_values()
        .find(|symbol| symbol.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address;
    analyze_function_with_profile(
        image,
        address,
        Limits {
            max_instructions: 4096,
            max_blocks: 512,
        },
        AnalysisProfile::Current,
        None,
    )
    .unwrap()
}

fn decompile(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> Output {
    let profile = profile::for_graph(dispatcher, graph);
    let ir = lift_function_for_profile(graph, profile);
    let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
    native(ir, side, profile, &build_options(profile), &NoCallees)
}

/// The text of `name` with the layer and under the profile before it.
fn both(image: &Image, name: &str) -> (Output, Output) {
    let graph = graph(image, name);
    (
        decompile(&graph, profile::before_outputs_025()),
        decompile(&graph, profile::before_explicit_returns()),
    )
}

/// An image imported into a store of its own, with the callee source a
/// request for one of its functions reads: the names and prototypes of the
/// image's symbols and imports, and the reads of the callees' own text.
struct Stored {
    _root: Scratch,
    image: Image,
    callees: Arc<CalleeNames>,
}

impl Stored {
    fn new(cpu: &str, bytes: &[u8]) -> Self {
        let root = Scratch::new(&format!("explicit-returns-{cpu}"));
        let path = crate::strings::fixtures::write(&root.0, bytes);
        let snapshot = crate::store::snapshot_input(&path, &root.0, 1 << 20).unwrap();
        let image = Image::open(&snapshot.path).unwrap();
        let callees = callees::for_binary(&root.0, &snapshot.binary_id, Some(&image));
        Self {
            _root: root,
            image,
            callees,
        }
    }

    /// The text of `name` with the layer and under the profile before it,
    /// through the pipeline's own selection.
    fn both(&self, name: &str) -> (Output, Output) {
        let graph = graph(&self.image, name);
        let run = |dispatcher: &'static SemanticProfile| {
            pipeline::run_with(
                &graph,
                &pipeline::Context::for_profile(dispatcher),
                self.callees.as_ref(),
            )
        };
        (
            run(profile::before_outputs_025()),
            run(profile::before_explicit_returns()),
        )
    }
}

fn returns(graph: &FunctionGraph) -> usize {
    graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter(|record| record.flow == "return")
        .count()
}

/// The line that opens the function's body.
fn signature(text: &str) -> &str {
    text.lines()
        .find(|line| {
            line.ends_with(" {")
                && line.contains('(')
                && !line.starts_with([' ', '/', '}'])
                && !line.starts_with("struct ")
        })
        .unwrap_or_else(|| panic!("no signature in {text}"))
}

/// `return;` statements of a text.
fn bare(text: &str) -> usize {
    text.matches("return;").count()
}

/// No function declared with a result prints `return;`.
fn assert_valid(at: &str, text: &str) {
    if !signature(text).starts_with("void ") {
        assert_eq!(bare(text), 0, "{at}: {text}");
    }
}

/// `int sum_list(struct node *list, int n) { if (!list) return 0; ... }` at
/// `-O2` (`subs r3, r0, #0; beq 1f; ...; 1: mov r0, r3; ldm sp, {fp, sp,
/// pc}`): the path of a null list returns R0 as it came, which is the first
/// parameter. The layer names it; the profile before it printed `return;`
/// in a function declared `uint32_t`. `mcount` of `idiom.c` has the same
/// shape.
#[test]
fn an_arm32_return_of_the_unchanged_first_argument_names_the_parameter() {
    for (fixture, bytes, name) in [
        ("apcs-O2", APCS_O2, "sum_list"),
        ("pg-O2", PG_O2, "sum_list"),
        ("idiom", IDIOM, "mcount"),
    ] {
        let at = format!("{fixture} {name}");
        let image = open(bytes);
        let (now, before) = both(&image, name);
        assert!(now.profile.has_explicit_returns(), "{at}");
        assert!(!before.profile.has_explicit_returns(), "{at}");
        let mut expected = *before.profile;
        expected.id |= 1 << 99;
        expected.passes = expected.passes.union(profile::PassSet(1 << 111));
        assert_eq!(*now.profile, expected, "{at}");
        let text = now.decompilation.text();
        let old = before.decompilation.text();
        for output in [&now, &before] {
            assert_eq!(
                output.decompilation.status,
                DecompilationStatus::Complete,
                "{at}: {text}"
            );
        }
        // The declaration is the one both profiles print (no callee
        // names in this test: the function is `sub_<address>`).
        assert!(
            signature(&text).starts_with("uint32_t sub_")
                && signature(&text).contains("(uint32_t arm_r0"),
            "{at}: {text}"
        );
        assert_eq!(signature(&text), signature(&old), "{at}");
        assert_eq!(bare(&old), 1, "{at}: {old}");
        assert!(old.contains("if (arm_r0 == 0) return;"), "{at}: {old}");
        assert!(
            text.contains("if (arm_r0 == 0) return arm_r0;"),
            "{at}: {text}"
        );
        assert_valid(&at, &text);
        // A parameter needs no note, and nothing else changes.
        assert!(
            !text.contains("as the function received it"),
            "{at}: {text}"
        );
        assert_eq!(
            old.replace(
                "if (arm_r0 == 0) return;",
                "if (arm_r0 == 0) return arm_r0;"
            ),
            text,
            "{at}"
        );
    }
}

/// Every other framed function of the APCS fixtures prints the same text
/// with the layer as before it, whether or not its graph takes the bit.
#[test]
fn arm32_functions_whose_returns_agree_keep_their_text() {
    let mut taken = 0;
    for (fixture, bytes) in [("apcs-O0", APCS_O0), ("apcs-O2", APCS_O2), ("pg-O2", PG_O2)] {
        let image = open(bytes);
        for name in FRAMED {
            if name == "sum_list" && fixture != "apcs-O0" {
                continue;
            }
            let at = format!("{fixture} {name}");
            let graph = graph(&image, name);
            let now = decompile(&graph, profile::before_outputs_025());
            let before = decompile(&graph, profile::before_explicit_returns());
            // The bit is taken by a graph with two return instructions.
            assert_eq!(
                now.profile.has_explicit_returns(),
                returns(&graph) >= 2,
                "{at}"
            );
            taken += usize::from(now.profile.has_explicit_returns());
            assert_eq!(
                now.decompilation.text(),
                before.decompilation.text(),
                "{at}"
            );
            assert_eq!(
                now.decompilation.status, before.decompilation.status,
                "{at}"
            );
            assert_valid(&at, &now.decompilation.text());
        }
    }
    assert!(taken > 0);
}

/// `void report(long *slot) { if (!slot) return; note(*slot); counter++; }`
/// from GCC for x86-64 (`test rdi, rdi; je 1f; ...; call note; ...; ret;
/// 1: ret`): one return leaves RAX as the function received it, the other
/// leaves what `note` returned, so the function is declared with a result.
/// RAX is no argument register of the System V convention: no caller
/// set its entry value, so a path that leaves it alone returns no result
/// and keeps `return;` (`void report(long *slot) { if (!slot) return;
/// note(*slot); counter++; }`, whose other return shows what `note` left
/// in RAX). An x86-64 graph takes no bit 99 (`profile::for_graph` asks
/// only ARM32 and AArch64 ELF graphs): its profile and its text are the
/// ones before the layer. `report_twice` has two such returns.
#[test]
fn an_x86_64_return_of_the_untouched_result_register_stays_bare() {
    let image = open(X64);
    for (name, count) in [("report", 1), ("report_twice", 2)] {
        let (now, before) = both(&image, name);
        assert!(!now.profile.has_explicit_returns(), "{name}");
        assert_eq!(now.profile, before.profile, "{name}");
        let text = now.decompilation.text();
        let old = before.decompilation.text();
        assert!(signature(&text).starts_with("uint64_t sub_"), "{text}");
        assert_eq!(signature(&text), signature(&old), "{name}");
        // RAX is not among the parameters.
        assert!(!signature(&text).contains("rax"), "{text}");
        assert_eq!(bare(&old), count, "{old}");
        assert_eq!(text, old, "{name}");
        assert!(!text.contains("as the function received it"), "{text}");
        // The return behind the call still gives the call's result, and
        // the status is the one the profile before gave.
        assert!(text.contains("return v1;"), "{text}");
        assert_eq!(
            now.decompilation.status,
            DecompilationStatus::Complete,
            "{text}"
        );
        assert_eq!(
            now.decompilation.status, before.decompilation.status,
            "{name}"
        );
    }
}

/// `long scale_or_keep(long value, long *slot) { if (!slot) { counter--;
/// return value; } return *slot * 3; }` from Clang for AArch64 (`cbz x1,
/// 1f; ldr x8, [x1]; add x0, x8, x8, lsl #1; ret; 1: ...; ret`): the path
/// of a null slot returns X0 as it came, which is the first parameter.
#[test]
fn an_aarch64_return_of_the_unchanged_first_argument_names_the_parameter() {
    let image = open(A64);
    let (now, before) = both(&image, "scale_or_keep");
    assert!(now.profile.has_explicit_returns());
    assert!(!before.profile.has_explicit_returns());
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(
        signature(&text).starts_with("uint64_t sub_")
            && signature(&text).contains("(uint64_t x0, "),
        "{text}"
    );
    assert_eq!(signature(&text), signature(&old));
    assert_eq!(bare(&old), 1, "{old}");
    assert_valid("scale_or_keep", &text);
    assert!(text.contains("return x0;"), "{text}");
    assert!(!text.contains("as the function received it"), "{text}");
    assert_eq!(old.replace("return;", "return x0;"), text);
    assert_eq!(now.decompilation.status, DecompilationStatus::Complete);
    assert_eq!(before.decompilation.status, DecompilationStatus::Complete);
}

/// `long hand_back(long value) { if (counter) { counter--; return value; }
/// return note(7) + 1; }` from Clang for AArch64: the first path returns
/// X0 as it came and nothing else of the function reads it. The register
/// is no parameter of the text, before or with the layer, so that the
/// callers that read the signature and the declaration agree: the return
/// names the entry register and says so.
#[test]
fn an_aarch64_return_of_a_register_read_nowhere_else_adds_no_parameter() {
    let image = open(A64);
    let (now, before) = both(&image, "hand_back");
    assert!(now.profile.has_explicit_returns());
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(
        signature(&text).starts_with("uint64_t sub_") && signature(&text).contains("()"),
        "{text}"
    );
    assert_eq!(signature(&text), signature(&old));
    assert_eq!(bare(&old), 1, "{old}");
    assert_valid("hand_back", &text);
    let stated = "return x0; /* x0 as the function received it */";
    assert_eq!(old.replace("return;", stated), text);
    assert_eq!(now.decompilation.status, before.decompilation.status);
}

/// Every function of `returns.c` on both CPUs: on AArch64, with the layer,
/// no function declared with a result prints `return;`; a function whose
/// returns agree (all with a value, or `void`) prints the text it printed
/// before; only an AArch64 graph with two return instructions takes the
/// bit; and no x86-64 function changes.
#[test]
fn every_other_function_of_the_fixtures_keeps_its_text() {
    // `kept`: the functions declared with a result that keep a `return;`.
    // On x86-64, where no graph takes the bit, those are the paths that
    // leave RAX as it came and the one behind an unmodeled instruction.
    for (cpu, bytes, changed, kept) in [
        (
            "x64",
            X64,
            &[][..],
            &["report", "report_twice", "feature_bits"][..],
        ),
        (
            "a64",
            A64,
            &["scale_or_keep", "hand_back", "hand_join", "skip"][..],
            &[][..],
        ),
    ] {
        let image = open(bytes);
        let mut found = Vec::new();
        let mut bare_left = Vec::new();
        let only_x64 = ["feature_bits"];
        for name in RETURNS
            .into_iter()
            .chain(only_x64.into_iter().filter(|_| cpu == "x64"))
        {
            let at = format!("{cpu} {name}");
            let graph = graph(&image, name);
            let now = decompile(&graph, profile::before_outputs_025());
            let before = decompile(&graph, profile::before_explicit_returns());
            // Only the ARM graphs with two returns take the bit; an x86-64
            // graph keeps its profile.
            assert_eq!(
                now.profile.has_explicit_returns(),
                cpu != "x64" && returns(&graph) >= 2,
                "{at}"
            );
            if cpu == "x64" {
                assert_eq!(now.profile, before.profile, "{at}");
            }
            let text = now.decompilation.text();
            let old = before.decompilation.text();
            if !signature(&text).starts_with("void ") && bare(&text) > 0 {
                bare_left.push(name);
                assert_eq!(text, old, "{at}");
            }
            assert_eq!(signature(&text), signature(&old), "{at}");
            assert_eq!(
                now.decompilation.status, before.decompilation.status,
                "{at}"
            );
            if text != old {
                found.push(name);
                // The function was declared with a result and printed
                // `return;`.
                assert!(!signature(&old).starts_with("void "), "{at}: {old}");
                assert!(bare(&old) > 0, "{at}: {old}");
            }
        }
        assert_eq!(found, changed, "{cpu}");
        assert_eq!(bare_left, kept, "{cpu}");
    }
}

/// `void settle_slot(long *slot, void *block, long *out)` from GCC for
/// x86-64 (two `ret`: one behind `call free@plt; mov [rbx], rbx`, one
/// behind `call note@plt; mov [rbx+8], rbx`). `free` is declared without a
/// result, so what its call left in RAX is no value (the
/// readable-declarations layer forgets it), while `note`'s result reaches
/// the other return: the function is declared with a result. The path
/// behind `free` returns nothing anyone set, as a path that leaves RAX as
/// it came does: it keeps `return;`, the text is the one before the layer
/// and the function stays complete. Read with the image's callee source:
/// without it `free` has no prototype. An x86-64 graph takes no bit, so the
/// text is the one before in any case.
#[test]
fn an_x86_64_return_behind_a_void_callee_keeps_its_profile_and_text() {
    let (now, before) = Stored::new("x64", X64).both("settle_slot");
    assert!(!now.profile.has_explicit_returns());
    assert_eq!(now.profile, before.profile);
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(
        signature(&old).starts_with("uint64_t settle_slot("),
        "{old}"
    );
    // The call to `free` is a statement and its path ends in `return;`;
    // the other return gives `note`'s result.
    assert!(old.contains("    free(rsi);\n"), "{old}");
    assert_eq!(bare(&old), 1, "{old}");
    assert!(old.contains("return v1;"), "{old}");
    assert_eq!(text, old);
    assert_eq!(before.decompilation.status, DecompilationStatus::Complete);
    assert_eq!(now.decompilation.status, DecompilationStatus::Complete);
}

/// The same function where the layer is selected, AArch64: `cbz x0, 1f;
/// bl note; ret; 1: mov x0, x1; bl free; ret`. Clang gives the fixture's
/// `settle_slot` one `ret`, so the two returns are built here, as the
/// lifter gives them, with calls to the PLT entries of the AArch64 fixture
/// and that image's stored callee source, which declares `free` without a
/// result. X0 behind `free` is a leftover no one set
/// (`Function::void_leftovers`): the layer is on, states nothing there,
/// and the text and the status are the ones before it.
#[test]
fn a_return_behind_a_void_callee_stays_bare_and_complete() {
    use crate::decompile::emit::tests::side;
    use crate::decompile::ssa_build::tests::{block, function, read, write};
    use crate::ir::{Aarch64Condition, CallConvention, ControlTarget, Effect};

    use crate::decompile::calls::CalleeSource as _;

    let stored = Stored::new("a64", A64);
    let (note, free) = (0x10940, 0x10950);
    assert_eq!(stored.callees.name(note).as_deref(), Some("note"));
    assert_eq!(stored.callees.name(free).as_deref(), Some("free"));
    let call = |address, next| Effect::AbiCall {
        target: ControlTarget::Direct { address },
        convention: CallConvention::Aapcs64,
        link_address: Some(next),
        go_evidence: None,
    };
    let ret = || Effect::RegisterReturn {
        target: read("x30"),
    };
    let ir = function(vec![
        block(
            0,
            &[0x10, 1],
            vec![Effect::Aarch64Branch {
                target: 0x10,
                condition: Aarch64Condition::Zero {
                    value: read("x0"),
                    negate: false,
                },
            }],
        ),
        block(1, &[], vec![call(note, 2), ret()]),
        block(
            0x10,
            &[],
            vec![write("x0", read("x1")), call(free, 0x12), ret()],
        ),
    ]);
    let selecting = graph(&stored.image, "scale_or_keep");
    let run = |dispatcher: &'static SemanticProfile| {
        let profile = profile::for_graph(dispatcher, &selecting);
        native(
            ir.clone(),
            Some(side("elf", "aarch64")),
            profile,
            &build_options(profile),
            stored.callees.as_ref(),
        )
    };
    let (now, before) = (
        run(profile::before_outputs_025()),
        run(profile::before_explicit_returns()),
    );
    assert!(now.profile.has_explicit_returns());
    assert!(!before.profile.has_explicit_returns());
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(signature(&old).starts_with("uint64_t "), "{old}");
    assert!(old.contains("    free("), "{old}");
    assert_eq!(bare(&old), 1, "{old}");
    assert!(old.contains("return note("), "{old}");
    assert_eq!(text, old);
    assert!(!text.contains("unknown_"), "{text}");
    assert_eq!(
        before.decompilation.status,
        DecompilationStatus::Complete,
        "{old}"
    );
    assert_eq!(now.decompilation.status, DecompilationStatus::Complete);
}

/// `unsigned long feature_bits(long *slot)` from GCC for x86-64 (two
/// `ret`: one behind `mov eax, 3`, one behind `xgetbv` and a write of
/// `counter`). Zword does not model XGETBV: RAX is unknown behind it, the
/// function is partial, and that path of a function declared `uint64_t`
/// prints `return;`. The layer is not selected for an x86-64 graph: the
/// function keeps its profile, its id and its text. (Where the layer is
/// selected, a return of an unknown states it: the Go restart test below.)
#[test]
fn an_x86_64_graph_with_an_unknown_return_takes_no_bit_and_keeps_its_text() {
    let (now, before) = Stored::new("x64", X64).both("feature_bits");
    assert!(!now.profile.has_explicit_returns());
    assert_eq!(now.profile, before.profile);
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(
        signature(&old).starts_with("uint64_t feature_bits("),
        "{old}"
    );
    assert_eq!(signature(&text), signature(&old));
    assert_eq!(bare(&old), 1, "{old}");
    assert!(old.contains("return 3;"), "{old}");
    assert_eq!(text, old);
    assert!(!text.contains("return unknown_"), "{text}");
    assert_eq!(now.decompilation.status, DecompilationStatus::Partial);
    assert_eq!(before.decompilation.status, DecompilationStatus::Partial);
}

/// `char *skip(char *s, long *n)` from Clang for AArch64 (two `ret`: one
/// behind `bl strchr@plt`, one that leaves X0, the first argument, as it
/// came). Every return shows a value under the layer, and the declared
/// result stays the one the profile before declared, which is what the
/// callers read (they read the signature without the layer): the layer
/// types no result. `main` declares the variable it assigns the call to
/// with that type under both profiles.
#[test]
fn the_declared_result_is_the_one_callers_read_without_the_layer() {
    let stored = Stored::new("a64", A64);
    let (now, before) = stored.both("skip");
    assert!(now.profile.has_explicit_returns());
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(
        signature(&old).starts_with("uint64_t skip(const char *x0, "),
        "{old}"
    );
    assert_eq!(signature(&text), signature(&old));
    assert_eq!(bare(&old), 1, "{old}");
    assert_eq!(old.replace("return;", "return x0;"), text);
    assert!(text.contains("char *v1 = strchr(x0, 0x61);"), "{text}");
    assert_eq!(now.decompilation.status, before.decompilation.status);
    let (now, before) = stored.both("main");
    for output in [&now, &before] {
        let text = output.decompilation.text();
        assert!(text.contains("uint64_t v2 = skip("), "{text}");
    }
    // Every function of both images declares the same result, parameters
    // and name with the layer as without it.
    for (cpu, bytes) in [("x64", X64), ("a64", A64)] {
        let stored = Stored::new(cpu, bytes);
        let only_x64 = ["feature_bits"];
        for name in RETURNS
            .into_iter()
            .chain(only_x64.into_iter().filter(|_| cpu == "x64"))
        {
            let (now, before) = stored.both(name);
            assert_eq!(
                signature(&now.decompilation.text()),
                signature(&before.decompilation.text()),
                "{cpu} {name}"
            );
        }
    }
}

/// `long hand_join(long value)` from Clang for AArch64 (two `ret`: one
/// behind `mov w0, #5`, one where `mov x0, x20`, the saved argument, meets
/// `add x0, x0, #1` behind `bl note@plt`). The second return gives a value
/// that is X0 as the function received it on one path, and nothing else
/// reads that register: it is no parameter, the path assigns the entry
/// register to the joined variable, and the return says where that came
/// from.
#[test]
fn an_aarch64_return_of_a_join_with_the_entry_register_says_so() {
    let (now, before) = Stored::new("a64", A64).both("hand_join");
    assert!(now.profile.has_explicit_returns());
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(signature(&old).starts_with("uint64_t hand_join()"), "{old}");
    assert_eq!(signature(&text), signature(&old));
    assert_eq!(bare(&old), 1, "{old}");
    assert!(old.contains("return 5;"), "{old}");
    assert_valid("hand_join", &text);
    assert!(text.contains("return 5;"), "{text}");
    assert!(text.contains("v1 = x0;"), "{text}");
    assert!(text.contains("v1 = note(7)"), "{text}");
    assert!(
        text.contains("return v1; /* on one path x0 as the function received it */"),
        "{text}"
    );
    assert_eq!(now.decompilation.status, before.decompilation.status);
    assert_eq!(now.decompilation.status, DecompilationStatus::Complete);
}

/// A Go function for AArch64 as the lifter and the builder model it: the
/// prologue's stack check (`ldr x16, [x28, #16]; cmp sp, x16; b.ls`), a
/// return that leaves X0 alone where a word of the image is zero, a return of 5, and the stack-growth call that
/// restarts the function (`bl runtime.morestack_noctxt; b entry`), which
/// keeps SP, X3, X26 and X28 and no other register. The return that leaves X0 alone therefore
/// holds X0 as the function received it on the first pass and what the
/// call left after a restart. The runtime runs the function again from its
/// entry with its arguments restored, so that leftover never reaches a
/// return as a result: like the leftover of a callee without a result it
/// is not stated, and the function keeps the text and the status of the
/// profile before (`return;` there, complete). The callee source is one
/// that answers as an image's Go function table does; the same code whose
/// callee no Go table names is not a restart, and its unknown is stated.
#[test]
fn a_return_a_go_restart_reaches_keeps_its_text_and_status() {
    use crate::decompile::calls::{CalleeSource, Start};
    use crate::decompile::emit::tests::side;
    use crate::decompile::ssa_build::tests::{
        absolute, based, block, branch, constant, function, load, read, write,
    };
    use crate::ir::{
        Aarch64Condition, BinaryOp, CallConvention, ControlTarget, Effect, FlagRule, Value,
    };

    struct GoTable;
    impl CalleeSource for GoTable {
        fn name(&self, address: u64) -> Option<String> {
            (address == 0x9000).then(|| callees::display_name("runtime.morestack_noctxt", "elf"))
        }

        fn start(&self, address: u64) -> Option<Start> {
            (address == 0x9000).then_some(Start::Go)
        }
    }
    let compare = |left: Value, right: Value| Effect::Flags {
        op: BinaryOp::Subtract,
        rule: FlagRule::Aarch64Subtract,
        left,
        right,
        bits: 64,
    };
    // b.ls, and cbz of a word of the image.
    let holds = |target, code| Effect::Aarch64Branch {
        target,
        condition: Aarch64Condition::Nzcv { code },
    };
    let zero = Effect::Aarch64Branch {
        target: 0x18,
        condition: Aarch64Condition::Zero {
            value: load(absolute(0x5000)),
            negate: false,
        },
    };
    let ret = || Effect::RegisterReturn {
        target: read("x30"),
    };
    let grow = Effect::AbiCall {
        target: ControlTarget::Direct { address: 0x9000 },
        convention: CallConvention::GoMorestackArm64,
        link_address: Some(0x21),
        go_evidence: Some(Box::new(crate::analysis::GoCallEvidence {
            layout: crate::go_pclntab::GoPclnLayout::Go120,
            caller_entry: 0,
            caller_table_entry_file_offset: 0x100,
            callee: None,
            stack_callee: None,
            abi: None,
        })),
    };
    let ir = function(vec![
        block(
            0,
            &[0x20, 3],
            vec![
                write("x16", load(based("x28", 0x10))),
                compare(read("sp"), read("x16")),
                holds(0x20, 9),
            ],
        ),
        block(3, &[0x18, 4], vec![zero]),
        block(4, &[], vec![write("x0", constant(5)), ret()]),
        block(0x18, &[], vec![ret()]),
        block(0x20, &[0], vec![grow, branch(0, None)]),
    ]);
    // The profiles an ELF AArch64 graph with two returns selects.
    let selecting = graph(&open(A64), "scale_or_keep");
    let run = |dispatcher: &'static SemanticProfile| {
        let profile = profile::for_graph(dispatcher, &selecting);
        native(
            ir.clone(),
            Some(side("elf", "aarch64")),
            profile,
            &build_options(profile),
            &GoTable,
        )
    };
    let (now, before) = (
        run(profile::before_outputs_025()),
        run(profile::before_explicit_returns()),
    );
    assert!(now.profile.has_explicit_returns());
    assert!(!before.profile.has_explicit_returns());
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(signature(&old).starts_with("uint64_t "), "{old}");
    assert_eq!(signature(&text), signature(&old));
    assert_eq!(bare(&old), 1, "{old}");
    assert!(old.contains("return 5;"), "{old}");
    assert!(!old.contains("unknown_x0_"), "{old}");
    assert_eq!(
        before.decompilation.status,
        DecompilationStatus::Complete,
        "{old}"
    );
    // The restart is no result: the text and the status of the profile
    // before, under the profile that carries the bit.
    assert_eq!(text, old);
    assert_eq!(
        now.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );

    // The same code in an image without a Go function table: the callee
    // has that name by a symbol alone, so the call is no restart and the
    // unknown it left is stated, which makes the function partial.
    struct NamedOnly;
    impl CalleeSource for NamedOnly {
        fn name(&self, address: u64) -> Option<String> {
            GoTable.name(address)
        }
    }
    let profile = profile::for_graph(profile::before_outputs_025(), &selecting);
    let plain = native(
        ir.clone(),
        Some(side("elf", "aarch64")),
        profile,
        &build_options(profile),
        &NamedOnly,
    );
    let text = plain.decompilation.text();
    assert_valid("no Go table", &text);
    assert!(text.contains("return 5;"), "{text}");
    assert!(text.contains(" = x0;"), "{text}");
    assert!(text.contains(" = unknown_x0_"), "{text}");
    assert!(
        text.contains("; /* on one path x0 as the function received it */"),
        "{text}"
    );
    assert_eq!(
        plain.decompilation.status,
        DecompilationStatus::Partial,
        "{text}"
    );
}

/// `returns.c` from Clang for big-endian AArch64: the code of the
/// little-endian file. A sweep of a big-endian image plans a key without
/// the layer's bit (`sweep::takes_explicit_returns`), and a graph does not
/// say which byte order its image has, so the analysis of a one-function
/// request marks each graph with two returns
/// (`analysis::BARE_RETURNS_WARNING`) and the selection leaves the bit out:
/// the function keeps the profile and the text it has without the layer,
/// which are the sweep's. The little-endian graphs carry no mark and take
/// the bit as before.
#[test]
fn a_big_endian_aarch64_graph_keeps_the_profile_of_its_sweep() {
    let big = Stored::new("a64be", A64BE);
    let little = Stored::new("a64", A64);
    assert!(!big.image.elf_sweep_states_returns());
    assert!(little.image.elf_sweep_states_returns());
    let marked = |graph: &FunctionGraph| {
        graph
            .warnings
            .iter()
            .any(|warning| warning == crate::analysis::BARE_RETURNS_WARNING)
    };
    let mut two = Vec::new();
    for name in RETURNS {
        let graph_big = graph(&big.image, name);
        let graph_little = graph(&little.image, name);
        assert_eq!(returns(&graph_big), returns(&graph_little), "{name}");
        assert!(!marked(&graph_little), "{name}");
        // Only the graphs the bit could be selected for are marked: every
        // other graph of the image keeps its bytes.
        assert_eq!(marked(&graph_big), returns(&graph_big) >= 2, "{name}");
        if marked(&graph_big) {
            two.push(name);
            // The sweep of the image asks for an earlier analyzer, which
            // makes the same graph without the mark: the bytes of its
            // graphs are those of 0.2.3.
            let mut swept = analyze_function_with_profile(
                &big.image,
                graph_big.entry,
                graph_big.limits,
                AnalysisProfile::PreXbeKernelImports,
                None,
            )
            .unwrap();
            assert!(!marked(&swept), "{name}");
            swept
                .warnings
                .push(crate::analysis::BARE_RETURNS_WARNING.to_owned());
            assert_eq!(
                serde_json::to_string(&swept).unwrap(),
                serde_json::to_string(&graph_big).unwrap(),
                "{name}"
            );
            assert_eq!(
                graph_big.warnings.len(),
                graph_little.warnings.len() + 1,
                "{name}"
            );
        } else {
            assert_eq!(graph_big.warnings, graph_little.warnings, "{name}");
        }
        let (now, before) = big.both(name);
        assert!(!now.profile.has_explicit_returns(), "{name}");
        assert_eq!(now.profile.id, before.profile.id, "{name}");
        assert_eq!(
            now.decompilation.text(),
            before.decompilation.text(),
            "{name}"
        );
        assert_eq!(
            now.decompilation.status, before.decompilation.status,
            "{name}"
        );
    }
    // By the reference disassembly: the functions with two `ret` or more.
    assert_eq!(
        two,
        [
            "sum_list",
            "scale_or_keep",
            "hand_back",
            "hand_join",
            "skip"
        ]
    );
    for name in ["scale_or_keep", "hand_back", "hand_join", "skip"] {
        let (now, _) = little.both(name);
        assert!(now.profile.has_explicit_returns(), "{name}");
        assert_eq!(bare(&now.decompilation.text()), 0, "{name}");
        let (now, _) = big.both(name);
        assert_eq!(bare(&now.decompilation.text()), 1, "{name}");
    }
    // The mark alone decides: the little-endian graph with it selects what
    // the big-endian one does.
    let mut graph = graph(&little.image, "scale_or_keep");
    assert!(profile::for_graph(profile::before_outputs_025(), &graph).has_explicit_returns());
    graph
        .warnings
        .push(crate::analysis::BARE_RETURNS_WARNING.to_owned());
    let selected = profile::for_graph(profile::before_outputs_025(), &graph);
    assert!(!selected.has_explicit_returns());
    assert_eq!(
        selected.id,
        profile::for_graph(profile::before_explicit_returns(), &graph).id
    );
}

/// `long ignored(long keep, long *p)` of `ignored.c` from Clang for AArch64
/// (two `ret`: one behind `add x0, x8, x8, lsl #1`, one that leaves X0, the
/// first argument, as it came), which `main` calls twice without reading
/// X0 after either call. The return-types layer drops a result every
/// caller in the image ignores only where it has an index of the image's
/// callers, which an AArch64 image has not: the function is declared
/// `uint64_t` by the profile before, with `return;` on the second path, and
/// the layer states that return. It does not make the declaration: the
/// signature is the same with and without the bit.
#[test]
fn an_aarch64_result_no_caller_reads_is_declared_with_and_without_the_layer() {
    let stored = Stored::new("ignored", IGNORED);
    assert!(
        crate::decompile::return_uses::CallerIndex::build(&stored.image).is_none(),
        "no index of callers for an AArch64 image"
    );
    let (now, before) = stored.both("ignored");
    assert!(now.profile.has_explicit_returns());
    assert!(!before.profile.has_explicit_returns());
    let text = now.decompilation.text();
    let old = before.decompilation.text();
    assert!(
        signature(&old).starts_with("uint64_t ignored(uint64_t x0, uint64_t *x1)"),
        "{old}"
    );
    assert_eq!(signature(&text), signature(&old));
    assert_eq!(bare(&old), 1, "{old}");
    assert_eq!(old.replace("return;", "return x0;"), text);
    assert_eq!(now.decompilation.status, before.decompilation.status);
    assert_eq!(now.decompilation.status, DecompilationStatus::Complete);
    // The callers print the call as a statement under both.
    let (now, before) = stored.both("main");
    assert_eq!(now.decompilation.text(), before.decompilation.text());
    assert!(
        now.decompilation.text().contains("    ignored("),
        "{}",
        now.decompilation.text()
    );
}
