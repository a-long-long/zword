//! What the text gives a store, a run of stores and an argument on the
//! stack in big-endian code is the value of the register the instruction
//! stores. Each case is given by its instructions; the expected text is
//! worked out from them, never from the output.

use super::calls::NoCallees;
use super::pipeline::{GraphSideInfo, build_options, native};
use super::profile::{self, SemanticProfile};
use super::system_float_values_tests::graph;
use super::{Decompilation, DecompilationStatus};
use crate::analysis::FunctionGraph;
use crate::ir::lift_function_for_profile;

const ENTRY: u64 = 0x1_0000;

/// A function of one block, whose last instruction returns or stands in the
/// delay slot of the return.
fn function(architecture: &str, words: &[u32]) -> FunctionGraph {
    let bytes: Vec<[u8; 4]> = words.iter().map(|word| word.to_be_bytes()).collect();
    let bytes: Vec<&[u8]> = bytes.iter().map(<[u8; 4]>::as_slice).collect();
    let mut graph = graph("elf", architecture, ENTRY, &[(&bytes, &[])]);
    let slot = if architecture.starts_with("mips") {
        Some((
            crate::analysis::MIPS_BEFORE_SLOT,
            crate::analysis::MIPS_SLOT_END,
        ))
    } else if architecture.starts_with("sparc") {
        Some((
            crate::analysis::SPARC_BEFORE_SLOT,
            crate::analysis::SPARC_SLOT_END,
        ))
    } else {
        None
    };
    if let Some((before, end)) = slot {
        // The return and the instruction in its delay slot.
        let records = &mut graph.blocks[0].instructions;
        let jump = records.len() - 2;
        records[jump].flow = before.into();
        records[jump].successors = vec![records[jump + 1].address].into();
        records[jump + 1].flow = end.into();
    }
    graph
}

fn output(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> Decompilation {
    let profile = profile::for_graph(dispatcher, graph);
    let options = build_options(profile);
    let ir = lift_function_for_profile(graph, profile);
    let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
    native(ir, side, profile, &options, &NoCallees).decompilation
}

fn shown(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> String {
    let output = output(graph, dispatcher);
    let text = output.text();
    assert_eq!(output.status, DecompilationStatus::Complete, "{text}");
    text
}

/// The lines of the body, without the declarations.
fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| line.contains(" = ") || line.contains("__store"))
        .collect()
}

/// The statements of the body.
fn body(text: &str) -> Vec<&str> {
    let start = text.find('{').unwrap() + 1;
    text[start..]
        .lines()
        .map(str::trim)
        .filter(|line| line.ends_with(';'))
        .collect()
}

/// `ld 9, 0(4); std 9, 0(3); std 9, 8(3); blr` and its like: the run names
/// the value that was loaded. Released 0.2.4 named a byte swap of it.
#[test]
fn a_run_of_stores_names_the_stored_value() {
    let cases: [(&str, &[u32]); 5] = [
        (
            "ppc64",
            &[0xe924_0000, 0xf923_0000, 0xf923_0008, 0x4e80_0020],
        ),
        ("ppc", &[0x8124_0000, 0x9123_0000, 0x9123_0004, 0x4e80_0020]),
        // lw t0, 0(a1); sw t0, 0(a0); sw t0, 4(a0); jr ra; nop
        (
            "mips32",
            &[0x8ca8_0000, 0xac88_0000, 0xac88_0004, 0x03e0_0008, 0],
        ),
        // ld t0, 0(a1); sd t0, 0(a0); sd t0, 8(a0); jr ra; nop
        (
            "mips64",
            &[0xdcac_0000, 0xfc8c_0000, 0xfc8c_0008, 0x03e0_0008, 0],
        ),
        // ldx [%o1], %g1; stx %g1, [%o0]; stx %g1, [%o0 + 8]; retl; nop
        (
            "sparcv9",
            &[
                0xc25a_4000,
                0xc272_0000,
                0xc272_2008,
                0x81c3_e008,
                0x0100_0000,
            ],
        ),
    ];
    for (architecture, words) in cases {
        let graph = function(architecture, words);
        let old = shown(&graph, profile::before_outputs_025());
        assert!(old.contains("__byte_swap_lane_bits"), "{old}");
        let text = shown(&graph, profile::current());
        assert!(!text.contains("swap"), "{architecture}: {text}");
        let lines = lines(&text);
        let [load, run] = lines[..] else {
            panic!("{architecture}: {text}");
        };
        let (variable, loaded) = load.split_once(" = ").unwrap();
        let variable = variable.rsplit(' ').next().unwrap();
        assert!(loaded.starts_with("*("), "{architecture}: {text}");
        assert_eq!(run.matches(" = ").count(), 2, "{architecture}: {text}");
        assert!(
            run.ends_with(&format!(" = {variable};")),
            "{architecture}: {text}"
        );
    }
}

/// `movea.l 4(sp), a0; move.l 8(sp), d0; move.l d0, (a0); move.l d0, 4(a0);
/// rts`: the stores of 68000 code named a variable that nothing set.
#[test]
fn a_run_of_stores_in_68000_code_names_the_stored_value() {
    let bytes: [&[u8]; 5] = [
        &[0x20, 0x6f, 0, 4],
        &[0x20, 0x2f, 0, 8],
        &[0x20, 0x80],
        &[0x21, 0x40, 0, 4],
        &[0x4e, 0x75],
    ];
    let architecture = crate::m68k::M68000_GCC_ARCHITECTURE;
    let graph = graph("raw_firmware", architecture, ENTRY, &[(&bytes, &[])]);
    let store = |text: &str| {
        let store = body(text)
            .into_iter()
            .find_map(|line| line.strip_prefix("*(uint32_t*)v1 = *(uint32_t*)(v1 + 4) = "));
        store.unwrap_or_else(|| panic!("{text}")).to_owned()
    };
    let old = shown(&graph, profile::before_outputs_025());
    let unset = store(&old).replace(';', " = ");
    assert!(!old.contains(&unset), "{old}");
    let text = shown(&graph, profile::current());
    assert_eq!(store(&text), "v2;", "{text}");
    assert!(text.contains("uint32_t v2 = stack_8;"), "{text}");
}

/// A constant and an argument need no variable, and none stays that nothing
/// reads.
#[test]
fn a_run_of_stores_names_a_constant_and_an_argument() {
    // li 9, 5; stw 9, 0(3); stw 9, 4(3); stw 4, 8(3); stw 4, 12(3); blr
    let graph = function(
        "ppc",
        &[
            0x3920_0005,
            0x9123_0000,
            0x9123_0004,
            0x9083_0008,
            0x9083_000c,
            0x4e80_0020,
        ],
    );
    let old = shown(&graph, profile::before_outputs_025());
    assert_eq!(
        old.matches("__byte_swap_lane_bits32_32(").count(),
        2,
        "{old}"
    );
    let text = shown(&graph, profile::current());
    assert_eq!(
        lines(&text),
        [
            "*(uint32_t*)ppc32_r3 = *(uint32_t*)(ppc32_r3 + 4) = 5;",
            "*(uint32_t*)(ppc32_r3 + 8) = *(uint32_t*)(ppc32_r3 + 0xc) = ppc32_r4;",
        ],
        "{text}"
    );
}

/// `lwz 9, 0(4); stw 9, 0(3); stw 5, 0(4); stw 9, 4(3); blr`: the third
/// store writes what was loaded before the second changed the place. The
/// text loaded it again.
#[test]
fn a_loaded_value_is_not_loaded_again_at_a_later_store() {
    let graph = function(
        "ppc",
        &[
            0x8124_0000,
            0x9123_0000,
            0x90a4_0000,
            0x9123_0004,
            0x4e80_0020,
        ],
    );
    let old = shown(&graph, profile::before_outputs_025());
    assert!(
        old.contains("*(uint32_t*)(ppc32_r3 + 4) = *(uint32_t*)ppc32_r4;"),
        "{old}"
    );
    let text = shown(&graph, profile::current());
    assert_eq!(
        lines(&text),
        [
            "uint32_t v1 = *(uint32_t*)ppc32_r4;",
            "*(uint32_t*)ppc32_r3 = v1;",
            "*(uint32_t*)ppc32_r4 = ppc32_r5;",
            "*(uint32_t*)(ppc32_r3 + 4) = v1;",
        ],
        "{text}"
    );
}

/// `lwz 9, 0(4); stw 9, 0(3); stw 5, 0(4); mr 3, 9; blr`: the store and the
/// result read one variable, and the place is loaded once.
#[test]
fn a_stored_value_with_another_reader_keeps_one_variable_without_a_swap() {
    let graph = function(
        "ppc",
        &[
            0x8124_0000,
            0x9123_0000,
            0x90a4_0000,
            0x7d23_4b78,
            0x4e80_0020,
        ],
    );
    let text = shown(&graph, profile::current());
    assert_eq!(
        body(&text),
        [
            "uint32_t v1 = *(uint32_t*)ppc32_r4;",
            "*(uint32_t*)ppc32_r3 = v1;",
            "*(uint32_t*)ppc32_r4 = ppc32_r5;",
            "return v1;",
        ],
        "{text}"
    );
}

/// A value too long for one expression with its store gets a variable, which
/// holds the value and not a swap of it.
#[test]
fn a_long_stored_value_has_a_variable_without_a_swap() {
    let add = |a: u32, b: u32| 0x7d20_0214 | a << 16 | b << 11;
    let xor = |b: u32| 0x7d29_0278 | b << 11;
    // Eleven operations of two operands each: add 9, 4, 5; xor 9, 9, 6; ...
    let mut words = vec![add(4, 5)];
    for step in 0..5 {
        words.extend([xor(4 + (step + 2) % 5), add(9, 4 + (step + 3) % 5)]);
    }
    words.extend([0x9123_0000, 0x4e80_0020]);
    let graph = function("ppc", &words);
    let old = shown(&graph, profile::before_outputs_025());
    assert!(old.contains("__byte_swap_lane_bits32_32("), "{old}");
    let text = shown(&graph, profile::current());
    let [value, store] = body(&text)[..] else {
        panic!("{text}");
    };
    assert!(super::target_order::WALKS.get() > 0);
    assert!(value.starts_with("uint32_t v1 = "), "{text}");
    assert_eq!(value.matches(['+', '^']).count(), 11, "{text}");
    assert!(!value.contains("swap"), "{text}");
    assert_eq!(store, "*(uint32_t*)ppc32_r3 = v1;", "{text}");
}

/// Every load of big-endian code is a swap. The operands of the text are read
/// through only for a swap that nothing but stores reads, as in the test
/// above, and not for the loaded value of `lwz 9, 0(4); stw 5, 0(4);
/// add 3, 9, 5; blr`.
#[test]
fn a_loaded_value_needs_no_walk_over_the_operands_of_the_text() {
    use super::target_order::WALKS;
    let words = [0x8124_0000, 0x90a4_0000, 0x7c69_2a14, 0x4e80_0020];
    WALKS.set(0);
    let text = shown(&function("ppc", &words), profile::current());
    assert_eq!(
        body(&text),
        [
            "uint32_t v1 = *(uint32_t*)ppc32_r4;",
            "*(uint32_t*)ppc32_r4 = ppc32_r5;",
            "return v1 + ppc32_r5;",
        ],
        "{text}"
    );
    assert_eq!(WALKS.get(), 0);
}

/// `stwx 3, 4, 5; add 3, 4, 5` in a loop stores the pointer of the turn
/// before. The variable of `r3` has the new pointer when the store prints,
/// and earlier releases stored that.
#[test]
fn a_store_behind_an_assignment_writes_the_earlier_value() {
    // li 7, 0; 1: stwx 3, 4, 5; add 3, 4, 5; addi 4, 4, 4; cmpw 3, 6; bne 1b; blr
    let bytes = [
        0x38e0_0000_u32,
        0x7c64_292e,
        0x7c64_2a14,
        0x3884_0004,
        0x7c03_3000,
        0x4082_fff0,
        0x4e80_0020,
    ]
    .map(u32::to_be_bytes);
    let bytes: Vec<&[u8]> = bytes.iter().map(<[u8; 4]>::as_slice).collect();
    let mut graph = graph(
        "elf",
        "ppc",
        ENTRY,
        &[
            (&bytes[..1], &[1]),
            (&bytes[1..6], &[2, 1]),
            (&bytes[6..], &[]),
        ],
    );
    let successors = graph.blocks[1].successors.clone();
    let branch = &mut graph.blocks[1].instructions[4];
    branch.flow = "conditional_branch".into();
    branch.successors = successors.into();
    // The address and the value of the one store.
    let parts = |text: &str| {
        let store = body(text)
            .into_iter()
            .find(|line| line.starts_with("*(uint32_t*)"))
            .unwrap_or_else(|| panic!("{text}"));
        let (place, value) = store.split_once(" = ").unwrap();
        (
            place["*(uint32_t*)".len()..].to_owned(),
            value.trim_end_matches(';').to_owned(),
        )
    };
    let old = shown(&graph, profile::before_outputs_025());
    let (place, value) = parts(&old);
    assert_eq!(place, value, "{old}");
    let text = shown(&graph, profile::current());
    assert!(!text.contains("swap"), "{text}");
    let (place, value) = parts(&text);
    assert_ne!(place, value, "{text}");
    let lines = body(&text);
    let kept = format!("uint32_t {value} = {place};");
    let kept = lines.iter().position(|&line| line == kept);
    let changed = format!("{place} = ");
    let changed = lines.iter().rposition(|line| line.starts_with(&changed));
    assert!(kept.is_some() && kept < changed, "{text}");
}

/// `lwbrx 9, 0, 4; stw 9, 0(3); stw 9, 4(3); blr`: the program swaps once,
/// and the text does.
#[test]
fn a_run_of_a_value_loaded_in_the_other_order_names_the_order_once() {
    let graph = function("ppc", &[0x7d20_242c, 0x9123_0000, 0x9123_0004, 0x4e80_0020]);
    let text = shown(&graph, profile::current());
    assert_eq!(
        body(&text),
        [
            "uint32_t v1 = __load_le32(ppc32_r4);",
            "*(uint32_t*)ppc32_r3 = *(uint32_t*)(ppc32_r3 + 4) = v1;",
        ],
        "{text}"
    );
}

/// `lwz 9, 0(4); stwbrx 9, 0, 3; mr 3, 9; blr`: the loaded value stays as it
/// was loaded, and the store names the order.
#[test]
fn a_loaded_value_stored_in_the_other_order_names_the_order_at_the_store() {
    let graph = function("ppc", &[0x8124_0000, 0x7d20_1d2c, 0x7d23_4b78, 0x4e80_0020]);
    let text = shown(&graph, profile::current());
    assert_eq!(
        body(&text),
        [
            "uint32_t v1 = *(uint32_t*)ppc32_r4;",
            "__store_le32(ppc32_r3, v1);",
            "return v1;",
        ],
        "{text}"
    );
}

/// `stwbrx` stores the bytes in the other order: the two stores name the
/// order and are no run of `ppc32_r4`.
#[test]
fn stores_that_swap_stay_told_from_stores_that_do_not() {
    // li 9, 4; stwbrx 4, 0, 3; stwbrx 4, 3, 9; blr
    let graph = function("ppc", &[0x3920_0004, 0x7c80_1d2c, 0x7c83_4d2c, 0x4e80_0020]);
    let old = shown(&graph, profile::before_outputs_025());
    assert!(old.contains(") = ppc32_r4;"), "{old}");
    let text = shown(&graph, profile::current());
    assert_eq!(
        lines(&text),
        [
            "__store_le32(ppc32_r3, ppc32_r4);",
            "__store_le32(ppc32_r3 + 4, ppc32_r4);",
        ],
        "{text}"
    );
}

/// `mov %rsi, %rax; bswap %rax; mov %rax, (%rdi); mov %rax, 8(%rdi); ret`:
/// little-endian code that swaps a value keeps the swap, under both
/// profiles.
#[test]
fn a_little_endian_run_keeps_the_swap_the_program_makes() {
    let bytes: [&[u8]; 5] = [
        &[0x48, 0x89, 0xf0],
        &[0x48, 0x0f, 0xc8],
        &[0x48, 0x89, 0x07],
        &[0x48, 0x89, 0x47, 0x08],
        &[0xc3],
    ];
    let graph = graph("elf", "x86_64", ENTRY, &[(&bytes, &[])]);
    let old = shown(&graph, profile::before_outputs_025());
    let text = shown(&graph, profile::current());
    assert_eq!(old, text);
    assert!(
        text.contains("= __byte_swap_lane_bits64_64(rsi);"),
        "{text}"
    );
    assert!(text.contains("rdi->field_0 = rdi->field_8 = v1;"), "{text}");
}

/// The address the functions of [`nine_arguments`] call.
const CALLED: u64 = 0x1_1030;

/// A PowerPC function that calls another with nine arguments: `ninth` puts
/// a value into r11, `store` writes it to the first place on the stack.
fn nine_arguments(architecture: &str, ninth: u32, store: u32) -> FunctionGraph {
    // stwu 1, -16(1); mflr 0; stw 0, 20(1), or stdu 1, -144(1); mflr 0;
    // std 0, 160(1); and at the end the same back
    let (enter, leave) = if architecture == "ppc" {
        ([0x9421_fff0, 0x9001_0014], [0x8001_0014, 0x3821_0010])
    } else {
        ([0xf821_ff71, 0xf801_00a0], [0xe801_00a0, 0x3821_0090])
    };
    let words = [
        enter[0],
        0x7c08_02a6,
        enter[1],
        ninth,
        // li 4, 1 to li 10, 7
        0x3880_0001,
        0x38a0_0002,
        0x38c0_0003,
        0x38e0_0004,
        0x3900_0005,
        0x3920_0006,
        0x3940_0007,
        store,
        // bl +0x1000; the frame goes; mtlr 0; blr
        0x4800_1001,
        leave[0],
        leave[1],
        0x7c08_03a6,
        0x4e80_0020,
    ];
    let mut graph = function(architecture, &words);
    let call = &mut graph.blocks[0].instructions[12];
    call.flow = "call".into();
    assert_eq!(call.address + 0x1000, CALLED);
    graph.call_targets = vec![CALLED];
    graph
}

/// The line with the call of a function of [`nine_arguments`], without the
/// mark of an argument that may be none.
fn call_line(text: &str) -> String {
    text.lines()
        .find(|line| line.contains(&format!("sub_{CALLED:x}(")))
        .unwrap_or_else(|| panic!("{text}"))
        .replace("/*?*/ ", "")
}

/// A call with nine arguments shows for the ninth, on the stack, what was
/// stored there: a register or a constant.
#[test]
fn an_argument_on_the_stack_is_the_stored_value() {
    let cases = [
        // mr 11, 4; stw 11, 8(1)
        ("ppc", 0x7c8b_2378, 0x9161_0008, "ppc32_r4"),
        // li 11, 5; stw 11, 8(1)
        ("ppc", 0x3960_0005, 0x9161_0008, "5"),
        // mr 11, 4; std 11, 112(1)
        ("ppc64", 0x7c8b_2378, 0xf961_0070, "ppc_r4"),
        // li 11, 5; std 11, 112(1)
        ("ppc64", 0x3960_0005, 0xf961_0070, "5"),
    ];
    for (architecture, ninth, store, value) in cases {
        let graph = nine_arguments(architecture, ninth, store);
        let old = shown(&graph, profile::before_outputs_025());
        assert!(old.contains("__byte_swap_lane_bits"), "{old}");
        let text = shown(&graph, profile::current());
        assert!(!text.contains("swap"), "{text}");
        assert!(
            call_line(&text).contains(&format!("1, 2, 3, 4, 5, 6, 7, {value})")),
            "{text}"
        );
    }
}

/// A store narrower than the place of the argument writes its high bytes:
/// the value is no argument. The call shows those before it and says that
/// some are missing, and the function is partial.
#[test]
fn a_narrow_store_to_the_place_of_an_argument_leaves_the_call_open() {
    let cases = [
        // li 11, 5; sth 11, 8(1)
        ("ppc", 0xb161_0008),
        // li 11, 5; stw 11, 112(1), and sth 11, 112(1)
        ("ppc64", 0x9161_0070),
        ("ppc64", 0xb161_0070),
    ];
    for (architecture, store) in cases {
        let graph = nine_arguments(architecture, 0x3960_0005, store);
        let old = shown(&graph, profile::before_outputs_025());
        assert!(old.contains("__byte_swap_lane_bits"), "{old}");
        let output = output(&graph, profile::current());
        let text = output.text();
        assert_eq!(output.status, DecompilationStatus::Partial, "{text}");
        assert_eq!(output.unknowns.len(), 1, "{:?}", output.unknowns);
        let open = &output.unknowns[0];
        assert!(open.reason.contains("stored in part"), "{open:?}");
        assert_eq!(open.address, Some(CALLED - 0x1000));
        assert!(!text.contains("swap"), "{text}");
        assert!(
            call_line(&text).contains("1, 2, 3, 4, 5, 6, 7 /* , more arguments unknown */)"),
            "{text}"
        );
    }
}
