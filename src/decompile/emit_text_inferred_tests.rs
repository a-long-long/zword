//! The inferred-types layer (semantic profiles with
//! `PassSet::INFERRED_TYPES`): each case is a PE32+ x86-64 function given by
//! its instruction bytes, printed under the dispatcher before the
//! struct-types layer and under the dispatcher before the layer. The expected text is worked out from the listing beside
//! the case: what C computes from the new text is the value the old text
//! states.

use super::calls::NoCallees;
use super::pipeline::{GraphSideInfo, Output, native};
use super::profile::{self, SemanticProfile};
use super::ssa_build::BuildOptions;
use crate::analysis::{AnalysisStatus, Block, FunctionGraph};
use crate::ir::lift_function_for_schema;

const ENTRY: u64 = 0x1_4000_1000;
const RET: &[u8] = &[0xc3];

/// One block of instruction bytes from `ENTRY`.
fn block(instructions: &[&[u8]]) -> FunctionGraph {
    let mut graph = super::macho_cleanup::tests::fixture();
    graph.architecture = "x86_64".to_owned();
    graph.format = "pe".to_owned();
    graph.exception_cleanup = None;
    graph.call_targets.clear();
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    let template = graph.blocks[0].instructions[0].clone();
    let mut records = Vec::new();
    let mut address = ENTRY;
    for bytes in instructions {
        let mut record = template.clone();
        record.address = address;
        record.size = bytes.len() as u32;
        record.bytes = crate::analysis::RecordBytes::new(&bytes);
        record.flow = "next".into();
        record.text = String::new();
        record.successors.clear();
        address += bytes.len() as u64;
        records.push(record);
    }
    graph.instruction_count = records.len();
    graph.blocks = vec![Block {
        start: ENTRY,
        instructions: records,
        successors: smallvec::SmallVec::new(),
    }];
    graph.limits.max_instructions = 4096;
    graph.limits.max_blocks = 256;
    graph
}

fn run_with(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> Output {
    let selected = profile::for_graph(dispatcher, graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(graph, selected, &NoCallees);
    native(ir, side, selected, &options, &NoCallees)
}

/// The text before the layer and under the dispatcher before the
/// struct-types layer, which types some of these pointers as structures
/// (`struct_types_tests`).
fn texts(instructions: &[&[u8]]) -> (String, String, Output) {
    let graph = block(instructions);
    let before = run_with(&graph, profile::before_inferred_types());
    let after = run_with(&graph, profile::before_struct_types());
    assert!(after.profile.has_inferred_types());
    assert!(!before.profile.has_inferred_types());
    (
        before.decompilation.text(),
        after.decompilation.text(),
        after,
    )
}

fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|candidate| candidate.trim() == line),
        "missing `{line}` in:\n{text}"
    );
}

#[test]
fn a_parameter_read_only_at_32_bits_is_declared_at_32_bits() {
    // mov eax, ecx; add eax, 1; ret
    let (before, after, output) = texts(&[&[0x89, 0xc8], &[0x83, 0xc0, 0x01], RET]);
    has(&before, "uint64_t sub_140001000(uint64_t rcx) {");
    has(&after, "uint64_t sub_140001000(uint32_t rcx) {");
    // C adds two `uint32_t` modulo 2^32, then the return widens it.
    has(&after, "return rcx + 1;");
    let types = output
        .decompilation
        .library_types
        .as_ref()
        .expect("the inferred type is reported");
    assert_eq!(types.basis, "inferred");
    let row = &types.inferred[0];
    assert_eq!((row.name.as_str(), row.ty.as_str()), ("rcx", "uint32_t"));
    assert_eq!(row.source, "inferred_from_use");
}

/// Both operands are the same widened value: a cast stays on one of them, or
/// C would compute the result in 32 bits and lose its upper half.
#[test]
fn a_widened_value_combined_with_itself_is_computed_at_the_full_width() {
    // mov eax, ecx; lea r9, [rax+rax]; mov [rdx], r9; mov [r8], ecx; ret
    let code: [&[u8]; 5] = [
        &[0x89, 0xc8],
        &[0x4c, 0x8d, 0x0c, 0x00],
        &[0x4c, 0x89, 0x0a],
        &[0x41, 0x89, 0x08],
        RET,
    ];
    let now = run_with(&block(&code), profile::current());
    let now = now.decompilation.text();
    assert!(now.contains(" = rcx + (uint64_t)rcx;"), "{now}");
    let (_, saved, _) = texts(&code);
    assert!(saved.contains(" = rcx + rcx;"), "{saved}");

    let returned = |multiply: &str, profile| {
        let graph = super::tail_paths_tests::graph_of(
            "elf",
            "aarch64",
            &[
                (
                    0x1000,
                    &[("60000034", "conditional_branch", &[0x100c, 0x1004])],
                ), // cbz w0, +12
                (
                    0x1004,
                    &[(multiply, "next", &[]), ("c0035fd6", "return", &[])],
                ),
                (0x100c, &[("c0035fd6", "return", &[])]),
            ],
        );
        let output = run_with(&graph, profile);
        let text = output.decompilation.text();
        let line = text.lines().find(|line| line.contains(" * "));
        line.unwrap_or_else(|| panic!("{text}")).trim().to_owned()
    };
    // umull x0, w0, w0
    let unsigned = returned("007ca09b", profile::current());
    assert_eq!(unsigned, "return (uint32_t)x0 * (uint64_t)(uint32_t)x0;");
    // A plan made before 0.2.5 keeps its text.
    let saved = returned("007ca09b", profile::before_outputs_025());
    assert_eq!(saved, "return (uint32_t)x0 * (uint32_t)x0;");
    // smull x0, w0, w0
    let signed = returned("007c209b", profile::current());
    assert_eq!(
        signed,
        "return (uint64_t)(int32_t)(uint32_t)x0 * (uint64_t)(int32_t)(uint32_t)x0;"
    );
}

#[test]
fn mixed_boolean_add_keeps_the_native_sum_and_its_citations() {
    use super::pipeline::{Context, run};
    use super::structure_check::{TextCheck, check};

    // mov rax, rcx; and rax, rdx; or rdx, rcx; add rax, rdx; ret
    let and = [0x48, 0x21, 0xd0];
    let or = [0x48, 0x09, 0xca];
    let add = [0x48, 0x01, 0xd0];
    let other_or = [0x4c, 0x09, 0xc2]; // or rdx, r8
    let reverse_add = [0x48, 0x01, 0xc2]; // add rdx, rax
    let move_result = [0x48, 0x89, 0xd0]; // mov rax, rdx
    let mov = [0x48, 0x89, 0xc8];
    for (instructions, simplifies) in [
        (&[&mov[..], &and, &or, &add, RET][..], true),
        (
            &[&mov[..], &and, &or, &reverse_add, &move_result, RET][..],
            true,
        ),
        (&[&mov[..], &and, &other_or, &add, RET][..], false),
        (&[&mov[..], &[0x21, 0xd0], &or, &add, RET][..], false),
    ] {
        let graph = block(instructions);
        let before = run(&graph, &Context::for_profile(profile::before_mba_add()));
        let after = run(&graph, &Context::for_profile(profile::current()));
        let original = before.decompilation.text();
        let simplified = after.decompilation.text();
        assert!(
            original.contains(" & ") && original.contains(" | "),
            "{original}"
        );
        if simplifies {
            has(&simplified, "return rcx + rdx;");
            let provenance = after.provenance.as_ref().unwrap();
            let plus = after
                .decompilation
                .lines
                .iter()
                .find_map(|line| {
                    line.tokens.iter().find(|token| {
                        let start = token.start as usize;
                        line.text.get(start..start + usize::from(token.len)) == Some("+")
                    })
                })
                .expect("the simplified addition cites its inputs");
            let addresses: Vec<_> = provenance
                .members(plus.origin)
                .iter()
                .map(|&index| provenance.instructions[index as usize].0)
                .collect();
            for offset in [3, 6, 9] {
                assert!(addresses.contains(&(ENTRY + offset)), "{addresses:x?}");
            }
        } else {
            assert_eq!(simplified, original);
        }
        assert_eq!(
            check(&after.ir, &after, 1..65),
            TextCheck::Passed { compared: 64 }
        );
    }
}

#[test]
fn xor_and_doubled_carry_becomes_a_sum_with_native_provenance() {
    use super::pipeline::{Context, run};
    use super::structure_check::{TextCheck, check};

    // mov rax, rcx; xor rax, rdx; and rcx, rdx; shl rcx, 1; add rax, rcx; ret
    let mov = [0x48, 0x89, 0xc8];
    let xor = [0x48, 0x31, 0xd0];
    let and = [0x48, 0x21, 0xd1];
    let shift = [0x48, 0xd1, 0xe1];
    let add = [0x48, 0x01, 0xc8];
    let reverse_add = [0x48, 0x01, 0xc1]; // add rcx, rax
    let move_result = [0x48, 0x89, 0xc8]; // mov rax, rcx
    let shift_two = [0x48, 0xc1, 0xe1, 0x02]; // shl rcx, 2
    // The forms compilers emit for the doubled AND: `lea` with scale 2, and
    // the AND added to itself.
    let lea = [0x48, 0x8d, 0x04, 0x48]; // lea rax, [rax + rcx*2]
    let lea_four = [0x48, 0x8d, 0x04, 0x88]; // lea rax, [rax + rcx*4]
    let double = [0x48, 0x01, 0xc9]; // add rcx, rcx
    let shifted: &[u64] = &[3, 6, 9, 12];
    for (instructions, cited) in [
        (
            &[&mov[..], &xor, &and, &shift, &add, RET][..],
            Some(shifted),
        ),
        (
            &[
                &mov[..],
                &xor,
                &and,
                &shift,
                &reverse_add,
                &move_result,
                RET,
            ][..],
            Some(shifted),
        ),
        (&[&mov[..], &xor, &and, &lea, RET][..], Some(&[3, 6, 9][..])),
        (
            &[&mov[..], &xor, &and, &double, &add, RET][..],
            Some(shifted),
        ),
        (&[&mov[..], &xor, &and, &shift_two, &add, RET][..], None),
        (&[&mov[..], &xor, &and, &lea_four, RET][..], None),
    ] {
        let graph = block(instructions);
        let before = run(
            &graph,
            &Context::for_profile(profile::before_mba_carry_add()),
        );
        let after = run(&graph, &Context::for_profile(profile::current()));
        let original = before.decompilation.text();
        let simplified = after.decompilation.text();
        assert!(
            original.contains(" ^ ") && original.contains(" & "),
            "{original}"
        );
        if let Some(cited) = cited {
            has(&simplified, "return rcx + rdx;");
            let provenance = after.provenance.as_ref().unwrap();
            let plus = after
                .decompilation
                .lines
                .iter()
                .find_map(|line| {
                    line.tokens.iter().find(|token| {
                        let start = token.start as usize;
                        line.text.get(start..start + usize::from(token.len)) == Some("+")
                    })
                })
                .expect("the simplified addition cites its inputs");
            let addresses: Vec<_> = provenance
                .members(plus.origin)
                .iter()
                .map(|&index| provenance.instructions[index as usize].0)
                .collect();
            for offset in cited {
                assert!(addresses.contains(&(ENTRY + offset)), "{addresses:x?}");
            }
        } else {
            assert_eq!(simplified, original);
        }
        assert_eq!(
            check(&after.ir, &after, 1..65),
            TextCheck::Passed { compared: 64 }
        );
    }
}

#[test]
fn a_parameter_read_at_one_width_is_a_pointer_to_it() {
    // mov eax, [rcx+8]; add eax, [rcx+0xc]; ret
    let (before, after, _) = texts(&[&[0x8b, 0x41, 0x08], &[0x03, 0x41, 0x0c], RET]);
    has(&before, "uint64_t sub_140001000(uint64_t rcx) {");
    has(&after, "uint64_t sub_140001000(uint32_t *rcx) {");
    // `rcx + 8` bytes is element 2 of a `uint32_t *`, `rcx + 0xc` element 3.
    has(&after, "return rcx[2] + rcx[3];");
}

#[test]
fn a_pointer_also_read_as_an_integer_is_converted_where_it_is() {
    // mov eax, [rcx]; add eax, [rcx+4]; add eax, [rcx+8]; add rax, rcx; ret
    let (_, after, _) = texts(&[
        &[0x8b, 0x01],
        &[0x03, 0x41, 0x04],
        &[0x03, 0x41, 0x08],
        &[0x48, 0x01, 0xc8],
        RET,
    ]);
    // Three accesses save their casts and the integer read costs one.
    has(&after, "uint64_t sub_140001000(uint32_t *rcx) {");
    assert!(after.contains("(uint64_t)rcx"), "{after}");
    assert!(after.contains("*rcx + rcx[1] + rcx[2]"), "{after}");
}

#[test]
fn a_truncation_the_destination_makes_is_not_printed() {
    // mov eax, ecx; add eax, edx; mov [r8], eax; ret
    let (before, after, _) = texts(&[&[0x89, 0xc8], &[0x01, 0xd0], &[0x41, 0x89, 0x00], RET]);
    assert!(before.contains("(uint32_t)"), "{before}");
    // Both registers are read at 32 bits only, the store is of 32 bits.
    has(
        &after,
        "uint64_t sub_140001000(uint32_t rcx, uint32_t rdx, uint32_t *r8) {",
    );
    has(&after, "uint32_t v1 = rcx + rdx;");
    has(&after, "*r8 = v1;");
}

#[test]
fn a_byte_mask_compared_needs_no_cut() {
    // movzx eax, byte [rcx]; and eax, 0x40; ret
    let (_, after, _) = texts(&[&[0x0f, 0xb6, 0x01], &[0x83, 0xe0, 0x40], RET]);
    // The load is the only access through rcx: one byte.
    has(&after, "uint64_t sub_140001000(uint8_t *rcx) {");
    assert!(!after.contains("(uint8_t)"), "{after}");
}

#[test]
fn earlier_profiles_keep_their_text() {
    let graph = block(&[&[0x8b, 0x41, 0x08], &[0x03, 0x41, 0x0c], RET]);
    let before = run_with(&graph, profile::before_inferred_types());
    assert!(
        before
            .decompilation
            .library_types
            .as_ref()
            .is_none_or(|types| types.inferred.is_empty())
    );
    has(
        &before.decompilation.text(),
        "return *(uint32_t*)(rcx + 8) + *(uint32_t*)(rcx + 0xc);",
    );
}

#[test]
fn a_frame_slot_and_a_fixed_address_global_are_named() {
    // mov [rsp-8], rcx; mov eax, [0x3000]; ret
    let (before, after, _) = texts(&[
        &[0x48, 0x89, 0x4c, 0x24, 0xf8],
        &[0x8b, 0x04, 0x25, 0x00, 0x30, 0x00, 0x00],
        RET,
    ]);
    assert!(before.contains("*(uint64_t*)(rsp - 8) = rcx;"), "{before}");
    has(&after, "uint64_t local_8;");
    has(&after, "extern uint32_t g_3000;");
    has(&after, "local_8 = rcx;");
    has(&after, "return g_3000;");
}

#[test]
fn a_frame_slot_read_before_any_store_stays_memory() {
    // mov rax, [rsp-8]; ret: the slot holds what the stack held.
    let (_, after, _) = texts(&[&[0x48, 0x8b, 0x44, 0x24, 0xf8], RET]);
    assert!(after.contains("*(uint64_t*)(rsp - 8)"), "{after}");
    assert!(!after.contains("local_8"), "{after}");
}

#[test]
fn a_frame_slot_reused_at_two_widths_is_one_local_per_width() {
    // mov [rsp-8], rcx; mov rax, [rsp-8]; mov [rsp-8], edx;
    // add eax, [rsp-8]; ret: each load reads the store of its own width.
    let graph = block(&[
        &[0x48, 0x89, 0x4c, 0x24, 0xf8],
        &[0x48, 0x8b, 0x44, 0x24, 0xf8],
        &[0x89, 0x54, 0x24, 0xf8],
        &[0x03, 0x44, 0x24, 0xf8],
        RET,
    ]);
    let before = run_with(&graph, profile::before_exact_casts())
        .decompilation
        .text();
    let after = run_with(&graph, profile::current()).decompilation.text();
    assert!(before.contains("*(uint32_t*)(rsp - 8)"), "{before}");
    assert!(!after.contains("(rsp - 8)"), "{after}");
    has(&after, "uint32_t local_8_32;");
    has(&after, "uint64_t local_8_64;");
}

#[test]
fn a_frame_slot_reused_at_two_widths_read_as_numbers_is_one_local() {
    // mov [rsp-8], rcx; mov r8, [rsp-8]; mov dword [rsp-8], 5;
    // mov eax, [rsp-8]; add rax, r8; ret: the 32-bit load, zero-extended,
    // reads the literal its store gave, which `uint64_t local_8` holds
    // zero-extended (the propagated-types layer).
    let graph = block(&[
        &[0x48, 0x89, 0x4c, 0x24, 0xf8],
        &[0x4c, 0x8b, 0x44, 0x24, 0xf8],
        &[0xc7, 0x44, 0x24, 0xf8, 0x05, 0x00, 0x00, 0x00],
        &[0x8b, 0x44, 0x24, 0xf8],
        &[0x4c, 0x01, 0xc0],
        RET,
    ]);
    let before = run_with(&graph, profile::before_propagated_types())
        .decompilation
        .text();
    let after = run_with(&graph, profile::current()).decompilation.text();
    has(&before, "uint32_t local_8_32;");
    has(&before, "uint64_t local_8_64;");
    assert!(!after.contains("local_8_"), "{after}");
    has(&after, "uint64_t local_8;");
    has(&after, "local_8 = 5;");
}

#[test]
fn a_frame_slot_reused_at_two_widths_read_as_a_sum_keeps_both() {
    // As above with a signed byte stored: mov [rsp-8], rcx;
    // mov r8, [rsp-8]; mov [rsp-8], edx; mov eax, [rsp-8]; add rax, r8;
    // ret: the store's value is no literal or unsigned variable printed,
    // so the slot keeps one local per width.
    let graph = block(&[
        &[0x48, 0x89, 0x4c, 0x24, 0xf8],
        &[0x4c, 0x8b, 0x44, 0x24, 0xf8],
        &[0x89, 0x54, 0x24, 0xf8],
        &[0x8b, 0x44, 0x24, 0xf8],
        &[0x4c, 0x01, 0xc0],
        RET,
    ]);
    let after = run_with(&graph, profile::current()).decompilation.text();
    has(&after, "uint32_t local_8_32;");
    has(&after, "uint64_t local_8_64;");
}

#[test]
fn a_load_of_another_width_than_the_last_store_stays_memory() {
    // mov [rsp-8], rcx; mov eax, [rsp-8]; ret: the 32-bit load reads the
    // low half of the 64-bit store.
    let (_, after, _) = texts(&[
        &[0x48, 0x89, 0x4c, 0x24, 0xf8],
        &[0x8b, 0x44, 0x24, 0xf8],
        RET,
    ]);
    assert!(after.contains("*(uint32_t*)(rsp - 8)"), "{after}");
    assert!(!after.contains("local_8"), "{after}");
}

// The struct-types layer (`PassSet::STRUCT_TYPES`).

/// The text under the dispatcher before the struct-types layer and under
/// `current()`.
fn struct_texts(instructions: &[&[u8]]) -> (String, String, Output) {
    let graph = block(instructions);
    let before = run_with(&graph, profile::before_struct_types());
    let after = run_with(&graph, profile::current());
    assert!(after.profile.has_struct_types());
    assert!(!before.profile.has_struct_types());
    assert_eq!(after.decompilation.status, before.decompilation.status);
    (
        before.decompilation.text(),
        after.decompilation.text(),
        after,
    )
}

#[test]
fn a_pointer_accessed_at_several_offsets_points_to_a_structure() {
    // mov eax, [rcx+8]; add rax, [rcx+0x10]; ret
    let (before, after, output) =
        struct_texts(&[&[0x8b, 0x41, 0x08], &[0x48, 0x03, 0x41, 0x10], RET]);
    // Before the layer: a `uint32_t *` whose 64-bit access keeps its cast.
    has(
        &before,
        "return rcx[2] + *(uint64_t*)(rcx + 4 /* 0x10 bytes */);",
    );
    let lines: Vec<&str> = after.lines().collect();
    assert_eq!(
        lines[..6],
        [
            "struct s_140001000_1 {",
            "    uint8_t pad_0[8];",
            "    uint32_t field_8;",
            "    uint8_t pad_c[4];",
            "    uint64_t field_10;",
            "};",
        ],
        "{after}"
    );
    has(
        &after,
        "uint64_t sub_140001000(struct s_140001000_1 *rcx) {",
    );
    assert!(after.contains("rcx->field_8"), "{after}");
    assert!(after.contains("rcx->field_10"), "{after}");
    assert!(!after.contains("*(uint"), "{after}");
    let types = output
        .decompilation
        .library_types
        .as_ref()
        .expect("reported");
    let row = types
        .inferred
        .iter()
        .find(|row| row.name == "rcx")
        .expect("rcx is reported");
    assert_eq!(row.ty, "struct s_140001000_1 *");
    assert_eq!(row.source, "inferred_from_use");
    assert_eq!(row.role, "every access is a field at a constant offset");
}

#[test]
fn stores_through_a_structure_pointer_are_fields() {
    // mov dword [rcx+4], 1; mov [rcx+8], rdx; ret
    let (_, after, _) = struct_texts(&[
        &[0xc7, 0x41, 0x04, 0x01, 0x00, 0x00, 0x00],
        &[0x48, 0x89, 0x51, 0x08],
        RET,
    ]);
    has(
        &after,
        "void sub_140001000(struct s_140001000_1 *rcx, uint64_t rdx) {",
    );
    has(&after, "rcx->field_4 = 1;");
    has(&after, "rcx->field_8 = rdx;");
    has(&after, "uint32_t field_4;");
}

#[test]
fn two_widths_at_one_offset_are_no_structure() {
    // mov eax, [rcx+8]; movzx edx, byte [rcx+8]; add eax, edx;
    // add eax, [rcx+0x10]; ret
    let (before, after, _) = struct_texts(&[
        &[0x8b, 0x41, 0x08],
        &[0x0f, 0xb6, 0x51, 0x08],
        &[0x01, 0xd0],
        &[0x03, 0x41, 0x10],
        RET,
    ]);
    assert_eq!(before, after);
    assert!(!after.contains("struct"), "{after}");
}

#[test]
fn a_pointer_in_other_arithmetic_is_no_structure() {
    // mov eax, [rcx]; add eax, [rcx+4]; add eax, [rcx+8]; add rax, rcx; ret
    let (before, after, _) = struct_texts(&[
        &[0x8b, 0x01],
        &[0x03, 0x41, 0x04],
        &[0x03, 0x41, 0x08],
        &[0x48, 0x01, 0xc8],
        RET,
    ]);
    assert_eq!(before, after);
    has(&after, "uint64_t sub_140001000(uint32_t *rcx) {");
}

/// The `g_<hex>` tokens of an output (text, entity), at least `least` of them.
pub(super) fn global_tokens(
    output: &Output,
    least: usize,
) -> Vec<(String, Option<super::tokens::EntityRef>)> {
    let found: Vec<_> = output
        .decompilation
        .lines
        .iter()
        .flat_map(|line| {
            line.tokens.iter().filter_map(move |token| {
                let start = token.start as usize;
                let text = line.text.get(start..start + usize::from(token.len))?;
                (token.kind == super::tokens::TokenKind::Global && text.starts_with("g_"))
                    .then(|| (text.to_owned(), token.entity))
            })
        })
        .collect();
    assert!(found.len() >= least, "{found:?}");
    found
}

#[test]
fn a_named_global_is_one_entity_at_its_address() {
    // mov eax, [0x3000]; ret: the declaration and the use name the
    // address, so a saved global name reaches both.
    let graph = block(&[&[0x8b, 0x04, 0x25, 0x00, 0x30, 0x00, 0x00], RET]);
    for dispatcher in [profile::before_struct_types(), profile::current()] {
        let output = run_with(&graph, dispatcher);
        let text = output.decompilation.text();
        has(&text, "extern uint32_t g_3000;");
        has(&text, "return g_3000;");
        for (text, entity) in global_tokens(&output, 2) {
            assert_eq!(text, "g_3000");
            assert_eq!(
                entity,
                Some(super::tokens::EntityRef::Address { address: 0x3000 })
            );
        }
    }
}
