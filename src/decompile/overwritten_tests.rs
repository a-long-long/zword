//! A write that a later write of the same block covers is left out only for
//! a slot of the function's own frame that nothing outside the function can
//! reach. Each case is given by its instruction bytes; the expected text is
//! worked out from the instructions, never from the output.

use super::super::DecompilationStatus;
use super::super::calls::NoCallees;
use super::super::pipeline::{GraphSideInfo, build_options, native};
use super::super::profile::{self, SemanticProfile};
use super::super::system_float_values_tests::graph;
use crate::analysis::FunctionGraph;
use crate::ir::lift_function_for_profile;

const ENTRY: u64 = 0x1_0000;
const NOTE: &str = "1 store overwritten before any read not shown";

/// One straight-line function; the last instruction returns.
fn code(format: &str, architecture: &str, instructions: &[&[u8]]) -> FunctionGraph {
    let mut graph = graph(format, architecture, ENTRY, &[(instructions, &[])]);
    if architecture == "arm" {
        graph.arm_mode = Some(crate::arm32::ArmMode::Thumb);
        let records = &mut graph.blocks[0].instructions;
        let last = records.len() - 1;
        for (index, record) in records.iter_mut().enumerate() {
            if index == last {
                record.flow = "return".into();
            } else {
                record.successors = vec![record.address + u64::from(record.size)].into();
            }
        }
    }
    if architecture.starts_with("mips") {
        // `jr ra` and the instruction in its delay slot.
        let records = &mut graph.blocks[0].instructions;
        let jump = records.len() - 2;
        records[jump].flow = crate::analysis::MIPS_BEFORE_SLOT.into();
        records[jump].successors = vec![records[jump + 1].address].into();
        records[jump + 1].flow = crate::analysis::MIPS_SLOT_END.into();
    }
    graph
}

/// [`code`] of 32-bit words in the byte order of the architecture.
pub(in super::super) fn words(format: &str, architecture: &str, words: &[u32]) -> FunctionGraph {
    let big = matches!(architecture, "ppc" | "ppc64" | "mips32" | "mips64");
    let bytes: Vec<[u8; 4]> = words
        .iter()
        .map(|word| {
            if big {
                word.to_be_bytes()
            } else {
                word.to_le_bytes()
            }
        })
        .collect();
    let bytes: Vec<&[u8]> = bytes.iter().map(<[u8; 4]>::as_slice).collect();
    code(format, architecture, &bytes)
}

fn shown(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> (String, u128) {
    let profile = profile::for_graph(dispatcher, graph);
    let options = build_options(profile);
    let ir = lift_function_for_profile(graph, profile);
    let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
    let output = native(ir, side, profile, &options, &NoCallees);
    let text = output.decompilation.text();
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );
    (text, profile.id)
}

/// The statements that store to memory or to a frame variable `value`.
fn stores(text: &str, value: u32) -> usize {
    // The m68k lifter keeps memory little-endian and swaps the value.
    let ends = [
        format!("= {value};"),
        format!("= __byte_swap_lane_bits32_32({value});"),
    ];
    text.lines()
        .filter(|line| ends.iter().any(|end| line.ends_with(end)))
        .count()
}

/// The bits of the later output generations that `graph` selects.
fn outputs(graph: &FunctionGraph) -> u128 {
    let outputs = profile::OUTPUTS_025_PROFILE_OFFSET;
    let latest = outputs | profile::OUTPUTS_027_PROFILE_OFFSET;
    match (graph.format.as_str(), graph.architecture.as_str()) {
        (_, "x86_64") => latest | profile::OUTPUTS_026_PROFILE_OFFSET,
        (_, "aarch64" | "m68k_gcc") | ("pe", "i386") => latest,
        ("elf", "arm" | "i386" | "mips32" | "riscv64") => latest,
        _ => outputs,
    }
}

/// Both writes print now. The profile 0.2.4 selected keeps its text, which
/// misses the first.
#[track_caller]
fn both_print(name: &str, graph: &FunctionGraph) {
    let (old, before) = shown(graph, profile::before_outputs_025());
    assert_eq!((stores(&old, 1), stores(&old, 2)), (0, 1), "{name}: {old}");
    assert!(old.contains(NOTE), "{name}: {old}");
    let (text, id) = shown(graph, profile::current());
    assert_eq!(
        (stores(&text, 1), stores(&text, 2)),
        (1, 1),
        "{name}: {text}"
    );
    assert!(!text.contains("overwritten"), "{name}: {text}");
    assert_eq!(id, before | outputs(graph), "{name}");
}

/// The text stays, under bit 60 as without it.
#[track_caller]
fn unchanged(name: &str, graph: &FunctionGraph) -> String {
    let (old, before) = shown(graph, profile::before_outputs_025());
    let (text, id) = shown(graph, profile::current());
    assert_eq!(old, text, "{name}");
    assert_eq!(id, before | outputs(graph), "{name}");
    text
}

/// The first write of a frame slot stays out of the text.
#[track_caller]
fn hidden(name: &str, graph: &FunctionGraph) {
    let text = unchanged(name, graph);
    assert!(text.contains(NOTE), "{name}: {text}");
    // A slot only the function reads may print as the value it holds.
    assert_eq!(stores(&text, 1), 0, "{name}: {text}");
}

const X86_FORMATS: [(&str, &str); 5] = [
    ("elf", "x86_64"),
    ("pe", "x86_64"),
    ("macho", "x86_64"),
    ("elf", "i386"),
    ("pe", "i386"),
];

const A64_FORMATS: [&str; 4] = ["elf", "pe", "macho", "raw_firmware"];

// `mov dword [rcx], n` and `mov dword [rsp+8], n` (the same bytes for ECX
// and ESP).
const ONE: &[u8] = &[0xc7, 0x01, 1, 0, 0, 0];
const TWO: &[u8] = &[0xc7, 0x01, 2, 0, 0, 0];
const FRAME_ONE: &[u8] = &[0xc7, 0x44, 0x24, 8, 1, 0, 0, 0];
const FRAME_TWO: &[u8] = &[0xc7, 0x44, 0x24, 8, 2, 0, 0, 0];
const FRAME_READ: &[u8] = &[0x8b, 0x44, 0x24, 8];
const ZERO: &[u8] = &[0x31, 0xc0];
const RET: &[u8] = &[0xc3];

fn enter(architecture: &str) -> &'static [u8] {
    if architecture == "i386" {
        &[0x83, 0xec, 0x18]
    } else {
        &[0x48, 0x83, 0xec, 0x18]
    }
}

fn leave(architecture: &str) -> &'static [u8] {
    if architecture == "i386" {
        &[0x83, 0xc4, 0x18]
    } else {
        &[0x48, 0x83, 0xc4, 0x18]
    }
}

#[test]
fn x86_prints_both_writes_through_a_pointer_and_one_of_a_slot() {
    for (format, architecture) in X86_FORMATS {
        let name = format!("{format} {architecture}");
        both_print(&name, &code(format, architecture, &[ONE, TWO, ZERO, RET]));
        hidden(
            &name,
            &code(
                format,
                architecture,
                &[
                    enter(architecture),
                    FRAME_ONE,
                    FRAME_TWO,
                    FRAME_READ,
                    leave(architecture),
                    RET,
                ],
            ),
        );
    }
}

/// `*g = 1; *g = 2;` for a fixed address: `mov dword [abs], n`.
#[test]
fn x86_prints_both_writes_to_a_fixed_address() {
    let one: &[u8] = &[0xc7, 0x04, 0x25, 0, 0x20, 0, 0, 1, 0, 0, 0];
    let two: &[u8] = &[0xc7, 0x04, 0x25, 0, 0x20, 0, 0, 2, 0, 0, 0];
    // Each write has an address value of its own here, so 0.2.4 printed
    // both as well. The selection compares the constants, so it takes the
    // bit here for the same text.
    let graph = code("elf", "x86_64", &[one, two, ZERO, RET]);
    let (old, _) = shown(&graph, profile::before_outputs_025());
    let (text, _) = shown(&graph, profile::current());
    assert_eq!(old, text);
    assert_eq!((stores(&text, 1), stores(&text, 2)), (1, 1), "{text}");
}

#[test]
fn a_wider_second_write_hides_a_slot_only() {
    // `mov qword [rcx], 2`, `mov qword [rsp+8], 2`.
    let wide: &[u8] = &[0x48, 0xc7, 0x01, 2, 0, 0, 0];
    let frame_wide: &[u8] = &[0x48, 0xc7, 0x44, 0x24, 8, 2, 0, 0, 0];
    for format in ["elf", "pe", "macho"] {
        both_print(format, &code(format, "x86_64", &[ONE, wide, ZERO, RET]));
        hidden(
            format,
            &code(
                format,
                "x86_64",
                &[
                    enter("x86_64"),
                    FRAME_ONE,
                    frame_wide,
                    FRAME_READ,
                    leave("x86_64"),
                    RET,
                ],
            ),
        );
    }
}

#[test]
fn writes_the_old_rule_printed_keep_their_text_and_profile() {
    // `mov qword [rcx], 1` then `mov dword [rcx], 2`: partial overlap.
    let wide: &[u8] = &[0x48, 0xc7, 0x01, 1, 0, 0, 0];
    let text = unchanged("partial", &code("pe", "x86_64", &[wide, TWO, ZERO, RET]));
    assert_eq!((stores(&text, 1), stores(&text, 2)), (1, 1), "{text}");

    // One slot, one unknown address.
    let mixed = [
        enter("x86_64"),
        FRAME_ONE,
        TWO,
        FRAME_READ,
        leave("x86_64"),
        RET,
    ];
    let text = unchanged("slot and pointer", &code("pe", "x86_64", &mixed));
    assert_eq!(stores(&text, 2), 1, "{text}");
    assert!(!text.contains("overwritten"), "{text}");

    // Two pointers.
    let other: &[u8] = &[0xc7, 0x02, 2, 0, 0, 0];
    let text = unchanged(
        "two pointers",
        &code("pe", "x86_64", &[ONE, other, ZERO, RET]),
    );
    assert_eq!((stores(&text, 1), stores(&text, 2)), (1, 1), "{text}");
}

#[test]
fn a_load_between_keeps_both_writes_as_before() {
    // `mov eax, [rcx]` between the two.
    let load: &[u8] = &[0x8b, 0x01];
    let graph = code("pe", "x86_64", &[ONE, load, TWO, RET]);
    for dispatcher in [profile::before_outputs_025(), profile::current()] {
        let (text, _) = shown(&graph, dispatcher);
        assert_eq!((stores(&text, 1), stores(&text, 2)), (1, 1), "{text}");
    }
}

/// The two writes name one address by different registers, set in the block
/// before or in the block itself.
#[test]
fn an_address_held_by_two_registers_prints_both_writes() {
    // `lea rax, [rcx+0x18]`, `lea rdx, [rcx+0x18]`, `lea rax, [rcx+0x10]`.
    let copy: &[u8] = &[0x48, 0x8d, 0x41, 0x18];
    let second: &[u8] = &[0x48, 0x8d, 0x51, 0x18];
    let lower: &[u8] = &[0x48, 0x8d, 0x41, 0x10];
    // `lea rax, [rcx+rdx*8]` and `mov dword [rcx+rdx*8], n`.
    let element: &[u8] = &[0x48, 0x8d, 0x04, 0xd1];
    let element_one: &[u8] = &[0xc7, 0x04, 0xd1, 1, 0, 0, 0];
    // `mov dword [rcx+0x18], n`, `mov dword [rax], n`, `mov dword [rdx], 2`.
    let direct_one: &[u8] = &[0xc7, 0x41, 0x18, 1, 0, 0, 0];
    let direct_two: &[u8] = &[0xc7, 0x41, 0x18, 2, 0, 0, 0];
    let copy_one: &[u8] = &[0xc7, 0x00, 1, 0, 0, 0];
    let copy_two: &[u8] = &[0xc7, 0x00, 2, 0, 0, 0];
    let second_two: &[u8] = &[0xc7, 0x02, 2, 0, 0, 0];
    for format in ["elf", "pe", "macho"] {
        let split = |before: &[&[u8]], after: &[&[u8]]| {
            graph(format, "x86_64", ENTRY, &[(before, &[1]), (after, &[])])
        };
        for (name, before, writes) in [
            ("copy last", &[copy][..], [direct_one, copy_two]),
            ("copy first", &[copy], [copy_one, direct_two]),
            ("two copies", &[copy, second], [copy_one, second_two]),
        ] {
            let after = [writes[0], writes[1], ZERO, RET];
            both_print(name, &split(before, &after));
            let whole: Vec<&[u8]> = before.iter().copied().chain(after).collect();
            both_print(name, &code(format, "x86_64", &whole));
        }
        let indexed = [element, element_one, copy_two, ZERO, RET];
        both_print("element", &code(format, "x86_64", &indexed));
        // Another field: two writes, printed as before.
        let text = unchanged(
            "field",
            &split(&[lower], &[direct_one, copy_two, ZERO, RET]),
        );
        assert_eq!((stores(&text, 1), stores(&text, 2)), (1, 1), "{text}");
    }
}

/// `lea rax, [rsp+8]`, `mov [rcx], rax`: another thread may read the slot.
#[test]
fn a_slot_whose_address_was_stored_prints_both_writes() {
    let address: &[u8] = &[0x48, 0x8d, 0x44, 0x24, 8];
    let publish: &[u8] = &[0x48, 0x89, 0x01];
    let above: &[u8] = &[0x48, 0x8d, 0x44, 0x24, 0x10];
    for format in ["elf", "pe", "macho"] {
        let with = |address| {
            code(
                format,
                "x86_64",
                &[
                    enter("x86_64"),
                    address,
                    publish,
                    FRAME_ONE,
                    FRAME_TWO,
                    FRAME_READ,
                    leave("x86_64"),
                    RET,
                ],
            )
        };
        let (old, _) = shown(&with(address), profile::before_outputs_025());
        assert!(old.contains(NOTE), "{old}");
        let (text, id) = shown(&with(address), profile::current());
        assert!(!text.contains("overwritten"), "{text}");
        assert_eq!((stores(&text, 1), stores(&text, 2)), (1, 1), "{text}");
        assert_ne!(id & profile::OUTPUTS_025_PROFILE_OFFSET, 0);
        // The address of the slot above it reaches no lower slot.
        let text = unchanged(format, &with(above));
        assert!(text.contains(NOTE), "{text}");
    }
}

const A64_RET: u32 = 0xd65f_03c0;
/// `mov w1, #1`, `mov w2, #2`.
const A64_VALUES: [u32; 2] = [0x5280_0021, 0x5280_0042];

#[test]
fn aarch64_prints_both_writes_through_a_pointer_and_one_of_a_slot() {
    let [one, two] = A64_VALUES;
    for format in A64_FORMATS {
        // `str w1, [x0]`, `str w2, [x0]`.
        both_print(
            format,
            &words(
                format,
                "aarch64",
                &[one, two, 0xb900_0001, 0xb900_0002, A64_RET],
            ),
        );
        // `sub sp, sp, #32`, both to `[sp, #8]`, `ldr w0, [sp, #8]`.
        hidden(
            format,
            &words(
                format,
                "aarch64",
                &[
                    0xd100_83ff,
                    one,
                    two,
                    0xb900_0be1,
                    0xb900_0be2,
                    0xb940_0be0,
                    0x9100_83ff,
                    A64_RET,
                ],
            ),
        );
    }
}

/// `dmb ish` between the writes: printed before the pass too.
#[test]
fn a_barrier_between_keeps_both_writes_as_before() {
    let [one, two] = A64_VALUES;
    let graph = words(
        "elf",
        "aarch64",
        &[one, two, 0xb900_0001, 0xd503_3bbf, 0xb900_0002, A64_RET],
    );
    for dispatcher in [profile::before_outputs_025(), profile::current()] {
        let (text, _) = shown(&graph, dispatcher);
        assert_eq!((stores(&text, 1), stores(&text, 2)), (1, 1), "{text}");
    }
}

/// `movs r1, #1`, `movs r2, #2`, then two `str` to `[r0]` or `[sp, #4]`.
#[test]
fn arm32_prints_both_writes_through_a_pointer_and_one_of_a_slot() {
    for format in ["elf", "raw_firmware"] {
        both_print(
            format,
            &code(
                format,
                "arm",
                &[
                    &[0x01, 0x21],
                    &[0x02, 0x22],
                    &[0x01, 0x60],
                    &[0x02, 0x60],
                    &[0x70, 0x47],
                ],
            ),
        );
        // The function loads its result from the stack, which selects the
        // bit for the shared results: another id, the same text.
        let graph = code(
            format,
            "arm",
            &[
                &[0x84, 0xb0],
                &[0x01, 0x21],
                &[0x02, 0x22],
                &[0x01, 0x91],
                &[0x01, 0x92],
                &[0x01, 0x98],
                &[0x04, 0xb0],
                &[0x70, 0x47],
            ],
        );
        let (old, before) = shown(&graph, profile::before_outputs_025());
        let (text, id) = shown(&graph, profile::current());
        assert_eq!(text, old, "{format}");
        assert_eq!(id, before | outputs(&graph), "{format}");
        assert!(text.contains(NOTE), "{format}: {text}");
        assert_eq!(stores(&text, 1), 0, "{format}: {text}");
    }
}

#[test]
fn riscv_power_and_mips_print_both_writes_through_a_pointer_and_one_of_a_slot() {
    for (architecture, pointer, slot) in [
        (
            "riscv64",
            &[
                0x0010_0593,
                0x0020_0613,
                0x00b5_2023,
                0x00c5_2023,
                0x0000_8067,
            ][..],
            &[
                0xfe01_0113,
                0x0010_0593,
                0x0020_0613,
                0x00b1_2423,
                0x00c1_2423,
                0x0081_2503,
                0x0201_0113,
                0x0000_8067,
            ][..],
        ),
        (
            "ppc",
            &[
                0x3880_0001,
                0x38a0_0002,
                0x9083_0000,
                0x90a3_0000,
                0x4e80_0020,
            ][..],
            &[
                0x9421_ffe0,
                0x3880_0001,
                0x38a0_0002,
                0x9081_0008,
                0x90a1_0008,
                0x8061_0008,
                0x3821_0020,
                0x4e80_0020,
            ][..],
        ),
        (
            "mips32",
            &[
                0x2405_0001,
                0x2406_0002,
                0xac85_0000,
                0xac86_0000,
                0x03e0_0008,
                0,
            ][..],
            &[
                0x27bd_ffe0,
                0x2405_0001,
                0x2406_0002,
                0xafa5_0010,
                0xafa6_0010,
                0x8fa2_0010,
                0x27bd_0020,
                0x03e0_0008,
                0,
            ][..],
        ),
    ] {
        both_print(architecture, &words("elf", architecture, pointer));
        hidden(architecture, &words("elf", architecture, slot));
    }
}

/// `move.l #n, (a0)` and `move.l #n, (sp)`, with and without the ABI.
#[test]
fn m68k_prints_both_writes_through_a_pointer_and_one_of_a_slot() {
    for architecture in ["m68k_gcc", "m68k"] {
        both_print(
            architecture,
            &code(
                "raw_firmware",
                architecture,
                &[
                    &[0x20, 0xbc, 0, 0, 0, 1],
                    &[0x20, 0xbc, 0, 0, 0, 2],
                    &[0x4e, 0x75],
                ],
            ),
        );
        hidden(
            architecture,
            &code(
                "raw_firmware",
                architecture,
                &[
                    &[0x51, 0x8f],
                    &[0x2e, 0xbc, 0, 0, 0, 1],
                    &[0x2e, 0xbc, 0, 0, 0, 2],
                    &[0x20, 0x17],
                    &[0x50, 0x8f],
                    &[0x4e, 0x75],
                ],
            ),
        );
    }
}

/// Bit 60 names one set of passes. Thumb code, which the ARM32 pass of the bit
/// is not for, lifts as it did without it.
#[test]
fn thumb_code_lifts_as_before() {
    let graph = code(
        "elf",
        "arm",
        &[
            &[0x01, 0x21],
            &[0x02, 0x22],
            &[0x01, 0x60],
            &[0x02, 0x60],
            &[0x70, 0x47],
        ],
    );
    let old = profile::for_graph(profile::before_outputs_025(), &graph);
    let new = profile::for_graph(profile::current(), &graph);
    assert!(new.has_shown_stores() && new.has_arm32_predicated_effects());
    assert!(!old.has_shown_stores() && !old.has_arm32_predicated_effects());
    assert_eq!(new.id, old.id | outputs(&graph));
    assert_eq!(
        serde_json::to_string(&lift_function_for_profile(&graph, new)).unwrap(),
        serde_json::to_string(&lift_function_for_profile(&graph, old)).unwrap()
    );
}
