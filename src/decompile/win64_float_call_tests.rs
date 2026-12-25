//! Declared floating-point arguments of Microsoft x64 calls and joins of
//! their results (semantic profile bit 60).
//!
//! Each case is a function given by its instruction bytes; the expected
//! text is worked out from the listing beside it, the declaration of the
//! callee and the convention. `tests/win64_floats.rs` reads compiled code.

use super::DecompilationStatus;
use super::calls::{self, Callee, CalleeSource, Prototype};
use super::pipeline::{GraphSideInfo, Output, build_options, native};
use super::profile::{self, SemanticProfile};
use super::protos::{self, Family};
use crate::analysis::{AnalysisStatus, Block, FunctionGraph, TAIL_JUMP_WARNING_PREFIX};
use crate::ir::{CallConvention, lift_function_for_schema};

const WIN64: CallConvention = CallConvention::MicrosoftX64;

pub(super) const ENTRY: u64 = 0x1_4000_1000;
pub(super) const CALLEES: u64 = 0x1_4000_9000;

/// Callees by address: `CALLEES + 0x10 * k` is the case's k-th function.
/// `bound` says whether the image binds them to the library, or only the
/// name matches.
struct Library {
    functions: &'static [(&'static str, &'static str)],
    bound: bool,
}

impl Library {
    fn function(&self, callee: &Callee<'_>) -> Option<(&'static str, &'static str)> {
        let Callee::Address(address) = *callee else {
            return None;
        };
        let index = address.checked_sub(CALLEES)? / 0x10;
        self.functions.get(index as usize).copied()
    }
}

impl CalleeSource for Library {
    fn name(&self, address: u64) -> Option<String> {
        self.function(&Callee::Address(address))
            .map(|(_, name)| name.to_owned())
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let (library, name) = self.function(callee)?;
        let found = protos::lookup(Family::Windows, Some(library), name)?;
        super::callees::convert(found.prototype, "pe", "x86_64")
    }

    fn fixed_prototype(
        &self,
        callee: &Callee<'_>,
        floats: Option<CallConvention>,
    ) -> Option<Prototype> {
        let (library, name) = self.function(callee).filter(|_| self.bound)?;
        let found = protos::lookup(Family::Windows, Some(library), name)?;
        calls::x64::fixed(found.prototype, WIN64).filter(|prototype| {
            floats.is_none_or(|convention| calls::x64::passes_floats(*prototype, convention))
        })
    }
}

/// Blocks laid out one after another from `ENTRY`, each with the indexes of
/// its successors. `[0xe8, k]` calls the k-th callee and `[0xe9, k]` jumps
/// to it.
fn graph(blocks: &[(&[&[u8]], &[usize])]) -> FunctionGraph {
    graph_of("pe", blocks)
}

/// [`graph`] in an x86-64 image of `format`.
pub(super) fn graph_of(format: &str, blocks: &[(&[&[u8]], &[usize])]) -> FunctionGraph {
    let mut graph = super::macho_cleanup::tests::fixture();
    graph.architecture = "x86_64".to_owned();
    graph.format = format.to_owned();
    graph.exception_cleanup = None;
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    graph.warnings.clear();
    graph.call_targets.clear();
    let template = graph.blocks[0].instructions[0].clone();
    let transfer = |bytes: &[u8]| matches!(bytes, [0xe8 | 0xe9, _]);
    let size = |bytes: &[u8]| {
        if transfer(bytes) {
            5
        } else {
            bytes.len() as u64
        }
    };
    let mut starts = Vec::new();
    let mut address = ENTRY;
    for (instructions, _) in blocks {
        starts.push(address);
        address += instructions.iter().map(|bytes| size(bytes)).sum::<u64>();
    }
    graph.blocks.clear();
    graph.instruction_count = 0;
    for (index, (instructions, successors)) in blocks.iter().enumerate() {
        let mut address = starts[index];
        let mut records = Vec::new();
        for bytes in instructions.iter() {
            let mut code = bytes.to_vec();
            if transfer(bytes) {
                let target = CALLEES + 0x10 * u64::from(bytes[1]);
                code.truncate(1);
                code.extend_from_slice(&((target - address - 5) as i32).to_le_bytes());
                if bytes[0] == 0xe8 {
                    graph.call_targets.push(target);
                } else {
                    graph.warnings.push(format!(
                        "{TAIL_JUMP_WARNING_PREFIX}jump at 0x{address:x} to 0x{target:x}, inferred: from a PE leaf function to a 16-byte aligned start after int3 padding"
                    ));
                }
            }
            let mut record = template.clone();
            record.address = address;
            record.size = code.len() as u32;
            record.bytes = crate::analysis::RecordBytes::new(&code);
            record.flow = match code[0] {
                0xe8 => "call",
                0xe9 | 0xeb => "branch",
                0x70..=0x7f => "conditional_branch",
                0xc3 => "return",
                _ => "next",
            }
            .into();
            record.text = String::new();
            record.successors.clear();
            address += code.len() as u64;
            records.push(record);
        }
        graph.instruction_count += records.len();
        graph.blocks.push(Block {
            start: starts[index],
            instructions: records,
            successors: successors.iter().map(|&next| starts[next]).collect(),
        });
    }
    graph.limits.max_instructions = 4096;
    graph.limits.max_blocks = 256;
    graph
}

fn output(
    graph: &FunctionGraph,
    dispatcher: &'static SemanticProfile,
    callees: &dyn CalleeSource,
) -> Output {
    let selected = profile::for_graph(dispatcher, graph);
    let options = build_options(selected);
    let ir = lift_function_for_schema(graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(graph, selected, callees);
    native(ir, side, selected, &options, callees)
}

pub(super) fn text(
    graph: &FunctionGraph,
    dispatcher: &'static SemanticProfile,
    callees: &dyn CalleeSource,
) -> (String, DecompilationStatus) {
    let output = output(graph, dispatcher, callees);
    (output.decompilation.text(), output.decompilation.status)
}

/// The text of a one-block function under the current profile.
fn straight(
    functions: &'static [(&'static str, &'static str)],
    code: &[&[u8]],
) -> (String, DecompilationStatus) {
    let callees = Library {
        functions,
        bound: true,
    };
    text(&graph(&[(code, &[])]), profile::current(), &callees)
}

const FLOOR: &[(&str, &str)] = &[("msvcrt.dll", "floor")];
const COSF: &[(&str, &str)] = &[("msvcrt.dll", "cosf")];
const POW: &[(&str, &str)] = &[("msvcrt.dll", "pow")];
const RET: &[u8] = &[0xc3];
const ENTER: &[u8] = &[0x48, 0x83, 0xec, 0x38]; // sub rsp, 0x38
const LEAVE: &[u8] = &[0x48, 0x83, 0xc4, 0x38]; // add rsp, 0x38

/// The declarations the tests read, position by position.
#[test]
fn a_fixed_declaration_gives_every_position() {
    let fixed = |library, name| {
        let found = protos::lookup(Family::Windows, Some(library), name).unwrap();
        assert_eq!(found.basis, protos::MatchBasis::LibrarySymbol, "{name}");
        calls::x64::fixed(found.prototype, WIN64)
    };
    for (library, name, count, floats) in [
        ("msvcrt.dll", "floor", 1, true),
        ("msvcrt.dll", "cosf", 1, true),
        ("msvcrt.dll", "pow", 2, true),
        ("msvcrt.dll", "atan2", 2, true),
        ("msvcrt.dll", "fmod", 2, true),
        ("msvcrt.dll", "ldexp", 2, true),
        ("msvcrt.dll", "frexp", 2, true),
        ("opengl32.dll", "glOrtho", 6, true),
        ("gdiplus.dll", "GdipDrawLine", 6, true),
        ("msvcrt.dll", "abs", 1, false),
    ] {
        let prototype = fixed(library, name).unwrap();
        assert_eq!(prototype.parameters, count, "{name}");
        assert!(!prototype.variadic, "{name}");
        assert_eq!(
            calls::x64::passes_floats(prototype, WIN64),
            floats,
            "{name}"
        );
    }
    // A variable part fixes nothing.
    assert_eq!(fixed("msvcrt.dll", "printf"), None);
}

/// ```text
/// movsd xmm0, [rcx]        movsd xmm1, [rcx+8]
/// movsd xmm2, [rcx+0x10]   movsd xmm3, [rcx+0x18]
/// movsd xmm4, [rcx+0x20]   movsd [rsp+0x20], xmm4
/// movsd xmm5, [rcx+0x28]   movsd [rsp+0x28], xmm5
/// call glOrtho             ; six doubles
/// ```
#[test]
fn doubles_fill_the_four_registers_and_then_the_stack() {
    let (text, status) = straight(
        &[("opengl32.dll", "glOrtho")],
        &[
            ENTER,
            &[0xf2, 0x0f, 0x10, 0x01],
            &[0xf2, 0x0f, 0x10, 0x49, 0x08],
            &[0xf2, 0x0f, 0x10, 0x51, 0x10],
            &[0xf2, 0x0f, 0x10, 0x59, 0x18],
            &[0xf2, 0x0f, 0x10, 0x61, 0x20],
            &[0xf2, 0x0f, 0x11, 0x64, 0x24, 0x20],
            &[0xf2, 0x0f, 0x10, 0x69, 0x28],
            &[0xf2, 0x0f, 0x11, 0x6c, 0x24, 0x28],
            &[0xe8, 0],
            LEAVE,
            RET,
        ],
    );
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    let line = text.lines().find(|line| line.contains("glOrtho(")).unwrap();
    assert_eq!(line.matches("/*double*/").count(), 6, "{text}");
    let at: Vec<usize> = [
        "field_0", "field_8", "field_10", "field_18", "field_20", "field_28",
    ]
    .iter()
    .map(|field| {
        line.find(&format!(
            "{field}{}",
            if *field == "field_28" { ")" } else { "," }
        ))
    })
    .collect::<Option<_>>()
    .unwrap_or_else(|| panic!("{text}"));
    assert!(at.is_sorted(), "{text}");
    assert!(!text.contains("arguments inferred"), "{text}");
}

/// ```text
/// movss xmm2, [r8]      ; x1, position 2
/// movss xmm3, [r8+4]    ; y1, position 3
/// movss xmm0, [r8+8]    ; a temporary: position 0 is a pointer
/// movss [rsp+0x20], xmm0
/// movss xmm1, [r8+0xc]  ; a temporary: position 1 is a pointer
/// movss [rsp+0x28], xmm1
/// call GdipDrawLine     ; (GpGraphics *, GpPen *, REAL, REAL, REAL, REAL)
/// ```
#[test]
fn integer_positions_never_show_an_xmm_register() {
    let (text, status) = straight(
        &[("gdiplus.dll", "GdipDrawLine")],
        &[
            ENTER,
            &[0xf3, 0x41, 0x0f, 0x10, 0x10],
            &[0xf3, 0x41, 0x0f, 0x10, 0x58, 0x04],
            &[0xf3, 0x41, 0x0f, 0x10, 0x40, 0x08],
            &[0xf3, 0x0f, 0x11, 0x44, 0x24, 0x20],
            &[0xf3, 0x41, 0x0f, 0x10, 0x48, 0x0c],
            &[0xf3, 0x0f, 0x11, 0x4c, 0x24, 0x28],
            &[0xe8, 0],
            LEAVE,
            RET,
        ],
    );
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(
        text.contains(
            "GdipDrawLine(rcx, rdx, /*float*/ r8->field_0, /*float*/ r8->field_4, \
             /*float*/ r8->field_8, /*float*/ r8->field_c)"
        ),
        "{text}"
    );
}

/// The scalar the function wrote is of the other width: the argument is an
/// unknown of the call, and nothing of the integer register is shown.
#[test]
fn a_scalar_of_the_other_width_is_unknown() {
    for (functions, load, shown) in [
        // movss xmm0, [rcx]; call floor
        (
            FLOOR,
            &[0xf3, 0x0f, 0x10, 0x01][..],
            "floor(/*double*/ unknown_xmm0_140001008)",
        ),
        // movsd xmm0, [rcx]; call cosf
        (
            COSF,
            &[0xf2, 0x0f, 0x10, 0x01],
            "cosf(/*float*/ unknown_xmm0_140001008)",
        ),
        // movd xmm0, ecx; call floor
        (
            FLOOR,
            &[0x66, 0x0f, 0x6e, 0xc1],
            "floor(/*double*/ unknown_xmm0_140001008)",
        ),
        // addss xmm0, xmm1; call floor
        (
            FLOOR,
            &[0xf3, 0x0f, 0x58, 0xc1],
            "floor(/*double*/ unknown_xmm0_140001008)",
        ),
    ] {
        let (text, status) = straight(functions, &[ENTER, load, &[0xe8, 0], LEAVE, RET]);
        assert!(text.contains(shown), "{text}");
        assert_eq!(status, DecompilationStatus::Partial, "{text}");
    }
    // The same instructions of the declared width.
    for (functions, load, shown) in [
        (FLOOR, &[0xf2, 0x0f, 0x10, 0x01][..], "floor(/*double*/ "),
        (COSF, &[0xf3, 0x0f, 0x10, 0x01], "cosf(/*float*/ "),
        // movq xmm0, rcx
        (
            FLOOR,
            &[0x66, 0x48, 0x0f, 0x6e, 0xc1],
            "floor(/*double*/ rcx)",
        ),
        (FLOOR, &[0xf2, 0x0f, 0x58, 0xc1], "floor(/*double*/ "),
    ] {
        let (text, status) = straight(functions, &[ENTER, load, &[0xe8, 0], LEAVE, RET]);
        assert!(text.contains(shown), "{text}");
        assert!(!text.contains("unknown"), "{text}");
        assert_eq!(status, DecompilationStatus::Complete, "{text}");
    }
}

/// ```text
/// push rbx; mov rbx, rcx
/// call sub_9010            ; leaves XMM1 unknown
/// movsd xmm0, [rbx]
/// call pow
/// ```
/// The second argument is what the first call left in XMM1, which nothing
/// gives: it is shown as unknown in its position, and RDX is not.
#[test]
fn an_argument_an_earlier_call_clobbered_is_unknown() {
    let (text, status) = straight(
        POW,
        &[
            &[0x53],
            &[0x48, 0x83, 0xec, 0x20],
            &[0x48, 0x8b, 0xd9],
            &[0xe8, 1],
            &[0xf2, 0x0f, 0x10, 0x03],
            &[0xe8, 0],
            &[0x48, 0x83, 0xc4, 0x20],
            &[0x5b],
            RET,
        ],
    );
    let line = text.lines().find(|line| line.contains("pow(")).unwrap();
    assert!(
        line.contains("pow(/*double*/ ")
            && line.contains(", /*double*/ ")
            && line.contains("unknown_xmm1_140001008"),
        "{text}"
    );
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
}

/// `return floor(helper());` as `call helper; jmp floor`: the argument is
/// what the first call left in XMM0, as behind `call helper; call floor`.
#[test]
fn a_jump_behind_a_call_shows_the_declared_argument() {
    const TWO: &[(&str, &str)] = &[("own.dll", "helper"), ("msvcrt.dll", "floor")];
    let jump: &[&[u8]] = &[ENTER, &[0xe8, 0], LEAVE, &[0xe9, 1]];
    let call: &[&[u8]] = &[ENTER, &[0xe8, 0], &[0xe8, 1], LEAVE, RET];
    let [jumps, calls] = [jump, call].map(|code| {
        let (text, status) = straight(TWO, code);
        assert!(text.contains(" = __result_xmm0();"), "{text}");
        assert!(text.contains("floor(/*double*/ (uint64_t)v1)"), "{text}");
        status
    });
    assert_eq!(jumps, calls);
}

/// The registers a function hands on at a tail jump, named by nothing in
/// it: `jmp pow` alone.
#[test]
fn a_stub_hands_on_the_declared_registers() {
    let (text, status) = straight(POW, &[&[0xe9, 0]]);
    assert!(
        text.contains(
            "return /*double*/ pow(/*double*/ (uint64_t)xmm0, /*double*/ (uint64_t)xmm1);"
        ),
        "{text}"
    );
    assert!(text.contains("/*double*/ uint64_t sub_"), "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
}

/// A name without a library binding, and every profile 0.2.4 selected,
/// keep the text they had.
#[test]
fn an_unbound_name_and_a_released_profile_keep_the_inferred_list() {
    let code: &[&[u8]] = &[ENTER, &[0xf2, 0x0f, 0x10, 0x01], &[0xe8, 0], LEAVE, RET];
    let body = graph(&[(code, &[])]);
    let read = |dispatcher, bound| {
        let callees = Library {
            functions: POW,
            bound,
        };
        text(&body, dispatcher, &callees)
    };
    let before = read(profile::before_outputs_025(), true);
    assert!(before.0.contains("arguments inferred"), "{}", before.0);
    assert_eq!(read(profile::before_outputs_025(), false), before);
    assert_eq!(read(profile::current(), false), before);
    assert_ne!(read(profile::current(), true), before);
}

/// The two calls the arms of [`diamond`] make.
const ARMS: &[(&str, &str)] = &[("msvcrt.dll", "sin"), ("msvcrt.dll", "cos")];

/// ```text
///     sub rsp, 0x38; cmp ecx, 3; jle other
///     call sin; <first>; jmp join
/// other:
///     call cos; <second>
/// join:
///     addsd xmm0, xmm0; add rsp, 0x38; ret
/// ```
fn diamond(first: &[&[u8]], second: &[&[u8]]) -> FunctionGraph {
    let length = |code: &[&[u8]]| code.iter().map(|bytes| bytes.len() as u8).sum::<u8>();
    let jle = [0x7e, 5 + length(first) + 2];
    let jmp = [0xeb, 5 + length(second)];
    let call = |index: u8| vec![0xe8, index];
    let (sin, cos) = (call(0), call(1));
    let mut left: Vec<&[u8]> = vec![&sin];
    left.extend(first);
    left.push(&jmp);
    let mut right: Vec<&[u8]> = vec![&cos];
    right.extend(second);
    graph(&[
        (&[ENTER, &[0x83, 0xf9, 0x03], &jle], &[2, 1]),
        (&left, &[3]),
        (&right, &[3]),
        (&[&[0xf2, 0x0f, 0x58, 0xc0], LEAVE, RET], &[]),
    ])
}

fn joined(first: &[&[u8]], second: &[&[u8]]) -> (String, DecompilationStatus) {
    let callees = Library {
        functions: ARMS,
        bound: true,
    };
    text(&diamond(first, second), profile::current(), &callees)
}

#[test]
fn a_join_of_two_results_is_set_by_each_call() {
    let (text, status) = joined(&[], &[]);
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert_eq!(text.matches("= __result_xmm0();").count(), 2, "{text}");
    assert!(!text.contains("unknown"), "{text}");
    let callees = Library {
        functions: ARMS,
        bound: true,
    };
    let body = diamond(&[], &[]);
    let (before, status) = self::text(&body, profile::before_outputs_025(), &callees);
    assert_eq!(status, DecompilationStatus::Partial, "{before}");
    assert!(before.contains("unknown_xmm0_"), "{before}");
}

/// ```text
///     sub rsp, 0x38; cmp ecx, 3; jle other
///     call sin; movaps xmm6, xmm0; jmp join
/// other:
///     call cos; movaps xmm6, xmm0
/// join:
///     addsd xmm6, xmm6; movaps xmm0, xmm6; add rsp, 0x38; ret
/// ```
/// The join is of XMM6, which holds a copy of either result.
#[test]
fn a_join_of_copied_results_is_set_by_each_call() {
    let copy: &[u8] = &[0x0f, 0x28, 0xf0];
    let body = graph(&[
        (&[ENTER, &[0x83, 0xf9, 0x03], &[0x7e, 10]], &[2, 1]),
        (&[&[0xe8, 0], copy, &[0xeb, 8]], &[3]),
        (&[&[0xe8, 1], copy], &[3]),
        (
            &[&[0xf2, 0x0f, 0x58, 0xf6], &[0x0f, 0x28, 0xc6], LEAVE, RET],
            &[],
        ),
    ]);
    let callees = Library {
        functions: ARMS,
        bound: true,
    };
    let (text, _) = self::text(&body, profile::current(), &callees);
    assert_eq!(text.matches("= __result_xmm0();").count(), 2, "{text}");
    assert!(!text.contains("unknown_xmm"), "{text}");
}

/// `movsd xmm0, [r8]` or `xorps xmm0, xmm0` after the call of one arm: the
/// value of that arm is not the call's.
#[test]
fn an_arm_that_overwrites_the_register_is_not_its_calls_result() {
    for overwrite in [
        &[0xf2, 0x0f, 0x10, 0x04, 0x24][..], // movsd xmm0, [rsp]
        &[0x0f, 0x57, 0xc0],                 // xorps xmm0, xmm0
    ] {
        for (first, second, own, other) in [
            (&[overwrite][..], &[][..], "cos(", "sin("),
            (&[], &[overwrite], "sin(", "cos("),
        ] {
            let (text, status) = joined(first, second);
            assert_eq!(status, DecompilationStatus::Complete, "{text}");
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            let after = |name: &str| {
                let at = lines.iter().position(|line| line.starts_with(name));
                lines[at.unwrap_or_else(|| panic!("{name}: {text}")) + 1]
            };
            assert!(after(own).ends_with("= __result_xmm0();"), "{text}");
            assert!(!after(other).contains("__result_xmm0"), "{text}");
        }
    }
}

/// An arm that moves an unknown value to XMM0 after its call keeps the
/// whole join unknown, and the call gets no result.
#[test]
fn a_join_with_an_unknown_arm_stays_unknown() {
    // The second arm hands on XMM1, which its call clobbered:
    // movaps xmm0, xmm1.
    let (text, status) = joined(&[], &[&[0x0f, 0x28, 0xc1]]);
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
    assert!(text.contains("unknown_"), "{text}");
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let cos = lines.iter().position(|line| line.starts_with("cos("));
    assert!(!lines[cos.unwrap() + 1].contains("__result_xmm0"), "{text}");
}

/// The answers of the declarations are recorded with the function and a
/// replay without the tables gives the same text.
#[test]
fn a_recorded_run_replays() {
    let callees = Library {
        functions: POW,
        bound: true,
    };
    let code: &[&[u8]] = &[ENTER, &[0xf2, 0x0f, 0x10, 0x01], &[0xe8, 0], LEAVE, RET];
    let body = graph(&[(code, &[])]);
    let recording = crate::decomp_store::Recording::new(&callees);
    let (direct, _) = text(&body, profile::current(), &recording);
    let log = recording.into_log();
    let selected = profile::for_graph(profile::current(), &body);
    let bytes = log.encode(ENTRY).unwrap();
    let read = |id, architecture, format| {
        crate::decomp_store::CalleeLog::decode_for_profile(&bytes, ENTRY, id, architecture, format)
    };
    let again = read(selected.id, "x86_64", "pe").unwrap();
    assert_eq!(text(&body, profile::current(), &again).0, direct);
    assert_eq!(again.encode(ENTRY).unwrap(), bytes);
    // Only a profile with the bit, of a CPU that asks for them, reads such
    // answers.
    let earlier = profile::for_graph(profile::before_outputs_025(), &body);
    assert!(read(earlier.id, "x86_64", "pe").is_err());
    assert!(read(selected.id, "riscv64", "elf").is_err());
}
