//! Loop counters named by semantic bit 93 (`emit_text_counters`): each
//! case is an ELF x86-64 function given by its instruction bytes, printed
//! under the dispatcher before the layer and under the current one. The
//! layer only renames: the text with it is the text before it with the
//! counter's name replaced.

use super::calls::CalleeSource;
use super::literals::{LiteralSource, StringWindow};
use super::pipeline::{GraphSideInfo, Output, native};
use super::profile::{self, SemanticProfile};
use super::ssa_build::BuildOptions;
use crate::analysis::{AnalysisStatus, Block, FunctionGraph, InstructionRecord};
use crate::ir::lift_function_for_schema;

pub(super) const ENTRY: u64 = 0x1000;
const RET: &[u8] = &[0xc3];

/// An image that names functions by address and no data.
pub(super) struct Image(pub(super) Vec<(u64, &'static str)>);

impl CalleeSource for Image {
    fn name(&self, address: u64) -> Option<String> {
        self.0
            .iter()
            .find(|&&(at, _)| at == address)
            .map(|&(_, name)| name.to_owned())
    }

    fn constant_literals(&self) -> Option<&dyn LiteralSource> {
        Some(self)
    }
}

impl LiteralSource for Image {
    fn string_window(&self, _address: u64, _max: usize) -> Option<StringWindow> {
        None
    }

    fn data_symbol(&self, _address: u64) -> Option<(u64, String)> {
        None
    }
}

fn record(address: u64, bytes: &[u8], flow: &str, successors: Vec<u64>) -> InstructionRecord {
    InstructionRecord {
        address,
        size: bytes.len() as u32,
        bytes: crate::analysis::RecordBytes::new(&bytes),
        text: String::new(),
        flow: flow.to_owned().into(),
        successors: successors.into(),
        thumb_it: None,
        jump_table: None,
        go_call: None,
        pe_import: None,
        xbe_kernel_import: None,
    }
}

/// Blocks of instruction bytes laid out from `ENTRY` in order. A block ends
/// at its last instruction, which jumps (`Some(target)`, conditionally when
/// the flag is set) or returns, or falls into the next block.
fn graph(blocks: &[(&[&[u8]], Option<(u64, bool)>)]) -> FunctionGraph {
    graph_for("x86_64", blocks)
}

pub(super) fn graph_for(
    architecture: &str,
    blocks: &[(&[&[u8]], Option<(u64, bool)>)],
) -> FunctionGraph {
    let ret: &[u8] = if architecture == "aarch64" {
        &[0xc0, 0x03, 0x5f, 0xd6]
    } else {
        &[0xc3]
    };
    let mut graph = super::macho_cleanup::tests::fixture();
    graph.architecture = architecture.to_owned();
    graph.format = "elf".to_owned();
    graph.exception_cleanup = None;
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    graph.warnings.clear();
    graph.call_targets.clear();
    let mut address = ENTRY;
    let mut starts = Vec::new();
    for (code, _) in blocks {
        starts.push(address);
        address += code.iter().map(|bytes| bytes.len() as u64).sum::<u64>();
    }
    let mut out = Vec::new();
    let mut count = 0;
    for (index, (code, end)) in blocks.iter().enumerate() {
        let mut address = starts[index];
        let mut records = Vec::new();
        let next = starts.get(index + 1).copied();
        let mut successors = Vec::new();
        for (at, bytes) in code.iter().enumerate() {
            let fall = address + bytes.len() as u64;
            let last = at + 1 == code.len();
            let (flow, succ) = if !last {
                ("next", vec![fall])
            } else {
                match end {
                    Some((target, true)) => ("conditional_branch", vec![fall, *target]),
                    Some((target, false)) => ("branch", vec![*target]),
                    None if *bytes == ret => ("return", Vec::new()),
                    None => ("next", next.into_iter().collect()),
                }
            };
            if last {
                successors = succ.clone();
            }
            records.push(record(address, bytes, flow, succ));
            address = fall;
            count += 1;
        }
        out.push(Block {
            start: starts[index],
            instructions: records,
            successors: successors.into(),
        });
    }
    graph.instruction_count = count;
    graph.blocks = out;
    graph.limits.max_instructions = 4096;
    graph.limits.max_blocks = 256;
    graph
}

pub(super) fn run_with(
    graph: &FunctionGraph,
    dispatcher: &'static SemanticProfile,
    image: &Image,
) -> Output {
    let selected = profile::for_graph(dispatcher, graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(graph, selected, image);
    native(ir, side, selected, &options, image)
}

/// The text before the layer and with it.
fn texts(graph: FunctionGraph, image: &Image) -> (String, String) {
    let before = run_with(&graph, profile::before_loop_counter_names(), image);
    let after = run_with(&graph, profile::before_pointer_evidence(), image);
    assert!(!before.profile.has_loop_counter_names());
    assert!(after.profile.has_loop_counter_names());
    assert_eq!(after.profile.id ^ before.profile.id, 1 << 93);
    assert_eq!(after.decompilation.status, before.decompilation.status);
    let (before, after) = (before.decompilation.text(), after.decompilation.text());
    (before, after)
}

/// `xor eax, eax; L: cmp eax, edi; jge X; <step>; jmp L; X: ret`.
fn counting(step: &[u8]) -> FunctionGraph {
    let size = step.len() as u64;
    let exit = 0x1008 + size;
    let jge = [0x7d, (2 + size) as u8];
    let back = [0xeb, (0x1002_i64 - exit as i64) as u8];
    let head: [&[u8]; 2] = [&[0x39, 0xf8], &jge];
    let body: [&[u8]; 2] = [step, &back];
    graph(&[
        (&[&[0x31, 0xc0]], None),
        (&head, Some((exit, true))),
        (&body, Some((0x1002, false))),
        (&[RET], None),
    ])
}

#[test]
fn a_counter_from_zero_by_one_is_named_i() {
    // inc eax
    let (before, after) = texts(counting(&[0xff, 0xc0]), &Image(Vec::new()));
    // The 64-bit register holds the counter; its low half is read.
    assert!(before.contains("uint64_t v1 = 0;"), "{before}");
    assert!(before.contains("v1 = v2 + 1;"), "{before}");
    assert!(after.contains("uint64_t i = 0;"), "{after}");
    assert!(!after.contains("v1"), "{after}");
    assert_eq!(after, before.replace("v1", "i"));
}

#[test]
fn a_counter_by_another_step_keeps_its_number() {
    // add eax, 2
    let (before, after) = texts(counting(&[0x83, 0xc0, 0x02]), &Image(Vec::new()));
    assert!(before.contains("v1"), "{before}");
    assert_eq!(after, before);
}

#[test]
fn a_name_the_text_already_uses_is_not_reused() {
    // The function itself is called `i`: its counter takes `j`.
    let (before, after) = texts(counting(&[0xff, 0xc0]), &Image(vec![(ENTRY, "i")]));
    assert!(before.contains("// name: i"), "{before}");
    assert!(after.contains("uint64_t j = 0;"), "{after}");
    assert_eq!(after, before.replace("v1", "j"));
}

/// Every token of a named counter keeps the variable number its generated
/// name had: the annotation layer reads `v1` from it for names saved
/// before the counter was named (`annotations::present`).
#[test]
fn a_named_counter_keeps_the_number_of_its_generated_name() {
    use super::tokens::{EntityRef, TokenKind};
    let graph = counting(&[0xff, 0xc0]);
    let after = run_with(&graph, profile::current(), &Image(Vec::new()));
    let mut seen = 0;
    for line in &after.decompilation.lines {
        for token in &line.tokens {
            let start = token.start as usize;
            let text = &line.text[start..start + usize::from(token.len)];
            if token.kind == TokenKind::Local && text == "i" {
                assert_eq!(token.entity, Some(EntityRef::Variable { id: 1 }));
                assert_eq!(
                    crate::annotations::present::counter_generated_name(text, token.entity)
                        .as_deref(),
                    Some("v1")
                );
                seen += 1;
            }
        }
    }
    assert!(seen >= 2, "{}", after.decompilation.text());
}
