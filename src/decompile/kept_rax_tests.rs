//! A value in RAX in front of a call whose code leaves RAX alone, on x86-64:
//! each function is given by its instruction bytes, and the callee source says
//! what the callee's code does with the register (`void_callees::keep_typed`).
//! `tests/kept_rax.rs` reads the same from a compiled file. The tests at the end
//! do so for a register that holds an argument (`kept_registers`).

use std::cell::RefCell;

use super::calls::CalleeSource;
use super::pipeline::{GraphSideInfo, native};
use super::profile::{self, SemanticProfile};
use super::ssa_build::BuildOptions;
use super::void_callees::NoResult;
use crate::analysis::{AnalysisStatus, Block, FunctionGraph};
use crate::ir::lift_function_for_schema;

const ENTRY: u64 = 0x1000;
const CALLEE: u64 = 0x9000;

const TAKE_SECOND: &[u8] = &[0x48, 0x89, 0xf0]; // mov rax, rsi
const TAKE_STACK: &[u8] = &[0x48, 0x89, 0xe0]; // mov rax, rsp
const TAKE_WORD: &[u8] = &[0x48, 0x8b, 0x07]; // mov rax, qword ptr [rdi]
const SET_FOURTH: &[u8] = &[0x48, 0x89, 0xf1]; // mov rcx, rsi
const TAKE_FOURTH: &[u8] = &[0x48, 0x89, 0xc8]; // mov rax, rcx
const ZERO_FOURTH: &[u8] = &[0x31, 0xc9]; // xor ecx, ecx
const ONES_FOURTH: &[u8] = &[0x48, 0x83, 0xc9, 0xff]; // or rcx, -1
const BYTE_FOURTH: &[u8] = &[0xb1, 0x01]; // mov cl, 1
const CARRY_FOURTH: &[u8] = &[0x18, 0xc9]; // sbb cl, cl
const ZERO_BYTE: &[u8] = &[0x30, 0xc9]; // xor cl, cl
const ONES_BYTE: &[u8] = &[0x80, 0xc9, 0xff]; // or cl, -1
const TAKE_BYTE: &[u8] = &[0x0f, 0xb6, 0xc1]; // movzx eax, cl
const READ: &[u8] = &[0x48, 0x89, 0x47, 0x08]; // mov qword ptr [rdi + 8], rax
const STORE_FOURTH: &[u8] = &[0x48, 0x89, 0x4f, 0x08]; // mov qword ptr [rdi + 8], rcx
const THROUGH_FOURTH: &[u8] = &[0x48, 0x89, 0x39]; // mov qword ptr [rcx], rdi
const CALL: &[u8] = &[0xe8];
const RET: &[u8] = &[0xc3];

/// What the code of every callee does with RAX.
struct Code(Option<NoResult>);

impl CalleeSource for Code {
    fn no_result(&self, _: u64, _runtime: bool) -> Option<NoResult> {
        self.0
    }
}

/// The registers that the code of every callee keeps, and what was asked.
struct Keeps {
    registers: u32,
    /// The arguments that the code of every callee reads.
    reads: Option<u32>,
    asked: RefCell<Vec<u32>>,
}

impl Keeps {
    fn new(registers: u32) -> Self {
        let asked = RefCell::default();
        Self {
            registers,
            reads: None,
            asked,
        }
    }
}

impl CalleeSource for Keeps {
    fn argument_reads(&self, _: u64, _: crate::ir::CallConvention) -> Option<u32> {
        self.reads
    }

    fn keeps_registers(&self, address: u64, asked: u32) -> u32 {
        assert_eq!(address, CALLEE);
        self.asked.borrow_mut().push(asked);
        self.registers & asked
    }
}

fn graph(format: &str, instructions: &[&[u8]]) -> FunctionGraph {
    let mut graph = super::macho_cleanup::tests::fixture();
    graph.architecture = "x86_64".to_owned();
    graph.format = format.to_owned();
    graph.exception_cleanup = None;
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    graph.warnings.clear();
    graph.call_targets.clear();
    let template = graph.blocks[0].instructions[0].clone();
    let mut records = Vec::new();
    let mut address = ENTRY;
    for &bytes in instructions {
        let mut code = bytes.to_vec();
        if bytes == CALL {
            let offset = i32::try_from(CALLEE - (address + 5)).unwrap();
            code.extend(offset.to_le_bytes());
            graph.call_targets.push(CALLEE);
        }
        let mut record = template.clone();
        record.address = address;
        record.size = code.len() as u32;
        record.bytes = crate::analysis::RecordBytes::new(&code);
        record.flow = match bytes {
            CALL => "call",
            RET => "return",
            _ => "next",
        }
        .into();
        record.text = String::new();
        record.successors.clear();
        address += code.len() as u64;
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

/// The text of `instructions` where the callee's code answers `left`.
fn text(
    request: &'static SemanticProfile,
    format: &str,
    left: Option<NoResult>,
    instructions: &[&[u8]],
) -> String {
    text_with(request, format, &Code(left), instructions)
}

fn text_with(
    request: &'static SemanticProfile,
    format: &str,
    source: &dyn CalleeSource,
    instructions: &[&[u8]],
) -> String {
    let graph = graph(format, instructions);
    let chosen = profile::for_graph(request, &graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(&graph, chosen.ir_schema);
    let side = GraphSideInfo::for_semantics(&graph, chosen, source);
    let output = native(ir, side, chosen, &options, source);
    output.decompilation.text()
}

/// The argument was copied into RAX in front of the call. The text of 0.2.6
/// showed a result of the callee, which has none.
#[test]
fn an_argument_in_rax_stays_there_over_the_call() {
    let function = [TAKE_SECOND, CALL, RET];
    let kept = Some(NoResult::Kept);
    let now = text(profile::current(), "elf", kept, &function);
    assert!(now.contains("return rsi;"), "{now}");
    assert!(!now.contains("return sub_9000("), "{now}");
    let before = text(profile::before_outputs_027(), "elf", kept, &function);
    assert!(before.contains("return sub_9000("), "{before}");
    // Where the code of the callee does not say so, the result is its own.
    for left in [None, Some(NoResult::Leftover)] {
        let before = text(profile::before_outputs_027(), "elf", left, &function);
        assert!(before.contains("return sub_9000("), "{before}");
        let now = text(profile::current(), "elf", left, &function);
        if left.is_none() {
            assert_eq!(now, before);
            continue;
        }
        // It wrote over the argument and returns nothing itself.
        assert!(now.contains("void sub_1000("), "{now}");
        assert!(!now.contains("return "), "{now}");
    }
}

/// An instruction behind the call reads the value that was loaded in front.
#[test]
fn a_loaded_value_is_read_behind_the_call() {
    let function = [TAKE_WORD, CALL, READ, RET];
    let now = text(profile::current(), "elf", Some(NoResult::Kept), &function);
    assert!(!now.contains("= sub_9000("), "{now}");
    let own = text(profile::current(), "elf", None, &function);
    assert!(own.contains("= sub_9000("), "{own}");
}

/// The prologue of a function for x64 Windows puts the stack pointer into RAX
/// to save registers through it. That is no value of the function.
#[test]
fn the_stack_pointer_in_rax_is_no_result() {
    for format in ["pe", "elf"] {
        let now = text(
            profile::current(),
            format,
            Some(NoResult::Kept),
            &[TAKE_STACK, CALL, RET],
        );
        assert!(!now.contains("return rsp"), "{format}: {now}");
    }
}

/// RCX is read behind two calls, and both callees keep it. They are asked about
/// that register alone, once, and not at all for an analysis of 0.2.6.
#[test]
fn a_register_read_behind_calls_is_asked_about() {
    let function = [SET_FOURTH, CALL, CALL, TAKE_FOURTH, RET];
    for format in ["elf", "pe"] {
        let names = crate::callee_effects::candidates("x86_64", format);
        let rcx = 1 << names.iter().position(|name| *name == "rcx").unwrap();
        let source = Keeps::new(rcx);
        let now = text_with(profile::current(), format, &source, &function);
        assert_eq!(*source.asked.borrow(), [rcx], "{format}");
        assert!(now.contains("return rsi"), "{format}: {now}");
        assert!(!now.contains("unknown_rcx"), "{format}: {now}");
        // It keeps others, and not that one.
        let source = Keeps::new(!rcx);
        let now = text_with(profile::current(), format, &source, &function);
        assert_eq!(*source.asked.borrow(), [rcx], "{format}");
        assert!(now.contains("unknown_rcx"), "{format}: {now}");
        assert!(!now.contains("void sub_1000("), "{format}: {now}");
        let source = Keeps::new(rcx);
        let before = text_with(profile::before_outputs_027(), format, &source, &function);
        assert!(source.asked.borrow().is_empty(), "{format}");
        assert!(before.contains("void sub_1000("), "{format}: {before}");
    }
}

/// In a PE file RCX passes the first argument. Behind a call that keeps it, the
/// next call takes it only if the callee's code reads it.
#[test]
fn a_register_that_a_call_leaves_alone_is_no_argument_of_the_next() {
    let function = [SET_FOURTH, CALL, CALL, TAKE_FOURTH, RET];
    for (reads, lists) in [(None, 1), (Some(1), 2)] {
        let source = Keeps {
            reads,
            ..Keeps::new(1)
        };
        let now = text_with(profile::current(), "pe", &source, &function);
        assert_eq!(now.matches("(rsi)").count(), lists, "{reads:?}: {now}");
        assert!(now.contains("return rsi"), "{reads:?}: {now}");
    }
}

/// Nothing reads a register behind the call, or it was written there. The
/// caller's value comes from RSI, which every function of a PE file preserves.
#[test]
fn a_register_that_is_not_read_is_not_asked_about() {
    for function in [
        &[SET_FOURTH, CALL, RET][..],
        &[CALL, SET_FOURTH, TAKE_FOURTH, RET][..],
        &[SET_FOURTH, CALL, ZERO_FOURTH, TAKE_FOURTH, RET][..],
        &[SET_FOURTH, CALL, ONES_FOURTH, TAKE_FOURTH, RET][..],
        &[SET_FOURTH, CALL, BYTE_FOURTH, TAKE_BYTE, RET][..],
        &[SET_FOURTH, CALL, CARRY_FOURTH, TAKE_BYTE, RET][..],
        &[SET_FOURTH, CALL, ZERO_BYTE, TAKE_BYTE, RET][..],
        &[SET_FOURTH, CALL, ONES_BYTE, TAKE_BYTE, RET][..],
        &[SET_FOURTH, TAKE_FOURTH, CALL, RET][..],
    ] {
        let source = Keeps::new(u32::MAX);
        let now = text_with(profile::current(), "pe", &source, function);
        let asked = source.asked.borrow();
        assert!(asked.is_empty(), "{asked:x?}: {now}");
    }
}

/// RCX, the fourth argument, only goes into memory, and only behind the call. The
/// header marks it. One use as an address, or a store in front of the call, makes
/// it a parameter like any other, and the text of 0.2.6 knows no such mark.
#[test]
fn a_register_only_stored_behind_the_call_is_marked() {
    let rcx = {
        let names = crate::callee_effects::candidates("x86_64", "elf");
        1 << names.iter().position(|name| *name == "rcx").unwrap()
    };
    let cases: [(&[&[u8]], bool); 4] = [
        (&[CALL, STORE_FOURTH, RET], true),
        (&[CALL, STORE_FOURTH, THROUGH_FOURTH, RET], false),
        (&[STORE_FOURTH, CALL, STORE_FOURTH, RET], false),
        (&[STORE_FOURTH, CALL, RET], false),
    ];
    for (function, marked) in cases {
        let source = Keeps::new(rcx);
        let now = text_with(profile::current(), "elf", &source, function);
        let header = now.lines().find(|line| line.ends_with(") {")).unwrap();
        assert!(
            header.contains("uint64_t rcx") || header.contains("*rcx"),
            "{now}"
        );
        assert_eq!(header.contains("/*?*/ uint64_t rcx"), marked, "{now}");
        assert!(now.contains("= rcx;"), "{now}");
        let source = Keeps::new(rcx);
        let before = text_with(profile::before_outputs_027(), "elf", &source, function);
        assert!(!before.contains("/*?*/"), "{before}");
        // It knew the register only in front of the call.
        let known = function[0] == STORE_FOURTH;
        assert_eq!(before.contains("= rcx;"), known, "{before}");
        assert_eq!(
            before.contains("unknown_rcx"),
            function[1..].contains(&STORE_FOURTH),
            "{before}"
        );
    }
}
