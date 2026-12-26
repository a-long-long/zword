//! Tests of tail jumps a function reaches on several paths, from the
//! instruction bytes of compiled functions (python3.12 of the benchmark
//! corpus). Each jump is a `jmp rel32` to a start the image declares, which
//! the graph names in a `tail jump:` warning.

use crate::analysis::{
    AnalysisStatus, Block, FunctionGraph, InstructionRecord, TAIL_JUMP_WARNING_PREFIX,
};
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::NoCallees;
use crate::decompile::hir::{Target, Terminator};
use crate::decompile::pipeline::{self, Context};
use crate::decompile::profile;

/// One instruction: its bytes in hex, its flow and, for a flow that is
/// neither `next` nor `call`, its successors.
pub(crate) type Code<'a> = (&'a str, &'a str, &'a [u64]);

/// The graph of `blocks`, each a start address and its instructions. The
/// first block is the entry.
pub(crate) fn graph_of(
    format: &str,
    architecture: &str,
    blocks: &[(u64, &[Code<'_>])],
) -> FunctionGraph {
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.format = format.to_owned();
    graph.architecture = architecture.to_owned();
    graph.entry = blocks[0].0;
    graph.status = AnalysisStatus::Complete;
    graph.exception_cleanup = None;
    graph.warnings = Vec::new();
    graph.call_targets = Vec::new();
    graph.blocks = blocks
        .iter()
        .map(|&(start, code)| {
            let mut address = start;
            let instructions: Vec<InstructionRecord> = code
                .iter()
                .map(|&(bytes, flow, successors)| {
                    let size = (bytes.len() / 2) as u32;
                    let next = address + u64::from(size);
                    let successors: Vec<u64> = match flow {
                        "next" | "call" => vec![next],
                        _ => successors.to_vec(),
                    };
                    let record = InstructionRecord {
                        address,
                        size,
                        bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                        text: String::new(),
                        flow: flow.to_owned().into(),
                        successors: successors[..].into(),
                        thumb_it: None,
                        jump_table: None,
                        go_call: None,
                        pe_import: None,
                        xbe_kernel_import: None,
                    };
                    address = next;
                    record
                })
                .collect();
            let last = instructions.last().expect("a block has an instruction");
            let successors = last.successors.to_vec();
            Block {
                start,
                instructions,
                successors: successors[..].into(),
            }
        })
        .collect();
    graph.instruction_count = graph
        .blocks
        .iter()
        .map(|block| block.instructions.len())
        .sum();
    graph.limits.max_instructions = 4096;
    graph.limits.max_blocks = 256;
    graph
}

/// Name each `(jump, target)` as a tail jump the way the analyzer does.
pub(crate) fn name_tail_jumps(graph: &mut FunctionGraph, jumps: &[(u64, u64)]) {
    for (jump, target) in jumps {
        graph.warnings.push(format!(
            "{TAIL_JUMP_WARNING_PREFIX}jump at 0x{jump:x} to 0x{target:x}, \
             a function start the image declares"
        ));
    }
}

fn run(graph: &FunctionGraph, profile: &'static profile::SemanticProfile) -> pipeline::Output {
    pipeline::run_with(graph, &Context::for_profile(profile), &NoCallees)
}

/// The targets of the direct tail calls of the stored function, in block
/// order.
fn tail_calls(output: &pipeline::Output) -> Vec<u64> {
    let function = output.ssa.hir().expect("a native profile keeps its HIR");
    function
        .blocks
        .iter()
        .filter_map(|block| match &block.term {
            Terminator::TailCall { site, .. } => match site.target {
                Target::Direct { address } => Some(address),
                Target::Indirect { .. } => None,
            },
            _ => None,
        })
        .collect()
}

/// The output before the layer and with it. Before it, exactly `before`
/// jumps were tail calls and the function was partial.
fn both(graph: &FunctionGraph, before: &[u64]) -> (String, pipeline::Output) {
    let old = run(graph, profile::before_repeated_tail_jumps());
    assert!(!old.profile.has_repeated_tail_jumps());
    assert_eq!(tail_calls(&old), before);
    assert_eq!(old.decompilation.status, DecompilationStatus::Partial);
    let new = run(graph, profile::current());
    assert!(new.profile.has_repeated_tail_jumps());
    let (old, text) = (old.decompilation.text(), new.decompilation.text());
    println!("{old}\n----\n{text}");
    (old, new)
}

/// python3.12 `0x4467cb`: two jumps to `PyUnicode_FromFormat` (0x5b17b0)
/// leave a function that has no frame.
fn cell_repr() -> FunctionGraph {
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x4467cb,
                &[
                    ("f30f1efa", "next", &[]), // endbr64
                    ("488b4f10", "next", &[]), // mov rcx, [rdi+0x10]
                    ("4889fe", "next", &[]),   // mov rsi, rdi
                    ("4885c9", "next", &[]),   // test rcx, rcx
                    ("750c", "conditional_branch", &[0x4467e7, 0x4467db]),
                ],
            ),
            (
                0x4467db,
                &[
                    ("bff73f7000", "next", &[]),           // mov edi, 0x703ff7
                    ("31c0", "next", &[]),                 // xor eax, eax
                    ("e9c9af1600", "branch", &[0x5b17b0]), // jmp 0x5b17b0
                ],
            ),
            (
                0x4467e7,
                &[
                    ("488b4108", "next", &[]),             // mov rax, [rcx+8]
                    ("bfa8a17100", "next", &[]),           // mov edi, 0x71a1a8
                    ("488b5018", "next", &[]),             // mov rdx, [rax+0x18]
                    ("31c0", "next", &[]),                 // xor eax, eax
                    ("e9b5af1600", "branch", &[0x5b17b0]), // jmp 0x5b17b0
                ],
            ),
        ],
    );
    name_tail_jumps(&mut graph, &[(0x4467e2, 0x5b17b0), (0x4467f6, 0x5b17b0)]);
    graph
}

#[test]
fn both_jumps_of_a_frameless_function_are_tail_calls() {
    let (old, new) = both(&cell_repr(), &[0x5b17b0]);
    // Before: the first jump named the stack pointer, and the second,
    // whose observed values do not list it, was refused.
    assert!(
        old.contains("if (*(uint64_t*)(rdi + 0x10) != 0) __jump_unrecovered(0x5b17b0);"),
        "{old}"
    );
    let text = new.decompilation.text();
    assert_eq!(tail_calls(&new), [0x5b17b0, 0x5b17b0]);
    assert!(!text.contains("__jump_unrecovered"), "{text}");
    assert_eq!(text.matches("/* tail call */").count(), 2, "{text}");
    // Each call has its own path's arguments.
    assert!(text.contains("sub_5b17b0(0x703ff7, rdi"), "{text}");
    assert!(text.contains("sub_5b17b0(0x71a1a8, rdi"), "{text}");
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
}

/// python3.12 `0x63afd0`: a conditional branch to a block that is a lone
/// `jmp 0x6ed270`, and a jump to 0x5849e0 on the other path.
fn lone_jump() -> FunctionGraph {
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x63afd0,
                &[
                    ("f30f1efa", "next", &[]), // endbr64
                    ("8b4718", "next", &[]),   // mov eax, [rdi+0x18]
                    ("85c0", "next", &[]),     // test eax, eax
                    ("0f8e4f4decff", "conditional_branch", &[0x4ffd2e, 0x63afdf]),
                ],
            ),
            (
                0x63afdf,
                &[
                    ("488b7f10", "next", &[]),             // mov rdi, [rdi+0x10]
                    ("be48ffb300", "next", &[]),           // mov esi, 0xb3ff48
                    ("e9f399f4ff", "branch", &[0x5849e0]), // jmp 0x5849e0
                ],
            ),
            (0x4ffd2e, &[("e93dd51e00", "branch", &[0x6ed270])]),
        ],
    );
    name_tail_jumps(&mut graph, &[(0x4ffd2e, 0x6ed270), (0x63afe8, 0x5849e0)]);
    graph
}

#[test]
fn a_branch_to_a_lone_jump_is_a_tail_call() {
    let (old, new) = both(&lone_jump(), &[0x5849e0]);
    assert!(old.contains("__jump_unrecovered(0x6ed270)"), "{old}");
    let text = new.decompilation.text();
    assert_eq!(tail_calls(&new), [0x5849e0, 0x6ed270]);
    assert!(!text.contains("__jump_unrecovered"), "{text}");
    // The lone jump passes on what the function received: the text
    // does not claim to know its arguments.
    assert!(
        text.contains("return sub_6ed270(/* unknown arguments */); /* tail call */"),
        "{text}"
    );
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
}

/// python3.12 `0x670c90`: two branches to one block, `xor edi, edi; jmp
/// 0x562370`, and a jump to 0x562230 on the path that takes neither.
fn shared_jump() -> FunctionGraph {
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x670c90,
                &[
                    ("f30f1efa", "next", &[]), // endbr64
                    ("488b5718", "next", &[]), // mov rdx, [rdi+0x18]
                    ("4889f8", "next", &[]),   // mov rax, rdi
                    ("4885d2", "next", &[]),   // test rdx, rdx
                    ("0f842625deff", "conditional_branch", &[0x4531ca, 0x670ca4]),
                ],
            ),
            (
                0x670ca4,
                &[
                    ("488b7a10", "next", &[]), // mov rdi, [rdx+0x10]
                    ("482b7810", "next", &[]), // sub rdi, [rax+0x10]
                    ("0f881825deff", "conditional_branch", &[0x4531ca, 0x670cb2]),
                ],
            ),
            (0x670cb2, &[("e97915efff", "branch", &[0x562230])]),
            (
                0x4531ca,
                &[
                    ("31ff", "next", &[]),                 // xor edi, edi
                    ("e99ff11000", "branch", &[0x562370]), // jmp 0x562370
                ],
            ),
        ],
    );
    name_tail_jumps(&mut graph, &[(0x4531cc, 0x562370), (0x670cb2, 0x562230)]);
    graph
}

#[test]
fn a_jump_two_branches_reach_is_a_tail_call() {
    let (old, new) = both(&shared_jump(), &[0x562230]);
    assert_eq!(old.matches("__jump_unrecovered(0x562370)").count(), 2);
    let text = new.decompilation.text();
    assert_eq!(tail_calls(&new), [0x562230, 0x562370]);
    assert!(!text.contains("__jump_unrecovered"), "{text}");
    // RDX was only tested here, and RSI never written; `xor edi, edi` sets
    // EDI for the call, and the flags it also sets are no reader of it.
    assert_eq!(
        text.matches("sub_562370(0, /*?*/ rsi, /*?*/ v1)").count(),
        2,
        "{text}"
    );
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
}

/// `push rbx; mov rbx, rdi; test rsi, rsi; jne L; pop rbx; jmp 0x10000;
/// L: jmp 0x2000`: the first jump leaves with the frame released, the
/// second with the pushed RBX still on the stack.
fn framed() -> FunctionGraph {
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x1000,
                &[
                    ("53", "next", &[]),     // push rbx
                    ("4889fb", "next", &[]), // mov rbx, rdi
                    ("4885f6", "next", &[]), // test rsi, rsi
                    ("7506", "conditional_branch", &[0x100f, 0x1009]),
                ],
            ),
            (
                0x1009,
                &[
                    ("5b", "next", &[]),                  // pop rbx
                    ("e9f1ef0000", "branch", &[0x10000]), // jmp 0x10000
                ],
            ),
            (0x100f, &[("e9ec0f0000", "branch", &[0x2000])]), // jmp 0x2000
        ],
    );
    name_tail_jumps(&mut graph, &[(0x100a, 0x10000), (0x100f, 0x2000)]);
    graph
}

#[test]
fn a_jump_with_the_frame_still_allocated_is_no_tail_call() {
    // The stack pointer is 8 below its entry value at the second jump.
    let graph = framed();
    for profile in [profile::before_repeated_tail_jumps(), profile::current()] {
        let output = run(&graph, profile);
        let text = output.decompilation.text();
        assert_eq!(tail_calls(&output), [0x10000], "{text}");
        assert!(text.contains("__jump_unrecovered(0x2000)"), "{text}");
        assert_eq!(output.decompilation.status, DecompilationStatus::Partial);
    }
}

/// `test rsi, rsi; jne L; jmp 0x10000; L: <copy>; jmp 0x2000`, a function
/// without a frame. `copy` is a three-byte `mov` from RDI.
fn copying(copy: &str) -> FunctionGraph {
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x1000,
                &[
                    ("4885f6", "next", &[]), // test rsi, rsi
                    ("7505", "conditional_branch", &[0x100a, 0x1005]),
                ],
            ),
            (0x1005, &[("e9f6ef0000", "branch", &[0x10000])]), // jmp 0x10000
            (
                0x100a,
                &[
                    (copy, "next", &[]),
                    ("e9ee0f0000", "branch", &[0x2000]), // jmp 0x2000
                ],
            ),
        ],
    );
    name_tail_jumps(&mut graph, &[(0x1005, 0x10000), (0x100d, 0x2000)]);
    graph
}

#[test]
fn a_jump_that_leaves_a_callee_saved_register_changed_is_no_tail_call() {
    // `mov rbx, rdi`: the second jump leaves with RBX, which System V
    // preserves, holding RDI.
    let graph = copying("4889fb");
    for profile in [profile::before_repeated_tail_jumps(), profile::current()] {
        let output = run(&graph, profile);
        let text = output.decompilation.text();
        assert_eq!(tail_calls(&output), [0x10000], "{text}");
        assert!(text.contains("__jump_unrecovered(0x2000)"), "{text}");
        assert_eq!(output.decompilation.status, DecompilationStatus::Partial);
    }
    // `mov rax, rdi`: RAX is not preserved, and the jump is a tail call.
    let (_, new) = both(&copying("4889f8"), &[0x10000]);
    assert_eq!(tail_calls(&new), [0x10000, 0x2000]);
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
}

/// python3.12 `0x54c670`: the jump to 0x5886a0 is reached from the entry,
/// which has no frame, and from a path that builds a frame around an
/// indirect call and ends in `release; jmp` back to it. `spill` is the
/// instructions before the call (`mov [rbp-8], rdi` in the compiled
/// function) and `release` one byte (`leave`).
fn rejoined(spill: &[&'static str], release: &'static str) -> FunctionGraph {
    let size = spill.iter().map(|code| code.len() as u64 / 2).sum::<u64>();
    let mut framed: Vec<Code<'static>> = vec![
        ("55", "next", &[]),       // push rbp
        ("4889e5", "next", &[]),   // mov rbp, rsp
        ("4883ec10", "next", &[]), // sub rsp, 0x10
    ];
    framed.extend(
        spill
            .iter()
            .map(|&code| -> Code<'static> { (code, "next", &[]) }),
    );
    // `jmp short 0x54c67d` from the end of the block.
    let back = 0x54c67d_u64.wrapping_sub(0x54c693 + size) as u8;
    let back: &'static str = Box::leak(format!("eb{back:02x}").into_boxed_str());
    let after_call: &'static [u64] = Box::leak(Box::new([0x54c68c + size]));
    framed.extend_from_slice(&[
        ("ffd0", "indirect_call", after_call), // call rax
        ("488b7df8", "next", &[]),             // mov rdi, [rbp-8]
        (release, "next", &[]),
        (back, "branch", &[0x54c67d]), // jmp 0x54c67d
    ]);
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x54c670,
                &[
                    ("f30f1efa", "next", &[]), // endbr64
                    ("488b4728", "next", &[]), // mov rax, [rdi+0x28]
                    ("4885c0", "next", &[]),   // test rax, rax
                    ("7505", "conditional_branch", &[0x54c682, 0x54c67d]),
                ],
            ),
            (0x54c67d, &[("e91ec00300", "branch", &[0x5886a0])]),
            (0x54c682, &framed),
        ],
    );
    name_tail_jumps(&mut graph, &[(0x54c67d, 0x5886a0)]);
    graph
}

/// `mov [rbp-8], rdi`.
const SPILL_RDI: &[&str] = &["48897df8"];

#[test]
fn a_jump_reached_with_the_entry_stack_on_every_path_is_a_tail_call() {
    let graph = rejoined(SPILL_RDI, "c9");
    let old = run(&graph, profile::before_repeated_tail_jumps());
    let old_text = old.decompilation.text();
    // Before: the stack pointer at the jump is a join, which was not read.
    assert!(tail_calls(&old).is_empty(), "{old_text}");
    assert!(
        old_text.contains("__jump_unrecovered(0x5886a0)"),
        "{old_text}"
    );
    let new = run(&graph, profile::current());
    let text = new.decompilation.text();
    println!("{old_text}\n----\n{text}");
    assert_eq!(tail_calls(&new), [0x5886a0], "{text}");
    assert!(!text.contains("__jump_unrecovered"), "{text}");
}

/// The jump of [`rejoined`] stays unrecovered and the function partial.
fn stays_unrecovered(name: &str, graph: &FunctionGraph) {
    for profile in [profile::before_repeated_tail_jumps(), profile::current()] {
        let output = run(graph, profile);
        let text = output.decompilation.text();
        assert!(tail_calls(&output).is_empty(), "{name}: {text}");
        assert!(
            text.contains("__jump_unrecovered(0x5886a0)"),
            "{name}: {text}"
        );
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}: {text}"
        );
    }
}

#[test]
fn a_path_that_arrives_with_its_frame_or_a_changed_register_leaves_the_jump() {
    // `nop` in place of `leave`: that path arrives with its frame.
    stays_unrecovered("frame", &rejoined(SPILL_RDI, "90"));
    // `mov rbx, rdi; nop`: RBX, which the convention preserves, is
    // changed on that path and restored on none.
    stays_unrecovered("rbx", &rejoined(&["4889fb", "90"], "c9"));
    // `mov [rbp], rdi`: the store overwrites the slot RBP was pushed to,
    // so `leave` reloads another value.
    stays_unrecovered("slot", &rejoined(&["48897d00"], "c9"));
    // `lea rdi, [rbp]`: the callee is given the address of the
    // slot RBP was pushed to and may write it.
    stays_unrecovered("escape", &rejoined(&["488d7d00"], "c9"));
    // `lea rax, [rbp]; mov [rsp+8], rax`: the address of the slot goes to
    // the callee in memory, as a stack argument would.
    stays_unrecovered(
        "stack argument",
        &rejoined(&["488d4500", "4889442408"], "c9"),
    );
    // `lea rax, [rbp]; mov [rdi], rax`: the address of the slot is stored
    // through a pointer the function was given.
    stays_unrecovered("stored", &rejoined(&["488d4500", "488907"], "c9"));
}

/// `test rsi, rsi; jne L; <copy>; jmp 0x2000; L: jmp 0x10000`: the jump
/// behind `copy`, a three-byte `mov` from RDI, is the first in block
/// order.
fn copying_first(copy: &str) -> FunctionGraph {
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x1000,
                &[
                    ("4885f6", "next", &[]), // test rsi, rsi
                    ("7508", "conditional_branch", &[0x100d, 0x1005]),
                ],
            ),
            (
                0x1005,
                &[
                    (copy, "next", &[]),
                    ("e9f30f0000", "branch", &[0x2000]), // jmp 0x2000
                ],
            ),
            (0x100d, &[("e9eeef0000", "branch", &[0x10000])]), // jmp 0x10000
        ],
    );
    name_tail_jumps(&mut graph, &[(0x1008, 0x2000), (0x100d, 0x10000)]);
    graph
}

#[test]
fn the_first_jump_in_block_order_is_checked_like_the_others() {
    // `mov rbx, rdi` before the jump that is converted first.
    let graph = copying_first("4889fb");
    // Before bit 100 the first jump was converted unchecked.
    let old = run(&graph, profile::before_repeated_tail_jumps());
    assert_eq!(tail_calls(&old), [0x2000], "{}", old.decompilation.text());
    let new = run(&graph, profile::current());
    let text = new.decompilation.text();
    assert_eq!(tail_calls(&new), [0x10000], "{text}");
    assert!(text.contains("__jump_unrecovered(0x2000)"), "{text}");
    assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
    // `mov rax, rdi`: both are tail calls.
    let new = run(&copying_first("4889f8"), profile::current());
    assert_eq!(tail_calls(&new), [0x2000, 0x10000]);
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
}

/// `<copy>; jmp 0x2000`: a function of one block without a frame.
fn copy_and_jump(copy: &str) -> FunctionGraph {
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[(
            0x1000,
            &[
                (copy, "next", &[]),
                ("e9f80f0000", "branch", &[0x2000]), // jmp 0x2000
            ],
        )],
    );
    name_tail_jumps(&mut graph, &[(0x1003, 0x2000)]);
    graph
}

#[test]
fn the_only_jump_of_a_frameless_function_keeps_the_preserved_registers() {
    // `mov rbx, rdi; jmp f`: before bit 100 a tail call of a complete
    // function, though its caller gets RBX changed.
    let graph = copy_and_jump("4889fb");
    let old = run(&graph, profile::before_repeated_tail_jumps());
    assert_eq!(tail_calls(&old), [0x2000], "{}", old.decompilation.text());
    assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
    let new = run(&graph, profile::current());
    let text = new.decompilation.text();
    assert!(tail_calls(&new).is_empty(), "{text}");
    assert!(text.contains("__jump_unrecovered(0x2000)"), "{text}");
    assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
    // `mov rax, rdi; jmp f` is a tail call under both.
    for profile in [profile::before_repeated_tail_jumps(), profile::current()] {
        let output = run(&copy_and_jump("4889f8"), profile);
        assert_eq!(tail_calls(&output), [0x2000]);
        assert_eq!(output.decompilation.status, DecompilationStatus::Complete);
    }
}

#[test]
fn a_preserved_register_without_an_observed_value_is_not_kept() {
    use crate::decompile::hir::{Op, RetLoc};
    use crate::decompile::tail_entry::EntryState;
    use crate::ir::CallConvention;
    use crate::ssa::Variable;
    // A function that names RBX (`mov rbx, rdi`).
    let output = run(&copy_and_jump("4889fb"), profile::current());
    let function = output.ssa.hir().expect("a native profile keeps its HIR");
    let rbx = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root } if root == "rbx"))
        .expect("the function names RBX") as crate::decompile::hir::VarId;
    let entry = function
        .values
        .iter()
        .position(|value| value.op == Op::LiveIn(rbx));
    let state = EntryState::new(function, CallConvention::SysvAmd64, function.vars.len());
    // No value for RBX at the jump: a call or an unmodeled instruction
    // left it unknown.
    assert!(!state.preserved_kept(&[], CallConvention::SysvAmd64));
    // Its entry value, where the function has one.
    if let Some(entry) = entry {
        let values = [(RetLoc::Live(rbx), entry as crate::decompile::hir::ValueId)];
        assert!(state.preserved_kept(&values, CallConvention::SysvAmd64));
    }
    // A register named after the build holds its entry value.
    let state = EntryState::new(function, CallConvention::SysvAmd64, 0);
    assert!(state.preserved_kept(&[], CallConvention::SysvAmd64));
}

/// U-Boot's `gpio_find_and_xlate` (A32): a path that ends in `bx r3`, which
/// the IR did not model before 0.2.5, and one that restores LR and jumps to the
/// function before it. `first` stands in front of both.
fn xlate(first: &[Code<'_>]) -> FunctionGraph {
    let mut entry = vec![
        ("04e02de5", "next", &[][..]), // str lr, [sp, #-4]!
    ];
    entry.extend_from_slice(first);
    entry.push(("00005ee3", "next", &[])); // cmp lr, #0
    let exit = 0x8100 + 4 * (entry.len() as u64 + 1) + 12;
    let branch = [exit - 12, exit];
    entry.push(("0200000a", "conditional_branch", &branch)); // beq exit
    let target = [0x8000];
    let distance = (0x8000i64 - (exit as i64 + 4 + 8)) / 4;
    let jump = format!(
        "{}ea",
        (distance as u32).to_le_bytes()[..3]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let mut graph = graph_of(
        "elf",
        "arm",
        &[
            (0x8100, &entry),
            (
                exit - 12,
                &[
                    ("0e30a0e1", "next", &[]),            // mov r3, lr
                    ("04e09de4", "next", &[]),            // ldr lr, [sp], #4
                    ("13ff2fe1", "indirect_branch", &[]), // bx r3
                ],
            ),
            (
                exit,
                &[
                    ("04e09de4", "next", &[]), // ldr lr, [sp], #4
                    (&jump, "branch", &target),
                ],
            ),
        ],
    );
    graph.arm_mode = Some(crate::arm32::ArmMode::Arm);
    name_tail_jumps(&mut graph, &[(exit + 4, 0x8000)]);
    graph
}

#[test]
fn an_unmodeled_instruction_on_another_path_does_not_refuse_the_jump() {
    // ldr lr, [r0]
    let load = ("00e090e5", "next", &[][..]);
    // swp r1, r1, [r0]
    let unmodeled = ("911000e1", "next", &[][..]);
    // The `bx r3` is modeled since the 0.2.5 outputs (bit 60) and opaque
    // before them.
    for (dispatcher, branch_opaque) in [(profile::before_outputs_025(), 1), (profile::current(), 0)]
    {
        let output = run(&xlate(&[load]), dispatcher);
        let text = output.decompilation.text();
        assert_eq!(text.matches("__opaque(").count(), branch_opaque, "{text}");
        assert_eq!(tail_calls(&output), [0x8000], "{text}");
        assert!(text.contains("__jump_indirect("), "{text}");
        assert!(!text.contains("__jump_unrecovered"), "{text}");
        // The swap in front: it runs before the reload, and what it does
        // to the saved return address is not known.
        let output = run(&xlate(&[unmodeled, load]), dispatcher);
        let text = output.decompilation.text();
        assert_eq!(
            text.matches("__opaque(").count(),
            1 + branch_opaque,
            "{text}"
        );
        assert!(tail_calls(&output).is_empty(), "{text}");
    }
}
