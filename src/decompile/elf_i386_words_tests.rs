use super::*;
use crate::analysis::FunctionGraph;
use crate::decompile::calls::{CalleeSource, NoCallees};
use crate::decompile::limits::{Budget, WORK_BUDGET};
use crate::decompile::pipeline::{self, Context, Output};
use crate::decompile::{emit_text, profile};
use crate::x86_32_abi::tests::{block, graph};

const ENTRY: u64 = 0x401000;

struct Ordinary(&'static str);
impl CalleeSource for Ordinary {
    fn name(&self, entry: u64) -> Option<String> {
        (entry == ENTRY).then(|| self.0.to_owned())
    }

    fn elf_i386_stack_entry(&self, entry: u64) -> bool {
        entry == ENTRY
    }
}

fn leaf(code: &[u8]) -> FunctionGraph {
    let mut body = block(ENTRY, code, &[]);
    for insn in &mut body.instructions {
        if insn.flow == "next" {
            insn.successors = vec![insn.address + u64::from(insn.size)].into();
        }
    }
    let mut function = graph(vec![body]);
    function.format = "elf".to_owned();
    function
}

fn run(code: &[u8], source: &dyn CalleeSource) -> Output {
    pipeline::run_owned_with(leaf(code), &Context::current(), source)
}

#[test]
fn earlier_printers_omit_inferred_words_even_when_reusing_the_new_summary() {
    let graph = leaf(&[0x8b, 0x44, 0x24, 4, 0xc3]);
    let source = Ordinary("first");
    let before = profile::before_elf_i386_stack_words();
    let old = pipeline::run_with(&graph, &Context::for_profile(before), &source);
    let now = pipeline::run_with(&graph, &Context::current(), &source);
    assert_eq!(
        old.profile.id ^ now.profile.id,
        (1 << 104) | (1 << 88) | (1 << 60)
    );
    let baseline = &old.decompilation;
    let plain = baseline.text();
    assert!(plain.contains("return *(uint32_t*)(esp + 4);"), "{plain}");
    assert!(!plain.contains("stack_4") && !plain.contains("// assumes:"));
    assert_eq!(baseline.confidence.as_ref().unwrap().min, Confidence::High);
    assert_eq!(
        baseline.library_types.as_ref().unwrap().counts.parameters,
        0
    );
    assert!(old.emitted.unwrap().summary.params.is_empty());
    assert!(now.decompilation.text().contains("return stack_4;"));
    let emitted = now.emitted.as_ref().unwrap();
    let body = now.ssa.hir().unwrap();
    for (profile, expected) in [(old.profile, baseline), (now.profile, &now.decompilation)] {
        let budget = || Budget::new(WORK_BUDGET);
        let untyped = emit_text::emit(
            &now.ir,
            body,
            &emitted.calls,
            &emitted.summary,
            profile,
            &[],
            budget(),
        )
        .unwrap();
        let typed = emit_text::emit_typed(
            &now.ir,
            body,
            &emitted.calls,
            &emitted.summary,
            profile,
            &[],
            budget(),
            emitted.types.as_ref(),
        )
        .unwrap();
        let (recorded, _) = emit_text::emit_recorded(
            &now.ir,
            body,
            &emitted.calls,
            &emitted.summary,
            profile,
            &[],
            budget(),
            emitted.types.as_ref(),
        )
        .unwrap();
        assert_eq!(untyped.decompilation.text(), expected.text());
        for result in [typed, recorded] {
            assert_eq!(result.decompilation.text(), expected.text());
            assert_eq!(result.decompilation.library_types, expected.library_types);
        }
    }
}

#[test]
fn only_named_live_loads_in_a_complete_print_are_evidence() {
    let code = [
        0x8b, 0x4c, 0x24, 0x08, // mov ecx,[esp+8]
        0x8b, 0x44, 0x24, 0x04, // mov eax,[esp+4]
        0x29, 0xc8, // sub eax,ecx
        0xc3,
    ];
    let baseline = run(&code, &NoCallees);
    assert!(baseline.profile.has_elf_i386_stack_words());
    assert!(baseline.emitted.unwrap().summary.params.is_empty());
    let collision = run(&code, &Ordinary("stack_8"));
    assert!(collision.emitted.unwrap().summary.params.is_empty());

    let output = run(&code, &Ordinary("difference"));
    let stored = output.provenance.unwrap();
    let summary = stored.summary.as_ref().unwrap();
    let mut text = output.decompilation;
    assert!(
        text.text().contains("uint32_t stack_4, uint32_t stack_8"),
        "{}",
        text.text()
    );
    assert!(
        text.text().contains("return stack_4 - stack_8;"),
        "{}",
        text.text()
    );
    assert!(summary.convention.is_none());
    assert_eq!(stored.confidence, text.confidence);
    assert_eq!(text.confidence.as_ref().unwrap().min, Confidence::Low);
    assert_eq!(stored.uncited(&text.lines), None);
    assert!(printed(&text, summary));
    text.coverage.output_limited = true;
    assert!(!printed(&text, summary));
    text.coverage.output_limited = false;
    for line in &mut text.lines {
        line.tokens
            .retain(|t| t.kind != TokenKind::Param || t.origin == EMPTY_ORIGIN);
    }
    assert!(!printed(&text, summary));
}

#[test]
fn whole_prefix_only_even_at_the_slot_limit() {
    let mut code = vec![0x8b, 0x44, 0x24, 4];
    for index in 2..=MAX_STACK_PARAMETERS + 1 {
        code.extend([0x03, 0x44, 0x24, (4 * index) as u8]); // add eax,[esp+offset]
        if index >= MAX_STACK_PARAMETERS {
            code.push(0xc3);
            let result = run(&code, &Ordinary("sum"));
            let params = result.emitted.unwrap().summary.params;
            if index == MAX_STACK_PARAMETERS {
                assert_eq!(
                    params.len(),
                    MAX_STACK_PARAMETERS,
                    "{}",
                    result.decompilation.text()
                );
                assert!(
                    params
                        .iter()
                        .all(|param| param.confidence == Confidence::Low)
                );
            } else {
                assert!(params.is_empty());
            }
            code.pop();
        }
    }
}

#[test]
fn dead_or_disguised_inputs_fail_even_with_an_ordinary_entry() {
    for extra in [
        &[0x8b, 0x54, 0x24, 8][..],      // unused second word
        &[0x89, 0xe2],                   // copy of ESP, even when dead
        &[0x83, 0xec, 4, 0x83, 0xc4, 4], // ESP temporarily changed
        &[0x03, 0x44, 0x24, 0x0c],       // gap at +8
        &[0x03, 0x44, 0x24, 0x06],       // overlap
        &[0x03, 0x44, 0x24, 0xfc],       // below entry ESP
        &[0x3e, 0x03, 0x44, 0x24, 8],    // explicit DS
        &[0x11, 0xc0],                   // ADC consumes incoming carry
        &[0x0f, 0xad, 0xd0],             // SHRD
    ] {
        let mut code = vec![0x8b, 0x44, 0x24, 4];
        code.extend_from_slice(extra);
        code.push(0xc3);
        let result = run(&code, &Ordinary("value"));
        assert!(
            result.emitted.unwrap().summary.params.is_empty(),
            "{code:02x?}"
        );
    }
}

#[test]
fn register_choices_use_only_locally_defined_comparisons() {
    let check = |code: &[u8], count, expected: &str| {
        let output = run(code, &Ordinary("choose"));
        let text = output.decompilation.text();
        assert_eq!(output.decompilation.status, DecompilationStatus::Complete);
        assert_eq!(
            output.emitted.unwrap().summary.params.len(),
            count,
            "{text}"
        );
        assert!(text.contains(" ? ") && !text.contains("esp +"), "{text}");
        assert!(text.matches("stack_4").count() >= 2, "{text}");
        assert!(
            text.lines().any(|line| line.trim() == expected),
            "expected {expected} in:\n{text}"
        );
    };
    // mov ecx,[esp+4] / mov eax,ecx / neg eax / cmovs eax,ecx
    check(
        &[
            0x8b, 0x4c, 0x24, 4, 0x89, 0xc8, 0xf7, 0xd8, 0x0f, 0x48, 0xc1, 0xc3,
        ],
        1,
        "return (int32_t)v1 < 0 ? stack_4 : v1;",
    );
    // mov eax,[esp+8] / mov ecx,7 / cmp / cmovb or cmovl eax,ecx.
    // Reverse CMP without reversing the selected values. The same
    // sign-extended imm8 compares as 0xfffffff8 unsigned or -8 signed.
    let reg_mem = &[0x3b, 0x44, 0x24, 4][..];
    let mem_reg = &[0x39, 0x44, 0x24, 4][..];
    let mem_imm = &[0x83, 0x7c, 0x24, 4, 0xf8][..];
    for (cmp, cmov, expected) in [
        (reg_mem, 0x42, "return stack_8 < stack_4 ? 7 : stack_8;"),
        (mem_reg, 0x42, "return stack_4 < stack_8 ? 7 : stack_8;"),
        (mem_imm, 0x42, "return stack_4 < 0xfffffff8 ? 7 : stack_8;"),
        (mem_imm, 0x4c, "return (int32_t)stack_4 < -8 ? 7 : stack_8;"),
    ] {
        let mut code = vec![0x8b, 0x44, 0x24, 8, 0xb9, 7, 0, 0, 0];
        code.extend_from_slice(cmp);
        code.extend([0x0f, cmov, 0xc1, 0xc3]);
        check(&code, 2, expected);
    }
}

#[test]
fn incoming_or_undefined_flags_and_unproved_choice_inputs_veto_the_words() {
    for tail in [
        &[0x0f, 0x44, 0xc1][..], // cmove using incoming flags
        &[0x39, 0xc8, 0x0f, 0xaf, 0xc1, 0x0f, 0x44, 0xc1], // IMUL leaves ZF undefined after CMP
        &[0x39, 0xc8, 0x0f, 0x44, 0xc2], // undefined EDX on true arm
        &[0x39, 0xc8, 0x0f, 0x44, 0xd1, 0x89, 0xd0], // undefined EDX on false arm
        &[0x39, 0xc8, 0x0f, 0x44, 0x44, 0x24, 4], // memory CMOV
        &[0x39, 0xc8, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0], // SETE AL / MOVZX EAX,AL
    ] {
        let mut code = vec![0x8b, 0x44, 0x24, 4, 0x8b, 0x4c, 0x24, 8];
        code.extend_from_slice(tail);
        code.push(0xc3);
        let result = run(&code, &Ordinary("choose"));
        assert!(
            result.emitted.unwrap().summary.params.is_empty(),
            "{code:02x?}"
        );
    }
}
