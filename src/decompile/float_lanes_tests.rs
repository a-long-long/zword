//! Floating-point registers behind joins that lead into each other
//! (`float_lanes`), in the text of loops that compilers write.

use crate::arm32::ArmMode;
use crate::decompile::calls::CalleeSource;
use crate::decompile::float_returns::tests::{Known, Unit, output};
use crate::decompile::pipeline::{GraphSideInfo, build_options, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::system_float_values_tests::graph;

/// The text, and whether it says that it does not show a floating-point
/// result.
type Shown = (String, bool);

fn shown(architecture: &str, units: &[Unit<'_>], profile: &'static SemanticProfile) -> Shown {
    output(architecture, units, &Known("exp"), profile)
}

/// Whether `text` returns the double that `sum` adds up, with nothing missing.
fn returns_the_sum((text, missing): &Shown, sum: &str) -> bool {
    let header = text.lines().find(|line| line.ends_with(") {"));
    header.is_some_and(|line| line.starts_with("/*double*/ uint64_t "))
        && text.contains("return /*double*/ (uint64_t)")
        && text.contains(sum)
        && !missing
}

/// GCC 13 at -O2 for x86-64, with `add` for the addition and `skipped` for
/// what a round does whose number is below zero:
/// `for (i = 0; i < n; i++) { if (q[i] < 0) skipped; else s += p[i]; }`.
fn x64_loop(add: &[u8], skipped: &[u8], profile: &'static SemanticProfile) -> Shown {
    let add_length = add.len() as u8;
    let skipped_length = skipped.len() as u8;
    // `jmp` over what the other rounds do, where they do something.
    let over = [0xeb, skipped_length];
    let mut adds: Vec<&[u8]> = vec![add];
    let mut others: Vec<&[u8]> = Vec::new();
    let mut inside = add_length;
    if !skipped.is_empty() {
        adds.push(&over);
        others.push(skipped);
        inside += 2 + skipped_length;
    }
    let to_others = [0x78, add_length + if skipped.is_empty() { 0 } else { 2 }];
    // From behind the jump: the loop, its end and the first return.
    let to_none = [0x7e, 7 + 6 + inside + 9 + 1];
    let to_head = [0x75, (6 + inside + 9).wrapping_neg()];
    let mut units: Vec<Unit<'_>> = Vec::new();
    // test rdx, rdx; jle none
    let entry: [&[u8]; 2] = [&[0x48, 0x85, 0xd2], &to_none];
    // xor eax, eax; pxor xmm0, xmm0; nop
    let start: [&[u8]; 3] = [&[0x31, 0xc0], &[0x66, 0x0f, 0xef, 0xc0], &[0x90]];
    // mov ecx, [rsi+rax*4]; test ecx, ecx; js others
    let head: [&[u8]; 3] = [&[0x8b, 0x0c, 0x86], &[0x85, 0xc9], &to_others];
    // add rax, 1; cmp rdx, rax; jne head
    let end: [&[u8]; 3] = [&[0x48, 0x83, 0xc0, 0x01], &[0x48, 0x39, 0xc2], &to_head];
    let none: [&[u8]; 2] = [&[0x66, 0x0f, 0xef, 0xc0], &[0xc3]];
    if others.is_empty() {
        units.extend([
            (&entry[..], &[1, 6][..]),
            (&start, &[2]),
            (&head, &[3, 4]),
            (&adds, &[4]),
            (&end, &[5, 2]),
            (&[&[0xc3]], &[]),
            (&none, &[]),
        ]);
    } else {
        units.extend([
            (&entry[..], &[1, 7][..]),
            (&start, &[2]),
            (&head, &[3, 4]),
            (&adds, &[5]),
            (&others, &[5]),
            (&end, &[6, 2]),
            (&[&[0xc3]], &[]),
            (&none, &[]),
        ]);
    }
    shown("x86_64", &units, profile)
}

/// addsd xmm0, [rdi+rax*8]
const ADD: &[u8] = &[0xf2, 0x0f, 0x58, 0x04, 0xc7];
const ADDED: &str = "__x86_float_bits64_add__xmm0(";

#[test]
fn a_sum_that_skips_rounds_is_the_result() {
    let now = x64_loop(ADD, &[], profile::current());
    assert!(returns_the_sum(&now, ADDED), "{now:?}");
    // addss xmm0, [rdi+rax*4]
    let (single, _) = x64_loop(&[0xf3, 0x0f, 0x58, 0x04, 0x87], &[], profile::current());
    assert!(single.contains("return /*float*/ "), "{single}");
    assert!(single.contains("__x86_float_bits32_add__xmm0("), "{single}");
    // Released 0.2.4 returned the counter, and the additions were gone.
    let (before, _) = x64_loop(ADD, &[], profile::before_outputs_025());
    assert!(!before.contains(ADDED), "{before}");
}

/// The skipped round makes its value from the sum itself.
#[test]
fn a_sum_that_changes_its_sign_in_some_rounds_is_the_result() {
    // xorps xmm0, xmm1
    let now = x64_loop(ADD, &[0x0f, 0x57, 0xc1], profile::current());
    assert!(returns_the_sum(&now, ADDED), "{now:?}");
}

#[test]
fn a_vector_in_any_round_is_not_shown_as_a_number() {
    for (add, skipped) in [
        // addpd xmm0, [rdi+rax*8]
        (&[0x66, 0x0f, 0x58, 0x04, 0xc7][..], &[][..]),
        // addpd xmm0, xmm1
        (ADD, &[0x66, 0x0f, 0x58, 0xc1]),
    ] {
        let (now, missing) = x64_loop(add, skipped, profile::current());
        assert!(missing, "{now}");
        assert!(!now.contains("return /*double*/"), "{now}");
    }
}

/// `double f(const double *p, const int *q, long n)` of GCC 13 at -O2, as it
/// is.
#[test]
fn an_aarch64_sum_that_skips_rounds_is_the_result() {
    let words =
        |words: &[u32]| -> Vec<[u8; 4]> { words.iter().map(|word| word.to_le_bytes()).collect() };
    let blocks = [
        // movi d0, #0; cmp x2, #0; b.le end
        (words(&[0x2f00_e400, 0xf100_005f, 0x5400_012d]), &[1, 5][..]),
        // mov x3, #0
        (words(&[0xd280_0003]), &[2]),
        // ldr w4, [x1, x3, lsl #2]; tbnz w4, #31, skip
        (words(&[0xb863_7824, 0x37f8_0064]), &[3, 4]),
        // ldr d1, [x0, x3, lsl #3]; fadd d0, d0, d1
        (words(&[0xfc63_7801, 0x1e61_2800]), &[4]),
        // skip: add x3, x3, #1; cmp x2, x3; b.ne head
        (words(&[0x9100_0463, 0xeb03_005f, 0x54ff_ff41]), &[5, 2]),
        // end: ret
        (words(&[0xd65f_03c0]), &[]),
    ];
    let code: Vec<Vec<&[u8]>> = blocks
        .iter()
        .map(|(words, _)| words.iter().map(|word| &word[..]).collect())
        .collect();
    let units: Vec<Unit<'_>> = code
        .iter()
        .zip(&blocks)
        .map(|(code, (_, next))| (code.as_slice(), *next))
        .collect();
    let added = "__aarch64_float_bits64_add__v0(";
    let now = shown("aarch64", &units, profile::current());
    assert!(returns_the_sum(&now, added), "{now:?}");
    let (before, _) = shown("aarch64", &units, profile::before_outputs_025());
    assert!(!before.contains(added), "{before}");
}

struct HardFloat;

impl CalleeSource for HardFloat {
    fn arm32_vfp_arguments(&self) -> bool {
        true
    }
}

/// The same loop with a branch in A32 code. R0 stays as it is, so that D0
/// alone holds a result.
#[test]
fn an_arm32_sum_that_skips_rounds_is_the_result() {
    let blocks: [(&[u32], &[usize]); 5] = [
        // mov r3, r0; vmov.f64 d0, #1.0
        (&[0xe1a0_3000, 0xeeb7_0b00], &[1]),
        // head: ldr ip, [r1], #4; cmp ip, #0; blt skip
        (&[0xe491_c004, 0xe35c_0000, 0xba00_0001], &[2, 3]),
        // vldr d7, [r3]; vadd.f64 d0, d0, d7
        (&[0xed93_7b00, 0xee30_0b07], &[3]),
        // skip: add r3, r3, #8; subs r2, r2, #1; bne head
        (&[0xe283_3008, 0xe252_2001, 0x1aff_fff7], &[4, 1]),
        // bx lr
        (&[0xe12f_ff1e], &[]),
    ];
    let code: Vec<Vec<[u8; 4]>> = blocks
        .iter()
        .map(|(words, _)| words.iter().map(|word| word.to_le_bytes()).collect())
        .collect();
    let code: Vec<Vec<&[u8]>> = code
        .iter()
        .map(|words| words.iter().map(|word| &word[..]).collect())
        .collect();
    let units: Vec<Unit<'_>> = code
        .iter()
        .zip(&blocks)
        .map(|(code, (_, next))| (code.as_slice(), *next))
        .collect();
    let mut graph = graph("elf", "arm", 0x8000, &units);
    graph.arm_mode = Some(ArmMode::Arm);
    for block in &mut graph.blocks {
        let next = block.successors.clone();
        let last = block.instructions.len() - 1;
        for (index, one) in block.instructions.iter_mut().enumerate() {
            if index < last {
                one.successors = vec![one.address + 4].into();
            } else if next.is_empty() {
                one.flow = "return".into();
            } else {
                one.successors = next.clone().into();
            }
        }
    }
    let selected = profile::for_graph(profile::current(), &graph);
    let ir = crate::ir::lift_function_for_profile(&graph, selected);
    let side = GraphSideInfo::for_semantics(&graph, selected, &HardFloat);
    let output = native(ir, side, selected, &build_options(selected), &HardFloat);
    let text = output.decompilation.text();
    assert!(text.contains("return /*double*/ v"), "{text}");
    assert!(text.contains("__arm32_float_bits64_add_64("), "{text}");
}

/// Three paths leave a double, a float and a vector in XMM0. Whatever their
/// order, that is no number.
#[test]
fn the_order_of_the_paths_does_not_matter() {
    // cvtsi2sd xmm0, edi; cvtsi2ss xmm0, edi; movupd xmm0, [rdi]
    let left: [&[u8]; 3] = [
        &[0xf2, 0x0f, 0x2a, 0xc7],
        &[0xf3, 0x0f, 0x2a, 0xc7],
        &[0x66, 0x0f, 0x10, 0x07],
    ];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let [first, second, third] = order.map(|index: usize| left[index]);
        let units: &[Unit<'_>] = &[
            // test edi, edi; je; `first`; jmp end
            (&[&[0x85, 0xff], &[0x74, 0x06]], &[1, 2]),
            (&[first, &[0xeb, 0x0e]], &[5]),
            // test esi, esi; je; `second`; jmp end
            (&[&[0x85, 0xf6], &[0x74, 0x06]], &[3, 4]),
            (&[second, &[0xeb, 0x04]], &[5]),
            (&[third], &[5]),
            (&[&[0xc3]], &[]),
        ];
        let (text, missing) = output("x86_64", units, &Known("exp"), profile::current());
        assert!(missing, "{order:?}: {text}");
        assert!(!text.contains("return /*"), "{order:?}: {text}");
    }
}
