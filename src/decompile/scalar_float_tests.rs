//! Bit 118 acts only on the low lane of scalar arithmetic. The whole XMM
//! argument and result remain visible under a released plan.

use super::{DecompilationStatus, pipeline, profile, system_float_values_tests::graph};

const RET: &[u8] = &[0xc3];
const MULSD: &[u8] = &[0xf2, 0x0f, 0x59, 0xc1]; // mulsd xmm0, xmm1

fn render(format: &str, body: &[&[u8]]) -> (pipeline::Output, pipeline::Output) {
    let graph = graph(format, "x86_64", 0x1000, &[(body, &[])]);
    let old = pipeline::run(
        &graph,
        &pipeline::Context::for_profile(profile::before_scalar_floats()),
    );
    let now = pipeline::run(&graph, &pipeline::Context::current());
    assert_eq!(old.decompilation.status, now.decompilation.status);
    assert_eq!(old.ir.schema_version, now.ir.schema_version);
    assert_eq!(
        old.decompilation.coverage.rendered_instructions,
        now.decompilation.coverage.rendered_instructions
    );
    (old, now)
}

#[test]
fn arithmetic_reads_two_scalar_arguments_and_returns_their_lane() {
    for format in ["pe", "elf"] {
        for (prefix, ty, suffix) in [(0xf2, "double", "sd"), (0xf3, "float", "ss")] {
            for (op, helper) in [(0x58, "add"), (0x59, "mul"), (0x5c, "sub"), (0x5e, "div")] {
                let (old, now) = render(format, &[&[prefix, 0x0f, op, 0xc1], RET]);
                let body = &[&[prefix, 0x0f, op, 0xc1][..], RET];
                let scalar = pipeline::run(
                    &graph(format, "x86_64", 0x1000, &[(body, &[])]),
                    &pipeline::Context::for_profile(profile::before_pe_zeroed_arguments()),
                );
                assert_eq!(old.profile.id ^ scalar.profile.id, 1 << 118);
                let slots = if format == "elf" { 1 << 113 } else { 0 };
                let prior = pipeline::run(
                    &graph(format, "x86_64", 0x1000, &[(body, &[])]),
                    &pipeline::Context::for_profile(profile::before_ssa_provenance()),
                );
                assert_eq!(scalar.profile.id ^ prior.profile.id, slots);
                assert_eq!(prior.profile.id & (1 << 105), 0);
                let status = pipeline::run(
                    &graph(format, "x86_64", 0x1000, &[(body, &[])]),
                    &pipeline::Context::for_profile(profile::before_individual_frame_declarations()),
                );
                assert_eq!(prior.profile.id ^ status.profile.id, 1 << 105);
                assert_eq!(
                    status.profile.id ^ now.profile.id,
                    if format == "elf" {
                        (1 << 60)
                            | (1 << 88)
                            | (1 << 89)
                            | (1 << 93)
                            | (1 << 94)
                            | (1 << 96)
                            | (1 << 98)
                            | (1 << 106)
                            | (1 << 107)
                            | (1 << 108)
                    } else {
                        (1 << 60) | (1 << 88) | (1 << 89)
                    }
                );
                assert_eq!(status.decompilation.text(), now.decompilation.text());
                assert_eq!(prior.decompilation.text(), now.decompilation.text());
                assert_eq!(scalar.decompilation.text(), now.decompilation.text());
                assert!(
                    old.decompilation
                        .text()
                        .contains("uint128_t xmm0, uint128_t xmm1")
                );
                assert!(old.decompilation.text().contains("__x86_float_bits"));
                assert_eq!(now.decompilation.status, DecompilationStatus::Complete);
                let text = now.decompilation.text();
                assert!(
                    text.contains(&format!("{ty} sub_1000({ty} xmm0, {ty} xmm1)")),
                    "{text}"
                );
                assert!(
                    text.contains(&format!("return zw_{helper}{suffix}(mxcsr, xmm0, xmm1);")),
                    "{text}"
                );
            }
        }
    }
}

#[test]
fn loads_and_stores_move_bits_without_numeric_conversions() {
    let (_, now) = render(
        "pe",
        &[
            &[0xf2, 0x0f, 0x10, 0x01],       // movsd xmm0, [rcx]
            &[0xf2, 0x0f, 0x5c, 0x41, 0x08], // subsd xmm0, [rcx + 8]
            MULSD,
            &[0xf2, 0x41, 0x0f, 0x11, 0x00], // movsd [r8], xmm0
            &[0x31, 0xc0],                   // xor eax, eax
            RET,
        ],
    );
    let text = now.decompilation.text();
    assert!(text.contains("double xmm1"), "{text}");
    assert!(
        text.contains("double v1 = zw_subsd(mxcsr, zw_as_double("),
        "{text}"
    );
    assert!(
        text.contains(", zw_as_double(*(uint64_t*)(rcx + 8)))"),
        "{text}"
    );
    assert!(text.contains("zw_mulsd(mxcsr, v1, xmm1)"), "{text}");
    assert!(text.contains("zw_bits64("), "{text}");
    assert!(text.contains("return 0;"), "{text}");
    super::emit::tests::check_citations("scalar memory boundaries", &now);
    let mut helpers = Vec::new();
    for line in &now.decompilation.lines {
        for token in &line.tokens {
            let start = token.start as usize;
            let name = &line.text[start..start + usize::from(token.len)];
            if name.starts_with("zw_") {
                assert_eq!(token.kind, super::tokens::TokenKind::Intrinsic);
                helpers.push(name);
            }
        }
    }
    assert_eq!(
        helpers,
        [
            "zw_subsd",
            "zw_as_double",
            "zw_as_double",
            "zw_mulsd",
            "zw_bits64"
        ]
    );
}

#[test]
fn visible_upper_lanes_mixed_precision_and_calls_keep_the_full_registers() {
    for extra in [
        &[0x0f, 0x11, 0x01][..],   // movups [rcx], xmm0
        &[0x0f, 0x11, 0x09],       // movups [rcx], xmm1
        &[0xf3, 0x0f, 0x58, 0xc1], // addss xmm0, xmm1
        &[0xf2, 0x0f, 0x5f, 0xc1], // maxsd xmm0, xmm1
        &[0xe8, 0, 1, 0, 0],       // call
    ] {
        let (old, now) = render("pe", &[MULSD, extra, RET]);
        assert_eq!(
            old.decompilation.text(),
            now.decompilation.text(),
            "{extra:x?}"
        );
    }
    let body = &[&[0x31, 0xc0][..], RET];
    let (old, now) = render("pe", body);
    let prior = pipeline::run(
        &graph("pe", "x86_64", 0x1000, &[(body, &[])]),
        &pipeline::Context::for_profile(profile::before_ssa_provenance()),
    );
    assert_eq!(old.profile.id, prior.profile.id);
    assert_eq!(
        prior.profile.id ^ now.profile.id,
        (1 << 105) | (1 << 60) | (1 << 88) | (1 << 89)
    );
    assert_eq!(prior.decompilation.text(), now.decompilation.text());
    assert_eq!(old.decompilation.text(), now.decompilation.text());
}
