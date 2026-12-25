//! Code that reads its own address with a call of the next instruction, in
//! x86-64 graphs.

use super::grown_elf::{CODE, define, grown, renamed};
use super::*;

const LIMITS: Limits = Limits {
    max_instructions: 64,
    max_blocks: 16,
};

/// The call leaves an address on the stack. A jump to another function is a
/// tail call only behind the code that takes it from there.
#[test]
fn a_tail_jump_counts_the_address_such_a_call_leaves_on_the_stack() {
    const NEXT: u64 = CODE + 0x40;
    let library = include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.x64");
    let call = [0xe8, 0, 0, 0, 0];
    for (what, between, now, before) in [
        ("the call alone", &[][..], false, true),
        ("pop rax", &[0x58], true, false),
        ("add rsp,8", &[0x48, 0x83, 0xc4, 8], true, false),
        ("pop rax; push rax", &[0x58, 0x50], false, true),
    ] {
        let mut code = [&call, between].concat();
        let distance = NEXT - (CODE + code.len() as u64 + 5);
        code.push(0xe9);
        code.extend((distance as u32).to_le_bytes());
        code.resize(0x40, 0xcc);
        // mov eax,5; ret
        code.extend([0xb8, 5, 0, 0, 0, 0xc3]);
        // The import `exit` becomes a function of the file.
        let mut bytes = renamed(&grown(library.to_vec(), &code), "exit", "next");
        define(&mut bytes, 0x310, NEXT);
        let image = Image::open_snapshot_bytes("next.elf".as_ref(), bytes.into()).unwrap();
        for (name, profile, expected) in [
            ("now", AnalysisProfile::Current, now),
            // Plans made before 0.2.5 keep what they counted.
            ("before", AnalysisProfile::PreOutputs025, before),
        ] {
            let graph = analyze_function_with_profile(&image, CODE, LIMITS, profile, None);
            let graph = graph.unwrap();
            let jumps = |warning: &String| warning.starts_with(TAIL_JUMP_WARNING_PREFIX);
            assert_eq!(graph.warnings.iter().any(jumps), expected, "{what}, {name}");
            // A jump that is none is followed.
            let follows = graph.blocks.iter().any(|block| block.start == NEXT);
            assert_ne!(follows, expected, "{what}, {name}");
        }
    }
}
