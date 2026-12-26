//! `tests/stack_guard.rs` has the calls of compiled code.

use super::guard_registers::find;
use super::profile;
use super::tail_paths_tests::{Code, graph_of};
use crate::ir::{FunctionIr, lift_function_for_schema};

const CHECK: u64 = 0x3000;

/// Two times the three instructions; the slot at `sp + 24` is checked.
///
/// ```text
/// ldr x1, [x0]; str x1, [sp, #8]; mov x1, #0
/// ldr x5, [x3]; str x5, [sp, #24]; <clear>
/// bl 0x2000; ldr x2, [sp, #24]; cbnz x2, 1f; ret; 1: bl 0x3000
/// ```
fn function(clear: &str) -> FunctionIr {
    let entry: [Code<'_>; 9] = [
        ("010040f9", "next", &[]),
        ("e10700f9", "next", &[]),
        ("010080d2", "next", &[]),
        ("650040f9", "next", &[]),
        ("e50f00f9", "next", &[]),
        (clear, "next", &[]),
        ("fa030094", "call", &[]),
        ("e20f40f9", "next", &[]),
        ("420000b5", "conditional_branch", &[0x1024, 0x1028]),
    ];
    let graph = graph_of(
        "elf",
        "aarch64",
        &[
            (0x1000, &entry),
            (0x1024, &[("c0035fd6", "return", &[])]),
            (0x1028, &[("f6070094", "call", &[])]),
        ],
    );
    lift_function_for_schema(&graph, profile::current().ir_schema)
}

fn spent(ir: &FunctionIr, name: &'static str) -> Vec<(u64, String)> {
    find(ir, &|address| (address == CHECK).then(|| name.to_owned()))
        .iter()
        .map(|spent| (spent.address, spent.root.to_string()))
        .collect()
}

#[test]
fn only_the_slot_that_is_checked_is_a_guard() {
    let ir = function("050080d2");
    for name in [
        "__stack_chk_fail",
        "___stack_chk_fail",
        "__stack_chk_fail_local",
    ] {
        assert_eq!(
            spent(&ir, name),
            [(0x100c, "x3".to_owned()), (0x1014, "x5".to_owned())],
            "{name}"
        );
    }
    assert_eq!(spent(&ir, "abort"), []);
}

#[test]
fn the_register_of_a_guard_is_cleared() {
    // mov x5, #1; mov x4, #0
    for clear in ["250080d2", "040080d2"] {
        assert_eq!(spent(&function(clear), "__stack_chk_fail"), []);
    }
}

/// ```text
/// <load>; mov [rsp+24], rdx; mov edx, 0; call 0x2000
/// mov rdx, [rsp+24]; sub rdx, fs:0x28; jne 1f; ret; 1: call 0x3000
/// ```
#[test]
fn the_zero_behind_the_guard_of_x86_code_is_the_programs() {
    let found = |load: Code<'_>| {
        let end = 0x101f + load.0.len() as u64 / 2;
        let successors = [end, end + 1];
        let fail = format!("e8{:02x}1f0000", 0xfa - (end & 0xff));
        let entry: [Code<'_>; 7] = [
            load,
            ("4889542418", "next", &[]),
            ("ba00000000", "next", &[]),
            ("e8eb0f0000", "call", &[]),
            ("488b542418", "next", &[]),
            ("64482b142528000000", "next", &[]),
            ("7501", "conditional_branch", &successors),
        ];
        let graph = graph_of(
            "elf",
            "x86_64",
            &[
                (0x1000, &entry),
                (end, &[("c3", "return", &[])]),
                (end + 1, &[(&fail, "call", &[])]),
            ],
        );
        let ir = lift_function_for_schema(&graph, profile::current().ir_schema);
        spent(&ir, "__stack_chk_fail")
    };
    // mov rdx, fs:0x28; the check at the end leaves its difference in RDX.
    let check = |address: u64| (address, "rdx".to_owned());
    assert_eq!(found(("64488b142528000000", "next", &[])), [check(0x101d)]);
    // mov rdx, [rbx+0x28]: no guard of x86 code, but the same group.
    assert_eq!(
        found(("488b5328", "next", &[])),
        [(0x1000, "rbx".to_owned()), check(0x1009), check(0x1018)]
    );
}
