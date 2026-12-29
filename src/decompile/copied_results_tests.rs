//! A register that a call may have changed, copied into the register of the
//! result (`summary::returned_value`).

use super::DecompilationStatus;
use super::emit::tests::{run_profile, side, text};
use super::profile;
use super::ssa_build::tests::{call, instruction, read, straight_line, write};
use crate::ir::{CallConvention, Effect, LiftStatus};

/// `call f; mov rax, rcx; ret`: RCX holds what `f` left there. The text returns it
/// and says that it is not known. A plan of 0.2.6 keeps the text without a
/// result.
#[test]
fn an_unknown_register_copied_for_the_return_is_a_result() {
    let x86 = Effect::Return { stack_pop_bytes: 0 };
    let arm = Effect::RegisterReturn {
        target: read("x30"),
    };
    let (sysv, aapcs64) = (CallConvention::SysvAmd64, CallConvention::Aapcs64);
    let cases = [
        ("x86_64", call(sysv, None), "rax", "rcx", x86),
        ("aarch64", call(aapcs64, Some(0x1001)), "x0", "x9", arm),
    ];
    for (architecture, call, result, other, ret) in cases {
        let copy = write(result, read(other));
        let ir = straight_line(vec![
            instruction(0x1000, LiftStatus::Partial, vec![call]),
            instruction(0x1001, LiftStatus::Exact, vec![copy]),
            instruction(0x1002, LiftStatus::Exact, vec![ret]),
        ]);
        let side = || Some(side("elf", architecture));
        let now = run_profile(&ir, side(), profile::current());
        let shown = text(&now);
        assert!(!shown.contains("void "), "{shown}");
        assert!(
            shown.contains(&format!("return unknown_{other}_")),
            "{shown}"
        );
        assert_eq!(now.decompilation.status, DecompilationStatus::Partial);
        let before = text(&run_profile(&ir, side(), profile::before_outputs_027()));
        assert!(before.contains("void "), "{before}");
        assert!(!before.contains("return "), "{before}");
    }
}

/// The end of a SPARC64 function behind an instruction that is not modelled,
/// which may have changed `%i0`. The `restore` copies `%i0` to `%o0` in every
/// function, also in one that returns nothing. The text stays as it was.
/// (`m68k_results_tests.rs` has the 68000, where the rule is off as well.)
#[test]
fn the_restore_of_a_sparc64_function_is_no_result() {
    let unmodelled = Effect::Opaque {
        reason: "SPARC ld is not modelled".to_owned(),
    };
    let restore = write("sparc_o0", read("sparc_i0"));
    let ret = Effect::RegisterReturn {
        target: read("sparc_o7"),
    };
    let ir = straight_line(vec![
        instruction(0x1000, LiftStatus::Partial, vec![unmodelled]),
        instruction(0x1004, LiftStatus::Exact, vec![restore]),
        instruction(0x1008, LiftStatus::Exact, vec![ret]),
    ]);
    let side = || Some(side("elf", "sparcv9"));
    let now = text(&run_profile(&ir, side(), profile::current()));
    assert!(now.contains("void "), "{now}");
    assert!(!now.contains("return "), "{now}");
    let before = text(&run_profile(&ir, side(), profile::before_outputs_027()));
    assert_eq!(now, before);
}
