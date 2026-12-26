//! What the calls say of an ARM32 parameter (semantic bit 116) and of an
//! AArch64 one (bit 117) as an input to the printer.

use super::calls::CalleeSource;
use super::pipeline::{GraphSideInfo, Output, build_options, native};
use super::profile::{self, SemanticProfile};
use super::system_float_values_tests::graph;
use crate::arm32::ArmMode;
use crate::ir::{CallConvention, lift_function_for_profile};

const ENTRY: u64 = 0x8000;
const TARGET: u64 = 0x9000;

/// The answers for the function at `ENTRY`. Profiles without the bit ask
/// for none.
struct Answers(u64, Option<(u16, u16)>);

impl Answers {
    fn of(&self, start: u64) -> (u16, u16) {
        assert_eq!(start, self.0);
        self.1.expect("earlier profiles never read this summary")
    }
}

impl CalleeSource for Answers {
    fn call_pointers(&self, address: u64) -> u16 {
        self.of(address).0
    }

    fn call_widths(&self, address: u64) -> u16 {
        self.of(address).1
    }

    fn closed_argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
        (address == TARGET).then_some(3)
    }
}

/// The text of a Thumb function before bit 116, and the output with the two
/// masks.
fn versions(code: &[(&[u8], &str)], pointers: u16, widths: u16) -> (String, Output) {
    versions_of(false, code, pointers, widths)
}

/// The same for a function of either instruction set, before and after the
/// bit that is its own.
fn versions_of(a64: bool, code: &[(&[u8], &str)], pointers: u16, widths: u16) -> (String, Output) {
    let bytes: Vec<&[u8]> = code.iter().map(|row| row.0).collect();
    let machine = if a64 { "aarch64" } else { "arm" };
    let mut graph = graph("elf", machine, ENTRY, &[(&bytes, &[])]);
    graph.arm_mode = (!a64).then_some(ArmMode::Thumb);
    for (record, (_, flow)) in graph.blocks[0].instructions.iter_mut().zip(code) {
        let next = record.address + u64::from(record.size);
        record.flow = (*flow).to_owned().into();
        record.successors = match *flow {
            "return" => Vec::new(),
            "call" => vec![TARGET, next],
            _ => vec![next],
        }
        .into();
        if *flow == "call" {
            graph.call_targets.push(TARGET);
        }
    }
    let (before, after, offset) = if a64 {
        (
            profile::before_aarch64_call_arguments(),
            profile::before_ssa_provenance(),
            profile::AARCH64_CALL_ARGUMENTS_PROFILE_OFFSET,
        )
    } else {
        (
            profile::before_arm32_call_arguments(),
            profile::before_aarch64_call_arguments(),
            profile::ARM32_CALL_ARGUMENTS_PROFILE_OFFSET,
        )
    };
    let run = |dispatcher: &'static SemanticProfile, answers| {
        let selected = profile::for_graph(dispatcher, &graph);
        let ir = lift_function_for_profile(&graph, selected);
        // The start of a Thumb function, as a code pointer has it.
        let answers = Answers(ENTRY | u64::from(!a64), answers);
        let side = GraphSideInfo::for_semantics(&graph, selected, &answers);
        native(ir, side, selected, &build_options(selected), &answers)
    };
    let old = run(before, None);
    let none = run(after, Some((0, 0)));
    let new = run(after, Some((pointers, widths)));
    assert_eq!(old.profile.id ^ new.profile.id, offset);
    let current_none = run(profile::before_arm32_caller_widths(), Some((0, 0)));
    assert_eq!(old.decompilation.text(), current_none.decompilation.text());
    let current = run(
        profile::before_arm32_caller_widths(),
        Some((pointers, widths)),
    );
    assert_eq!(new.profile.id ^ current.profile.id, 1 << 105);
    for (earlier, latest) in [(&none, &current_none), (&new, &current)] {
        assert_eq!(
            serde_json::to_vec(&earlier.decompilation).unwrap(),
            serde_json::to_vec(&latest.decompilation).unwrap()
        );
    }
    assert_eq!(old.decompilation.text(), none.decompilation.text());
    assert_eq!(old.decompilation.status, new.decompilation.status);
    (old.decompilation.text(), if a64 { current } else { new })
}

const PUSH: (&[u8], &str) = (&[0x08, 0xb5], "next"); // push {r3, lr}
const CALL: (&[u8], &str) = (&[0x00, 0xf0, 0xfd, 0xff], "call"); // bl 0x9000
const POP: (&[u8], &str) = (&[0x08, 0xbd], "return"); // pop {r3, pc}

#[test]
fn a_forwarded_parameter_takes_the_type_its_callee_gives_it() {
    for (pointers, widths, types) in [
        (0x0101, 0, ["uint8_t *arm_r0", "uint32_t arm_r1"]),
        (0x0002, 0, ["uint32_t arm_r0", "void *arm_r1"]),
        (0, 1 | 2 << 2, ["uint8_t arm_r0", "uint16_t arm_r1"]),
        (0x0002, 1, ["uint8_t arm_r0", "void *arm_r1"]),
    ] {
        let (old, new) = versions(&[PUSH, CALL, POP], pointers, widths);
        let text = new.decompilation.text();
        let plain = ["uint32_t arm_r0", "uint32_t arm_r1"];
        let mut expected = old.clone();
        for (plain, typed) in plain.iter().zip(types) {
            assert!(old.contains(plain), "{old}");
            expected = expected.replacen(plain, typed, 1);
        }
        assert_eq!(text, expected);
        let report = new.decompilation.library_types.as_ref().unwrap();
        for (name, typed) in ["arm_r0", "arm_r1"].into_iter().zip(types) {
            let row = report.inferred.iter().find(|row| row.name == name);
            assert_eq!(row.is_some(), !typed.starts_with("uint32_t"), "{typed}");
            if let Some(row) = row {
                assert_eq!(row.source, "inferred_from_use");
                assert!(typed.starts_with(&row.ty), "{} {typed}", row.ty);
            }
        }
    }
}

#[test]
fn a_large_recorded_body_keeps_its_local_types() {
    let mut code = vec![PUSH];
    code.extend(std::iter::repeat_n((&[0x00, 0xbf][..], "next"), 48)); // nop
    code.extend([(&[0x00, 0xf0, 0xcd, 0xff][..], "call"), POP]); // bl 0x9000
    let (old, new) = versions(&code, 0x0101, 0);
    assert!(old.contains("uint32_t arm_r0"), "{old}");
    assert_eq!(old, new.decompilation.text());
}

#[test]
fn a_parameter_the_text_reads_whole_keeps_its_register_width() {
    // add r1, r0, r0, then the call.
    let (old, new) = versions(&[PUSH, (&[0x01, 0x18], "next"), CALL, POP], 0, 1);
    assert_eq!(new.decompilation.text(), old);
    assert!(old.contains("uint32_t arm_r0"), "{old}");
}

/// Code built without optimization stores every parameter into its frame and
/// reads it back. That store is not printed, so it does not keep a pointer
/// type away.
#[test]
fn a_parameter_spilled_at_the_entry_takes_the_type_its_callee_gives_it() {
    let thumb: &[(&[u8], &str)] = &[
        (&[0x80, 0xb5], "next"),             // push {r7, lr}
        (&[0x82, 0xb0], "next"),             // sub sp, #8
        (&[0x01, 0x90], "next"),             // str r0, [sp, #4]
        (&[0x01, 0x98], "next"),             // ldr r0, [sp, #4]
        (&[0x00, 0xf0, 0xfa, 0xff], "call"), // bl 0x9000
        (&[0x02, 0xb0], "next"),             // add sp, #8
        (&[0x80, 0xbd], "return"),           // pop {r7, pc}
    ];
    let a64: &[(&[u8], &str)] = &[
        (&[0xff, 0x83, 0x00, 0xd1], "next"),   // sub sp, sp, #32
        (&[0xfd, 0x7b, 0x01, 0xa9], "next"),   // stp x29, x30, [sp, #16]
        (&[0xe0, 0x07, 0x00, 0xf9], "next"),   // str x0, [sp, #8]
        (&[0xe0, 0x07, 0x40, 0xf9], "next"),   // ldr x0, [sp, #8]
        (&[0xfc, 0x03, 0x00, 0x94], "call"),   // bl 0x9000
        (&[0xfd, 0x7b, 0x41, 0xa9], "next"),   // ldp x29, x30, [sp, #16]
        (&[0xff, 0x83, 0x00, 0x91], "next"),   // add sp, sp, #32
        (&[0xc0, 0x03, 0x5f, 0xd6], "return"), // ret
    ];
    for (wide, code, plain, name) in [
        (false, thumb, "uint32_t arm_r0", "arm_r0"),
        (true, a64, "uint64_t x0", "x0"),
    ] {
        for (pointers, typed) in [(0x0001, "void *"), (0x0101, "uint8_t *")] {
            let (old, new) = versions_of(wide, code, pointers, 0);
            assert!(old.contains(plain), "{old}");
            let expected = old.replacen(plain, &format!("{typed}{name}"), 1);
            assert_eq!(new.decompilation.text(), expected);
        }
    }
}
