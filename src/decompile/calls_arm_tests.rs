//! Floating-point arguments of Go's calls on arm64. Every body is written
//! here as IR; what each call passes is read from it and from the register
//! assignment of Go's ABIInternal (floating-point arguments in F0 to F15,
//! which are V0 to V15), never from zword's output.

use super::*;
use crate::analysis::{AnalysisProfile, Limits, analyze_function_with_profile};
use crate::decompile::emit::tests::{side, text};
use crate::decompile::hir::IssueKind;
use crate::decompile::pipeline::Output;
use crate::decompile::profile;
use crate::decompile::ssa_build::BuildOptions;
use crate::decompile::ssa_build::tests::{
    add, based, constant, function, load, location, read, store, write,
};
use crate::image::Image;
use crate::ir::{ControlTarget, Effect, IrBlock, LiftStatus, Value};

/// The base AAPCS32 (6.5 of its standard): a `double` takes an even core
/// register and the next, a `float` one, and what is left is on the stack.
#[test]
fn a_declared_number_is_counted_in_core_words() {
    use crate::decompile::protos::{Family, lookup};
    for (name, words) in [
        ("sin", Some(2)),
        ("sinf", Some(1)),
        ("pow", Some(4)),
        ("ldexp", Some(3)),
        ("fma", Some(6)),
        // No number: the general declaration.
        ("strlen", None),
        ("strtod", None),
        // `jn(int, double)` leaves R1 empty; `printf` takes more.
        ("jn", None),
        ("printf", None),
    ] {
        let row = lookup(Family::Posix, None, name).expect(name).prototype;
        let found = core_words(row);
        assert_eq!(found.map(|found| found.parameters), words, "{name}");
        assert!(found.is_none_or(|found| found.row == row.row_id().0));
    }
}

const F: u64 = 0x9000;
const G: u64 = 0x9100;

/// A call from Go code of a function the tables do not prove to use the
/// register convention, which is assumed.
fn call(address: u64) -> Effect {
    Effect::AbiCall {
        target: ControlTarget::Direct { address },
        convention: CallConvention::GoUnresolved,
        link_address: Some(0),
        go_evidence: Some(Box::new(crate::analysis::GoCallEvidence {
            layout: crate::go_pclntab::GoPclnLayout::Go120,
            caller_entry: 0,
            caller_table_entry_file_offset: 0x100,
            callee: None,
            stack_callee: None,
            abi: None,
        })),
    }
}

/// `FMOVD $value, Fn`: the rest of the register is cleared.
fn set(root: &str, value: f64) -> Effect {
    Effect::Write {
        destination: location(root, 0, 128),
        value: Value::Extend {
            value: Box::new(constant(value.to_bits())),
            bits: 128,
            signed: false,
        },
        zero_extend_upper: false,
    }
}

struct Source(Option<Reads>);

impl CalleeSource for Source {
    fn vector_argument_reads(&self, address: u64, convention: CallConvention) -> Option<Reads> {
        assert_eq!(convention, CallConvention::GoInternalArm64);
        match address {
            F => self.0,
            // It takes nothing there and returns a float64.
            G => Some(Reads {
                result: crate::decompile::arm_vectors::FloatResult::One(FloatLane::Double),
                ..Reads::default()
            }),
            _ => None,
        }
    }
}

/// The text of `effects`, followed by a return, and whether it says that a
/// floating-point argument may be missing.
fn decompile(effects: Vec<Effect>, source: &Source) -> (String, bool) {
    decompile_for("elf", effects, source)
}

fn decompile_for(format: &str, effects: Vec<Effect>, source: &dyn CalleeSource) -> (String, bool) {
    // The profile a function with a call selects.
    let bytes = include_bytes!("../../tests/fixtures/arm_float_arguments/a64-O2.elf");
    let image = Image::open_snapshot_bytes("calls.elf".as_ref(), (&bytes[..]).into()).unwrap();
    let symbols = image.function_symbols(1 << 10).unwrap();
    let caller = symbols
        .entries
        .values()
        .find(|symbol| symbol.name.as_deref() == Some("call_doubles"))
        .unwrap()
        .address;
    let limits = Limits {
        max_instructions: 64,
        max_blocks: 8,
    };
    let graph =
        analyze_function_with_profile(&image, caller, limits, AnalysisProfile::Current, None)
            .unwrap();
    let profile = profile::for_graph(profile::current(), &graph);
    assert!(profile.has_outputs_025_later());

    let mut effects = effects;
    effects.push(Effect::RegisterReturn {
        target: read("x30"),
    });
    let instructions = effects
        .into_iter()
        .enumerate()
        .map(|(index, effect)| {
            crate::decompile::ssa_build::tests::instruction(
                index as u64,
                LiftStatus::Exact,
                vec![effect],
            )
        })
        .collect();
    let ir = function(vec![IrBlock {
        start: 0,
        successors: Vec::new(),
        instructions,
    }]);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let side = side(format, "aarch64");
    let output: Output =
        crate::decompile::pipeline::native(ir, Some(side), profile, &options, source);
    let open = output
        .ssa
        .hir()
        .unwrap()
        .has_issue(IssueKind::FloatCallArgumentNotRendered);
    (text(&output), open)
}

fn reads(read: u16, double: u8, single: u8) -> Source {
    Source(Some(Reads {
        read,
        double,
        single,
        ..Reads::default()
    }))
}

/// `strconv.AppendFloat` calls `ftoa32` with the value in F0.
#[test]
fn a_go_call_shows_what_its_callee_reads() {
    let (text, open) = decompile(vec![set("v0", 2.5), call(F)], &reads(1, 1, 0));
    assert!(text.contains("sub_9000(/*double*/ "), "{text}");
    assert!(!text.contains("/*?*/"), "{text}");
    assert!(!open, "{text}");
}

/// The value the function received in F1 and hands on, behind the one it
/// computed.
#[test]
fn a_go_call_hands_a_received_value_on() {
    let (text, open) = decompile(vec![set("v0", 2.5), call(F)], &reads(3, 1, 2));
    let shown = text.split("sub_9000(").nth(1).unwrap();
    assert!(shown.starts_with("/*double*/ "), "{text}");
    assert!(shown.contains(", /*float*/ "), "{text}");
    assert!(!open, "{text}");
}

/// Nothing is known of the callee: the value is marked, and the function is
/// not complete.
#[test]
fn a_go_call_of_an_unknown_callee_marks_the_value() {
    let (text, open) = decompile(vec![set("v0", 2.5), call(F)], &Source(None));
    assert!(text.contains("/*?*/"), "{text}");
    assert!(open, "{text}");
}

/// `f(g())`: what `g` left in F0 is the argument of an `f` that reads it.
/// Where nothing is known of `f` the text says that one may be missing, and
/// an `f` that reads nothing there takes nothing.
#[test]
fn the_float_result_of_a_go_call_may_be_the_next_argument() {
    for (source, expected) in [
        (Source(None), true),
        (reads(1, 1, 0), false),
        (reads(0, 0, 0), false),
    ] {
        let (text, open) = decompile(vec![call(G), call(F)], &source);
        assert_eq!(open, expected, "{text}");
    }
}

/// `struct pair p = *q; f(&p);` copies 16 bytes through V0 in front of the
/// call, and `= {0}` clears them from there. Where nothing is known of `f`
/// the register is no argument that may be missing; an `f` that reads V0
/// takes what it holds. Eight bytes may be a `double`.
#[test]
fn a_structure_copied_before_a_call_is_no_argument() {
    use crate::decompile::ssa_build::tests::{memory, read_bits};

    struct Plain(Option<Reads>);
    impl CalleeSource for Plain {
        // It takes no integer.
        fn argument_reads_at_most(&self, address: u64, _: CallConvention) -> Option<u32> {
            self.0.filter(|_| address == F).map(|_| 0)
        }

        fn vector_argument_reads(&self, address: u64, _: CallConvention) -> Option<Reads> {
            self.0.filter(|_| address == F)
        }
    }
    let fill = |value| Effect::Write {
        destination: location("v0", 0, 128),
        value,
        zero_extend_upper: false,
    };
    let from = |bits| Value::Read {
        location: Box::new(memory(based("x1", 0), bits)),
    };
    let copy = || fill(from(128));
    let clear = || {
        fill(Value::RepeatLane {
            value: Box::new(constant(0)),
            bits: 128,
            lane_bits: 64,
        })
    };
    let double = || {
        fill(Value::Extend {
            value: Box::new(from(64)),
            bits: 128,
            signed: false,
        })
    };
    let run = |first: Effect, source: &Plain| {
        let stored = Effect::Write {
            destination: memory(based("x0", 0), 128),
            value: read_bits("v0", 128),
            zero_extend_upper: false,
        };
        let call = Effect::AbiCall {
            target: ControlTarget::Direct { address: F },
            convention: CallConvention::Aapcs64,
            link_address: Some(0),
            go_evidence: None,
        };
        decompile_for("elf", vec![first, stored, call], source)
    };
    for first in [copy(), clear()] {
        let (text, open) = run(first, &Plain(None));
        assert!(!open, "{text}");
        assert!(!text.contains("more arguments unknown"), "{text}");
        assert!(!text.contains("/*?*/"), "{text}");
    }
    let (text, open) = run(double(), &Plain(None));
    assert!(open, "{text}");
    // The body of the callee reads the whole register.
    let vector = Plain(Some(Reads {
        read: 1,
        double: 1,
        single: 1,
        ..Reads::default()
    }));
    let (text, open) = run(copy(), &vector);
    let shown = text.split("sub_9000(").nth(1).unwrap();
    assert!(
        !shown.starts_with(')') && !shown.starts_with("/* unknown"),
        "{text}"
    );
    assert!(!open, "{text}");
}

/// `vldr d7, [r1]; vstr d7, [sp]; bl f` moves eight bytes, and an `f` that
/// takes D7 takes D0 to D3 as well. Where the function wrote one of those, or
/// read a number it received there, or left D7 for the call, D7 may be an
/// argument. Two slots are one D register.
#[test]
fn a_high_register_alone_is_scratch_under_the_hard_float_variant() {
    const D0: u16 = 0b11;
    const D3: u16 = D0 << 6;
    const D4: u16 = D0 << 8;
    const D7: u16 = D0 << 14;
    let open = |written, entry, read, convention| {
        let state = SiteState {
            written,
            entry,
            read,
            ..SiteState::default()
        };
        unsettled(&state, u16::MAX, 0, convention, &Source(None))
    };
    let hard = |written, entry, read| open(written, entry, read, CallConvention::Aapcs32Vfp);
    let received = !(D4 | D7);
    assert_eq!(hard(D7, received, D7), 0);
    assert_eq!(hard(D4 | D7, received, D4 | D7), 0);
    // What an earlier call left in D0 to D3 is not the function's either,
    // unless it looks at it.
    assert_eq!(hard(D7, 0, D7), 0);
    assert_eq!(hard(D7, 0, D0 | D7), D7);
    assert_eq!(hard(D7, 0, D3 | D7), D7);
    // Not read again: written for the call.
    assert_eq!(hard(D4 | D7, received, D4), D7);
    assert_eq!(hard(D0 | D7, 0, D7), D0 | D7);
    assert_eq!(hard(D3 | D7, 0, D3 | D7), D3 | D7);
    // `f(x)` behind a use of the received `x`.
    assert_eq!(hard(D7, received, D0 | D7), D0 | D7);
    // V7 of AArch64 is no scratch register of its own.
    assert_eq!(open(1 << 7, 0x7f, 1 << 7, CallConvention::Aapcs64), 1 << 7);
}

/// What an earlier call left in V4, where no result is returned, is one
/// unknown, named after that call also where the next call takes it.
#[test]
fn an_argument_an_earlier_call_left_unknown_keeps_its_name() {
    struct TakesFive;
    impl CalleeSource for TakesFive {
        fn vector_argument_reads(&self, address: u64, _: CallConvention) -> Option<Reads> {
            (address == F).then(|| Reads {
                read: 0x1f,
                double: 0x1f,
                ..Reads::default()
            })
        }
    }
    let call = |address| Effect::AbiCall {
        target: ControlTarget::Direct { address },
        convention: CallConvention::Aapcs64,
        link_address: Some(0),
        go_evidence: None,
    };
    let (text, open) = decompile_for("elf", vec![call(G), call(F)], &TakesFive);
    let shown = text.split("sub_9000(").nth(1).unwrap();
    assert!(shown.contains("unknown_v4_0)"), "{text}");
    assert!(!text.contains("unknown_v4_1"), "{text}");
    assert!(open, "{text}");
}

/// A register above V7 is not listed at a call: the text does not look
/// complete without it.
#[test]
fn a_go_call_with_more_than_eight_floats_is_not_complete() {
    let mut effects: Vec<Effect> = (0..9)
        .map(|index| set(&format!("v{index}"), f64::from(index)))
        .collect();
    effects.push(call(F));
    let (text, open) = decompile(effects, &reads(0x1ff, 0xff, 0));
    assert!(open, "{text}");
}

/// What stands in the lowest stack slot at a call in an Apple image, whose
/// callee is not known: the entry value of a register the function saves is
/// no argument, also where nothing loads it back; a value the function put
/// into that register is one, as anything else it stores there.
#[test]
fn a_saved_register_in_the_lowest_slot_is_no_stack_argument() {
    let own = || write("x20", load(based("x0", 0)));
    for (before, stored, argument) in [
        (None, "x20", false),
        (None, "x30", false),
        (Some(own()), "x20", true),
        (None, "x1", true),
    ] {
        let mut effects: Vec<Effect> = before.into_iter().collect();
        let what = format!("{stored}, set by the function: {}", !effects.is_empty());
        effects.extend([
            write("sp", add(read("sp"), constant(32u64.wrapping_neg()))),
            store(based("sp", 0), read(stored)),
            crate::decompile::ssa_build::tests::call(CallConvention::Aapcs64, Some(0)),
            write("sp", add(read("sp"), constant(32))),
        ]);
        let (text, open) = decompile_for("macho", effects, &NoCallees);
        assert_eq!(open, argument, "{what}: {text}");
    }
}

/// `os_log()` expands to `_os_log_impl(dso, log, type, format, buffer,
/// size)`. The code copies the constant at the start of the buffer through
/// V0 (`ldr d0, [x8]; str d0, [sp]`): it is no argument of the call, and
/// none is missing. A callee without that name may take one there.
#[test]
fn a_log_call_has_no_floating_point_argument() {
    struct Named(Option<&'static str>);
    impl CalleeSource for Named {
        fn name(&self, address: u64) -> Option<String> {
            (address == F).then(|| self.0.map(str::to_owned)).flatten()
        }
    }
    for (name, missing) in [(Some("_os_log_impl"), false), (None, true)] {
        let mut effects = vec![
            write("sp", add(read("sp"), constant(32u64.wrapping_neg()))),
            set("v0", 2.5),
            store(based("sp", 0), read("v0")),
        ];
        for (index, root) in ["x0", "x1", "x2", "x3"].into_iter().enumerate() {
            effects.push(write(root, constant(index as u64 + 1)));
        }
        effects.extend([
            write("x4", read("sp")),
            write("x5", constant(12)),
            crate::decompile::ssa_build::tests::call(CallConvention::Aapcs64, Some(0)),
            write("sp", add(read("sp"), constant(32))),
        ]);
        let (text, open) = decompile_for("macho", effects, &Named(name));
        assert_eq!(open, missing, "{name:?}: {text}");
        assert!(text.contains("(1, 2, 3, 4, "), "{name:?}: {text}");
        assert!(text.contains(", 0xc"), "{name:?}: {text}");
    }
}

/// `draw(state, 1.0)`, where the function only received `state`: no instruction
/// names X0. The call goes to a stub, and the code behind it says which integers it
/// reads. Where it does not, the text says so beside the number: a body that is
/// not seen to read one, as far as anyone looked, may do so further on.
#[test]
fn a_number_is_no_list_where_the_integers_are_not_known() {
    /// The registers read and no others, those read at least, and those that may
    /// be read.
    #[derive(Debug, Default)]
    struct Behind {
        closed: Option<u32>,
        least: Option<u32>,
        most: Option<u32>,
    }
    impl CalleeSource for Behind {
        fn export_definition(&self, stub: u64) -> Option<u64> {
            (stub == F).then_some(G)
        }
        fn vector_argument_reads(&self, address: u64, _: CallConvention) -> Option<Reads> {
            (address == F).then(|| Reads {
                read: 1,
                double: 1,
                ..Reads::default()
            })
        }
        fn closed_argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
            self.closed.filter(|_| address == G)
        }
        fn guarded_reads(&self, address: u64, _: CallConvention) -> Option<(u32, bool)> {
            Some((self.least.filter(|_| address == G)?, false))
        }
        fn argument_reads_at_most(&self, address: u64, _: CallConvention) -> Option<u32> {
            self.most.filter(|_| address == G)
        }
    }
    let nothing = Behind::default();
    let closed = |mask| Behind {
        closed: Some(mask),
        ..Behind::default()
    };
    let least = |mask| Behind {
        least: Some(mask),
        ..Behind::default()
    };
    let most = |mask| Behind {
        most: Some(mask),
        ..Behind::default()
    };
    let both = |least, closed| Behind {
        closed: Some(closed),
        least: Some(least),
        ..Behind::default()
    };
    for (source, integers, whole) in [
        (closed(0b11), "x0, x1, ", true),
        (least(0b10), "/*?*/ x0, x1, ", true),
        (both(0b10, 0b1), "x0, x1, ", true),
        (most(0), "", true),
        (closed(0), "", true),
        // The ninth is on the stack.
        (closed(0xff), "x0, x1, x2, x3, x4, x5, x6, x7, ", false),
        // It may store them all, whatever the call passes.
        (least(0xff), "", false),
        (most(0b1), "", false),
        (nothing, "", false),
    ] {
        let call = Effect::AbiCall {
            target: ControlTarget::Direct { address: F },
            convention: CallConvention::Aapcs64,
            link_address: Some(0),
            go_evidence: None,
        };
        let (text, open) = decompile_for("elf", vec![set("v0", 2.5), call], &source);
        let shown = format!("sub_9000({integers}/*double*/ ");
        assert!(text.contains(&shown), "{source:?}: {text}");
        let missing = text.contains(" /* , more arguments unknown */)");
        assert_eq!(missing, !whole, "{source:?}: {text}");
        assert_eq!(open, !whole, "{source:?}: {text}");
    }
}
