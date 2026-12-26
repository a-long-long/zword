//! What a body reads of its vector argument registers, on the compiled
//! functions of `tests/fixtures/arm_float_arguments`, and how the answers of
//! several functions are joined. The expected slots follow from the
//! parameter lists in `calls.c` and the procedure call standards.

use super::super::lifted_callees::LiftedCallees;
use super::*;
use crate::analysis::AnalysisProfile;
use crate::image::Image;

const A64: [&[u8]; 2] = [
    include_bytes!("../../tests/fixtures/arm_float_arguments/a64-O0.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/a64-O2.elf"),
];
const A32: [&[u8]; 4] = [
    include_bytes!("../../tests/fixtures/arm_float_arguments/a32-O0.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/a32-O2.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/t32-O0.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/t32-O2.elf"),
];

/// The reads of `name` in each file, with nothing known of other functions.
fn reads(files: &[&'static [u8]], convention: CallConvention, name: &str) -> Vec<Reads> {
    files
        .iter()
        .map(|bytes| {
            let image = Image::open_snapshot_bytes("calls.elf".as_ref(), (*bytes).into()).unwrap();
            let symbols = image.function_symbols(1 << 10).unwrap();
            let entry = symbols
                .entries
                .values()
                .find(|symbol| symbol.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("{name}"))
                .address;
            let limits = crate::analysis::Limits {
                max_instructions: 512,
                max_blocks: 64,
            };
            of_callee(
                &image,
                entry,
                convention,
                limits,
                AnalysisProfile::Current,
                &LiftedCallees::default(),
            )
            .unwrap_or_else(|| panic!("{name} has no answer"))
            .reads
        })
        .collect()
}

fn assert_reads(name: &str, a64: u16, a32: (u16, u8)) {
    for found in reads(&A64, CallConvention::Aapcs64, name) {
        assert_eq!((found.read, found.open), (a64, 0), "{name}");
    }
    for found in reads(&A32, CallConvention::Aapcs32Vfp, name) {
        assert_eq!(
            (found.read, found.double, found.open),
            (a32.0, a32.1, 0),
            "{name}"
        );
    }
}

/// `forty` hands its number to one of forty functions behind a `switch`. With
/// the table the traversal has more block starts than it may have, so the
/// table is left out, and the graph shows neither calls nor a limit. Nothing
/// may take that for a function that reads no number.
#[test]
fn a_switch_too_large_for_the_first_look_is_looked_at_again() {
    let bytes = include_bytes!("../../tests/fixtures/float_calls/forwards.x64");
    let image = Image::open_snapshot_bytes("calls.elf".as_ref(), bytes[..].into()).unwrap();
    let symbols = image.function_symbols(1 << 10).unwrap();
    let forty = (symbols.entries.values())
        .find(|symbol| symbol.name.as_deref() == Some("forty"))
        .unwrap()
        .address;
    let limits = crate::analysis::Limits {
        max_instructions: 512,
        max_blocks: 64,
    };
    let read = |limits| {
        let (graph, used) = crate::analysis::limit_use::track(limits, || {
            let current = AnalysisProfile::Current;
            crate::analysis::analyze_function_with_profile(&image, forty, limits, current, None)
        });
        (graph.unwrap(), used.stopped())
    };
    let (graph, stopped) = read(limits);
    assert!(stopped && stopped_before_calls(&graph));
    assert!(!graph.warnings.iter().any(|w| w.contains(" limit ")));
    let (_, stopped) = read(crate::analysis::Limits {
        max_blocks: 512,
        ..limits
    });
    assert!(!stopped);
    let sysv = CallConvention::SysvAmd64;
    let found = of_callee(
        &image,
        forty,
        sysv,
        limits,
        AnalysisProfile::Current,
        &LiftedCallees::default(),
    )
    .unwrap();
    assert_eq!(found.forwarded.len(), 40);
    assert!(found.forwarded.iter().all(|(_, slots)| slots & 1 != 0));
}

#[test]
fn a_body_reads_its_floating_point_parameters() {
    assert_reads("add", 0b11, (0b1111, 0b11));
    assert_reads("half", 0b1, (0b1, 0));
    // (int, double, float, pointer): V0 and V1, or D0 and S2.
    assert_reads("mixed", 0b11, (0b111, 0b1));
    assert_reads("nine", 0xff, (0xffff, 0xff));
    // Structures of two and three members, one register each.
    assert_reads("length", 0b111, (0b11_1111, 0b111));
    assert_reads("area", 0b11, (0b11, 0));
    assert_reads("whole", 0, (0, 0));
}

/// At -O0 the unread parameter is stored too; optimized it is not read.
#[test]
fn an_unread_parameter_is_not_read() {
    let optimized = reads(&A64[1..], CallConvention::Aapcs64, "second");
    assert_eq!((optimized[0].read, optimized[0].open), (0b10, 0));
    let optimized = reads(&A32[1..2], CallConvention::Aapcs32Vfp, "second");
    assert_eq!((optimized[0].read, optimized[0].double), (0b1100, 0b10));
}

/// The prologue of a variadic function stores V0 to V7 whole, whether or
/// not the call passed them. Under AAPCS32 it takes none.
#[test]
fn a_variadic_save_area_is_no_read() {
    for found in reads(&A64, CallConvention::Aapcs64, "own_variadic") {
        assert_eq!((found.read, found.open), (0, 0xff));
    }
    for found in reads(&A32, CallConvention::Aapcs32Vfp, "own_variadic") {
        assert_eq!((found.read, found.open), (0, 0));
    }
}

/// The registers a function of these words reads and leaves open, and whether
/// it leaves the first as it received it.
fn read_by(convention: CallConvention, words: &[u32]) -> (u16, u16, bool) {
    use crate::decompile::system_float_values_tests::graph;

    let bytes: Vec<[u8; 4]> = words.iter().map(|word| word.to_le_bytes()).collect();
    let bytes: Vec<&[u8]> = bytes.iter().map(<[u8; 4]>::as_slice).collect();
    let a64 = convention == CallConvention::Aapcs64;
    let machine = if a64 { "aarch64" } else { "arm" };
    let mut graph = graph("elf", machine, 0x1_0000, &[(&bytes, &[])]);
    if !a64 {
        graph.arm_mode = Some(crate::arm32::ArmMode::Arm);
        let (last, records) = graph.blocks[0].instructions.split_last_mut().unwrap();
        last.flow = "return".into();
        for record in records {
            record.successors = vec![record.address + 4].into();
        }
    }
    let dispatcher = crate::decompile::profile::current();
    let profile = crate::decompile::profile::for_graph(dispatcher, &graph);
    let ir = crate::ir::lift_function_for_profile(&graph, profile);
    let found = flow(&ir, convention, true, &|_| false).unwrap();
    (found.reads.read, found.reads.open, found.keeps_first())
}

/// `__unw_getcontext` of LLVM's unwinder stores every register through its
/// parameter. It takes no number, and leaves V0 as it found it.
#[test]
fn a_picture_of_all_registers_is_no_read() {
    const RET: u32 = 0xd65f_03c0;
    // stp d<first>, d<first + 1>, [x<base>, #at]
    let pair = |first: u32, base: u32, at: u32| {
        0x6d00_0000 | (at / 8) << 15 | (first + 1) << 10 | base << 5 | first
    };
    // stp x<first>, x<first + 1>, [x0, #at]
    let core = |first: u32| 0xa900_0000 | first << 15 | (first + 1) << 10 | first;
    let all = |base: u32, registers: std::ops::Range<u32>| {
        registers
            .step_by(2)
            .map(move |first| pair(first, base, 0x110 + 8 * first))
    };
    let a64 = |words: Vec<u32>| read_by(CallConvention::Aapcs64, &words);

    // bti c; stp x0, x1, [x0]; ...; mov x1, sp; str x1, [x0, #0xf8]; stp d0,
    // d1, [x0, #0x110]; ...; str d30, [x0, #0x200]; str d31, [x0, #0x208];
    // mov x0, #0; ret
    let mut context = vec![0xd503_245f];
    context.extend((0..30).step_by(2).map(core));
    context.extend([0x9100_03e1, 0xf900_7c01]);
    context.extend(all(0, 0..30));
    context.extend([0xfd01_001e, 0xfd01_041f, 0xd280_0000, RET]);
    assert_eq!(a64(context), (0, 0, true));

    // `void set(double *p, double a, ..., double h)` stores its parameters.
    let stores = |words: Vec<u32>| [words, vec![RET]].concat();
    assert_eq!(a64(stores(all(0, 0..8).collect())).0, 0xff);
    // The same function with D8 to D15 in a frame of its own:
    // sub sp, sp, #0x200; stp d8, d9, [sp, #0x150]; ...
    let framed = [0xd108_03ff].into_iter();
    let framed = framed.chain(all(31, 8..16)).chain(all(0, 0..8));
    assert_eq!(a64(stores(framed.collect())).0, 0xff);
    // With another pointer for the parameters, they are not in the picture.
    let two = all(0, 8..16).chain(all(1, 0..8));
    assert_eq!(a64(stores(two.collect())).0, 0xff);
    // Nor is a parameter that is read beside it: fadd d0, d0, d1.
    let added = [0x1e61_2800].into_iter().chain(all(0, 0..30));
    assert_eq!(a64(stores(added.collect())).0, 0b11);
    // mov x0, x1: the pointer is not the one for the others any more.
    let moved = all(0, 8..16).chain([0xaa01_03e0]).chain(all(0, 0..8));
    assert_eq!(a64(stores(moved.collect())).0, 0xff);

    // vstmia r0, {d0-d15}; bx lr. With {d0-d7} it stores eight parameters.
    let vfp = |store| read_by(CallConvention::Aapcs32Vfp, &[store, 0xe12f_ff1e]);
    assert_eq!(vfp(0xec80_0b20), (0, 0, true));
    assert_eq!(vfp(0xec80_0b10).0, 0xffff);
}

fn body(read: u16, forwarded: &[(u64, u16)]) -> std::sync::Arc<Flow> {
    std::sync::Arc::new(Flow {
        reads: Reads {
            read,
            ..Reads::default()
        },
        forwarded: forwarded.to_vec(),
        ..Flow::default()
    })
}

#[test]
fn a_slot_handed_on_is_read_by_the_function_that_receives_it() {
    let mut bodies = |address| match address {
        1 => Some(body(0b1, &[(2, 0b1110)])),
        2 => Some(body(0b10, &[(1, 0b1101), (3, 0b1100)])),
        _ => None,
    };
    let mut imports = |address| {
        (address == 3).then_some(Reads {
            read: 0b100,
            ..Reads::default()
        })
    };
    let first = resolve(1, true, &mut bodies, &mut imports);
    assert_eq!((first.read, first.open), (0b111, 0));
    // The same answer whichever function is asked first.
    let second = resolve(2, true, &mut bodies, &mut imports);
    assert_eq!((second.read, second.open), (0b111, 0));
    assert_eq!(resolve(1, true, &mut bodies, &mut imports), first);
}

#[test]
fn a_function_nothing_is_known_of_leaves_its_slots_open() {
    let mut bodies = |address| (address == 1).then(|| body(0b1, &[(9, 0b10)]));
    let found = resolve(1, true, &mut bodies, &mut |_| None);
    assert_eq!((found.read, found.open), (0b1, 0b10));
    // A chain longer than the bound ends open, not unread.
    let mut chain = |address| Some(body(0, &[(address + 1, 0b1)]));
    let found = resolve(1, true, &mut chain, &mut |_| None);
    assert_eq!((found.read, found.open), (0, 0b1));
}

/// `s->sum += a; s->add(s, a, b);` leaves `b` in its register for the call
/// through the pointer. A function that reads no number and makes such a call
/// (an error handler) hands on what its caller happened to have there.
#[test]
fn a_function_that_reads_a_number_may_hand_on_another() {
    let through_a_pointer = |read: u16, forwarded: &[(u64, u16)]| {
        let mut flow = Flow::clone(&body(read, forwarded));
        flow.wrapper = false;
        flow.reads.set_open(0xff, 0, false);
        Some(std::sync::Arc::new(flow))
    };
    let own = |read, forwarded: &[(u64, u16)]| {
        let mut flow = Flow::clone(&body(read, forwarded));
        flow.wrapper = false;
        Some(std::sync::Arc::new(flow))
    };
    let mut bodies = |address| match address {
        1 => through_a_pointer(0, &[]),
        2 => through_a_pointer(0b1, &[]),
        // Two that call the handler, and two that call the other one.
        3 => own(0, &[(1, 0xff)]),
        4 => own(0b1, &[(1, 0xfe)]),
        5 => own(0, &[(2, 0xff)]),
        6 => own(0b1, &[(2, 0xfe)]),
        _ => None,
    };
    for (entry, read, strong) in [
        (1, 0, 0),
        (2, 0b1, 0xfe),
        (3, 0, 0),
        (4, 0b1, 0),
        (5, 0b1, 0xfe),
        (6, 0b1, 0xfe),
    ] {
        let found = resolve(entry, false, &mut bodies, &mut |_| None);
        assert_eq!(found.read, read, "{entry}");
        assert_eq!(found.open, 0xff & !read, "{entry}");
        assert_eq!(found.strong(false), strong, "{entry}");
    }
}

#[test]
fn an_answer_survives_packing() {
    for result in [
        FloatResult::No,
        FloatResult::One(FloatLane::Float),
        FloatResult::One(FloatLane::Double),
        FloatResult::One(FloatLane::Register),
        FloatResult::Two,
        FloatResult::Open,
    ] {
        let reads = Reads {
            read: 0b1011,
            double: 0b10,
            single: 0b100,
            open: 0xf000,
            result,
            integer: AfterCall::Kept,
            weak: 0b1000_1000,
            kept: result == FloatResult::No,
        };
        assert_eq!(Reads::unpack(reads.pack()), Some(reads));
    }
    assert_eq!(Reads::unpack(Reads::UNKNOWN.pack()), Some(Reads::UNKNOWN));
    assert_eq!(Reads::unpack(0x1_0001), None);
    // No such result or answer for X0, and a bit behind the last field.
    assert_eq!(Reads::unpack(6 << 48), None);
    assert_eq!(Reads::unpack(3 << 59), None);
    assert_eq!(Reads::unpack(1 << 62), None);
}

/// The width a body reads: `add` doubles, `half` one float, `mixed` a
/// double and a float.
#[test]
fn a_body_gives_the_width_of_its_parameters() {
    for (name, double, single) in [("add", 0b11, 0), ("half", 0, 0b1), ("mixed", 0b01, 0b10)] {
        for found in reads(&A64, CallConvention::Aapcs64, name) {
            assert_eq!((found.double, found.single), (double, single), "{name}");
        }
    }
}

/// `f(double, double, float)` whose body reads D1 and S4 alone has an
/// argument in D0; `f(float, double)` has none in S1.
#[test]
fn a_register_below_a_used_one_is_an_argument() {
    assert_eq!(without_gaps(0, false), 0);
    assert_eq!(without_gaps(0b100, false), 0b111);
    assert_eq!(without_gaps(0b1_1100, true), 0b1_1111);
    assert_eq!(without_gaps(0b1101, true), 0b1101);
    assert_eq!(without_gaps(0b1000, true), 0b1111);
    assert_eq!(without_gaps(0x8000, true), 0xffff);
}

/// The result of `name` in each file, with no import declared.
fn results(files: &[&'static [u8]], convention: CallConvention, name: &str) -> Vec<FloatResult> {
    files
        .iter()
        .map(|bytes| {
            let image = Image::open_snapshot_bytes("calls.elf".as_ref(), (*bytes).into()).unwrap();
            let symbols = image.function_symbols(1 << 10).unwrap();
            let entry = symbols
                .entries
                .values()
                .find(|symbol| symbol.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("{name}"))
                .address;
            let limits = crate::analysis::Limits {
                max_instructions: 512,
                max_blocks: 64,
            };
            let mut body = |at| {
                let at = crate::analysis::plt_export_definition(&image, at).unwrap_or(at);
                of_callee(
                    &image,
                    at,
                    convention,
                    limits,
                    AnalysisProfile::Current,
                    &LiftedCallees::default(),
                )
                .map(std::sync::Arc::new)
            };
            let vfp = convention == CallConvention::Aapcs32Vfp;
            float_result(entry, vfp, &mut body, &mut |_| None)
        })
        .collect()
}

const DOUBLE: FloatResult = FloatResult::One(FloatLane::Double);
const FLOAT: FloatResult = FloatResult::One(FloatLane::Float);

/// `f(int, g(x))`: whether `g` returns a floating-point value is read from
/// what it leaves in the first register. `call_tail` returns the result of
/// `add`, by a call and a return without optimization; `leftover` makes its
/// last call of `whole`, whose result is an integer.
#[test]
fn a_value_written_and_left_is_a_result() {
    for (name, expected) in [
        ("add", DOUBLE),
        ("half", FLOAT),
        ("whole", FloatResult::No),
        ("call_tail", DOUBLE),
        ("leftover", FloatResult::No),
    ] {
        for (files, convention) in [
            (&A64[..], CallConvention::Aapcs64),
            (&A32[..], CallConvention::Aapcs32Vfp),
        ] {
            for found in results(files, convention, name) {
                assert_eq!(found, expected, "{name}");
            }
        }
    }
}

const X64: &[u8] = include_bytes!("../../tests/fixtures/float_calls/floats.so");

/// The same two questions of System V x86-64 code. `blend(double, long,
/// float)` takes XMM0 as a double and XMM1 as a float; `call_third` jumps
/// to `third`, `use_hyp` computes with the result of `hyp`, and the last
/// two take and return integers.
#[test]
fn a_system_v_body_tells_its_parameters_and_its_result() {
    let sysv = CallConvention::SysvAmd64;
    for (name, read, double, single, result) in [
        ("blend", 0b11, 0b01, 0b10, DOUBLE),
        ("third", 0b111, 0b111, 0, DOUBLE),
        ("hyp", 0b11, 0b11, 0, DOUBLE),
        ("use_hyp", 0, 0, 0, DOUBLE),
        ("call_third", 0b1, 0, 0, DOUBLE),
        ("ints_only", 0, 0, 0, FloatResult::No),
    ] {
        assert_eq!(results(&[X64], sysv, name), [result], "{name}");
        let found = reads(&[X64], sysv, name)[0];
        assert_eq!(found.read, read, "{name}");
        if double | single != 0 {
            assert_eq!((found.double, found.single), (double, single), "{name}");
        }
    }
}

/// A number in XMM0 is the whole result only where RAX holds none of the
/// function's own, and 64 bits are a `double` only in a function that does
/// not work with `float` alone. What a stack canary, a loop counter or an
/// aligning `push` leaves in RAX is no result.
#[test]
fn a_part_of_a_result_is_open() {
    const RESULTS: &[u8] = include_bytes!("../../tests/fixtures/float_calls/results.so");
    for (name, expected) in [
        ("with_count", FloatResult::Open),
        ("some_root", FloatResult::Open),
        ("with_exponent", FloatResult::Open),
        ("with_two", FloatResult::Open),
        ("sometimes", FloatResult::Open),
        ("two_singles", FloatResult::Open),
        ("moved", DOUBLE),
        ("widened", DOUBLE),
        ("guarded", DOUBLE),
        ("counted", DOUBLE),
        ("aligned", DOUBLE),
    ] {
        let found = results(&[RESULTS], CallConvention::SysvAmd64, name);
        assert_eq!(found, [expected], "{name}");
    }
}

/// The same for AArch64: `fmov d0, d1; mov x0, x1; ret`, and with a later
/// read of X0.
#[test]
fn a_value_in_x0_beside_the_number_is_part_of_the_result() {
    use crate::decompile::ssa_build::tests::{function, instruction, read, write};

    for (last, expected) in [("x0", Left::Other), ("x5", Left::Scalar(FloatLane::Double))] {
        let mut number = write("v0", read("v1"));
        if let Effect::Write {
            destination: Location::Register { slice },
            value: Value::Read { location },
            ..
        } = &mut number
        {
            slice.bits = 64;
            if let Location::Register { slice } = location.as_mut() {
                slice.bits = 64;
            }
        }
        let ir = function(vec![crate::ir::IrBlock {
            start: 0,
            successors: Vec::new(),
            instructions: vec![
                instruction(0, LiftStatus::Exact, vec![number]),
                instruction(1, LiftStatus::Exact, vec![write("x0", read("x1"))]),
                instruction(2, LiftStatus::Exact, vec![write(last, read("x0"))]),
                instruction(
                    3,
                    LiftStatus::Exact,
                    vec![Effect::Return { stack_pop_bytes: 0 }],
                ),
            ],
        }]);
        assert_eq!(last_written(&ir, CallConvention::Aapcs64), expected);
    }
}

/// A return with these states in the first two slots and the integer return
/// register, where the function wrote `left` last.
fn returned(first: u8, second: u8, integer: u8, left: Left) -> Flow {
    let mut state: Slots = [ENTRY; HELD];
    (state[0], state[1], state[INTEGER]) = (first, second, integer);
    let mut flow = Flow {
        left,
        ..Flow::default()
    };
    flow.leave(&state, None);
    flow
}

/// What the states of the registers at the returns say. A write nothing
/// reads is a result, since a compiler drops one that is none.
#[test]
fn an_unread_write_is_a_result() {
    const LEFT: u8 = WRITTEN | UNREAD;
    const TEMPORARY: u8 = WRITTEN | READ;
    let double = Left::Scalar(FloatLane::Double);
    for (first, second, integer, left, expected) in [
        (LEFT, ENTRY, ENTRY, double, DOUBLE),
        // The integer register does not matter here (`leaves_integer` has
        // looked at the code), nor a second register that was read again.
        (LEFT, TEMPORARY, LEFT, double, DOUBLE),
        (LEFT, LEFT, ENTRY, double, FloatResult::Two),
        // Two returns that disagree about the second one.
        (LEFT, LEFT | ENTRY, ENTRY, double, FloatResult::Open),
        // As received at some return, or read again.
        (LEFT | ENTRY, ENTRY, ENTRY, double, FloatResult::Open),
        (LEFT | READ, ENTRY, ENTRY, double, FloatResult::Open),
        (ENTRY, ENTRY, LEFT, Left::Other, FloatResult::No),
        (ENTRY | READ, ENTRY, LEFT, Left::Other, FloatResult::No),
        (TEMPORARY, ENTRY, LEFT, Left::Other, FloatResult::No),
        // The integer register was part of the computation alone.
        (
            TEMPORARY,
            ENTRY,
            WRITTEN | MOVED,
            Left::Other,
            FloatResult::Open,
        ),
        (OTHER, ENTRY, ENTRY, Left::Other, FloatResult::Open),
        // A vector, and registers cleared before the return.
        (LEFT, ENTRY, ENTRY, Left::Other, FloatResult::Open),
        (LEFT, LEFT, LEFT, Left::Cleared, FloatResult::No),
    ] {
        let flow = returned(first, second, integer, left);
        let held = (first, second, integer, left);
        assert_eq!(flow.own_result(false), Some(expected), "{held:?}");
    }
}

/// `conj`-like code: the second number of a complex parameter is handed
/// back untouched. Only a third parameter tells it from `f(double, double)`
/// that ignores its second one.
#[test]
fn a_second_number_handed_back_is_open() {
    for (read, expected) in [(0b101, FloatResult::Open), (0b111, DOUBLE), (0b001, DOUBLE)] {
        let mut flow = returned(
            WRITTEN | UNREAD,
            ENTRY,
            ENTRY,
            Left::Scalar(FloatLane::Double),
        );
        flow.reads.read = read;
        assert_eq!(flow.own_result(false), Some(expected), "{read:#b}");
    }
}

/// Under AAPCS32 the second `float` is in S1 and the second `double` in D1,
/// which is S2 and S3.
#[test]
fn a_second_arm32_result_follows_the_width_of_the_first() {
    let of = |lane, written: &[usize]| {
        let mut state: Slots = [ENTRY; HELD];
        for &slot in written {
            state[slot] = WRITTEN | UNREAD;
        }
        let mut flow = Flow {
            left: Left::Scalar(lane),
            ..Flow::default()
        };
        flow.leave(&state, None);
        flow.own_result(true).unwrap()
    };
    assert_eq!(of(FloatLane::Float, &[0]), FLOAT);
    assert_eq!(of(FloatLane::Float, &[0, 1]), FloatResult::Two);
    assert_eq!(of(FloatLane::Double, &[0, 1]), DOUBLE);
    assert_eq!(of(FloatLane::Double, &[0, 1, 2, 3]), FloatResult::Two);
}

fn leaving(returned: u8, lane: FloatLane, tails: &[u64]) -> Option<std::sync::Arc<Flow>> {
    Some(std::sync::Arc::new(Flow {
        returned,
        left: Left::Scalar(lane),
        tails: tails.to_vec(),
        ..Flow::default()
    }))
}

/// A function that only leaves to others returns what they do; one that
/// ends in itself, through others or not, has no answer, whichever of them
/// is asked.
#[test]
fn a_function_that_leaves_to_another_returns_its_result() {
    const LEFT: u8 = WRITTEN | UNREAD;
    let double = FloatLane::Double;
    let mut bodies = |address| match address {
        1 => leaving(0, double, &[2]),
        2 => leaving(LEFT, double, &[1]),
        3 => leaving(0, double, &[4]),
        4 => leaving(0, double, &[3]),
        5 => leaving(LEFT, double, &[6]),
        6 => leaving(WRITTEN | READ, double, &[]),
        8 => leaving(0, double, &[9]),
        9 => leaving(LEFT, double, &[]),
        10 => leaving(LEFT, double, &[11]),
        11 => leaving(LEFT, FloatLane::Float, &[]),
        12 => leaving(LEFT, FloatLane::Register, &[11]),
        // A jump to an address not known.
        13 => leaving(LEFT, double, &[0]),
        // It never returns.
        14 => leaving(0, double, &[]),
        _ => None,
    };
    for (entry, expected) in [
        (1, FloatResult::Open),
        (2, FloatResult::Open),
        (3, FloatResult::Open),
        (4, FloatResult::Open),
        (5, FloatResult::Open),
        (6, FloatResult::No),
        (7, FloatResult::Open),
        (8, DOUBLE),
        (10, FloatResult::Open),
        (12, FLOAT),
        (13, FloatResult::Open),
        (14, FloatResult::No),
    ] {
        let found = float_result(entry, false, &mut bodies, &mut |_| None);
        assert_eq!(found, expected, "{entry}");
    }
    // An import answers by its declaration.
    let mut import = |address| {
        (address == 7).then_some(Reads {
            result: FloatResult::Two,
            ..Reads::default()
        })
    };
    let found = float_result(7, false, &mut bodies, &mut import);
    assert_eq!(found, FloatResult::Two);
}

/// What a call left is the result of the function where nothing read it and
/// the function called returns a floating-point value.
#[test]
fn the_result_of_a_call_is_returned() {
    const LEFT: u8 = WRITTEN | UNREAD;
    let returns = |returns: &[(u8, Option<u64>)]| {
        let mut flow = Flow {
            left: Left::Scalar(FloatLane::Double),
            ..Flow::default()
        };
        for &(held, left) in returns {
            let mut state: Slots = [OTHER; HELD];
            state[0] = held;
            flow.leave(&state, left);
        }
        Some(std::sync::Arc::new(flow))
    };
    let mut bodies = |address| match address {
        // `return g(x)`, of a function that returns a number and of one
        // that leaves the register alone.
        1 => returns(&[(OTHER, Some(10))]),
        2 => returns(&[(OTHER, Some(11))]),
        // Something read the value: it may be a temporary.
        3 => returns(&[(OTHER | READ, Some(10))]),
        // More than one function may have left it.
        4 => returns(&[(OTHER, None)]),
        // `return c ? 1.0 : g(x)`, with one return and with two.
        5 => returns(&[(LEFT | OTHER, Some(10))]),
        6 => returns(&[(LEFT, None), (OTHER, Some(10))]),
        // On one path the register is as received.
        7 => returns(&[(ENTRY, None), (OTHER, Some(10))]),
        // Two functions that return the result of each other alone.
        8 => returns(&[(OTHER, Some(9))]),
        9 => returns(&[(OTHER, Some(8))]),
        10 => returns(&[(LEFT, None)]),
        11 => returns(&[(ENTRY, None)]),
        _ => None,
    };
    for (entry, expected) in [
        (1, DOUBLE),
        (2, FloatResult::No),
        (3, FloatResult::Open),
        (4, FloatResult::Open),
        (5, DOUBLE),
        (6, DOUBLE),
        (7, FloatResult::Open),
        (8, FloatResult::Open),
        (9, FloatResult::Open),
        (12, FloatResult::Open),
    ] {
        let found = float_result(entry, false, &mut bodies, &mut |_| None);
        assert_eq!(found, expected, "{entry}");
    }
}

/// The register fields of A64 words whose effects are not modeled.
#[test]
fn an_unmodeled_vector_word_touches_the_registers_it_names() {
    // ushr d0, d0, #32; add v1.2d, v2.2d, v3.2d; fmadd d8, d1, d2, d4.
    assert_eq!(a64_vector_operands(0x7f60_0400), Some(0b1));
    assert_eq!(a64_vector_operands(0x4ee3_8441), Some(0b1110));
    assert_eq!(a64_vector_operands(0x1f42_1028), Some(0b1_0110));
    // tbl v0.16b, {v1.16b, v2.16b}, v3.16b; add x0, x1, x2.
    assert_eq!(a64_vector_operands(0x4e03_2020), None);
    assert_eq!(a64_vector_operands(0x8b02_0020), None);
}

/// The V register each of those words writes.
#[test]
fn an_unmodeled_vector_word_writes_one_register() {
    for (word, expected) in [
        (0x6f03_f606, Some(6)), // fmov v6.2d, #1.0
        (0x4ee3_8441, Some(1)), // add v1.2d, v2.2d, v3.2d
        (0x1f42_1028, Some(8)), // fmadd d8, d1, d2, d4
        (0x1e61_4842, Some(2)), // fmax d2, d2, d1
        (0x9e67_0001, Some(1)), // fmov d1, x0
        (0x1e42_e001, Some(1)), // scvtf d1, w0, #8
        (0x9e66_0020, None),    // fmov x0, d1
        (0x1e58_f820, None),    // fcvtzs w0, d1, #2
        (0x1e62_2020, None),    // fcmp d1, d2
        (0x1e62_1424, None),    // fccmp d1, d2, #4, ne
        (0x4e08_3c20, None),    // mov x0, v1.d[0]
    ] {
        assert_eq!(a64_vector_destination(word), expected, "{word:#x}");
    }
}

/// `add v1.2d, v2.2d, v3.2d` is not modeled: what is read from V1 after it
/// is the sum, and no parameter. V2 is one, which the later read shows.
#[test]
fn a_register_an_unmodeled_word_writes_is_not_read_after_it() {
    use crate::decompile::ssa_build::tests::{function, instruction, read, write};

    let mut add = instruction(
        0,
        LiftStatus::Opaque,
        vec![Effect::Opaque {
            reason: "not modeled".to_owned(),
        }],
    );
    add.size = 4;
    add.bytes = "4184e34e".into();
    let ir = function(vec![crate::ir::IrBlock {
        start: 0,
        successors: Vec::new(),
        instructions: vec![
            add,
            instruction(4, LiftStatus::Exact, vec![write("v0", read("v1"))]),
            instruction(5, LiftStatus::Exact, vec![write("v5", read("v2"))]),
        ],
    }]);
    let found = flow(&ir, CallConvention::Aapcs64, true, &|_| false).unwrap();
    assert_eq!(found.reads.read, 0b100);
    // The addition itself may read V1 and V3.
    assert_eq!(found.reads.open & 0b1110, 0b1010);
}

/// Unmodeled ARM32 instructions that leave the VFP registers alone, those
/// that may leave the function, and some that are neither.
#[test]
fn an_unmodeled_core_instruction_leaves_the_vector_registers() {
    use Plain::{Core, Jump, Return};
    let of = |bytes: &str, thumb| {
        let instruction = InstructionIr {
            address: 0x1000,
            size: bytes.len() as u32 / 2,
            bytes: bytes.into(),
            status: LiftStatus::Opaque,
            effects: Vec::new(),
            pe_import: None,
        };
        plain(&instruction, thumb)
    };
    for (bytes, expected) in [
        ("013090e1", Some(Core)),   // orrs r3, r0, r1
        ("f81f47e3", Some(Core)),   // movt r1, #0x7ff8
        ("11348201", Some(Core)),   // orreq r3, r2, r1, lsl r4
        ("f000f0e7", Some(Core)),   // udf #0
        ("1eff2f01", Some(Return)), // bxeq lr
        ("7080bd18", Some(Return)), // popne {r4, r5, r6, pc}
        ("04f09de4", Some(Return)), // pop {pc}
        ("0ef0a0e1", Some(Return)), // mov pc, lr
        ("03f0a0e1", Some(Jump)),   // mov pc, r3
        ("03f18f90", Some(Jump)),   // addls pc, pc, r3, lsl #2
        ("e4f0bce5", Some(Jump)),   // ldr pc, [ip, #228]!
        ("13ff2fe1", Some(Jump)),   // bx r3
        ("410bb0ee", None),         // vmov.f64 d0, d1
        ("000000eb", None),         // bl
        ("33ff2fe1", None),         // blx r3
        ("00000fef", None),         // svc
    ] {
        assert_eq!(of(bytes, false), expected, "{bytes}");
    }
    for (bytes, expected) in [
        ("50ea0103", Some(Core)),   // orrs.w r3, r0, r1
        ("6d41", Some(Core)),       // adcs r5, r5
        ("7047", Some(Return)),     // bx lr
        ("bde8f081", Some(Return)), // pop.w {r4-r8, pc}
        ("5df804fb", Some(Return)), // ldr.w pc, [sp], #4
        ("10bd", Some(Return)),     // pop {r4, pc}
        ("7847", Some(Jump)),       // bx pc
        ("9f46", Some(Jump)),       // mov pc, r3
        ("dfe800f0", Some(Jump)),   // tbb [pc, r0]
        ("9847", None),             // blx r3
        ("30ee010b", None),         // vadd.f64 d0, d0, d1
        ("00f000f8", None),         // bl
    ] {
        assert_eq!(of(bytes, true), expected, "{bytes}");
    }
}

/// Paths that join in any order, any number of times, settle: what a call
/// left is known only where it is the same call on each.
#[test]
fn joined_paths_settle() {
    let side = |held, left| Side {
        held: [held; HELD],
        valued: 0,
        left,
    };
    let paths = [
        side(ENTRY, None),
        side(WRITTEN, Some(1)),
        side(WRITTEN, Some(2)),
        side(OTHER, Some(1)),
    ];
    let first = paths
        .iter()
        .fold(Side::UNREACHED, |all, &path| all.join(path));
    assert_eq!(first, side(ENTRY | WRITTEN | OTHER, Some(1)));
    for path in paths {
        assert_eq!(first.join(path), first);
        assert_eq!(path.join(first), first);
    }
    let other = first.join(side(OTHER, Some(2)));
    assert_eq!(other.left, None);
    assert_eq!(other.join(side(OTHER, Some(1))), other);
}

/// `f(a, b)` calls `g(b)`; its prologue may grow the stack, for which it
/// stores its arguments, and starts again. The entry holds what the caller
/// passed on that path too, and the growth call is no call of the function.
#[test]
fn a_go_restart_leaves_the_arguments_as_received() {
    use crate::decompile::ssa_build::tests::{
        based, block, branch, call, function, load, read, store, write,
    };
    use crate::ir::Aarch64Condition;

    let go = CallConvention::GoInternalArm64;
    for growth in [
        CallConvention::GoMorestackArm64,
        CallConvention::GoUnresolved,
    ] {
        let ir = function(vec![
            block(
                0,
                &[0x20, 8],
                vec![Effect::Aarch64Branch {
                    target: 0x20,
                    condition: Aarch64Condition::Zero {
                        value: read("x16"),
                        negate: false,
                    },
                }],
            ),
            block(
                8,
                &[],
                vec![
                    write("v0", read("v1")),
                    call(CallConvention::GoWriteBarrierArm64, Some(10)),
                    call(go, Some(11)),
                    Effect::RegisterReturn {
                        target: read("x30"),
                    },
                ],
            ),
            block(
                0x20,
                &[0],
                vec![
                    store(based("sp", 8), read("v0")),
                    store(based("sp", 16), read("v1")),
                    call(growth, Some(0x23)),
                    write("v0", load(based("sp", 8))),
                    write("v1", load(based("sp", 16))),
                    branch(0, None),
                ],
            ),
        ]);
        let found = flow(&ir, go, true, &|_| false).unwrap();
        assert_eq!((found.reads.read, found.reads.double), (0b11, 0b11));
        assert_eq!(found.reads.open, 0);
        // The call takes what the function wrote, and may take V1 to V15.
        assert_eq!(found.forwarded, [(0x9000, 0xfffe)]);
        assert_eq!(found.sites.keys().copied().collect::<Vec<_>>(), [10]);
        let site = found.sites[&10];
        assert_eq!((site.written, site.mixed, site.read), (1, 0, 0b10));
        assert_eq!(site.left, None);
    }
}

/// `vmov s10, r0; vcvt.f64.s32 d5, d5, #2` converts the integer in the low
/// word of D5: S11 is no parameter.
#[test]
fn a_fixed_point_conversion_reads_the_low_word() {
    use crate::decompile::ssa_build::tests::{read_bits, slice};

    let read = |bits, op| {
        let effect = Effect::Arm32Float {
            op,
            bits: 64,
            fixed_bits: Some(32),
            fraction_bits: Some(2),
            operands: vec![read_bits("arm_d5", bits)],
            destination: Some(slice("arm_d5", 0, 64)),
        };
        let names = registers(CallConvention::Aapcs32Vfp).unwrap();
        let mut slots = 0;
        assert!(accesses(
            &effect,
            crate::ir::IR_SCHEMA_VERSION,
            &mut |root, low, bits, _| {
                slots |= access_slots(names, true, root, low, bits).map_or(0, |found| found.0);
            },
            &mut |_, _, _, _| {},
        ));
        slots
    };
    assert_eq!(read(64, Arm32FloatOp::FromSignedFixed), 1 << 10);
    assert_eq!(read(64, Arm32FloatOp::FromUnsignedFixed), 1 << 10);
    // To an integer the whole D register is read.
    assert_eq!(read(64, Arm32FloatOp::ToSignedFixed), 3 << 10);
}

/// `fmov x12, d0` copies the bits of whatever D0 holds, so the caller's own
/// write gives the width. Any other read settles it: Go's `ftoa64` stores D0
/// before it grows the stack.
#[test]
fn a_copy_gives_a_width_only_where_nothing_else_does() {
    use crate::decompile::ssa_build::tests::{based, block, function, read, store, write};

    let copy = write("x12", read("v0"));
    let spill = store(based("sp", 8), read("v0"));
    for (effects, single) in [(vec![copy.clone()], 1), (vec![copy, spill], 0)] {
        let ir = function(vec![block(0, &[], effects)]);
        let found = flow(&ir, CallConvention::Aapcs64, true, &|_| false).unwrap();
        assert_eq!((found.reads.read, found.reads.double), (1, 1));
        assert_eq!(found.reads.single, single);
    }
}

/// A register that carries 16 bytes from one place to another holds nothing
/// for the call behind it, but only where every path brings such bytes,
/// stores them whole and nothing reads them as a value.
#[test]
fn a_register_that_carries_bytes_is_told_from_a_value() {
    use crate::decompile::ssa_build::tests::{
        based, block, call, constant, function, location, memory, read, read_bits, store, write,
    };

    const CALL: u64 = 0x40;
    let whole = |root: &str, value| Effect::Write {
        destination: location(root, 0, 128),
        value,
        zero_extend_upper: false,
    };
    let from = |at, bits| Value::Read {
        location: Box::new(memory(based("x1", at), bits)),
    };
    // ldr q0, [x1]
    let loaded = || whole("v0", from(0, 128));
    // str q0, [sp]
    let stored = |root: &str, at| Effect::Write {
        destination: memory(based("sp", at), 128),
        value: read_bits(root, 128),
        zero_extend_upper: false,
    };
    let cleared = || {
        whole(
            "v0",
            Value::RepeatLane {
                value: Box::new(constant(0)),
                bits: 128,
                lane_bits: 64,
            },
        )
    };
    let narrow = |value| Value::Extend {
        value: Box::new(value),
        bits: 128,
        signed: false,
    };
    let site = |blocks: Vec<(u64, &[u64], Vec<Effect>)>| {
        let mut blocks: Vec<_> = blocks
            .into_iter()
            .map(|(start, next, effects)| block(start, next, effects))
            .collect();
        blocks.push(block(
            CALL,
            &[],
            vec![call(CallConvention::Aapcs64, Some(CALL + 1))],
        ));
        let ir = function(blocks);
        flow(&ir, CallConvention::Aapcs64, true, &|_| false)
            .unwrap()
            .sites[&CALL]
    };
    let straight = |effects| site(vec![(0, &[CALL], effects)]);

    // ldp q0, q1, [x1]; stp q0, q1, [sp]
    let pair = straight(vec![
        loaded(),
        whole("v1", from(16, 128)),
        Effect::StorePair {
            address: based("sp", 0),
            element_bits: 128,
            first: read_bits("v0", 128),
            second: Box::new(read_bits("v1", 128)),
        },
    ]);
    assert_eq!((pair.written, pair.carried), (0b11, 0b11));
    // movi v0.2d, #0; stp q0, q0, [sp]
    let zero = straight(vec![cleared(), stored("v0", 0), stored("v0", 16)]);
    assert_eq!((zero.written, zero.carried), (1, 1));

    for (name, effects) in [
        ("never stored", vec![loaded()]),
        (
            "ldr d0",
            vec![whole("v0", narrow(from(0, 64))), stored("v0", 0)],
        ),
        (
            "movi d0, #0",
            vec![whole("v0", narrow(constant(0))), stored("v0", 0)],
        ),
        ("str d0", vec![loaded(), store(based("sp", 0), read("v0"))]),
        (
            "fmov x9, d0 as well",
            vec![loaded(), stored("v0", 0), write("x9", read("v0"))],
        ),
        (
            "moved from v2",
            vec![whole("v0", read_bits("v2", 128)), stored("v0", 0)],
        ),
    ] {
        let found = straight(effects);
        assert_eq!((found.written, found.carried), (1, 0), "{name}");
    }

    // Loaded on one path only: the other brings what the function received.
    let received = site(vec![
        (0, &[8, CALL], vec![write("x9", constant(1))]),
        (8, &[CALL], vec![loaded(), stored("v0", 0)]),
    ]);
    assert_eq!((received.written, received.carried), (1, 0));
    // Or what an earlier call left.
    let left = site(vec![
        (0, &[8, 0x20], vec![write("x9", constant(1))]),
        (8, &[CALL], vec![loaded(), stored("v0", 0)]),
        (
            0x20,
            &[CALL],
            vec![call(CallConvention::Aapcs64, Some(0x21))],
        ),
    ]);
    assert_eq!((left.mixed, left.carried), (1, 0));
    // Stored on one path only.
    let kept = site(vec![
        (0, &[8, CALL], vec![loaded()]),
        (8, &[CALL], vec![stored("v0", 0)]),
    ]);
    assert_eq!((kept.written, kept.carried), (1, 0));
    // Read as a number where the call is not reached.
    let number = site(vec![
        (0, &[8, CALL], vec![loaded(), stored("v0", 0)]),
        (8, &[], vec![write("x9", read("v0"))]),
    ]);
    assert_eq!((number.written, number.carried), (1, 0));
    // Two loads, one on each path.
    let both = site(vec![
        (0, &[8, 0x20], vec![write("x9", constant(1))]),
        (8, &[CALL], vec![loaded(), stored("v0", 0)]),
        (0x20, &[CALL], vec![cleared(), stored("v0", 16)]),
    ]);
    assert_eq!((both.written, both.carried), (1, 1));
}
