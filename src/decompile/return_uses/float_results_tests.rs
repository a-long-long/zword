use super::left::{DOUBLE, SINGLE};
use super::*;
use crate::decompile::arm_vectors::Reads;
use crate::decompile::hir::PointerResult;
use crate::decompile::pipeline::{self, Context};
use crate::decompile::profile;
use crate::decompile::tail_paths_tests::{graph_of, name_tail_jumps};
use crate::image::Image;

const FIXTURE: &[u8] = include_bytes!("../../../tests/fixtures/float_results/float_results.x64");

/// No function is exported, and none has a stub.
const NONE: Links<'_> = Links {
    pairs: true,
    exported: &|_| false,
    stubs: &|_| Vec::new(),
    takes: &|_, _| None,
    returns: &|_| None,
    own: &|_| None,
    leaves: &|_, _| true,
    named: &|_| true,
    untaken: &|_, _, _| false,
};

fn index(bytes: &[u8]) -> CallerIndex {
    let image = Image::open_snapshot_bytes("float_results.x64".as_ref(), bytes.into()).unwrap();
    CallerIndex::build(&image).unwrap()
}

fn address(name: &str) -> u64 {
    Image::open_snapshot_bytes("float_results.x64".as_ref(), FIXTURE.into())
        .unwrap()
        .function_symbols(1 << 10)
        .unwrap()
        .entries
        .values()
        .find(|symbol| symbol.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

#[test]
fn the_callers_answer_for_the_function() {
    use FloatResult::{MayBeTwo, OneOf, Read, WithInteger};
    let index = index(FIXTURE);
    let mut wrong = Vec::new();
    // The functions are exported, so the answer gives the calls it is by:
    // those of the function and of the callers that hand its result on.
    for (name, expected) in [
        ("guarded", Some(OneOf(2))),
        ("guarded_below", Some(OneOf(1))),
        // One call of it, and one of its caller, which leaves both registers.
        ("guarded_inner", Some(OneOf(2))),
        ("guarded_unknown", Some(Read)),
        ("guarded_both", Some(MayBeTwo)),
        ("guarded_status", Some(OneOf(1))),
        ("rounded", None),
        ("read_both", Some(Read)),
        ("merged_only", None),
        ("zeroed", None),
        ("on_one_path", None),
        ("by_switch", None),
        ("unread", None),
        // A value of the function's own in RAX, which no caller reads.
        ("measured_value", Some(WithInteger)),
        ("measured_value_inner", Some(WithInteger)),
        ("counted_value", Some(WithInteger)),
        ("counted_value_inner", Some(WithInteger)),
        ("measured_zero", Some(WithInteger)),
        ("measured_count", None),
        ("counted_count_inner", None),
        ("measured_pair", Some(Read)),
        ("counted_pair_inner", Some(Read)),
        ("traced", Some(OneOf(1))),
        // Its caller hands it to a function of the image that takes it.
        ("guarded_sunk", Some(OneOf(1))),
        ("guarded_far", Some(OneOf(1))),
        // Its caller returns another result in RAX, and XMM0 as it is.
        ("guarded_alone", Some(OneOf(1))),
        ("clears_and_hands_on", Some(WithInteger)),
        // More calls than are looked at: the question is open, not gone.
        ("many", Some(Read)),
        // 48 of its own, 24 of each of six rungs, one of each of the last two.
        ("ladder", Some(OneOf(194))),
    ] {
        let answer = index.float_result(address(name), Shown::Integer, &NONE);
        if answer != expected {
            wrong.push(format!("{name}: {answer:?}, not {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A caller that leaves RAX as it is may return it to other modules. One that
/// hands both registers on is judged by its callers here, as the function is.
#[test]
fn an_exported_caller_that_leaves_rax_settles_nothing() {
    // `stores_inner` (`push rbx; mov esi, 5; mov rbx, rdi; call`) with
    // `addsd xmm0, [rbx+16]` for `movsd [rbx+16], xmm0`: it reads XMM0 as
    // before, and leaves RAX alone.
    let mut adds = FIXTURE.to_vec();
    let start = [0x53, 0xbe, 5, 0, 0, 0, 0x48, 0x89, 0xfb, 0xe8];
    let at = adds.windows(start.len()).position(|bytes| bytes == start);
    let store = at.unwrap() + start.len() + 4;
    assert_eq!(adds[store..store + 5], [0xf2, 0x0f, 0x11, 0x43, 0x10]);
    adds[store + 2] = 0x58;
    let (index, adds) = (index(FIXTURE), index(&adds));
    let inner = address("guarded_inner");
    assert_eq!(
        adds.float_result(inner, Shown::Integer, &NONE),
        Some(FloatResult::OneOf(1))
    );
    let caller = address("stores_inner");
    let links = Links {
        exported: &|entry| entry == caller,
        ..NONE
    };
    assert_eq!(
        adds.float_result(inner, Shown::Integer, &links),
        Some(FloatResult::Read)
    );
    for (name, caller, expected) in [
        // No call of it, and one of the caller, which jumps to it.
        (
            "guarded_below",
            "hands_guarded_on",
            Some(FloatResult::OneOf(1)),
        ),
        ("guarded_inner", "stores_inner", Some(FloatResult::OneOf(2))),
    ] {
        let caller = address(caller);
        let links = Links {
            exported: &|entry| entry == caller,
            ..NONE
        };
        assert_eq!(
            index.float_result(address(name), Shown::Integer, &links),
            expected,
            "{name}"
        );
    }
}

/// A stub of the function is another address its callers use.
#[test]
fn a_call_of_a_stub_counts_as_a_call_of_its_export() {
    let index = index(FIXTURE);
    let stands_for = |stub: &str, entry: &str| {
        let (stub, entry) = (address(stub), address(entry));
        let links = Links {
            stubs: &|asked| {
                if asked == entry {
                    vec![stub]
                } else {
                    Vec::new()
                }
            },
            ..NONE
        };
        index.float_result(entry, Shown::Integer, &links)
    };
    // The caller of `rounded` reads RAX.
    assert_eq!(stands_for("rounded", "guarded"), Some(FloatResult::Read));
    // Two calls of the export, and one of the function that jumps to the stub.
    assert_eq!(
        stands_for("guarded_below", "guarded"),
        Some(FloatResult::OneOf(3))
    );
}

/// Go returns an integer in RAX beside a double in XMM0. Where nothing rules
/// Go out, there is no answer.
#[test]
fn an_image_that_may_hold_go_code_has_no_answer() {
    let guarded = address("guarded");
    // No section table: `e_shoff`, then `e_shnum` and `e_shstrndx`.
    let mut stripped = FIXTURE.to_vec();
    stripped[0x28..0x30].fill(0);
    stripped[0x3c..0x40].fill(0);
    assert_eq!(
        index(&stripped).float_result(guarded, Shown::Integer, &NONE),
        None
    );
    // A Go function table that cannot be read.
    let mut damaged = FIXTURE.to_vec();
    let name = b".eh_frame_hdr\0";
    let at = damaged
        .windows(name.len())
        .position(|bytes| bytes == name)
        .unwrap();
    damaged[at..at + name.len()].copy_from_slice(b".gopclntab\0\0\0\0");
    assert_eq!(
        index(&damaged).float_result(guarded, Shown::Integer, &NONE),
        None
    );
}

/// `double f(const double *p) { return g(*p); }` for x86-64 ends in a jump to a
/// `g` that leaves a floating-point value on some paths, and nothing is known of
/// the others. The text shows the argument, which says nothing of the result.
#[test]
fn a_shown_argument_does_not_settle_the_result_of_the_jump() {
    struct Leads;

    impl CalleeSource for Leads {
        fn argument_reads(&self, _: u64, _: CallConvention) -> Option<u32> {
            Some(0)
        }

        fn closed_argument_reads(&self, _: u64, _: CallConvention) -> Option<u32> {
            Some(0)
        }

        fn float_argument_reads(&self, _: u64, _: CallConvention) -> Option<u8> {
            Some(1)
        }

        fn vector_argument_reads(&self, _: u64, _: CallConvention) -> Option<Reads> {
            Some(Reads {
                read: 1,
                double: 1,
                result: crate::decompile::arm_vectors::FloatResult::Open,
                ..Reads::default()
            })
        }

        fn float_result(&self, _: u64, asked: Shown) -> Option<FloatResult> {
            (asked == Shown::TailCall).then_some(FloatResult::SomePaths)
        }
    }

    let code: &[(&str, &str, &[u64])] = &[
        ("f20f1007", "next", &[]),     // movsd xmm0, [rdi]
        ("e9f70f0000", "branch", &[]), // jmp g
    ];
    let mut graph = graph_of("elf", "x86_64", &[(0x1000, code)]);
    name_tail_jumps(&mut graph, &[(0x1004, 0x2000)]);
    let context = Context::for_profile(profile::current());
    let output = pipeline::run_with(&graph, &context, &Leads);
    let text = output.decompilation.text();
    assert!(text.contains("return sub_2000(/*double*/ "), "{text}");
    let mut unknowns = output.decompilation.unknowns.iter();
    assert!(
        unknowns.any(|unknown| unknown.reason == "floating-point return value is not rendered"),
        "{text}"
    );
}

#[test]
fn the_recorded_codes_are_distinct_and_read_back() {
    for answer in [
        FloatResult::One,
        FloatResult::MayBeTwo,
        FloatResult::SecondAlone,
        FloatResult::Read,
        FloatResult::ReadAndSecond,
        FloatResult::WithInteger,
        FloatResult::Handed(FloatLane::Register),
        FloatResult::Handed(FloatLane::Double),
        FloatResult::Handed(FloatLane::Float),
        FloatResult::NotFollowed,
        FloatResult::Disagree,
        FloatResult::SomePaths,
    ] {
        assert_eq!(FloatResult::from_code(answer.code(), 0), Some(answer));
    }
    let mut codes = Vec::new();
    for from in [ResultOf::Pointer, ResultOf::Passed, ResultOf::Callee] {
        for all in [true, false] {
            let answer = FloatResult::OfPointer(PointerResult { from, all });
            assert_eq!(FloatResult::from_code(answer.code(), 0), Some(answer));
            codes.push(answer.code());
        }
    }
    assert_eq!(codes, [19, 20, 21, 22, 24, 25]);
    for (number, lane) in [FloatLane::Register, FloatLane::Double, FloatLane::Float]
        .into_iter()
        .enumerate()
    {
        for stored in [false, true] {
            for calls in [0, 3] {
                let answer = FloatResult::ByCallers {
                    lane,
                    stored,
                    calls,
                };
                let code = 12 + number as u8 + 3 * u8::from(stored);
                assert_eq!((answer.code(), answer.calls()), (code, calls));
                assert_eq!(FloatResult::from_code(code, calls), Some(answer));
            }
        }
    }
    let of_three = FloatResult::OneOf(3);
    assert_eq!(of_three.code(), FloatResult::OF_KNOWN_CALLS);
    assert_eq!(
        FloatResult::from_code(FloatResult::OF_KNOWN_CALLS, 3),
        Some(of_three)
    );
    // An answer by no call is none.
    for code in [0, FloatResult::OF_KNOWN_CALLS, 26] {
        assert_eq!(FloatResult::from_code(code, 0), None);
    }
}

/// A piece of a function of [`assembled`]; the numbers are functions.
#[derive(Clone, Copy)]
pub(in crate::decompile) enum Piece {
    Code(&'static [u8]),
    Call(usize),
    Jump(usize),
}
use Piece::{Call, Jump};

const START: u64 = 0x1000;

/// The index of an image of these functions, and where each starts.
pub(in crate::decompile) fn assembled(functions: &[Vec<Piece>]) -> (CallerIndex, Vec<u64>) {
    let length = |piece: &Piece| match piece {
        Piece::Code(bytes) => bytes.len() as u64,
        Call(_) | Jump(_) => 5,
    };
    let mut rows = Vec::new();
    let mut end = START;
    for function in functions {
        let start = end.next_multiple_of(16);
        end = start + function.iter().map(length).sum::<u64>();
        rows.push((start, end));
    }
    let mut bytes = Vec::new();
    for (function, &(start, _)) in functions.iter().zip(&rows) {
        bytes.resize((start - START) as usize, 0xcc);
        for piece in function {
            let (opcode, to) = match *piece {
                Piece::Code(code) => {
                    bytes.extend_from_slice(code);
                    continue;
                }
                Call(to) => (0xe8, to),
                Jump(to) => (0xe9, to),
            };
            let next = START + bytes.len() as u64 + 5;
            bytes.push(opcode);
            bytes.extend((rows[to].0.wrapping_sub(next) as u32).to_le_bytes());
        }
    }
    let mut index = CallerIndex::scan(vec![(START, bytes)], &[], None, START);
    index.functions = rows.clone();
    index.no_go = true;
    (index, rows.into_iter().map(|(start, _)| start).collect())
}

/// `mov rax, [rdi]; movsd xmm0, [rax+8]; addsd xmm0, xmm0; ret`: a value in
/// XMM0, and one in RAX that the function has used.
const BOTH: Piece = Piece::Code(&[
    0x48, 0x8b, 0x07, 0xf2, 0x0f, 0x10, 0x40, 0x08, 0xf2, 0x0f, 0x58, 0xc0, 0xc3,
]);
/// `push rbx` and `pop rbx; ret`.
const ENTER: Piece = Piece::Code(&[0x53]);
const LEAVE: Piece = Piece::Code(&[0x5b, 0xc3]);
/// `mov eax, 1`.
const ANSWER: Piece = Piece::Code(&[0xb8, 1, 0, 0, 0]);
/// `movsd [rbx+24], xmm0` and `mov [rbx+16], rax`.
const STORE_XMM0: Piece = Piece::Code(&[0xf2, 0x0f, 0x11, 0x43, 0x18]);
const STORE_RAX: Piece = Piece::Code(&[0x48, 0x89, 0x43, 0x10]);
/// `jmp [rbx+rcx*8]`.
const SWITCH: Piece = Piece::Code(&[0xff, 0x24, 0xcb]);
const RET: Piece = Piece::Code(&[0xc3]);

/// Past the calls that are looked at nothing shows that RAX is not read, so
/// the function never gets the floating-point result then.
#[test]
fn past_the_bound_the_question_stays_open() {
    // Five functions hand the result of the first one on, and are called
    // `calls` times less the five; the last call may read RAX.
    let answer = |calls: usize, last_reads_rax: bool| {
        let mut functions = vec![vec![BOTH]];
        functions.extend((0..5).map(|_| vec![ENTER, Call(0), LEAVE]));
        let above = calls - 5;
        for by in 0..5 {
            let own = above / 5 + usize::from(by < above % 5);
            assert!(own <= MAX_CALL_SITES);
            let mut caller = vec![ENTER];
            for call in 0..own {
                caller.extend([Call(1 + by), STORE_XMM0]);
                if last_reads_rax && by == 4 && call + 1 == own {
                    caller.push(STORE_RAX);
                }
            }
            caller.extend([ANSWER, LEAVE]);
            functions.push(caller);
        }
        let (index, starts) = assembled(&functions);
        index.float_result(starts[0], Shown::Integer, &NONE)
    };
    assert_eq!(MAX_FLOAT_SITES, 256);
    assert_eq!(answer(256, false), Some(FloatResult::One));
    assert_eq!(answer(256, true), Some(FloatResult::Read));
    assert_eq!(answer(257, false), Some(FloatResult::Read));
    assert_eq!(answer(257, true), Some(FloatResult::Read));

    // The calls of one function have a bound of their own.
    let direct = |calls: usize, last_reads_rax: bool| {
        let mut caller = vec![ENTER];
        caller.extend([Call(0), STORE_XMM0].repeat(calls));
        if last_reads_rax {
            caller.push(STORE_RAX);
        }
        caller.extend([ANSWER, LEAVE]);
        let (index, starts) = assembled(&[vec![BOTH], caller]);
        index.float_result(starts[0], Shown::Integer, &NONE)
    };
    assert_eq!(direct(MAX_CALL_SITES, false), Some(FloatResult::One));
    assert_eq!(direct(MAX_CALL_SITES + 1, false), Some(FloatResult::Read));
    assert_eq!(direct(MAX_CALL_SITES + 1, true), Some(FloatResult::Read));
}

/// One caller reads XMM0. What the other does with RAX cannot be seen behind
/// a jump through a table, nor in code that is none.
#[test]
fn a_caller_that_cannot_be_read_leaves_the_question_open() {
    let reads = vec![ENTER, Call(0), STORE_XMM0, ANSWER, LEAVE];
    let answer = |other: Vec<Piece>| {
        let (index, starts) = assembled(&[vec![BOTH], reads.clone(), other]);
        index.float_result(starts[0], Shown::Integer, &NONE)
    };
    assert_eq!(
        answer(vec![ENTER, Call(0), ANSWER, LEAVE]),
        Some(FloatResult::One)
    );
    for behind in [SWITCH, Piece::Code(&[0x06])] {
        let other = vec![ENTER, Call(0), behind];
        assert_eq!(answer(other), Some(FloatResult::Read));
    }
}

/// The image does not show every caller of a function that is exported or
/// whose address is taken.
#[test]
fn an_answer_by_the_known_calls_alone_says_how_many_they_are() {
    let caller = vec![ENTER, Call(0), STORE_XMM0, Call(0), ANSWER, LEAVE];
    let (mut index, starts) = assembled(&[vec![BOTH], caller]);
    let asked = starts[0];
    let answer =
        |index: &CallerIndex, links: &Links<'_>| index.float_result(asked, Shown::Integer, links);
    assert_eq!(answer(&index, &NONE), Some(FloatResult::One));
    let links = Links {
        exported: &|entry| entry == asked,
        ..NONE
    };
    assert_eq!(answer(&index, &links), Some(FloatResult::OneOf(2)));
    index.taken = vec![asked];
    assert_eq!(answer(&index, &NONE), Some(FloatResult::OneOf(2)));
}

/// What a function called last leaves is not known where its code is longer
/// than what is followed, or stands behind too many other calls. The answer is
/// the same whatever was asked before.
#[test]
fn a_callee_that_is_not_followed_leaves_the_question_open() {
    let answers = |functions: &[Vec<Piece>], asked: &[usize]| {
        let (index, starts) = assembled(functions);
        let answer =
            |&function: &usize| index.float_result(starts[function], Shown::TailCall, &NONE);
        asked.iter().map(answer).collect::<Vec<_>>()
    };
    let double = Some(FloatResult::Handed(FloatLane::Double));
    let open = Some(FloatResult::OfPointer(PointerResult {
        from: ResultOf::Callee,
        all: true,
    }));
    let calls = |next| vec![Call(next), Piece::Code(&[0xc3])];
    let mut long = vec![calls(1)];
    long.extend((2..=MAX_BODY_STEPS + 1).map(|next| vec![Jump(next)]));
    long.push(vec![BOTH]);
    assert_eq!(answers(&long, &[0]), [open]);
    let deep = |calls_down: usize| {
        let mut functions: Vec<_> = (1..=calls_down).map(calls).collect();
        functions.push(vec![BOTH]);
        functions
    };
    assert_eq!(answers(&deep(MAX_LEAVES_DEPTH), &[0]), [double]);
    let deep = deep(MAX_LEAVES_DEPTH + 1);
    assert_eq!(answers(&deep, &[0, 1]), [open, double]);
    assert_eq!(
        answers(&deep, &[3, 2, 1, 0]),
        [double, double, double, open]
    );
}

/// Neither does the answer depend on the order where a function can end in more
/// calls than are asked about: `test edi, edi; je` over each but the last.
#[test]
fn a_function_with_too_many_last_calls_leaves_the_question_open() {
    let double = Some(FloatResult::Handed(FloatLane::Double));
    let open = Some(FloatResult::OfPointer(PointerResult {
        from: ResultOf::Callee,
        all: true,
    }));
    // The first function calls the second one last, and that one the others.
    let answers = |last_calls: usize, asked: &[usize]| {
        let below = |next: usize| 2 + next;
        let mut wide: Vec<_> = (1..last_calls)
            .flat_map(|next| [Piece::Code(&[0x85, 0xff, 0x74, 6]), Call(below(next)), RET])
            .collect();
        wide.extend([Call(below(0)), RET]);
        let mut functions = vec![vec![Call(1), RET], wide];
        functions.extend((0..last_calls).map(|_| vec![BOTH]));
        let (index, starts) = assembled(&functions);
        let answer =
            |&function: &usize| index.float_result(starts[function], Shown::TailCall, &NONE);
        asked.iter().map(answer).collect::<Vec<_>>()
    };
    let most = usize::from(left::MAX_ASKED);
    for (last_calls, expected) in [
        (most - 1, [double, double]),
        (most, [open, double]),
        (most + 1, [open, open]),
    ] {
        assert_eq!(answers(last_calls, &[0, 1]), expected, "{last_calls}");
        let [above, wide] = expected;
        assert_eq!(answers(last_calls, &[1, 0]), [wide, above], "{last_calls}");
    }
}

/// Tail calls that lead back to the function give it no type. Neither do those
/// that lead on for longer than they are followed, and the answer says that.
#[test]
fn a_tail_call_that_is_not_followed_to_a_return_gives_no_type() {
    let answer = |functions: &[Vec<Piece>]| {
        let (index, starts) = assembled(functions);
        index.float_result(starts[0], Shown::TailCall, &NONE)
    };
    let double = Some(FloatResult::Handed(FloatLane::Double));
    // Each jumps to the other.
    assert_eq!(
        answer(&[vec![Jump(1)], vec![Jump(0)]]),
        Some(FloatResult::NotFollowed)
    );
    // The same with a return in the second: `test edi, edi; je` over the jump.
    let either = vec![Piece::Code(&[0x85, 0xff, 0x74, 0x05]), Jump(0), BOTH];
    assert_eq!(answer(&[vec![Jump(1)], either]), double);
    // The bound counts instructions, the four of `BOTH` among them.
    let chain = |jumps: usize| {
        let mut functions: Vec<_> = (1..=jumps).map(|next| vec![Jump(next)]).collect();
        functions.push(vec![BOTH]);
        answer(&functions)
    };
    assert_eq!(chain(MAX_BODY_STEPS - 4), double);
    assert_eq!(
        chain(MAX_BODY_STEPS - 3),
        Some(FloatResult::OfPointer(NOT_READ))
    );
    // Where the function never comes back there is no question.
    assert_eq!(
        answer(&[vec![Jump(1)], vec![Piece::Code(&[0x0f, 0x0b])]]),
        None
    );
}

/// A compiler that sees a function which never writes XMM0 can keep a value of
/// the caller there over the call. `double id(double x) { return x; }` has the
/// same code as `void nothing(void) {}`, so neither gets a type for it.
#[test]
fn a_value_the_caller_had_in_xmm0_is_no_result() {
    let caller = vec![
        ENTER,
        // `movsd xmm0, [rbx+8]`.
        Piece::Code(&[0xf2, 0x0f, 0x10, 0x43, 0x08]),
        Call(0),
        STORE_XMM0,
        ANSWER,
        LEAVE,
    ];
    let answer = |functions: &[Vec<Piece>]| {
        let (index, starts) = assembled(functions);
        index.float_result(starts[0], Shown::Integer, &NONE)
    };
    assert_eq!(answer(&[vec![RET], caller.clone()]), None);
    // A function it calls writes the register: that is a result.
    let through = vec![ENTER, Call(2), LEAVE];
    assert_eq!(
        answer(&[through, caller, vec![BOTH]]),
        Some(FloatResult::One)
    );
}

/// What a function that ends in a jump leaves is what the code there leaves.
#[test]
fn a_tail_call_has_the_result_of_the_function_it_leads_to() {
    use FloatResult::Handed;
    let index = index(FIXTURE);
    let imports = |lane: Option<FloatLane>| {
        ["ends_in_number", "ends_in_import", "ends_in_integer"].map(|name| {
            let links = Links {
                returns: &|callee| {
                    assert!(matches!(callee, Callee::Slot(_)));
                    lane
                },
                ..NONE
            };
            index.float_result(address(name), Shown::TailCall, &links)
        })
    };
    let number = Some(Handed(FloatLane::Double));
    assert_eq!(imports(None), [number, None, None]);
    for lane in [FloatLane::Float, FloatLane::Double] {
        assert_eq!(imports(Some(lane)), [number, Some(Handed(lane)), None]);
    }
    // What a pointer leads to leaves is known from the callers.
    let by_callers = FloatResult::ByCallers {
        lane: FloatLane::Double,
        stored: false,
        calls: 1,
    };
    let unread = FloatResult::OfPointer(PointerResult {
        from: ResultOf::Pointer,
        all: true,
    });
    for (name, expected) in [
        ("ends_in_pointer", Some(by_callers)),
        ("ends_in_unread", Some(unread)),
    ] {
        let answer = index.float_result(address(name), Shown::TailCall, &NONE);
        assert_eq!(answer, expected, "{name}");
    }
}

/// A caller that returns the result can leave RAX alone on one path and write it
/// on another. Its own callers are then asked for both registers, whichever of
/// the two calls stands first.
#[test]
fn a_caller_that_hands_the_result_on_in_two_ways_is_asked_for_both() {
    // `test edi, edi; je` over the next call and what stands behind it
    let either = |behind: u8| {
        Piece::Code(match behind {
            11 => &[0x85, 0xff, 0x74, 11],
            _ => &[0x85, 0xff, 0x74, 6],
        })
    };
    let float_alone = [Call(0), ANSWER, RET];
    let both = [Call(0), RET];
    let first = [&[either(11)][..], &float_alone, &both].concat();
    let last = [&[either(6)][..], &both, &float_alone].concat();
    for hands_on in [first, last] {
        for (reads_rax, expected) in [
            (
                false,
                FloatResult::ByCallers {
                    lane: FloatLane::Double,
                    stored: true,
                    calls: 0,
                },
            ),
            (true, FloatResult::Disagree),
        ] {
            let mut caller = vec![ENTER, Call(1)];
            caller.extend(reads_rax.then_some(STORE_RAX));
            caller.extend([STORE_XMM0, ANSWER, LEAVE]);
            // `call [rdi]`
            let through = vec![Piece::Code(&[0xff, 0x17]), RET];
            let (index, starts) = assembled(&[through, hands_on.clone(), caller]);
            let answer = index.float_result(starts[0], Shown::TailCall, &NONE);
            assert_eq!(answer, Some(expected), "{reads_rax}");
        }
    }
}

fn accesses(instruction: Instruction) -> Access {
    access(&mut InstructionInfoFactory::new(), &instruction)
}

/// An operation on one lane fills the lanes above from an operand whose value
/// it does not use. That is no read of a result, whatever register it writes.
#[test]
fn the_lanes_an_operation_only_carries_over_are_no_read() {
    use iced_x86::MemoryOperand;
    use iced_x86::Register::{RAX, RBX, XMM0, XMM1, XMM2, XMM3};
    let slot = MemoryOperand::with_base(RBX);
    let mut forms = Vec::new();
    for to in [XMM0, XMM1, XMM2] {
        let three = |code| Instruction::with3(code, to, XMM0, XMM3).unwrap();
        forms.extend([
            Instruction::with3(Code::VEX_Vcvtsi2sd_xmm_xmm_rm64, to, XMM0, RAX).unwrap(),
            Instruction::with3(Code::EVEX_Vcvtsi2sd_xmm_xmm_rm64_er, to, XMM0, RAX).unwrap(),
            three(Code::VEX_Vsqrtsd_xmm_xmm_xmmm64),
            three(Code::VEX_Vcvtss2sd_xmm_xmm_xmmm32),
            three(Code::VEX_Vcvtsd2ss_xmm_xmm_xmmm64),
            three(Code::VEX_Vmovsd_xmm_xmm_xmm),
            Instruction::with4(Code::VEX_Vroundsd_xmm_xmm_xmmm64_imm8, to, XMM0, XMM3, 1).unwrap(),
            Instruction::with3(Code::VEX_Vsqrtsd_xmm_xmm_xmmm64, to, XMM0, slot).unwrap(),
        ]);
        for form in forms.drain(..) {
            let expected = Access {
                reads: 0,
                writes: bit(to),
            };
            assert_eq!(accesses(form), expected, "{form}");
        }
        // The legacy forms merge into the register they write.
        for form in [
            Instruction::with2(Code::Cvtsi2sd_xmm_rm64, to, RAX).unwrap(),
            Instruction::with2(Code::Sqrtsd_xmm_xmmm64, to, XMM3).unwrap(),
            Instruction::with2(Code::Cvtss2sd_xmm_xmmm32, to, XMM3).unwrap(),
            Instruction::with2(Code::Movsd_xmm_xmmm64, to, XMM3).unwrap(),
            Instruction::with3(Code::Roundsd_xmm_xmmm64_imm8, to, XMM3, 1).unwrap(),
        ] {
            let expected = Access {
                reads: 0,
                writes: bit(to),
            };
            assert_eq!(accesses(form), expected, "{form}");
        }
        // The value operand is read.
        for form in [
            Instruction::with3(Code::VEX_Vsqrtsd_xmm_xmm_xmmm64, to, XMM3, XMM0).unwrap(),
            Instruction::with3(Code::VEX_Vmovsd_xmm_xmm_xmm, to, XMM3, XMM0).unwrap(),
            Instruction::with4(Code::VEX_Vroundsd_xmm_xmm_xmmm64_imm8, to, XMM3, XMM0, 1).unwrap(),
            Instruction::with2(Code::Sqrtsd_xmm_xmmm64, to, XMM0).unwrap(),
        ] {
            assert_eq!(accesses(form).reads, super::XMM0, "{form}");
        }
    }
}

/// VZEROUPPER clears the upper halves; the decoder lists the lower ones.
#[test]
fn clearing_the_upper_halves_is_no_read() {
    let clears = Instruction::with(Code::VEX_Vzeroupper);
    assert_eq!(accesses(clears), Access::default());
    let clears = Instruction::with(Code::VEX_Vzeroall);
    assert_eq!(accesses(clears).writes, super::XMM0 | XMM1);
}

/// `return print("..", f(x));` ends in a jump to a variadic function, whose
/// prologue saves XMM0 only where the call says that it passes a number.
#[test]
fn the_saves_of_a_variadic_function_read_what_the_call_passes() {
    // f: cvtsi2sd xmm0, edi; mov eax, 5; ret
    let mut code = vec![0xf2, 0x0f, 0x2a, 0xc7, 0xb8, 5, 0, 0, 0, 0xc3];
    // caller: call f; mov eax, 0; jmp print
    code.extend([
        0xe8, 0xf1, 0xff, 0xff, 0xff, 0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0,
    ]);
    // print: test al, al; je +5; movaps [rsp-24], xmm0; ret
    code.extend([0x84, 0xc0, 0x74, 5, 0x0f, 0x29, 0x44, 0x24, 0xe8, 0xc3]);
    let functions = [(0x1000, 10), (0x100a, 15), (0x1019, 10)];
    let answer = |code: &[u8]| {
        let image = crate::decompile::float_look::tests::program(code, 62, &functions);
        let mut index = CallerIndex::build(&image).unwrap();
        // The unwind table says so in a real program.
        let rows = functions.iter().map(|&(start, size)| (start, start + size));
        index.set_functions(rows.collect());
        index.float_result(0x1000, Shown::Integer, &NONE)
    };
    assert_eq!(answer(&code), None);
    code[16] = 1;
    assert!(answer(&code).is_some());
}

/// The bytes behind a call are looked at by the map of an opcode, not by a list
/// of instructions.
#[test]
fn the_look_behind_a_call_knows_every_vector_map() {
    for bytes in [
        // vfmadd132sd xmm0, xmm1, [rbx]; vroundsd xmm0, xmm0, xmm0, 1;
        // roundsd xmm0, xmm0, 1; vaddsd xmm0, xmm0, xmm1;
        // vaddsd xmm16, xmm0, xmm1; movq rax, xmm0; ucomisd xmm0, xmm1.
        &[0xc4, 0xe2, 0xf1, 0x99, 0x03][..],
        &[0xc4, 0xe3, 0x79, 0x0b, 0xc0, 0x01],
        &[0x66, 0x0f, 0x3a, 0x0b, 0xc0, 0x01],
        &[0xc5, 0xfb, 0x58, 0xc1],
        &[0x62, 0xe1, 0xff, 0x08, 0x58, 0xc1],
        &[0x66, 0x48, 0x0f, 0x7e, 0xc0],
        &[0x66, 0x0f, 0x2e, 0xc1],
    ] {
        assert!(vector_instruction(bytes), "{bytes:x?}");
        let mut behind = vec![0x48, 0x89, 0xc3];
        behind.extend(bytes);
        assert!(vector_instruction(&behind), "{behind:x?}");
    }
    for bytes in [
        // mov rbx, rax; test eax, eax; movzx eax, al; sete al; jne; cpuid.
        &[0x48, 0x89, 0xc3][..],
        &[0x85, 0xc0, 0x0f, 0xb6, 0xc0],
        &[0x0f, 0x94, 0xc0],
        &[0x0f, 0x85, 0x00, 0x01, 0x00, 0x00],
        &[0x0f, 0xa2],
    ] {
        assert!(!vector_instruction(bytes), "{bytes:x?}");
    }
}

/// `xmm_results` names the width of a value by the instruction that wrote it;
/// here its name says it.
#[test]
fn the_width_of_a_value_is_that_of_its_write() {
    use iced_x86::Register::{RAX, XMM0, XMM1};
    for (code, expected) in [
        (Code::Addsd_xmm_xmmm64, DOUBLE),
        (Code::Cvtss2sd_xmm_xmmm32, DOUBLE),
        (Code::Cvtsd2ss_xmm_xmmm64, SINGLE),
        (Code::Addss_xmm_xmmm32, SINGLE),
        (Code::Movaps_xmm_xmmm128, 0),
        (Code::VEX_Vbroadcastss_xmm_m32, 0),
        (Code::Pabsd_xmm_xmmm128, 0),
        (Code::Pmaxsd_xmm_xmmm128, 0),
    ] {
        let instruction = Instruction::with2(code, XMM0, XMM1).unwrap();
        assert_eq!(width(&instruction), expected, "{instruction}");
    }
    let moved = Instruction::with2(Code::Movq_xmm_rm64, XMM0, RAX).unwrap();
    assert_eq!(width(&moved), DOUBLE);
}
