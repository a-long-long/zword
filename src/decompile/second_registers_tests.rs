use std::collections::BTreeMap;

use super::*;

/// The answer for the A32 code at `entry`. Asked as Thumb code, no body is
/// known.
fn of(bodies: &[(u64, OwnCode)], entry: u64) -> AfterCall {
    let bodies: BTreeMap<u64, OwnCode> = bodies.iter().cloned().collect();
    resolve((entry, ArmMode::Arm), |(address, mode)| {
        let body = bodies.get(&address).filter(|_| mode == ArmMode::Arm);
        body.cloned().unwrap_or(OwnCode::Unsettled)
    })
}

fn hands(callees: &[u64]) -> OwnCode {
    let starts = callees.iter().map(|&callee| (callee, ArmMode::Arm));
    OwnCode::Hands(starts.collect())
}

/// One address in both instruction sets is two bodies.
#[test]
fn a_body_is_an_address_and_an_instruction_set() {
    let mut asked = Vec::new();
    let answer = resolve((8, ArmMode::Arm), |start| {
        asked.push(start);
        match start {
            (8, ArmMode::Arm) => OwnCode::Hands(vec![(8, ArmMode::Thumb)]),
            _ => OwnCode::GivenUp,
        }
    });
    assert_eq!(answer, AfterCall::GivenUp);
    assert_eq!(asked, [(8, ArmMode::Arm), (8, ArmMode::Thumb)]);
}

#[test]
fn a_register_is_kept_only_where_every_body_is_known_and_none_writes_it() {
    use AfterCall::{GivenUp, Kept, Unsettled};
    assert_eq!(of(&[(1, hands(&[]))], 1), Kept);
    assert_eq!(of(&[(1, OwnCode::GivenUp)], 1), GivenUp);
    assert_eq!(of(&[], 1), Unsettled);
    let below = |last| {
        [
            (1, hands(&[2, 3])),
            (2, hands(&[4])),
            (3, hands(&[])),
            (4, last),
        ]
    };
    assert_eq!(of(&below(hands(&[])), 1), Kept);
    assert_eq!(of(&below(OwnCode::GivenUp), 1), GivenUp);
    assert_eq!(of(&below(OwnCode::Unsettled), 1), Unsettled);
    // A write that is seen settles it whatever else is unknown.
    let both = [
        (1, hands(&[2, 3])),
        (2, OwnCode::Unsettled),
        (3, OwnCode::GivenUp),
    ];
    assert_eq!(of(&both, 1), GivenUp);
}

/// Every member of a cycle gets the answer of the whole cycle, whichever is
/// asked about.
#[test]
fn a_call_cycle_has_one_answer() {
    for (last, expected) in [
        (hands(&[1]), AfterCall::Kept),
        (OwnCode::GivenUp, AfterCall::GivenUp),
        (OwnCode::Unsettled, AfterCall::Unsettled),
    ] {
        let bodies = [
            (1, hands(&[1, 2])),
            (2, hands(&[1, 3])),
            (3, hands(&[1, 4])),
            (4, last),
        ];
        for entry in 1..=3 {
            assert_eq!(of(&bodies, entry), expected, "{entry}");
        }
    }
}

#[test]
fn a_chain_past_the_bound_is_not_settled() {
    let chain = |length: u64| {
        resolve((0, ArmMode::Arm), |(address, mode)| {
            let next = (address + 1 < length).then_some((address + 1, mode));
            OwnCode::Hands(next.into_iter().collect())
        })
    };
    assert_eq!(chain(MAX_BODIES as u64), AfterCall::Kept);
    assert_eq!(chain(MAX_BODIES as u64 + 1), AfterCall::Unsettled);
}

#[test]
fn the_recorded_codes_are_distinct_and_read_back() {
    let mut codes = Vec::new();
    for first_after in [AfterCall::Unsettled, AfterCall::Kept, AfterCall::GivenUp] {
        for (first_read, unread) in [(false, false), (false, true), (true, false), (true, true)] {
            for after in [AfterCall::Kept, AfterCall::GivenUp, AfterCall::Unsettled] {
                let answer = SecondRegister {
                    after,
                    unread,
                    first_read,
                    first_after,
                };
                assert_eq!(SecondRegister::from_code(answer.code()), Some(answer));
                codes.push(answer.code());
            }
        }
    }
    assert_eq!(codes, (4..40).collect::<Vec<_>>());
    for code in (0..=3).chain([40, 255]) {
        assert_eq!(SecondRegister::from_code(code), None);
    }
}

/// The register is unread only where each function it is passed on to leaves
/// it unread as well; a cycle adds nothing.
#[test]
fn a_register_is_unread_only_where_nobody_it_is_passed_to_reads_it() {
    let start = |address: u64| (address, ArmMode::Thumb);
    let unread = |bodies: &[(u64, Option<&[u64]>)]| {
        resolve_unread(start(1), |(address, mode)| {
            assert_eq!(mode, ArmMode::Thumb);
            let body = bodies.iter().find(|(at, _)| *at == address);
            let next = body.and_then(|(_, next)| *next)?;
            Some(next.iter().copied().map(start).collect())
        })
    };
    assert!(unread(&[(1, Some(&[]))]));
    assert!(!unread(&[(1, None)]));
    assert!(!unread(&[]));
    assert!(unread(&[
        (1, Some(&[2, 3])),
        (2, Some(&[1])),
        (3, Some(&[]))
    ]));
    assert!(!unread(&[(1, Some(&[2, 3])), (2, Some(&[1])), (3, None)]));
    let chain = |length: u64| {
        resolve_unread(start(0), |(address, mode)| {
            let next = (address + 1 < length).then_some((address + 1, mode));
            Some(next.into_iter().collect())
        })
    };
    assert!(chain(MAX_BODIES as u64));
    assert!(!chain(MAX_BODIES as u64 + 1));
}

/// One function that reads what stands in R0 is enough, also where another one
/// goes on to it with the value in place; a cycle adds nothing.
#[test]
fn the_first_register_is_read_where_one_function_on_the_way_reads_it() {
    let start = |address: u64| (address, ArmMode::Arm);
    let read = |bodies: &[(u64, Option<&[u64]>)]| {
        resolve_first(start(1), |(address, _)| {
            let body = bodies.iter().find(|(at, _)| *at == address);
            match body.and_then(|(_, next)| *next) {
                Some(next) => OnFirst::GoesOn(next.iter().copied().map(start).collect()),
                None => OnFirst::Reads,
            }
        })
    };
    assert!(read(&[(1, None)]));
    assert!(!read(&[(1, Some(&[]))]));
    assert!(!read(&[(1, Some(&[2])), (2, Some(&[1]))]));
    assert!(read(&[(1, Some(&[3, 2])), (2, Some(&[1])), (3, None)]));
    let chain = |length: u64| {
        resolve_first(start(0), |(address, mode)| {
            if address == length {
                OnFirst::Reads
            } else {
                OnFirst::GoesOn(vec![(address + 1, mode)])
            }
        })
    };
    assert!(chain(MAX_BODIES as u64 - 1));
    assert!(!chain(MAX_BODIES as u64));
}

/// A straight run of calls that keep the register, with one read at its end,
/// and the same run in a loop of two blocks: each call is asked about once and
/// no block is walked more than twice.
#[test]
fn a_long_run_of_calls_is_asked_about_once_each() {
    const CALLS: usize = 4000;
    let run = || (0..CALLS).map(|position| (position, Step::Calls));
    let read = (CALLS, Step::Reads);
    // Blocks, edges by the block they lead to, and the calls behind which
    // nothing is read.
    let straight = (vec![run().chain([read]).collect::<Steps>()], vec![]);
    let around = (
        vec![run().collect(), run().chain([read]).collect()],
        vec![(1, 0), (0, 1)],
    );
    let backwards = (
        vec![vec![(0, Step::Reads)], run().collect(), run().collect()],
        vec![(1, 0), (2, 1)],
    );
    for (mut blocks, edges) in [straight, around, backwards] {
        let calls = |blocks: &[Steps], step: Step| {
            let steps = blocks.iter().flatten();
            steps.filter(|(_, found)| *found == step).count()
        };
        let (total, all) = (blocks.iter().map(Vec::len).sum::<usize>(), blocks.clone());
        let mut asked = BTreeSet::new();
        let walked = ask_from_reads(&mut blocks, &edges, |block, position| {
            assert!(asked.insert((block, position)));
            true
        });
        assert!(walked <= 2 * total, "{walked} of {total}");
        assert_eq!(asked.len(), calls(&all, Step::Calls));
        assert_eq!(calls(&blocks, Step::Keeps), asked.len());

        // The last call does not keep it: no other is asked about.
        let mut blocks = all;
        let mut asked = 0;
        ask_from_reads(&mut blocks, &edges, |_, _| {
            asked += 1;
            false
        });
        assert_eq!(asked, 1);
    }
}

/// A write ends the way back, and so does a call that nobody can ask about;
/// a read on one of two paths is enough.
#[test]
fn the_question_goes_back_to_the_last_write() {
    use Step::{Calls, Reads, Writes};
    // 0 goes on to 1, which reads, and to 2, which writes; both end in 3.
    let blocks = || {
        vec![
            vec![(0, Calls), (1, Writes), (2, Calls)],
            vec![(0, Reads), (1, Calls)],
            vec![(0, Writes), (1, Calls)],
            vec![(4, Calls)],
        ]
    };
    let edges = [(0, 1), (0, 2), (1, 3), (2, 3)];
    let asked = |blocks: &mut [Steps]| {
        let mut asked = Vec::new();
        ask_from_reads(blocks, &edges, |block, position| {
            asked.push((block, position));
            true
        });
        asked.sort_unstable();
        asked
    };
    assert_eq!(asked(&mut blocks()), [(0, 2)]);
    let mut read_at_the_end = blocks();
    read_at_the_end[3].push((5, Reads));
    assert_eq!(
        asked(&mut read_at_the_end),
        [(0, 2), (1, 1), (2, 1), (3, 4)]
    );
}

/// What `by_strlen` prints when the function it calls is bound to the
/// declaration of `import`.
fn declared(import: &'static str) -> crate::decompile::Decompilation {
    use crate::decompile::calls::Prototype;
    use crate::decompile::pipeline::{GraphSideInfo, build_options, native};
    use crate::decompile::{profile, protos};
    struct Declared(&'static str);
    impl CalleeSource for Declared {
        fn prototype(&self, _callee: &Callee<'_>) -> Option<Prototype> {
            let found = protos::lookup(protos::Family::for_format("elf")?, None, self.0)?;
            Some(Prototype {
                parameters: 1,
                variadic: false,
                row: found.prototype.row_id().0,
            })
        }
        fn second_register(
            &self,
            _address: u64,
            _mode: ArmMode,
            _convention: CallConvention,
        ) -> Option<SecondRegister> {
            Some(SecondRegister {
                after: AfterCall::GivenUp,
                unread: false,
                first_read: false,
                first_after: AfterCall::GivenUp,
            })
        }
    }
    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/second_registers/second.arm");
    let image =
        crate::image::Image::open_snapshot_bytes("second.arm".as_ref(), FIXTURE.into()).unwrap();
    let symbols = image.function_symbols(1 << 10).unwrap().entries;
    let entry = symbols
        .values()
        .find(|symbol| symbol.name.as_deref() == Some("by_strlen"))
        .unwrap()
        .address;
    let limits = crate::analysis::Limits {
        max_instructions: 64,
        max_blocks: 16,
    };
    let current = crate::analysis::AnalysisProfile::Current;
    let graph =
        crate::analysis::analyze_function_with_profile(&image, entry, limits, current, None)
            .unwrap();
    let profile = profile::for_graph(profile::current(), &graph);
    let ir = crate::ir::lift_function_for_profile(&graph, profile);
    let callees = Declared(import);
    let side = GraphSideInfo::for_semantics(&graph, profile, &callees);
    native(ir, side, profile, &build_options(profile), &callees).decompilation
}

/// A declared result of 32 bits, a pointer or none has no half in R1; one of
/// 64 bits has.
#[test]
fn the_declaration_of_an_import_says_whether_it_has_a_second_half() {
    use crate::decompile::DecompilationStatus;
    for import in ["strlen", "malloc", "free"] {
        let answer = declared(import);
        let text = answer.text();
        assert!(!text.contains("__result_arm_r1()"), "{import}: {text}");
        assert_eq!(
            answer.status,
            DecompilationStatus::Partial,
            "{import}: {text}"
        );
        let reason = "the second result register is read after the call";
        let mut unknowns = answer.unknowns.iter();
        assert!(
            unknowns.any(|unknown| unknown.reason.contains(reason)),
            "{import}: {text}"
        );
    }
    let answer = declared("atoll");
    let text = answer.text();
    assert!(text.contains("__result_arm_r1()"), "{text}");
}
