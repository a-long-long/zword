//! Results that callers hand on to callers of their own, one of which is
//! entered by a jump (`tests/fixtures/handed_on`). Earlier releases printed
//! `void` for a number, a pair or a `double` that the code behind that jump
//! uses, in a function marked complete.
//!
//! What each function returns and who reads it is the source's to say
//! (`handed_on.c`), never zword's output. `tests/fixtures/caller_gaps` is the
//! other direction: results nobody reads, and code around the calls that
//! hides it.

use std::sync::Arc;

use super::calls::CalleeSource;
use super::pair_results::{SecondResult, SecondResultView, visible_second_result};
use super::pipeline::{Context, Output, run_with};
use super::profile::{self, SemanticProfile};
use super::return_uses::{CallerIndex, UnreadResult, UnreadView, visible_unread_result};
use super::{DecompilationStatus, return_uses};
use crate::analysis::{AnalysisProfile, Limits, analyze_function_with_profile};
use crate::image::Image;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/handed_on/handed_on.x64"
);

const GAPS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/caller_gaps/caller_gaps.x64"
);

struct Fixture {
    image: Image,
    index: CallerIndex,
}

impl Fixture {
    fn open() -> Self {
        Self::of(FIXTURE)
    }

    fn of(path: &str) -> Self {
        let image = Image::open(path.as_ref()).unwrap();
        let index = CallerIndex::build(&image).unwrap();
        Self { image, index }
    }

    fn address(&self, name: &str) -> u64 {
        self.image
            .function_symbols(1 << 10)
            .unwrap()
            .entries
            .values()
            .find(|symbol| symbol.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no symbol {name}"))
            .address
    }

    fn decompile(&self, name: &str, dispatcher: &'static SemanticProfile) -> Output {
        let graph = analyze_function_with_profile(
            &self.image,
            self.address(name),
            Limits {
                max_instructions: 256,
                max_blocks: 64,
            },
            AnalysisProfile::Current,
            None,
        )
        .unwrap();
        run_with(&graph, &Context::for_profile(dispatcher), self)
    }
}

impl CalleeSource for Fixture {
    fn unread_result(&self, entry: u64) -> Option<Arc<UnreadResult>> {
        self.unread_result_viewed(entry, UnreadView::default())
    }

    fn unread_result_viewed(&self, entry: u64, view: UnreadView) -> Option<Arc<UnreadResult>> {
        visible_unread_result(self.index.unread_result(entry).map(Arc::new), view)
    }

    fn unread_result_handed_on(&self, entry: u64) -> Option<Arc<UnreadResult>> {
        self.unread_result_handed_on_viewed(entry, UnreadView::default())
    }

    fn unread_result_handed_on_viewed(
        &self,
        entry: u64,
        view: UnreadView,
    ) -> Option<Arc<UnreadResult>> {
        visible_unread_result(
            self.index.unread_result_handed_on(entry).map(Arc::new),
            view,
        )
    }

    fn second_result(&self, entry: u64, view: SecondResultView) -> Option<Arc<SecondResult>> {
        let answer = self.index.second_result_with_calls(entry);
        visible_second_result(answer.map(Arc::new), view)
    }
}

fn is_void(output: &Output, name: &str) -> bool {
    output
        .decompilation
        .text()
        .contains(&format!("void {name}("))
        || output.decompilation.text().contains("void sub_")
}

/// A result one to four callers up, where the last caller is entered by a
/// jump as well.
#[test]
fn a_result_behind_a_jump_to_a_caller_is_kept_at_every_level() {
    let fixture = Fixture::open();
    for level in 1..=4 {
        let name = format!("count{level}");
        // Without the 0.2.5 outputs the text is the one released.
        let old = fixture.decompile(&name, profile::before_outputs_025());
        assert!(is_void(&old, &name), "{}", old.decompilation.text());
        let new = fixture.decompile(&name, profile::current());
        let text = new.decompilation.text();
        assert!(!is_void(&new, &name), "{text}");
        assert!(!text.contains("return;"), "{text}");
        assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
        // The callers that hand it on keep it too.
        for caller in 1..=level {
            let caller = format!("level{level}_{caller}");
            let new = fixture.decompile(&caller, profile::current());
            assert!(!is_void(&new, &caller), "{}", new.decompilation.text());
        }
    }
    // The same chain without the jump: nobody reads the result. Only the
    // body says that there is one (`return_uses::written`).
    let answer = fixture
        .index
        .unread_result_handed_on(fixture.address("alone"))
        .unwrap();
    assert!(!answer.entered_above);
    let old = fixture.decompile("alone", profile::before_outputs_025());
    assert!(is_void(&old, "alone"), "{}", old.decompilation.text());
    let new = fixture.decompile("alone", profile::current());
    assert!(!is_void(&new, "alone"), "{}", new.decompilation.text());
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
}

/// A void function leaves in RAX what it stored. Its caller hands that on, and
/// so does each function that jumps to the caller: where all of their callers
/// overwrite RAX, nobody reads it.
#[test]
fn a_jump_to_a_caller_whose_own_callers_ignore_the_result_reads_nothing() {
    use super::return_uses::float_results::tests::Piece::{self, Call, Code, Jump};
    use super::return_uses::float_results::tests::assembled;

    const LOAD: &[u8] = &[0x48, 0x8b, 0x07]; // mov rax, [rdi]
    const STORE: &[u8] = &[0x48, 0x89, 0x47, 0x08]; // mov [rdi+8], rax
    const RET: &[u8] = &[0xc3];
    const LEFT: &[u8] = &[0x48, 0x8b, 0x07, 0x48, 0x89, 0x47, 0x08, 0xc3];
    const ENTER: Piece = Code(&[0x53]); // push rbx
    const LEAVE: Piece = Code(&[0x5b, 0xc3]); // pop rbx; ret
    const COUNT: Piece = Code(&[0xff, 0x06]); // inc dword [rsi]
    const ANSWER: Piece = Code(&[0xb8, 1, 0, 0, 0]); // mov eax, 1
    const READ: Piece = Code(&[0x48, 0x89, 0x43, 0x10]); // mov [rbx+16], rax

    struct Callers {
        index: CallerIndex,
        exported: u64,
    }

    impl CalleeSource for Callers {
        // What a profile from before the 0.2.5 outputs asks of a caller further up.
        fn unread_result_handed_on(&self, entry: u64) -> Option<Arc<UnreadResult>> {
            self.unread_result_handed_on_viewed(entry, UnreadView::default())
        }

        fn unread_result_handed_on_viewed(
            &self,
            entry: u64,
            view: UnreadView,
        ) -> Option<Arc<UnreadResult>> {
            let answer = self.index.unread_result_handed_on(entry);
            visible_unread_result(answer.map(Arc::new), view)
        }

        fn exported_entry(&self, entry: u64) -> bool {
            self.exported == entry
        }
    }

    let ignores = |callee| vec![ENTER, Call(callee), ANSWER, LEAVE];
    let reads = |callee| vec![ENTER, Call(callee), READ, ANSWER, LEAVE];
    // 0 is the function, 1 its caller, and 3 and what follows jump.
    let base = || {
        vec![
            vec![Code(LEFT)],
            vec![ENTER, Call(0), LEAVE],
            ignores(1),
            vec![COUNT, Jump(1)],
        ]
    };
    let with = |more: Vec<Vec<Piece>>| [base(), more].concat();
    // 3 and 4 jump to each other. What calls them comes behind.
    let circle = |callers: Vec<Vec<Piece>>| {
        let mut functions = base();
        functions[3] = vec![COUNT, Jump(1), COUNT, Jump(4)];
        functions.push(vec![COUNT, Jump(3)]);
        functions.extend(callers);
        functions
    };
    // Ten functions jump to 1, and `further` more to the first of these; the
    // callers of each ignore what it returns.
    let many = |further: usize| {
        let mut functions = base();
        functions.truncate(3);
        functions.extend((0..10).map(|_| vec![COUNT, Jump(1)]));
        functions.extend((0..further).map(|_| vec![COUNT, Jump(3)]));
        let last = functions.len();
        functions.extend((3..last).map(ignores));
        functions
    };
    for (name, functions, exported, asked) in [
        ("ignored", with(vec![ignores(3)]), None, Some(vec![3])),
        ("read", with(vec![ignores(3), reads(3)]), None, None),
        ("never called", base(), None, None),
        ("exported", with(vec![ignores(3)]), Some(3), Some(vec![3])),
        (
            "a jump to the jump",
            with(vec![ignores(3), vec![COUNT, Jump(3)], ignores(5)]),
            None,
            Some(vec![3, 5]),
        ),
        (
            "a jump to the jump, read",
            with(vec![ignores(3), vec![COUNT, Jump(3)], reads(5)]),
            None,
            None,
        ),
        (
            "handed on behind the jump",
            with(vec![vec![ENTER, Call(3), LEAVE], ignores(4)]),
            None,
            Some(vec![3]),
        ),
        (
            "a circle of jumps",
            circle(vec![ignores(3), ignores(4)]),
            None,
            Some(vec![3, 4]),
        ),
        (
            "a circle of jumps, read",
            circle(vec![ignores(3), reads(4)]),
            None,
            None,
        ),
        // Of 4 nothing is known but that 3 jumps there and back.
        (
            "a circle of jumps, one never called",
            circle(vec![ignores(3)]),
            None,
            None,
        ),
        ("sixteen", many(6), None, Some((3..19).collect())),
        // One more than is asked about.
        ("seventeen", many(7), None, None),
        (
            "a jump further up",
            vec![
                vec![Code(LEFT)],
                vec![ENTER, Call(0), LEAVE],
                vec![ENTER, Call(1), LEAVE],
                vec![COUNT, Jump(2)],
                ignores(2),
                ignores(3),
            ],
            None,
            Some(vec![3]),
        ),
    ] {
        let (index, starts) = assembled(&functions);
        let answer = index.unread_result_handed_on(starts[0]).expect(name);
        assert!(answer.entered_above, "{name}");
        let from = answer.entered_from.map(|entered| entered.functions);
        let expected = asked.map(|asked| asked.iter().map(|&at| starts[at]).collect::<Vec<_>>());
        assert_eq!(from, expected, "{name}");
        let exported = exported.map_or(0, |at: usize| starts[at]);
        let callers = Callers { index, exported };
        let graph = super::system_float_values_tests::graph(
            "elf",
            "x86_64",
            starts[0],
            &[(&[LOAD, STORE, RET], &[])],
        );
        let shown = |dispatcher| {
            let output = run_with(&graph, &Context::for_profile(dispatcher), &callers);
            output.decompilation.text().to_string()
        };
        let returns = |text: &str| {
            let mut lines = text.lines().map(str::trim_start);
            lines.any(|line| line.starts_with("return "))
        };
        let text = shown(profile::current());
        let void = expected.is_some() && exported == 0;
        assert_eq!(text.contains("void sub_"), void, "{name}: {text}");
        assert_eq!(returns(&text), !void, "{name}: {text}");
        let clause = "as do those of the functions that jump there (0x";
        assert_eq!(text.contains(clause), void, "{name}: {text}");
        // The text released before the jumps were looked at.
        let old = shown(profile::before_outputs_025());
        assert!(old.contains("void sub_"), "{name}: {old}");
        assert!(!old.contains("jump there"), "{name}: {old}");
    }
}

/// The second half of a pair, which `swap_low` hands on beside a first half
/// of its own.
#[test]
fn the_second_half_of_a_pair_behind_a_jump_is_not_dropped() {
    let fixture = Fixture::open();
    let old = fixture.decompile("pair", profile::before_outputs_025());
    assert!(is_void(&old, "pair"));
    let new = fixture.decompile("pair", profile::current());
    assert!(!is_void(&new, "pair"), "{}", new.decompilation.text());
    // No caller found reads it, so it is reported and not claimed.
    assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
}

/// An argument returned in XMM0 by a function that is a return alone: the
/// text says why the function is not complete.
#[test]
fn a_float_no_instruction_names_behind_a_jump_is_reported() {
    let fixture = Fixture::open();
    let old = fixture.decompile("same", profile::before_outputs_025());
    assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
    assert!(is_void(&old, "same"));
    assert!(!old.decompilation.text().contains("xmm0"));
    let new = fixture.decompile("same", profile::current());
    let text = new.decompilation.text();
    assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
    let reasons: Vec<&str> = new
        .decompilation
        .unknowns
        .iter()
        .map(|unknown| unknown.reason.as_str())
        .collect();
    assert_eq!(reasons, ["floating-point return value is not rendered"]);
    assert!(
        text.contains("xmm0 may hold a floating-point result, which is not shown"),
        "{text}"
    );
    let jump = text
        .split_once("but the jump at 0x")
        .and_then(|(_, rest)| rest.split_once(' '))
        .and_then(|(address, _)| u64::from_str_radix(address, 16).ok())
        .unwrap_or_else(|| panic!("{text}"));
    let from = fixture.address("jump_same");
    assert!((from..from + 0x20).contains(&jump), "0x{jump:x} {text}");
}

/// What a call left, returned through a caller that a jump enters: the call
/// was a statement of a `void` function.
#[test]
fn a_float_from_a_call_behind_a_jump_is_no_statement() {
    let fixture = Fixture::open();
    let old = fixture.decompile("relay", profile::before_outputs_025());
    assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
    assert!(is_void(&old, "relay"));
    for name in ["relay", "relay_up"] {
        let new = fixture.decompile(name, profile::current());
        let text = new.decompilation.text();
        assert!(!is_void(&new, name), "{text}");
        assert!(!text.contains("return;"), "{text}");
    }
}

/// What an earlier profile is told of the callers, and records, is what it
/// was told before the jumps above were looked at.
#[test]
fn an_earlier_profile_is_given_the_answer_it_had() {
    let fixture = Fixture::open();
    let entry = fixture.address("count2");
    let full = fixture.index.unread_result_handed_on(entry).unwrap();
    assert!(full.entered_above);
    let shown = |view| {
        let answer = return_uses::unread_result_handed_on_for(&fixture, entry, view).unwrap();
        serde_json::to_string(&*answer).unwrap()
    };
    let earlier = UnreadView {
        second_calls: true,
        ..UnreadView::default()
    };
    let entries = UnreadView {
        entries: true,
        ..earlier
    };
    assert!(!shown(UnreadView::default()).contains("entered_above"));
    assert!(!shown(earlier).contains("entered_above"));
    assert!(shown(entries).contains("\"entered_above\":true"));
    let alone = fixture.address("alone");
    assert!(
        !fixture
            .index
            .unread_result_handed_on(alone)
            .unwrap()
            .entered_above
    );
    let pair = fixture.address("pair");
    let swap = fixture.address("swap_low");
    let second = |entry, entries| {
        let view = SecondResultView {
            call_boundaries: true,
            entries,
            ..SecondResultView::default()
        };
        fixture
            .second_result(entry, view)
            .map(|answer| serde_json::to_string(&*answer).unwrap())
    };
    let forwarded = Some(format!(r#"{{"forwarded":{{"callers":[{swap}]}}}}"#));
    assert_eq!(second(pair, false), forwarded);
    assert_eq!(second(pair, true), forwarded);
    // `swap_low`: its one call overwrites RDX, a jump enters it.
    assert!(second(swap, false).unwrap().contains("\"unread\""));
}

/// `75 F0` inside `mov [rbp-10h], rsi` reads as a `jne` to the function's own
/// entry. It is none where every path of the function was followed; as an
/// instruction of another function the same two bytes are.
#[test]
fn a_jump_inside_an_instruction_of_the_function_is_none() {
    let fixture = Fixture::of(GAPS);
    for (name, void) in [
        ("inside", true),
        ("inside_unknown", false),
        ("entered", false),
    ] {
        let answer = fixture
            .index
            .unread_result(fixture.address(name))
            .expect("every call overwrites RAX");
        assert_eq!(answer.jumps.len(), 1, "{name}");
        assert_eq!(answer.jumps_in_own_row, name != "entered", "{name}");
        let old = fixture.decompile(name, profile::before_outputs_025());
        assert!(!is_void(&old, name), "{}", old.decompilation.text());
        let new = fixture.decompile(name, profile::current());
        let text = new.decompilation.text();
        assert_eq!(is_void(&new, name), void, "{text}");
        assert_eq!(new.decompilation.status, old.decompilation.status);
        if !void {
            assert_eq!(text, old.decompilation.text());
        }
    }
}

/// A caller that overwrites RAX and then switches: the code at the targets,
/// which is not followed, can use no integer result, and may use a `double`
/// or the second half of a pair.
#[test]
fn a_switch_behind_an_overwritten_result_settles_the_integer_alone() {
    let fixture = Fixture::of(GAPS);
    for (name, void) in [("counted", true), ("scaled", false), ("halves", false)] {
        let entry = fixture.address(name);
        let answer = fixture.index.unread_result(entry).unwrap();
        assert!(answer.past_switch, "{name}");
        assert!(answer.float_handed_on && answer.reached_calls.second);
        let earlier = UnreadView {
            second_calls: true,
            ..UnreadView::default()
        };
        assert!(return_uses::unread_result_for(&fixture, entry, earlier).is_none());
        let old = fixture.decompile(name, profile::before_outputs_025());
        assert!(!is_void(&old, name), "{}", old.decompilation.text());
        let new = fixture.decompile(name, profile::current());
        let text = new.decompilation.text();
        assert_eq!(is_void(&new, name), void, "{text}");
        assert_eq!(new.decompilation.status, old.decompilation.status);
    }
    let double = fixture.decompile("scaled", profile::current());
    assert!(double.decompilation.text().contains("return /*double*/"));
    let halves = fixture.decompile("halves", profile::current());
    assert!(halves.decompilation.text().contains("/* rdx = "));
}
