//! Engine answer states read from structured fields, against replies
//! recorded from `zword-mcp` (`tests/fixtures/states`):
//!
//! - `refine-pending.json`, `refine-final.json`: a brief `decompile` of
//!   `use_shape` in the Mach-O C++ hierarchy fixture with a 1 ms budget,
//!   then the repeat of its `refinement.retry`.
//! - `thumb16-*.json`: a 16-bit Thumb object whose branch relocations
//!   could not all be applied.
//! - `names-list.json`, `find-bounded.json`: an ELF of 6,001 costly C++
//!   names, whose decoding reaches the engine's bound.
//! - `gcc-list.json`, `find-spelling.json`: rows of the ELF hierarchy
//!   fixture and `find_function` by a name as pseudocode prints it.
//!
//! The `coverage.limit_hit` reply is written from the documented shape:
//! reaching a reference index bound needs a binary far larger than a
//! fixture.

use std::cell::RefCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zword_gui::mcp::states::{RefinementState, UnappliedRelocations};
use zword_gui::mcp::tools::{
    Decompilation, FunctionPage, ReferenceDirection, ReferencePage, Status,
};
use zword_gui::mcp::xrefs::XrefPage;
use zword_gui::model::{AppState, NAME_LOOKUP_DELAY, RefineState};
use zword_gui::views::{function_list, pseudocode};
use zword_gui::worker::Event;
use zword_gui::worker::refine::{self, MAX_REPEATS, NameAnswer, Outcome, RefineUpdate};

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/states/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// A tab with `list` as its function list.
fn opened(list: &Value) -> AppState {
    let mut state = AppState::default();
    state.begin_open(PathBuf::from("sample"), 1);
    state.apply(Event::FunctionsPage {
        generation: 1,
        page: FunctionPage::parse(list),
    });
    state.apply(Event::FunctionsDone {
        generation: 1,
        elapsed: Duration::from_millis(5),
    });
    state.refresh_filter();
    state
}

fn shown(state: &AppState) -> Vec<u64> {
    let binary = state.binary.as_ref().unwrap();
    state
        .filtered
        .iter()
        .map(|&index| binary.functions[index].address)
        .collect()
}

// ---- 1. refinement -----------------------------------------------------------

fn first_pass_state() -> (AppState, Decompilation) {
    let list = json!({"status": "complete", "binary_id": "b", "offset": 0, "total": 1,
        "next_offset": null, "functions": [{"address": "0x4ac", "name": "__Z9use_shapePK5Shape",
        "demangled": "use_shape", "evidence": ["symbol", "macho_function_starts"]}]});
    let mut state = opened(&list);
    let pending = Decompilation::parse(&fixture("refine-pending"));
    state.begin_select(0x4ac, 7);
    state.apply(Event::Decompiled {
        selection: 7,
        address: 0x4ac,
        result: Box::new(pending.clone()),
        elapsed: Duration::from_millis(3),
    });
    (state, pending)
}

#[test]
fn a_first_pass_answer_is_shown_as_one_and_replaced_by_the_refined_answer() {
    let (mut state, pending) = first_pass_state();
    let refinement = pending.refinement.clone().expect("recorded refinement");
    assert_eq!(pending.status, Status::Complete);
    assert_eq!(refinement.state, RefinementState::Pending);
    assert_eq!(refinement.bounded_by.as_deref(), Some("budget_ms"));
    assert_eq!(refinement.index_stored, Some(true));
    assert_eq!(
        refinement.pending,
        ["function", "index", "declaration_types"]
    );
    assert!(refinement.retryable);
    // The first pass has no function row, and its declaration is untyped.
    assert!(pending.name.is_none());
    assert!(
        pending
            .lines
            .iter()
            .any(|l| l.text.contains("use_shape(uint64_t *x0)"))
    );

    // Shown at once, as a first pass, and not recorded as the function's
    // result in the list.
    let view = state.view.as_ref().unwrap();
    assert_eq!(view.refine, RefineState::FirstPass);
    let notice = pseudocode::refine_notice(view).unwrap();
    assert_eq!(notice.text, "First-pass answer");
    assert!(
        state
            .binary
            .as_ref()
            .unwrap()
            .decompiled
            .get(&0x4ac)
            .is_none()
    );

    // The worker repeats the engine's `retry`, reporting each step.
    let final_reply = fixture("refine-final");
    let updates = RefCell::new(Vec::new());
    let waits = RefCell::new(Vec::new());
    let outcome = refine::follow(
        &refinement,
        pending.binary_id.as_deref().unwrap(),
        &json!({"binary_id": pending.binary_id, "address": "0x4ac", "budget_ms": 15000}),
        |tool, arguments| {
            assert_eq!(tool, "decompile");
            // The recorded retry: the call that was made, without its
            // 1 ms budget, so the default applies.
            assert_eq!(
                arguments,
                fixture("refine-pending")["refinement"]["retry"]["arguments"]
            );
            assert!(arguments.get("budget_ms").is_none());
            Ok(Decompilation::parse(&final_reply))
        },
        |wait| {
            waits.borrow_mut().push(wait);
            true
        },
        |attempt, of| updates.borrow_mut().push((attempt, of)),
    );
    assert_eq!(*updates.borrow(), [(1, MAX_REPEATS)]);
    assert!(waits.borrow()[0] >= Duration::from_millis(250));
    state.apply(Event::Refinement {
        selection: 7,
        address: 0x4ac,
        update: RefineUpdate::Retrying {
            attempt: 1,
            of: MAX_REPEATS,
        },
    });
    let notice = pseudocode::refine_notice(state.view.as_ref().unwrap()).unwrap();
    assert!(notice.refining);
    assert_eq!(
        notice.text,
        format!("First-pass answer, refining… (repeat 1 of {MAX_REPEATS})")
    );
    assert!(
        notice
            .reasons
            .iter()
            .any(|r| r.contains("the function row") && r.contains("declaration's types")),
        "{:?}",
        notice.reasons
    );
    let Outcome::Refined(result, attempts) = outcome else {
        panic!("{outcome:?}");
    };

    // A step for a function no longer shown changes nothing.
    state.apply(Event::Refinement {
        selection: 6,
        address: 0x4ac,
        update: RefineUpdate::Refined {
            result: result.clone(),
            attempts,
        },
    });
    assert!(state.view.as_ref().unwrap().refine.is_first_pass());

    state.apply(Event::Refinement {
        selection: 7,
        address: 0x4ac,
        update: RefineUpdate::Refined { result, attempts },
    });
    let view = state.view.as_ref().unwrap();
    assert_eq!(view.refine, RefineState::Refined { attempts: 1 });
    assert!(pseudocode::refine_notice(view).is_none());
    let refined = view.decompilation.as_ref().unwrap();
    assert!(refined.refinement.is_none());
    assert_eq!(refined.name.as_deref(), Some("__Z9use_shapePK5Shape"));
    assert_eq!(refined.named_by, ["symbol"]);
    // The declaration's types arrive as the line's class layer.
    assert_eq!(
        fixture("refine-final")["lines"][1]["class_text"],
        "uint64_t use_shape(Shape const* x0) {"
    );
    assert!(
        fixture("refine-pending")["lines"][1]
            .get("class_text")
            .is_none()
    );
    assert_eq!(
        state.binary.as_ref().unwrap().decompiled.get(&0x4ac),
        Some(&Status::Complete)
    );
}

#[test]
fn a_refinement_that_never_arrives_ends_in_a_visible_state() {
    let (mut state, pending) = first_pass_state();
    let calls = RefCell::new(0);
    let outcome = refine::follow(
        pending.refinement.as_ref().unwrap(),
        pending.binary_id.as_deref().unwrap(),
        &json!({}),
        |_, _| {
            *calls.borrow_mut() += 1;
            Ok(Decompilation::parse(&fixture("refine-pending")))
        },
        |_| true,
        |_, _| {},
    );
    assert_eq!(*calls.borrow(), MAX_REPEATS);
    let Outcome::Ended { attempts, reason } = outcome else {
        panic!("{outcome:?}");
    };
    state.apply(Event::Refinement {
        selection: 7,
        address: 0x4ac,
        update: RefineUpdate::Ended { attempts, reason },
    });
    let view = state.view.as_ref().unwrap();
    let notice = pseudocode::refine_notice(view).unwrap();
    assert!(!notice.refining);
    assert_eq!(
        notice.text,
        format!("▲ First-pass answer, not refined after {MAX_REPEATS} repeats")
    );
    assert!(notice.reasons.iter().any(|r| r.contains("F5")));
    // The first pass is what the list records once nothing more is coming.
    assert_eq!(
        state.binary.as_ref().unwrap().decompiled.get(&0x4ac),
        Some(&Status::Complete)
    );
    // Selecting another function drops the state with the view.
    state.begin_select(0x4ac, 8);
    assert_eq!(state.view.as_ref().unwrap().refine, RefineState::Final);
}

#[test]
fn an_answer_without_refinement_lacks_nothing() {
    let final_answer = Decompilation::parse(&fixture("refine-final"));
    assert!(final_answer.refinement.is_none());
    let (mut state, _) = first_pass_state();
    state.begin_select(0x4ac, 9);
    state.apply(Event::Decompiled {
        selection: 9,
        address: 0x4ac,
        result: Box::new(final_answer),
        elapsed: Duration::ZERO,
    });
    let view = state.view.as_ref().unwrap();
    assert_eq!(view.refine, RefineState::Final);
    assert!(pseudocode::refine_notice(view).is_none());
}

// ---- 2, 3, 4. index warnings, status word, structured fields -------------------

#[test]
fn every_index_warning_is_kept_whole_and_the_tooltip_points_at_details() {
    let list = fixture("thumb16-list");
    let page = FunctionPage::parse(&list);
    assert_eq!(page.index.status, Status::Partial);
    assert_eq!(page.index.warnings.len(), 6);
    let recorded = list["index"]["completeness"]["reasons"].as_array().unwrap();
    for (warning, reason) in page.index.warnings.iter().zip(recorded) {
        if let Some(whole) = reason["warning"].as_str() {
            assert_eq!(warning, whole);
        }
        assert!(!warning.ends_with('…'), "{warning}");
    }
    assert!(page.index.warnings[0].len() > 512);
    assert!(page.index.warnings[1].starts_with("2 relocations were not applied"));
    assert!(page.index.warnings[5].starts_with("unreached executable bytes (4,084 bytes)"));

    let state = opened(&list);
    let binary = state.binary.as_ref().unwrap();
    assert_eq!(binary.index.warnings.len(), 6);
    let tip = function_list::index_tip(binary);
    assert!(tip.contains("+4 more — see Details"), "{tip}");
    assert!(tip.contains("2 relocations were not applied"), "{tip}");
    assert!(tip.chars().count() < 700, "{}", tip.chars().count());
}

#[test]
fn unapplied_relocation_sites_are_read_from_the_graph() {
    let reply = fixture("thumb16-decompile-cond");
    let dec = Decompilation::parse(&reply);
    let relocations = dec.unapplied_relocations.as_ref().unwrap();
    assert_eq!(relocations.count, Some(1));
    assert_eq!(relocations.sites.len(), 1);
    assert_eq!(relocations.sites[0].kind, "R_ARM_THM_JUMP8 (103)");
    assert_eq!(relocations.sites[0].address, Some(0x10014));
    assert!(relocations.unlisted().is_none() && !relocations.more);
    // The index's reasons are listed whole from `index`, not cut into one
    // flattened line.
    assert_eq!(dec.index.warnings.len(), 6);
    assert!(
        dec.partial_reasons
            .iter()
            .all(|r| !r.starts_with("index: "))
    );
    let row = pseudocode::status_row(&dec, None).unwrap();
    assert!(
        row.reasons
            .iter()
            .any(|r| r == "1 relocation site not applied by the object layout — see Details"),
        "{:?}",
        row.reasons
    );
    assert!(row.reasons.iter().any(|r| r.contains("6 warnings")));

    // Absent (other formats, older engines) and unknown shapes.
    let mut older = reply.clone();
    older["graph"]
        .as_object_mut()
        .unwrap()
        .remove("unapplied_relocations");
    older.as_object_mut().unwrap().remove("index");
    let dec = Decompilation::parse(&older);
    assert!(dec.unapplied_relocations.is_none());
    assert!(dec.index.warnings.is_empty());
    assert!(UnappliedRelocations::parse(&json!(true)).is_none());
}

#[test]
fn the_badge_shows_the_index_status_word_and_bounded_name_details() {
    let list = fixture("names-list");
    let page = FunctionPage::parse(&list);
    // The list answer is partial; the index behind it is unsupported.
    assert_eq!(page.status, Status::Partial);
    assert_eq!(page.index.status, Status::Unsupported);
    let details = page.index.name_details.as_ref().unwrap();
    assert!(details.is_bounded());
    assert!(
        details
            .note
            .as_deref()
            .unwrap()
            .contains("bound on decoding work")
    );

    let state = opened(&list);
    let binary = state.binary.as_ref().unwrap();
    assert_eq!(binary.index_status(), &Status::Unsupported);
    let tip = function_list::index_tip(binary);
    assert!(
        tip.starts_with("The engine cannot index this file's functions."),
        "{tip}"
    );
    assert!(tip.contains("only up to the engine's bound"), "{tip}");

    // A partial index keeps its word; an engine without `index.status`
    // falls back to the list's.
    assert_eq!(
        opened(&fixture("thumb16-list"))
            .binary
            .unwrap()
            .index_status(),
        &Status::Partial
    );
    let mut older = list.clone();
    older["index"].as_object_mut().unwrap().remove("status");
    older["index"]
        .as_object_mut()
        .unwrap()
        .remove("name_details");
    let state = opened(&older);
    let binary = state.binary.as_ref().unwrap();
    assert_eq!(binary.index_status(), &Status::Partial);
    assert!(binary.index.name_details.is_none());
    // A status word this version does not know is shown as sent.
    let mut newer = list.clone();
    newer["index"]["status"] = json!("sampled");
    newer["index"]["name_details"] = json!({"state": "sampled"});
    let state = opened(&newer);
    assert_eq!(
        state.binary.as_ref().unwrap().index_status().label(),
        "sampled"
    );
}

#[test]
fn a_bounded_name_search_says_so() {
    let answer = NameAnswer::parse(&fixture("find-bounded"));
    assert!(answer.addresses.is_empty());
    assert_eq!(answer.matched.as_deref(), Some("exact"));
    let names = answer.decoded_names.as_ref().unwrap();
    assert!(names.is_bounded());
    assert!(names.note.as_deref().unwrap().contains("reached its bound"));
    // The same record on a decompile answer.
    let dec = Decompilation::parse(&json!({"status": "not_found",
        "decoded_names": {"state": "bounded", "note": "reached its bound"}}));
    assert!(dec.decoded_names.unwrap().is_bounded());
    assert!(
        Decompilation::parse(&json!({"status": "complete"}))
            .decoded_names
            .is_none()
    );
}

#[test]
fn reference_answers_say_which_limit_stopped_the_index() {
    let coverage = json!({"budget_limited": true, "graphs_indexed": 262144, "limit_hit": {
        "limit": "graphs", "value": 262144, "hard_cap": 1048576,
        "cli_option": "--max-graphs", "mcp_parameter": "max_graphs"}});
    let callers = json!({"status": "partial", "total": 1, "next_offset": null,
        "callers": [{"address": "0x1000", "name": "main", "call_sites": ["0x1004"]}],
        "coverage": coverage});
    let page = ReferencePage::parse(&callers, ReferenceDirection::Callers).unwrap();
    let hit = page.limit_hit.as_ref().unwrap();
    assert_eq!((hit.limit.as_str(), hit.value), ("graphs", Some(262144)));
    assert_eq!(
        page.warnings[0],
        "Results are limited: the reference index stopped at its bound on graphs (262,144). \
         Building it again with a higher max_graphs (at most 1,048,576) indexes the rest."
    );
    let xrefs = json!({"status": "partial", "references": [], "total": 0,
        "reference_index": {"coverage": coverage}});
    let page = XrefPage::parse(&xrefs).unwrap();
    assert!(page.limit_hit.is_some());
    assert!(page.warnings[0].starts_with("Results are limited"));

    // No bound reached, an older index, or a bound this version does not know.
    let plain = json!({"status": "complete", "callers": [], "coverage": {"budget_limited": false}});
    let page = ReferencePage::parse(&plain, ReferenceDirection::Callers).unwrap();
    assert!(page.limit_hit.is_none() && page.warnings.is_empty());
    let unknown = json!({"status": "partial", "callees": [],
        "coverage": {"limit_hit": {"limit": "string_rows"}}});
    let page = ReferencePage::parse(&unknown, ReferenceDirection::Callees).unwrap();
    assert_eq!(
        page.warnings[0],
        "Results are limited: the reference index stopped at its bound on string rows."
    );
}

// ---- 5. one name in every pane ---------------------------------------------------

#[test]
fn the_list_shows_the_engines_name_and_finds_rows_by_what_pseudocode_prints() {
    let mut state = opened(&fixture("gcc-list"));
    let binary = state.binary.as_ref().unwrap();
    let name_of = |address: u64| {
        let index = binary
            .functions
            .binary_search_by_key(&address, |row| row.address)
            .unwrap();
        binary.shown_name(index).to_owned()
    };
    // The engine's `demangled`, as the Overview and the header show it
    // (not this program's own "operator delete(void*, unsigned long)").
    assert_eq!(name_of(0x3120), "operator delete@plt");
    assert_eq!(name_of(0x31a0), "operator delete");
    assert_eq!(name_of(0x31c0), "use_shape");
    assert_eq!(name_of(0x36a0), "Box<double>::area");
    assert_eq!(name_of(0x3000), "_init");
    let raw = binary.functions[1].name.as_deref();
    assert_eq!(raw, Some("_ZdlPvm@plt"));

    // The mangled name pseudocode calls finds the thunk and the function;
    // so does a part of the full signature.
    state.filter = "_ZdlPvm".into();
    state.refresh_filter();
    assert_eq!(shown(&state), [0x3120, 0x31a0]);
    state.filter = "unsigned long)".into();
    state.refresh_filter();
    assert_eq!(shown(&state), [0x3120, 0x31a0]);

    // A decoded, identifier-safe spelling is in no row: the engine is
    // asked once the text has rested, and its rows join the list.
    let printed = "virtual_thunk_to_Left::f_const";
    state.filter = printed.into();
    state.refresh_filter();
    assert!(shown(&state).is_empty());
    let start = Instant::now();
    assert_eq!(state.name_lookup_due(start), Some(Err(NAME_LOOKUP_DELAY)));
    assert!(matches!(
        state.name_lookup_due(start + Duration::from_millis(100)),
        Some(Err(_))
    ));
    let asked = state.name_lookup_due(start + NAME_LOOKUP_DELAY);
    assert_eq!(asked, Some(Ok(printed.to_owned())));
    // One request in flight: not asked again.
    assert_eq!(state.name_lookup_due(start + NAME_LOOKUP_DELAY * 3), None);
    let answer = NameAnswer::parse(&fixture("find-spelling"));
    assert_eq!(answer.matched.as_deref(), Some("pseudocode_spelling"));
    state.apply(Event::NameLookup {
        generation: 1,
        query: printed.into(),
        result: Ok(answer),
    });
    state.refresh_filter();
    assert_eq!(shown(&state), [0x3590]);
    assert_eq!(state.name_lookup_due(start + NAME_LOOKUP_DELAY * 4), None);

    // Text that names a listed row exactly, an address, several words and
    // the other filter modes never reach the engine.
    for local in ["_init", "0x3120", "3120", "operator delete", "x"] {
        state.filter = local.into();
        state.refresh_filter();
        assert_eq!(state.name_lookup_due(start), None, "{local}");
    }
    // A failed lookup leaves the local result and is not repeated.
    state.filter = "Box_double::~Box_c7384d42".into();
    state.refresh_filter();
    state.name_lookup_due(start);
    assert!(matches!(
        state.name_lookup_due(start + NAME_LOOKUP_DELAY),
        Some(Ok(_))
    ));
    state.apply(Event::NameLookup {
        generation: 1,
        query: "Box_double::~Box_c7384d42".into(),
        result: Err("find_function: pipe closed".into()),
    });
    state.refresh_filter();
    assert!(shown(&state).is_empty());
    assert_eq!(state.name_lookup_due(start + NAME_LOOKUP_DELAY * 9), None);
    // An answer for another open of the file is dropped.
    state.apply(Event::NameLookup {
        generation: 2,
        query: "stale".into(),
        result: Ok(NameAnswer {
            addresses: vec![0x3000],
            ..Default::default()
        }),
    });
    state.filter = "stale".into();
    state.refresh_filter();
    assert!(shown(&state).is_empty());
}

#[test]
fn our_own_demangling_stands_in_only_where_the_engine_gives_none() {
    let list = json!({"status": "complete", "binary_id": "b", "offset": 0, "total": 2,
        "next_offset": null, "functions": [
            {"address": "0x10", "name": "_Z9use_shapePK5Shape"},
            {"address": "0x20", "name": "_Z9use_shapePK5Shape@plt", "demangled": "use_shape"}]});
    let state = opened(&list);
    let binary = state.binary.as_ref().unwrap();
    assert_eq!(binary.shown_name(0), "use_shape(Shape const*)");
    assert_eq!(binary.shown_name(1), "use_shape@plt");
}
