// theme-lint: 0
//! Following a first-pass `decompile` answer to the better one, and asking
//! the engine which functions a name printed in pseudocode belongs to.
//!
//! A `decompile` answer with `refinement` is the first pass alone: the
//! engine documents that a repeat of `refinement.retry` returns the answer
//! with the function row, the index summary and the declaration's types.
//! [`follow`] repeats it a bounded number of times, waiting between
//! repeats, and reports each step, so the view shows the first pass at
//! once and changes when the better answer arrives, or says that it did
//! not.

use std::time::Duration;

use serde_json::{Value, json};

use super::{Event, Worker, check_next_offset};
use crate::mcp::client::McpClient;
use crate::mcp::states::{Refinement, StateNote};
use crate::mcp::tools::{self, Decompilation, Decompile, parse_address};

/// Most repeats of one first-pass answer.
pub const MAX_REPEATS: u32 = 4;
/// The wait before each repeat. The first is short: with a stored index
/// the repeat answers at once.
const WAITS: [Duration; MAX_REPEATS as usize] = [
    Duration::from_millis(250),
    Duration::from_millis(1000),
    Duration::from_millis(2000),
    Duration::from_millis(4000),
];
/// How often a wait checks that its selection is still shown.
const WAIT_SLICE: Duration = Duration::from_millis(50);

/// A step of following a `refinement`.
#[derive(Debug, Clone)]
pub enum RefineUpdate {
    /// Waiting for, or making, repeat `attempt` of `of`.
    Retrying { attempt: u32, of: u32 },
    /// The answer with the detail, every page of it.
    Refined {
        result: Box<Decompilation>,
        attempts: u32,
    },
    /// No better answer came: the first pass stays, with the reason.
    Ended { attempts: u32, reason: String },
}

/// How following ended.
#[derive(Debug)]
pub enum Outcome {
    Refined(Box<Decompilation>, u32),
    Ended {
        attempts: u32,
        reason: String,
    },
    /// The selection moved on: nothing to report.
    Superseded,
}

/// Repeat the call `first` names until an answer without `refinement`
/// arrives, at most [`MAX_REPEATS`] times.
///
/// `call` makes one repeat and returns the parsed answer (every page of an
/// answer without `refinement`), `wait` sleeps and returns false once the
/// selection is no longer shown, and `report` is told each repeat before
/// its wait.
pub fn follow(
    first: &Refinement,
    binary_id: &str,
    own: &Value,
    mut call: impl FnMut(&str, Value) -> Result<Decompilation, String>,
    mut wait: impl FnMut(Duration) -> bool,
    mut report: impl FnMut(u32, u32),
) -> Outcome {
    let mut refinement = first.clone();
    for attempt in 1..=MAX_REPEATS {
        if !refinement.retryable {
            return Outcome::Ended {
                attempts: attempt - 1,
                reason: "The engine says a repeat of the call cannot add the detail.".into(),
            };
        }
        report(attempt, MAX_REPEATS);
        if !wait(WAITS[attempt as usize - 1]) {
            return Outcome::Superseded;
        }
        let (tool, arguments) = refinement.retry_call(binary_id, own);
        let answer = match call(&tool, arguments) {
            Ok(answer) => answer,
            Err(_) if !wait(Duration::ZERO) => return Outcome::Superseded,
            Err(message) => {
                return Outcome::Ended {
                    attempts: attempt,
                    reason: format!("The repeat failed ({message})."),
                };
            }
        };
        if !answer.status.has_answer() {
            return Outcome::Ended {
                attempts: attempt,
                reason: format!(
                    "The repeat returned no answer ({}).",
                    answer
                        .message
                        .as_deref()
                        .unwrap_or_else(|| answer.status.label())
                ),
            };
        }
        match &answer.refinement {
            None => return Outcome::Refined(Box::new(answer), attempt),
            Some(next) => refinement = next.clone(),
        }
    }
    Outcome::Ended {
        attempts: MAX_REPEATS,
        reason: format!(
            "The engine still answered with the first pass after {MAX_REPEATS} repeats."
        ),
    }
}

/// What `find_function` says about a name typed into the function filter.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NameAnswer {
    /// Addresses whose name is the query: exactly, or as pseudocode spells
    /// it. Never the engine's substring fallback.
    pub addresses: Vec<u64>,
    /// `exact`, `pseudocode_spelling`, ... as the engine reports the match.
    pub matched: Option<String>,
    /// `decoded_names`: decoding the image's C++ names reached its bound,
    /// so a missing name is not evidence of none.
    pub decoded_names: Option<StateNote>,
}

impl NameAnswer {
    pub fn parse(reply: &Value) -> NameAnswer {
        let matched = reply["match"].as_str().map(str::to_owned);
        let named = matches!(matched.as_deref(), Some("exact" | "pseudocode_spelling"));
        let mut addresses: Vec<u64> = reply["matches"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|_| named)
            .filter_map(|row| parse_address(&row["address"]))
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        NameAnswer {
            addresses,
            matched,
            decoded_names: StateNote::parse(&reply["decoded_names"]),
        }
    }
}

/// The arguments of the lookup of one printed name.
pub fn name_arguments(binary_id: &str, name: &str) -> Value {
    json!({
        "binary_id": binary_id,
        "name": name,
        "limit": 64,
        "detail": "full",
        "budget_ms": tools::PREPARE_BUDGET_MS,
    })
}

/// QA builds only. The engine answers with `refinement` only while a
/// binary has no function index, and the desktop lists a binary's
/// functions before it decompiles one, so a scripted session cannot get
/// that state from a real server. `ZWORD_GUI_QA_FIRST_PASS` names a file
/// holding a recorded first-pass reply: the first `decompile` of the
/// function it is for (same binary and address) is made as usual and then
/// shown as that reply, and its `refinement.retry` is repeated against the
/// real server. With `ZWORD_GUI_QA_FIRST_PASS_KEEP` set every repeat is
/// shown as the recorded reply too, so the better answer never arrives.
#[cfg(feature = "qa")]
pub const QA_FIRST_PASS: &str = "ZWORD_GUI_QA_FIRST_PASS";
#[cfg(feature = "qa")]
pub const QA_FIRST_PASS_KEEP: &str = "ZWORD_GUI_QA_FIRST_PASS_KEEP";

#[cfg(feature = "qa")]
pub(super) fn qa_first_pass(binary_id: &str, address: u64, repeat: bool) -> Option<Value> {
    let path = std::env::var_os(QA_FIRST_PASS)?;
    if repeat && std::env::var_os(QA_FIRST_PASS_KEEP).is_none() {
        return None;
    }
    let reply: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (reply["binary_id"].as_str() == Some(binary_id)
        && parse_address(&reply["address"]) == Some(address))
    .then_some(reply)
}

impl Worker {
    /// Follow `refinement` of the function shown for `selection`, sending
    /// [`Event::Refinement`] for each step. Returns when the better answer
    /// arrived, the repeats ran out, or the selection moved on.
    pub(super) fn follow_refinement(
        &self,
        client: &McpClient,
        request: &Decompile,
        address: u64,
        selection: u64,
        refinement: &Refinement,
    ) {
        let current = || self.selection_is_current(selection);
        let tools::BinaryRef::BinaryId(binary_id) = &request.binary else {
            return;
        };
        let send = |update| {
            if current() {
                self.emit(Event::Refinement {
                    selection,
                    address,
                    update,
                });
            }
        };
        let outcome = follow(
            refinement,
            binary_id,
            &request.arguments(),
            |tool, arguments| {
                let reply = self.call_with_retry(client, tool, arguments, None, current)?;
                #[cfg(feature = "qa")]
                let reply = qa_first_pass(binary_id, address, true).unwrap_or(reply);
                let mut whole = Decompilation::parse(&reply);
                if whole.refinement.is_some() || !whole.status.has_answer() {
                    return Ok(whole);
                }
                let mut next = whole.next_offset;
                while let Some(offset) = next {
                    let page = Decompile {
                        offset,
                        ..request.clone()
                    };
                    let reply =
                        self.call_with_retry(client, "decompile", page.arguments(), None, current)?;
                    let page = Decompilation::parse(&reply);
                    if !page.status.has_answer() {
                        return Err(tools::reply_message(
                            &reply,
                            "A page of the refined pseudocode was not read.",
                        ));
                    }
                    check_next_offset(offset, page.next_offset)?;
                    next = page.next_offset;
                    whole.lines.extend(page.lines);
                }
                whole.next_offset = None;
                self.read_unknowns(client, &mut whole, current);
                Ok(whole)
            },
            |duration| {
                let end = std::time::Instant::now() + duration;
                while current() {
                    let left = end.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    std::thread::sleep(left.min(WAIT_SLICE));
                }
                current()
            },
            |attempt, of| send(RefineUpdate::Retrying { attempt, of }),
        );
        match outcome {
            Outcome::Refined(result, attempts) => send(RefineUpdate::Refined { result, attempts }),
            Outcome::Ended { attempts, reason } => send(RefineUpdate::Ended { attempts, reason }),
            Outcome::Superseded => {}
        }
    }

    /// Ask the engine which functions `name` names, as the file spells it
    /// or as pseudocode prints it (`find_function`). The answer arrives as
    /// [`Event::NameLookup`] for the binary opened as `generation`.
    pub fn find_printed_name(&self, binary_id: String, generation: u64, name: String) {
        let query = name.clone();
        let failed = move |w: &Worker, message| {
            w.emit(Event::NameLookup {
                generation,
                query,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-find-name", failed, move |w| {
            let current = || w.open_is_current(generation);
            let result = w
                .query_panel("find_function", name_arguments(&binary_id, &name), current)
                .map(|reply| NameAnswer::parse(&reply));
            if current() {
                w.emit(Event::NameLookup {
                    generation,
                    query: name,
                    result,
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn pending(retryable: bool) -> Value {
        json!({"status": "complete", "address": "0x4ac", "pseudocode": "first", "refinement": {
            "state": "pending", "bounded_by": "budget_ms", "index_stored": true,
            "retryable": retryable, "pending": ["function", "index", "declaration_types"],
            "retry": {"tool": "decompile", "arguments": {"binary_id": "b", "address": "0x4ac"}}
        }})
    }

    fn first(reply: &Value) -> Refinement {
        Refinement::parse(reply).unwrap()
    }

    #[test]
    fn a_pending_answer_is_repeated_until_the_final_one() {
        let replies = RefCell::new(vec![
            json!({"status": "complete", "address": "0x4ac", "pseudocode": "final",
                   "function": {"name": "use_shape"}}),
            pending(true),
        ]);
        let waits = RefCell::new(Vec::new());
        let reports = RefCell::new(Vec::new());
        let calls = RefCell::new(Vec::new());
        let outcome = follow(
            &first(&pending(true)),
            "b",
            &json!({"binary_id": "b", "address": "0x4ac", "budget_ms": 15000}),
            |tool, arguments| {
                calls.borrow_mut().push((tool.to_owned(), arguments));
                Ok(Decompilation::parse(&replies.borrow_mut().pop().unwrap()))
            },
            |duration| {
                waits.borrow_mut().push(duration);
                true
            },
            |attempt, of| reports.borrow_mut().push((attempt, of)),
        );
        let Outcome::Refined(result, attempts) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(attempts, 2);
        assert_eq!(result.name.as_deref(), Some("use_shape"));
        assert!(result.refinement.is_none());
        assert_eq!(*reports.borrow(), [(1, MAX_REPEATS), (2, MAX_REPEATS)]);
        // Each repeat waited first, longer the second time: never a busy loop.
        assert_eq!(*waits.borrow(), [WAITS[0], WAITS[1]]);
        assert!(WAITS.iter().all(|wait| *wait >= Duration::from_millis(250)));
        // The repeat is the engine's `retry`.
        for (tool, arguments) in calls.borrow().iter() {
            assert_eq!(tool, "decompile");
            assert_eq!(arguments, &json!({"binary_id": "b", "address": "0x4ac"}));
        }
    }

    #[test]
    fn repeats_are_bounded_and_say_why_they_ended() {
        let calls = Cell::new(0);
        let outcome = follow(
            &first(&pending(true)),
            "b",
            &json!({}),
            |_, _| {
                calls.set(calls.get() + 1);
                Ok(Decompilation::parse(&pending(true)))
            },
            |_| true,
            |_, _| {},
        );
        assert_eq!(calls.get(), MAX_REPEATS);
        let Outcome::Ended { attempts, reason } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(attempts, MAX_REPEATS);
        assert!(
            reason.contains("still answered with the first pass"),
            "{reason}"
        );

        // Not retryable: no call at all.
        let outcome = follow(
            &first(&pending(false)),
            "b",
            &json!({}),
            |_, _| panic!("no repeat"),
            |_| true,
            |_, _| {},
        );
        assert!(matches!(outcome, Outcome::Ended { attempts: 0, .. }));

        // A failed call and an answer without pseudocode both end it.
        let failed = follow(
            &first(&pending(true)),
            "b",
            &json!({}),
            |_, _| Err("decompile: pipe closed".into()),
            |_| true,
            |_, _| {},
        );
        let Outcome::Ended {
            attempts: 1,
            reason,
        } = failed
        else {
            panic!("{failed:?}");
        };
        assert!(reason.contains("pipe closed"));
        let gone = follow(
            &first(&pending(true)),
            "b",
            &json!({}),
            |_, _| {
                Ok(Decompilation::parse(
                    &json!({"status": "not_found", "message": "gone"}),
                ))
            },
            |_| true,
            |_, _| {},
        );
        let Outcome::Ended { reason, .. } = gone else {
            panic!("{gone:?}");
        };
        assert!(reason.contains("gone"));
    }

    #[test]
    fn navigating_away_stops_before_the_next_call() {
        let outcome = follow(
            &first(&pending(true)),
            "b",
            &json!({}),
            |_, _| panic!("called after the selection moved"),
            |_| false,
            |_, _| {},
        );
        assert!(matches!(outcome, Outcome::Superseded));
        // Superseded during the call: no final state is reported either.
        let shown = Cell::new(true);
        let outcome = follow(
            &first(&pending(true)),
            "b",
            &json!({}),
            |_, _| {
                shown.set(false);
                Err("Request superseded".into())
            },
            |_| shown.get(),
            |_, _| {},
        );
        assert!(matches!(outcome, Outcome::Superseded));
    }

    #[test]
    fn name_answers_keep_exact_and_printed_spellings_only() {
        let reply = json!({"status": "complete", "match": "pseudocode_spelling", "matches": [
            {"address": "0x401136", "kind": "function", "name": "_ZN3fooIiE3barEv"},
            {"address": "0x401136", "kind": "function"}, {"kind": "import"}
        ]});
        let answer = NameAnswer::parse(&reply);
        assert_eq!(answer.addresses, [0x401136]);
        let fallback = json!({"match": "substring_fallback", "matches": [{"address": "0x10"}]});
        assert!(NameAnswer::parse(&fallback).addresses.is_empty());
        let bounded = json!({"status": "partial", "match": "exact", "matches": [],
            "decoded_names": {"state": "bounded", "note": "reached its bound"}});
        let answer = NameAnswer::parse(&bounded);
        assert!(answer.decoded_names.unwrap().is_bounded());
        assert_eq!(NameAnswer::parse(&json!({})), NameAnswer::default());
        assert_eq!(name_arguments("b", "foo_int::bar")["name"], "foo_int::bar");
    }
}
