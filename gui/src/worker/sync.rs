// theme-lint: 0
//! Keeping names in step with agent edits.
//!
//! `notifications/zword/annotation_changed` names the binary and the new
//! revision, not the edited entry. A tab therefore reads the saved function
//! names (`annotations`, kind `function_name`) after a burst of
//! notifications, applies the differences to its function list, and reads
//! the open pseudocode again only when a renamed function is the open one
//! or one it refers to. [`Debounce`] coalesces both reads: one in flight
//! per tab, started after a quiet period.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{Event, Worker, check_next_offset};
use crate::mcp::tools::{self, BinaryRef, Decompilation, Decompile, FUNCTION_NAME};
use crate::model::{BinaryState, FunctionView};
use crate::views::disassembly::{self, TokenKind};
use crate::views::pseudocode;

/// Quiet time after the last request before the open pseudocode is read
/// again: a burst of renames costs one read.
pub const REFRESH_QUIET: Duration = Duration::from_millis(300);
/// Longest a steady stream of requests may hold a pseudocode read back.
pub const REFRESH_MAX_WAIT: Duration = Duration::from_millis(1500);
/// Quiet time after the last notification before the saved names are read.
pub const NAMES_QUIET: Duration = Duration::from_millis(100);
/// Longest a steady stream of notifications may hold the names read back.
pub const NAMES_MAX_WAIT: Duration = Duration::from_millis(400);
/// Rows per `annotations` page (the tool's maximum).
const PAGE: usize = 256;
/// Most pages read for one listing (65,536 names).
const MAX_PAGES: usize = 256;
/// Most times a listing is read again when an edit lands between pages.
const TORN_RETRIES: usize = 3;

// ---- Coalescing -------------------------------------------------------------

/// Trailing debounce with at most one run in flight.
///
/// `request` asks for a run; the run becomes due once no request came for
/// `quiet`, or `max_wait` after the first request of the burst. `start`
/// hands out a due run only while none is in flight, and `finish` ends it.
/// A request made while a run is in flight waits for it, then for its own
/// quiet period.
#[derive(Debug, Clone)]
pub struct Debounce {
    quiet: Duration,
    max_wait: Duration,
    due: Option<Instant>,
    deadline: Option<Instant>,
    in_flight: bool,
}

impl Debounce {
    pub const fn new(quiet: Duration, max_wait: Duration) -> Self {
        Self {
            quiet,
            max_wait,
            due: None,
            deadline: None,
            in_flight: false,
        }
    }

    /// For pseudocode reads after renames.
    pub const fn refresh() -> Self {
        Self::new(REFRESH_QUIET, REFRESH_MAX_WAIT)
    }

    /// For saved-name reads after notifications.
    pub const fn names() -> Self {
        Self::new(NAMES_QUIET, NAMES_MAX_WAIT)
    }

    pub fn request(&mut self, now: Instant) {
        self.due = Some(now + self.quiet);
        self.deadline.get_or_insert(now + self.max_wait);
    }

    /// Ask for a run with no quiet period (the user's own edit).
    pub fn request_now(&mut self, now: Instant) {
        self.due = Some(now);
        self.deadline = Some(now);
    }

    /// Drop a waiting request (a run in flight is not affected).
    pub fn cancel(&mut self) {
        self.due = None;
        self.deadline = None;
    }

    #[cfg(test)]
    fn is_pending(&self) -> bool {
        self.due.is_some()
    }

    #[cfg(test)]
    fn in_flight(&self) -> bool {
        self.in_flight
    }

    fn due_at(&self) -> Option<Instant> {
        Some(match (self.due?, self.deadline) {
            (due, Some(deadline)) => due.min(deadline),
            (due, None) => due,
        })
    }

    /// Take the due run, if any and none is in flight.
    pub fn start(&mut self, now: Instant) -> bool {
        if self.in_flight || self.due_at().is_none_or(|due| due > now) {
            return false;
        }
        self.cancel();
        self.in_flight = true;
        true
    }

    pub fn finish(&mut self) {
        self.in_flight = false;
    }

    /// How long until a waiting request is due (zero when due now); `None`
    /// when nothing waits or a run is in flight (its end wakes the UI).
    pub fn wait(&self, now: Instant) -> Option<Duration> {
        if self.in_flight {
            return None;
        }
        self.due_at().map(|due| due.saturating_duration_since(now))
    }
}

/// A background read whose answer the UI polls.
pub struct Pending<T>(Receiver<T>);

pub enum Poll<T> {
    Waiting,
    /// Finished; `None` when the read ended without an answer for this tab
    /// (superseded or stopped).
    Done(Option<T>),
}

impl<T> Pending<T> {
    pub fn poll(&self) -> Poll<T> {
        match self.0.try_recv() {
            Ok(value) => Poll::Done(Some(value)),
            Err(TryRecvError::Empty) => Poll::Waiting,
            Err(TryRecvError::Disconnected) => Poll::Done(None),
        }
    }
}

// ---- Notifications ------------------------------------------------------------

/// The function entry an `annotation_changed` notification names, when
/// the engine sends one (`address`, or a `key` such as `0x1000` or the
/// variable key `0x1000/var`). Current engines send neither.
pub fn edited_address(params: &Value) -> Option<u64> {
    tools::parse_address(&params["address"]).or_else(|| {
        let key = params["key"].as_str()?;
        let entry = key.split('/').next()?;
        tools::parse_address(&Value::String(entry.to_owned()))
    })
}

// ---- Saved names ------------------------------------------------------------------

/// One saved function name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedName {
    pub name: String,
    /// `user` for a GUI edit, else the agent's name (or `agent`).
    pub by: Option<String>,
    pub revision: u64,
}

/// What a names read covered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Covered {
    /// Every saved function name, read at one revision: a function that is
    /// not listed has no saved name.
    Every,
    /// Only these entries, each read whole.
    These(BTreeSet<u64>),
    /// Some names: an edit landed between pages, so a missing name proves
    /// nothing. Read again.
    Torn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedNames {
    pub binary_id: String,
    /// The annotation revision of the (first) answer.
    pub revision: u64,
    pub names: HashMap<u64, SavedName>,
    pub covered: Covered,
    /// The newest revision of any entry of the open function (its name,
    /// comment or variable names), when one was asked for.
    pub open_revision: Option<u64>,
}

/// One function whose saved name differs from the list's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameChange {
    pub address: u64,
    pub name: Option<String>,
    pub by: Option<String>,
    /// Names the function was shown or written under before the change
    /// (to find it in the open pseudocode).
    pub before: Vec<String>,
}

/// Every page of the pseudocode of the function at `address`, with the
/// current annotated names. `call` runs `decompile`.
pub(crate) fn whole_pseudocode(
    binary_id: &str,
    address: u64,
    call: impl Fn(Value) -> Result<Value, String>,
) -> Result<Decompilation, String> {
    let request = |offset| {
        Decompile {
            binary: BinaryRef::BinaryId(binary_id.to_owned()),
            address,
            offset,
            budget_ms: tools::PREPARE_BUDGET_MS,
            max_bytes: Decompile::MAX_BYTES,
        }
        .arguments()
    };
    let reply = call(request(0))?;
    let mut whole = Decompilation::parse(&reply);
    if !whole.status.has_answer() {
        return Err(tools::reply_message(
            &reply,
            "The pseudocode was not read again.",
        ));
    }
    let mut next = whole.next_offset;
    while let Some(offset) = next {
        let reply = call(request(offset))?;
        let page = Decompilation::parse(&reply);
        if !page.status.has_answer() {
            return Err(tools::reply_message(
                &reply,
                "A pseudocode page was not read again.",
            ));
        }
        if page.artifact_id != whole.artifact_id {
            return Err("The function was decompiled again while it was read.".into());
        }
        check_next_offset(offset, page.next_offset)?;
        next = page.next_offset;
        whole.lines.extend(page.lines);
    }
    whole.next_offset = None;
    Ok(whole)
}

/// Parse one `annotations` page of function names into `names`; returns
/// the page's revision and next offset.
fn parse_names_page(
    reply: &Value,
    names: &mut HashMap<u64, SavedName>,
) -> Result<(u64, Option<usize>), String> {
    if reply["status"] != "complete" {
        return Err(tools::reply_message(
            reply,
            "annotations did not return the saved names",
        ));
    }
    let revision = reply["revision"]
        .as_u64()
        .ok_or("annotations reply has no revision")?;
    let rows = reply["entries"]
        .as_array()
        .ok_or("annotations reply has no entries")?;
    for row in rows {
        if row["kind"] != FUNCTION_NAME {
            continue;
        }
        let (Some(address), Some(name)) = (
            tools::parse_address(&row["key"]).or_else(|| tools::parse_address(&row["address"])),
            row["value"].as_str(),
        ) else {
            continue;
        };
        if row["value_truncated"] == true || name.len() > crate::mcp::text::MAX_VALUE_BYTES {
            return Err("The engine returned an incomplete or oversized saved name.".into());
        }
        let by = match row["by"].as_str() {
            Some(by) if by.eq_ignore_ascii_case("user") => Some(by.to_owned()),
            by => row["author"]
                .as_str()
                .filter(|author| !author.trim().is_empty())
                .or(by)
                .map(crate::mcp::text::label),
        };
        names.insert(
            address,
            SavedName {
                name: name.to_owned(),
                by,
                revision: row["revision"].as_u64().unwrap_or(revision),
            },
        );
    }
    let next = reply["next_offset"]
        .as_u64()
        .map(|next| next as usize)
        .filter(|_| !rows.is_empty());
    Ok((revision, next))
}

/// The newest revision among the rows of one `annotations` page.
fn newest_row(reply: &Value) -> Option<u64> {
    reply["entries"]
        .as_array()?
        .iter()
        .filter_map(|row| row["revision"].as_u64())
        .max()
}

/// The functions of `binary` whose saved name (or its author) differs from
/// `saved`, with the change to apply.
pub fn name_changes(binary: &BinaryState, saved: &SavedNames) -> Vec<NameChange> {
    let mut changes = Vec::new();
    let mut change = |index: usize, name: Option<String>, by: Option<String>| {
        let row = &binary.functions[index];
        let mut before = vec![binary.shown_name(index).to_owned()];
        before.extend(row.annotated_name.clone());
        if let Some(raw) = &row.name {
            before.push(raw.clone());
            before.extend(raw.strip_prefix('_').map(str::to_owned));
        }
        before.extend(row.demangled.clone());
        before.push(format!("sub_{:x}", row.address));
        before.retain(|name| !name.is_empty());
        before.dedup();
        changes.push(NameChange {
            address: row.address,
            name,
            by,
            before,
        });
    };
    let index_of = |address: u64| {
        binary
            .functions
            .binary_search_by_key(&address, |function| function.address)
            .ok()
    };
    let mut listed: Vec<_> = saved.names.iter().collect();
    listed.sort_unstable_by_key(|(address, _)| **address);
    for (address, saved) in listed {
        let Some(index) = index_of(*address) else {
            continue;
        };
        let row = &binary.functions[index];
        if row.annotated_name.as_deref() != Some(saved.name.as_str())
            || binary.name_author(*address) != saved.by.as_deref()
        {
            change(index, Some(saved.name.clone()), saved.by.clone());
        }
    }
    let removed = |address: &u64| !saved.names.contains_key(address);
    match &saved.covered {
        Covered::Every => {
            for (index, row) in binary.functions.iter().enumerate() {
                if row.annotated_name.is_some() && removed(&row.address) {
                    change(index, None, None);
                }
            }
        }
        Covered::These(addresses) => {
            for address in addresses.iter().filter(|address| removed(address)) {
                if let Some(index) = index_of(*address)
                    && binary.functions[index].annotated_name.is_some()
                {
                    change(index, None, None);
                }
            }
        }
        Covered::Torn => {}
    }
    changes
}

// ---- What the open function refers to ---------------------------------------------

/// The addresses and names the open function's text refers to: branch,
/// call and memory targets of its instructions, generated names
/// (`sub_…`, `g_…`) and every identifier of its pseudocode.
#[derive(Debug, Default)]
pub struct References {
    addresses: HashSet<u64>,
    words: HashSet<String>,
    /// The pseudocode text, for names that are not plain identifiers.
    text: String,
    /// The text is still loading: treat every name as referenced.
    incomplete: bool,
}

impl References {
    pub fn of(view: &FunctionView) -> Self {
        let mut refs = References {
            incomplete: view.pseudocode_loading,
            ..References::default()
        };
        // Only calls (and tail calls) refer to other functions; the
        // function's own branches do not.
        let call_sites: HashSet<u64> = view
            .lines()
            .iter()
            .flat_map(|line| line.call_sites.iter().map(|site| site.address))
            .collect();
        for instruction in view.instructions.iter().filter(|instruction| {
            call_sites.contains(&instruction.address) || is_call(&instruction.text)
        }) {
            for token in disassembly::tokenize(instruction.address, &instruction.text) {
                if let TokenKind::Target(address) = token.kind {
                    refs.addresses.insert(address);
                }
            }
        }
        for line in view.lines() {
            for text in std::iter::once(line.text.as_str()).chain(line.annotated_text.as_deref()) {
                for word in text
                    .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                    .filter(|word| !word.is_empty())
                {
                    if let Some(address) = pseudocode::follow_target(word, None) {
                        refs.addresses.insert(address);
                    }
                    if !refs.words.contains(word) {
                        refs.words.insert(word.to_owned());
                    }
                }
                refs.text.push_str(text);
                refs.text.push('\n');
            }
        }
        refs
    }

    /// Whether the text may show the function at `address`, known by
    /// `names`.
    pub fn mentions(&self, address: u64, names: &[String]) -> bool {
        self.incomplete
            || self.addresses.contains(&address)
            || names.iter().any(|name| {
                let identifier = name
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '$');
                if identifier {
                    self.words.contains(name)
                } else {
                    self.text.contains(name.as_str())
                }
            })
    }
}

/// A call instruction (a tail call shows only as a pseudocode call site).
pub(crate) fn is_call(text: &str) -> bool {
    let (mnemonic, _) = disassembly::split_mnemonic(text);
    let mnemonic = mnemonic.to_ascii_lowercase();
    // `blr*` takes in the pointer-authenticated forms (blraa, blraaz, ...).
    mnemonic.starts_with("call")
        || mnemonic.starts_with("blr")
        || matches!(mnemonic.as_str(), "bl" | "blx" | "jal" | "jalr")
}

// ---- Worker calls ------------------------------------------------------------------

impl Worker {
    /// Read the saved function names of `binary_id`: every one, or only
    /// `addresses` when the notifications named them. With `open`, also
    /// the newest revision of that function's own entries.
    pub fn read_saved_names(
        &self,
        binary_id: String,
        addresses: Option<BTreeSet<u64>>,
        open: Option<u64>,
    ) -> Pending<Result<SavedNames, String>> {
        let (tx, rx) = mpsc::channel();
        let generation = self
            .open_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        let errors = tx.clone();
        let failed = move |w: &Worker, message| {
            let _ = errors.send(Err(message));
            (w.repaint)();
        };
        self.spawn("zword-gui-names", failed, move |w| {
            let current = || w.open_is_current(generation);
            let result = w.saved_names(&binary_id, addresses, open, &current);
            if current() {
                let _ = tx.send(result);
            }
            drop(tx);
            (w.repaint)();
        });
        Pending(rx)
    }

    fn saved_names(
        &self,
        binary_id: &str,
        addresses: Option<BTreeSet<u64>>,
        open: Option<u64>,
        current: &dyn Fn() -> bool,
    ) -> Result<SavedNames, String> {
        let query = |arguments: Value| self.query_panel("annotations", arguments, current);
        let base = |extra: Value| {
            let mut arguments = json!({
                "binary_id": binary_id,
                "detail": "full",
                "budget_ms": tools::PREPARE_BUDGET_MS,
            });
            if let (Some(arguments), Value::Object(extra)) = (arguments.as_object_mut(), extra) {
                arguments.extend(extra);
            }
            arguments
        };
        let mut saved = SavedNames {
            binary_id: binary_id.to_owned(),
            revision: 0,
            names: HashMap::new(),
            covered: Covered::Torn,
            open_revision: None,
        };
        match addresses {
            Some(addresses) => {
                for address in &addresses {
                    let reply = query(base(json!({
                        "kind": FUNCTION_NAME,
                        "address": tools::hex(*address),
                        "limit": 1,
                    })))?;
                    let (revision, _) = parse_names_page(&reply, &mut saved.names)?;
                    saved.revision = saved.revision.max(revision);
                }
                saved.covered = Covered::These(addresses);
            }
            None => {
                for attempt in 0..=TORN_RETRIES {
                    let mut names = HashMap::new();
                    let mut first = None;
                    let mut torn = false;
                    let mut offset = 0;
                    for _ in 0..MAX_PAGES {
                        let reply = query(base(json!({
                            "kind": FUNCTION_NAME,
                            "offset": offset,
                            "limit": PAGE,
                        })))?;
                        let (revision, next) = parse_names_page(&reply, &mut names)?;
                        torn |= *first.get_or_insert(revision) != revision;
                        check_next_offset(offset, next)?;
                        match next {
                            Some(next) => offset = next,
                            None => break,
                        }
                    }
                    saved.names = names;
                    saved.revision = first.unwrap_or_default();
                    if !torn {
                        saved.covered = Covered::Every;
                        break;
                    }
                    if attempt == TORN_RETRIES {
                        saved.covered = Covered::Torn;
                    }
                }
            }
        }
        if let Some(entry) = open {
            let mut offset = 0;
            for _ in 0..MAX_PAGES {
                let reply = query(base(json!({
                    "address": tools::hex(entry),
                    "offset": offset,
                    "limit": PAGE,
                    "detail": "brief",
                })))?;
                if reply["status"] != "complete" {
                    return Err(tools::reply_message(
                        &reply,
                        "annotations did not return the open function's entries",
                    ));
                }
                if let Some(newest) = newest_row(&reply) {
                    saved.open_revision = Some(saved.open_revision.unwrap_or(0).max(newest));
                }
                let next = reply["next_offset"].as_u64().map(|next| next as usize);
                check_next_offset(offset, next)?;
                match next {
                    Some(next) => offset = next,
                    None => break,
                }
            }
        }
        Ok(saved)
    }

    /// Read the open function's pseudocode again, every page, for the
    /// current annotated names, as [`Worker::refresh_decompile`] does; the
    /// answer arrives as [`Event::DecompileRefreshed`], and the returned
    /// handle finishes once the read is over (so a tab keeps one in
    /// flight).
    pub fn refresh_open_names(
        &self,
        binary_id: String,
        address: u64,
        selection: u64,
    ) -> Pending<()> {
        let (tx, rx) = mpsc::channel::<()>();
        let failed = move |w: &Worker, message| {
            w.emit(Event::DecompileRefreshed {
                selection,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-refresh", failed, move |w| {
            let current = || w.selection_is_current(selection);
            let result = w.read_pseudocode_again(binary_id, address, &current);
            if current() {
                w.emit(Event::DecompileRefreshed { selection, result });
            }
            drop(tx);
            (w.repaint)();
        });
        Pending(rx)
    }

    pub(crate) fn read_pseudocode_again(
        &self,
        binary_id: String,
        address: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<Box<Decompilation>, String> {
        let client = self.client().ok_or("zword-mcp is not running")?;
        let mut whole = whole_pseudocode(&binary_id, address, |arguments| {
            self.call_with_retry(&client, "decompile", arguments, None, current)
        })?;
        self.read_unknowns(&client, &mut whole, current);
        Ok(Box::new(whole))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{FunctionPage, FunctionRow, Instruction, PseudoLine};
    use crate::model::AppState;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn calls_include_pointer_authenticated_and_indirect_forms() {
        for call in [
            "bl 0x2000",
            "blr x8",
            "blraaz x8",
            "blraa x8, x9",
            "call qword ptr [rip + 0x10]",
            "callq *%rax",
            "jalr ra",
        ] {
            assert!(is_call(call), "{call}");
        }
        for other in ["b 0x2000", "br x16", "braaz x8", "ret", "jmp rax"] {
            assert!(!is_call(other), "{other}");
        }
    }

    #[test]
    fn a_burst_starts_one_run_after_its_quiet_period() {
        let t = Instant::now();
        let mut d = Debounce::refresh();
        assert!(!d.start(t));
        // 25 requests 10 ms apart.
        for i in 0..25 {
            d.request(t + ms(10 * i));
            assert!(!d.start(t + ms(10 * i)), "no run inside the burst");
        }
        let last = t + ms(240);
        assert!(!d.start(last + ms(299)));
        assert_eq!(d.wait(last + ms(200)), Some(ms(100)));
        assert!(d.start(last + ms(300)));
        assert!(d.in_flight());
        assert!(!d.is_pending());
        assert!(!d.start(last + ms(900)), "one run per burst");
    }

    #[test]
    fn one_run_in_flight_and_a_request_during_it_waits_for_it() {
        let t = Instant::now();
        let mut d = Debounce::refresh();
        d.request(t);
        assert!(d.start(t + ms(300)));
        d.request(t + ms(310));
        assert_eq!(d.wait(t + ms(700)), None, "in flight: its end wakes the UI");
        assert!(!d.start(t + ms(700)), "still in flight");
        d.finish();
        assert!(
            d.start(t + ms(700)),
            "due since 610 ms, runs once the first ends"
        );
        d.finish();
        assert!(!d.start(t + ms(2000)));
    }

    #[test]
    fn a_steady_stream_runs_by_the_max_wait() {
        let t = Instant::now();
        let mut d = Debounce::refresh();
        let mut started = Vec::new();
        for i in 0..400 {
            let now = t + ms(10 * i);
            d.request(now);
            if d.start(now) {
                started.push(10 * i);
                d.finish();
            }
        }
        assert_eq!(started, vec![1500, 3010]);
    }

    #[test]
    fn request_now_and_cancel() {
        let t = Instant::now();
        let mut d = Debounce::refresh();
        d.request_now(t);
        assert_eq!(d.wait(t), Some(Duration::ZERO));
        assert!(d.start(t));
        d.finish();
        d.request(t);
        d.cancel();
        assert!(!d.is_pending());
        assert!(!d.start(t + ms(5000)));
    }

    #[test]
    fn pending_reports_answers_and_abandoned_reads() {
        let (tx, rx) = mpsc::channel();
        let pending = Pending(rx);
        assert!(matches!(pending.poll(), Poll::Waiting));
        tx.send(3).unwrap();
        assert!(matches!(pending.poll(), Poll::Done(Some(3))));
        drop(tx);
        assert!(matches!(pending.poll(), Poll::Done(None)));
    }

    #[test]
    fn notifications_name_an_entry_only_when_they_carry_one() {
        let engine = json!({"binary_id": "ab", "revision": 7, "client_id": 2, "role": "agent"});
        assert_eq!(edited_address(&engine), None);
        assert_eq!(
            edited_address(&json!({"address": "0x1000007f4"})),
            Some(0x1000007f4)
        );
        assert_eq!(edited_address(&json!({"key": "0x2000/v1"})), Some(0x2000));
    }

    fn page(revision: u64, rows: Value, next: Option<u64>) -> Value {
        json!({
            "status": "complete",
            "revision": revision,
            "entries": rows,
            "next_offset": next,
        })
    }

    #[test]
    fn saved_name_reads_escape_authors_and_refuse_clipped_names() {
        let mut rows = json!([{"kind":"function_name","key":"0x10","value":"name",
            "by":"agent","author":"a\nb"}]);
        let mut names = HashMap::new();
        parse_names_page(&page(1, rows.clone(), None), &mut names).unwrap();
        assert_eq!(names[&16].by.as_deref(), Some(r"a\u{a}b"));
        rows[0]["value_truncated"] = json!(true);
        assert!(parse_names_page(&page(1, rows, None), &mut names).is_err());
    }

    #[test]
    fn a_names_page_keeps_authors_and_skips_other_kinds() {
        let reply = page(
            9,
            json!([
                {"kind": "function_name", "key": "0x1000", "value": "r2_fn_1", "by": "agent", "author": "alpine-edit", "revision": 8},
                {"kind": "function_name", "key": "0x2000", "value": "mine", "by": "user", "author": "zword-gui", "revision": 3},
                {"kind": "function_name", "key": "0x3000", "value": "anon", "by": "agent", "revision": 4},
                {"kind": "function_comment", "key": "0x1000", "value": "x", "by": "agent", "revision": 5},
            ]),
            Some(256),
        );
        let mut names = HashMap::new();
        assert_eq!(parse_names_page(&reply, &mut names), Ok((9, Some(256))));
        assert_eq!(names.len(), 3);
        assert_eq!(names[&0x1000].by.as_deref(), Some("alpine-edit"));
        assert_eq!(names[&0x1000].revision, 8);
        assert_eq!(names[&0x2000].by.as_deref(), Some("user"));
        assert_eq!(names[&0x3000].by.as_deref(), Some("agent"));
        let refused = json!({"status": "failed", "message": "no such binary"});
        assert!(parse_names_page(&refused, &mut names).is_err());
    }

    fn state(rows: &[(u64, Option<&str>, Option<&str>)]) -> AppState {
        let mut state = AppState::default();
        state.begin_open("ls".into(), 1);
        let rows = rows
            .iter()
            .map(|(address, name, annotated)| FunctionRow {
                address: *address,
                name: name.map(str::to_owned),
                annotated_name: annotated.map(str::to_owned),
                ..FunctionRow::default()
            })
            .collect();
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                status: tools::Status::Complete,
                rows,
                ..FunctionPage::default()
            },
        });
        state
    }

    fn saved(names: &[(u64, &str)], covered: Covered) -> SavedNames {
        SavedNames {
            binary_id: "ab".into(),
            revision: 30,
            names: names
                .iter()
                .map(|(address, name)| {
                    (
                        *address,
                        SavedName {
                            name: (*name).to_owned(),
                            by: Some("alpine-edit".into()),
                            revision: 30,
                        },
                    )
                })
                .collect(),
            covered,
            open_revision: None,
        }
    }

    #[test]
    fn changes_are_new_names_new_authors_and_removals() {
        let mut state = state(&[
            (0x1000, Some("_main"), None),
            (0x2000, None, Some("old")),
            (0x3000, None, Some("gone")),
            (0x4000, None, None),
        ]);
        let listing = saved(&[(0x1000, "r2_fn_1"), (0x2000, "old")], Covered::Every);
        let binary = state.binary.as_ref().unwrap();
        let changes = name_changes(binary, &listing);
        let addresses: Vec<_> = changes.iter().map(|c| c.address).collect();
        // 0x2000 keeps its name but learns its author; 0x3000 lost its name.
        assert_eq!(addresses, vec![0x1000, 0x2000, 0x3000]);
        assert_eq!(changes[2].name, None);
        assert!(changes[0].before.contains(&"main".to_owned()));
        assert!(changes[0].before.contains(&"_main".to_owned()));
        assert!(changes[0].before.contains(&"sub_1000".to_owned()));
        for change in changes {
            state.update_function_annotation_by(change.address, change.name, change.by);
        }
        let binary = state.binary.as_ref().unwrap();
        assert!(name_changes(binary, &listing).is_empty(), "applied once");
        assert_eq!(binary.name_author(0x1000), Some("alpine-edit"));

        // A torn listing never removes; a targeted one removes only its own.
        let torn = saved(&[], Covered::Torn);
        assert!(name_changes(binary, &torn).is_empty());
        let only = saved(&[], Covered::These(BTreeSet::from([0x2000])));
        let changes = name_changes(binary, &only);
        assert_eq!(changes.len(), 1);
        assert_eq!(
            (changes[0].address, changes[0].name.clone()),
            (0x2000, None)
        );
    }

    fn view(lines: &[&str], instructions: &[(u64, &str)]) -> FunctionView {
        let mut view = FunctionView::default();
        view.decompilation = Some(Decompilation {
            lines: lines
                .iter()
                .map(|text| PseudoLine {
                    text: (*text).to_owned(),
                    ..PseudoLine::default()
                })
                .collect(),
            ..Decompilation::default()
        });
        view.instructions = instructions
            .iter()
            .map(|(address, text)| Instruction {
                address: *address,
                size: 4,
                bytes: String::new(),
                text: (*text).to_owned(),
                raw_text: None,
                block: None,
            })
            .collect();
        view
    }

    #[test]
    fn references_cover_calls_generated_names_and_identifiers() {
        let lines = [
            "int64_t sort_compare(int64_t a1)",
            "  v2 = sub_100003f08(a1);",
            "  return strcmp(v2, g_100008010);",
            "  return operator new(unsigned long)(8);",
        ];
        let instructions = [
            (0x1000007f4, "bl 0x100004000"),
            (0x1000007f8, "bl $+0x10"),
            (0x1000007fc, "b.lt 0x100000790"),
            (0x100000800, "b 0x100005000"),
        ];
        let v = view(&lines, &instructions);
        let refs = References::of(&v);
        let names = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert!(refs.mentions(0x100003f08, &[]), "generated call name");
        assert!(refs.mentions(0x100008010, &[]), "generated global name");
        assert!(refs.mentions(0x100004000, &[]), "call target");
        assert!(refs.mentions(0x100000808, &[]), "relative call target");
        assert!(
            !refs.mentions(0x100000790, &[]),
            "a branch is not a reference"
        );
        assert!(
            !refs.mentions(0x100005000, &[]),
            "nor a jump that is no call site"
        );
        let mut tail = view(&lines, &instructions);
        tail.decompilation.as_mut().unwrap().lines[2]
            .call_sites
            .push(crate::mcp::tools::SourceSpan {
                address: 0x100000800,
                size: 4,
                bytes: String::new(),
            });
        assert!(
            References::of(&tail).mentions(0x100005000, &[]),
            "a tail call site"
        );
        assert!(refs.mentions(0x5000, &names(&["_strcmp", "strcmp"])));
        assert!(refs.mentions(0x6000, &names(&["operator new(unsigned long)"])));
        assert!(!refs.mentions(0x7000, &names(&["sub_7000", "usage"])));
        assert!(
            !refs.mentions(0x7000, &names(&["sort"])),
            "whole words only"
        );
        let mut loading = view(&[], &[]);
        loading.pseudocode_loading = true;
        assert!(References::of(&loading).mentions(0x7000, &[]));
    }
}
