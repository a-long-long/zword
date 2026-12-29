// theme-lint: 0
//! The facts card of a global: what the engine says of it (`resolve_data`)
//! and how many references the index has (`xrefs`), each fact marked
//! observed or inferred.
//!
//! The Globals view shows the card as its rows' tooltip ([`text`]); the
//! code views show it when the pointer rests on a global's token
//! ([`hover`]). The code views have no worker, so the tab publishes its
//! worker and open binary once a frame ([`publish`]); a hovered token is
//! read once (one read at a time, a newer token cancels an older read) and
//! kept until the binary's revision changes. A failed read is read again
//! on a later hover, once [`RETRY_AFTER`] has passed.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egui::Ui;

use super::globals::{Basis, FactRow, fact_rows};
use crate::mcp::classes::GlobalFacts;
use crate::mcp::tools::Status;
use crate::mcp::xrefs::{XrefPage, XrefTarget};
use crate::model::{BinaryState, FunctionView};
use crate::remote::Remote;
use crate::theme::{fonts, palette, text, tokens};
use crate::worker::Worker;
use crate::worker::xrefs::read_xrefs;

/// The last line of the card in the Globals list.
pub const LIST_HINT: &str = "Enter shows its bytes, X its references, Y sets its type";
/// The last line of the card over a token in a code view.
pub const CODE_HINT: &str = "Double-click goes to it, X lists its references, Y sets its type";

/// How many references the index has for a global.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrefCount {
    pub total: usize,
    /// More references than the first page counted (no total given).
    pub more: bool,
    /// Counts by kind, as the engine orders them ("2 reads, 1 write").
    pub kinds: Vec<(String, usize)>,
    /// Why there are none (a message or the index's note).
    pub note: Option<String>,
}

impl XrefCount {
    pub fn of(page: &XrefPage) -> XrefCount {
        let total = page.total.unwrap_or(page.rows.len());
        XrefCount {
            total,
            more: page.total.is_none() && page.next_offset.is_some(),
            kinds: page
                .by_kind
                .iter()
                .map(|(kind, count)| (kind.label(), *count))
                .collect(),
            note: page.message.clone().or_else(|| page.note.clone()),
        }
    }

    /// "3 references (2 read, 1 write)", "None found".
    pub fn label(&self) -> String {
        if self.total == 0 {
            return "None found".to_owned();
        }
        let mut label = text::counted(self.total, "reference", "references");
        if self.more {
            label = format!("{label}+");
        }
        if self.kinds.len() > 1 {
            let kinds: Vec<String> = self
                .kinds
                .iter()
                .map(|(kind, count)| format!("{} {kind}", text::grouped(*count as u64)))
                .collect();
            label = format!("{label} ({})", kinds.join(", "));
        }
        label
    }
}

/// What the card shows of one global, read in one go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub facts: GlobalFacts,
    /// The reference count; an error leaves the facts shown.
    pub xrefs: Result<XrefCount, String>,
}

impl Card {
    /// The engine says this is code (a function's address used as a
    /// value), not data: the code views keep their plain name tooltip.
    pub fn is_code(&self) -> bool {
        let kind = self.facts.kind.as_deref().unwrap_or_default();
        matches!(kind, "function" | "code" | "instruction" | "thunk")
            || self
                .facts
                .section
                .as_deref()
                .is_some_and(|section| section.ends_with("__text") || section == ".text")
    }
}

/// The card's rows: the facts, then the references when they were read.
pub fn rows(facts: &GlobalFacts, xrefs: Option<&Result<XrefCount, String>>) -> Vec<FactRow> {
    let mut rows = fact_rows(facts);
    if let Some(xrefs) = xrefs {
        let (value, color) = match xrefs {
            Ok(count) => (
                count.label(),
                if count.total == 0 {
                    palette().text_muted
                } else {
                    palette().code_text
                },
            ),
            Err(message) => (text::error_text(message).message, palette().bad),
        };
        rows.push(FactRow {
            label: "Xrefs",
            value,
            color,
            basis: Some(Basis::Inferred),
            tip: Some(match xrefs {
                Ok(XrefCount {
                    note: Some(note), ..
                }) => note.clone(),
                _ => "Sites are observed; that they refer to it is inferred".to_owned(),
            }),
            code: false,
        });
    }
    rows
}

/// The card as text, for a plain tooltip: the name and address, each fact
/// (`Label: value`, "(inferred)" after inferred ones), then `hint`.
/// `facts` is `None` while the read is under way.
pub fn text(
    name: &str,
    address: u64,
    facts: Option<&Result<GlobalFacts, String>>,
    xrefs: Option<&Result<XrefCount, String>>,
    hint: &str,
) -> String {
    let mut tip = format!("{name}\n{}", text::addr(address));
    match facts {
        Some(Ok(facts)) => {
            for row in rows(facts, xrefs) {
                let basis = match row.basis {
                    Some(Basis::Inferred) => " (inferred)",
                    _ => "",
                };
                tip.push_str(&format!("\n{}: {}{basis}", row.label, row.value));
            }
        }
        Some(Err(message)) => {
            tip.push_str(&format!("\n{}", text::error_text(message).message));
        }
        None => tip.push_str(&format!(
            "\nReading what the engine knows{}",
            text::ELLIPSIS
        )),
    }
    tip.push('\n');
    tip.push_str(hint);
    tip
}

/// Draw the card in a tooltip `ui`: the name and address, a grid of facts
/// with their basis, a partial-index warning and `hint`.
pub fn show(
    ui: &mut Ui,
    name: &str,
    address: u64,
    card: Option<&Result<Card, String>>,
    hint: &str,
) {
    ui.set_max_width(CARD_WIDTH);
    ui.horizontal(|ui| {
        ui.label(text::code_bold(name).color(palette().code_text));
        ui.label(text::code_meta(text::addr(address)).color(palette().observed));
    });
    match card {
        None => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(text::caption(format!(
                    "Reading what the engine knows{}",
                    text::ELLIPSIS
                )));
            });
        }
        Some(Err(message)) => {
            ui.label(text::caption(text::error_text(message).message).color(palette().bad));
            ui.label(text::caption(RETRY_HINT).color(palette().text_muted));
        }
        Some(Ok(card)) => {
            let rows = rows(&card.facts, Some(&card.xrefs));
            // The value column fits the widest value, within the card.
            let measure = |ui: &Ui, text: &str, font: egui::FontId| {
                ui.fonts_mut(|f| {
                    f.layout_no_wrap(text.to_owned(), font, palette().text)
                        .size()
                        .x
                })
            };
            let code = text::code_font(ui.style());
            let labels = rows
                .iter()
                .map(|row| measure(ui, row.label, fonts::caption()))
                .fold(0.0, f32::max);
            let basis = measure(ui, "Observed", fonts::caption());
            let room = (CARD_WIDTH - labels - basis - 2.0 * tokens::S5).max(tokens::S6 * 4.0);
            let column = rows
                .iter()
                .map(|row| {
                    let font = if row.code { code.clone() } else { fonts::ui() };
                    measure(ui, &row.value, font)
                })
                .fold(0.0, f32::max)
                .min(room);
            egui::Grid::new(("global_card", address))
                .num_columns(3)
                .spacing([tokens::S5, tokens::S0])
                .show(ui, |ui| {
                    for row in &rows {
                        ui.label(text::caption(row.label).color(palette().text_muted));
                        let value = if row.code {
                            text::code(&row.value)
                        } else {
                            text::ui(&row.value)
                        };
                        ui.scope(|ui| {
                            ui.set_width(column);
                            ui.add(egui::Label::new(value.color(row.color)).truncate());
                        });
                        match row.basis {
                            Some(Basis::Observed) => {
                                ui.label(text::caption("Observed").color(palette().observed))
                            }
                            Some(Basis::Inferred) => {
                                ui.label(text::caption("Inferred").color(palette().inferred))
                            }
                            None => ui.label(""),
                        };
                        ui.end_row();
                    }
                });
            if card.facts.status == Status::Partial {
                ui.label(
                    text::caption(format!(
                        "{} Partial index: a missing name or reference is not evidence of none.",
                        text::WARN_GLYPH
                    ))
                    .color(palette().warn),
                );
            }
        }
    }
    ui.label(text::caption(hint).color(palette().text_muted));
}

/// The widest the card grows: long values are cut (their row's tooltip in
/// the Globals view has them whole).
const CARD_WIDTH: f32 = tokens::MIN_CENTER;

// ---- Between the tab and the code views ------------------------------------

/// What the code views read cards with: the tab's worker, its open
/// binary and function.
#[derive(Clone)]
struct Source {
    worker: Worker,
    /// The ID reads use, and another ID the engine answered with (a
    /// container opened as its slice).
    binary_id: String,
    answered_id: Option<String>,
    revision: u64,
    function: Option<u64>,
}

fn source_id() -> egui::Id {
    egui::Id::unique("zword.global_card.source")
}

fn cards_id() -> egui::Id {
    egui::Id::unique("zword.global_card.cards")
}

/// Publish the active tab's worker, open binary and open function for the
/// code views' cards (once a frame). Without a binary ID the cards are off.
pub fn publish(
    ctx: &egui::Context,
    worker: &Worker,
    binary: Option<&BinaryState>,
    view: Option<&FunctionView>,
) {
    let source = binary.and_then(|binary| {
        Some(Source {
            worker: worker.clone(),
            binary_id: binary.binary_id.clone()?,
            answered_id: binary.answered_id.clone(),
            revision: binary.revision(),
            function: view.map(|view| view.address),
        })
    });
    ctx.data_mut(|data| match source {
        Some(source) => {
            data.insert_temp(source_id(), Arc::new(source));
        }
        None => data.remove::<Arc<Source>>(source_id()),
    });
}

/// What a token in a code view belongs to, to check it against the
/// published binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner<'a> {
    /// A decompilation of this binary (its `binary_id`, when it has one).
    Binary(Option<&'a str>),
    /// The listing of this function.
    Function(u64),
}

/// The key a card is kept under: the binary, its revision and the global.
/// A rename or a new list bumps the revision and the card is read again.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CardKey {
    pub binary_id: String,
    pub revision: u64,
    pub address: u64,
}

/// The key for `address` in what `source` publishes, if `owner` is shown
/// from it.
fn key_for(source: &Source, owner: Owner<'_>, address: u64) -> Option<CardKey> {
    let shown = match owner {
        Owner::Binary(None) => true,
        Owner::Binary(Some(id)) => {
            id == source.binary_id || source.answered_id.as_deref() == Some(id)
        }
        Owner::Function(function) => source.function == Some(function),
    };
    shown.then(|| CardKey {
        binary_id: source.binary_id.clone(),
        revision: source.revision,
        address,
    })
}

/// Cards kept at most.
const MAX_CARDS: usize = 256;

/// How long a failed read is kept before a new hover reads it again.
pub const RETRY_AFTER: Duration = Duration::from_secs(2);

/// Under a failed card: how to read it again.
pub const RETRY_HINT: &str = "Point at it again in a moment to retry";

/// The cards read so far and the one read in flight.
#[derive(Default)]
struct Cards {
    ready: HashMap<CardKey, Result<Card, String>>,
    /// Ready keys, oldest first (the oldest goes past [`MAX_CARDS`]).
    order: VecDeque<CardKey>,
    pending: Option<CardKey>,
    remote: Remote<Card>,
    /// When each failed read failed, to read it again later.
    failed: HashMap<CardKey, Instant>,
    /// The key and frame of the last ask, to tell a new hover from the
    /// same tooltip drawn again.
    last_ask: Option<(CardKey, u64)>,
}

impl Cards {
    /// Take the answer in flight, if it came.
    fn poll(&mut self) {
        if let Some(result) = self.remote.poll()
            && let Some(key) = self.pending.take()
        {
            self.keep(key, result);
        }
    }

    fn keep(&mut self, key: CardKey, result: Result<Card, String>) {
        // Another revision of the binary: what was read is stale.
        if self
            .order
            .front()
            .is_some_and(|old| old.binary_id != key.binary_id || old.revision != key.revision)
        {
            self.ready.clear();
            self.order.clear();
            self.failed.clear();
        }
        if result.is_err() {
            self.failed.insert(key.clone(), Instant::now());
        } else {
            self.failed.remove(&key);
        }
        if self.ready.insert(key.clone(), result).is_none() {
            self.order.push_back(key);
        }
        while self.order.len() > MAX_CARDS {
            if let Some(old) = self.order.pop_front() {
                self.ready.remove(&old);
                self.failed.remove(&old);
            }
        }
    }

    /// The card for `key`, starting its read (and dropping an older one in
    /// flight) the first time it is asked for once the pointer has rested
    /// (`rested`): a sweep across tokens starts nothing. `frame` is the
    /// frame's number: a failed read asked for in a new hover (not in the
    /// next frame after the last ask for it) at least [`RETRY_AFTER`] after
    /// it failed is read again.
    fn want(
        &mut self,
        key: &CardKey,
        rested: bool,
        frame: u64,
        start: impl FnOnce(&mut Remote<Card>),
    ) -> Option<&Result<Card, String>> {
        self.poll();
        let new_hover = !self
            .last_ask
            .as_ref()
            .is_some_and(|(last, at)| last == key && frame <= at.saturating_add(1));
        self.last_ask = Some((key.clone(), frame));
        if rested
            && new_hover
            && self
                .failed
                .get(key)
                .is_some_and(|at| at.elapsed() >= RETRY_AFTER)
        {
            self.failed.remove(key);
            self.ready.remove(key);
            self.order.retain(|old| old != key);
        }
        if rested && !self.ready.contains_key(key) && self.pending.as_ref() != Some(key) {
            self.remote.cancel();
            self.pending = Some(key.clone());
            start(&mut self.remote);
        }
        self.ready.get(key)
    }
}

/// Read a global's card: its facts, then the first page of its
/// references (one job).
fn read_card(
    worker: &Worker,
    binary_id: &str,
    address: u64,
    current: &dyn Fn() -> bool,
) -> Result<Card, String> {
    let facts = worker.read_global(binary_id, address, current)?;
    let xrefs = if current() {
        read_xrefs(worker, binary_id, &XrefTarget::Address(address), 0, current)
            .map(|page| XrefCount::of(&page))
    } else {
        Err("Stopped".to_owned())
    };
    Ok(Card { facts, xrefs })
}

/// What [`hover`] drew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hovered {
    /// The card (read, or being read).
    Card,
    /// No card: no binary published for this token, or the engine says
    /// it is code. The caller draws its own tooltip.
    None,
}

/// Inside a tooltip shown over a global's token (so after the hover
/// delay): its card, read the first time. `owner` says where the token
/// is shown, to check it against the published binary.
pub fn hover(ui: &mut Ui, owner: Owner<'_>, name: &str, address: u64) -> Hovered {
    let ctx = ui.ctx().clone();
    let Some(source) = ctx.data(|data| data.get_temp::<Arc<Source>>(source_id())) else {
        return Hovered::None;
    };
    let Some(key) = key_for(&source, owner, address) else {
        return Hovered::None;
    };
    let cards = ctx.data_mut(|data| {
        data.get_temp_mut_or_insert_with(cards_id(), || Arc::new(Mutex::new(Cards::default())))
            .clone()
    });
    let Ok(mut cards) = cards.lock() else {
        return Hovered::None;
    };
    // The tooltip opens after the hover delay; it stays open while the
    // pointer moves along the row, so a token's read waits until the
    // pointer has rested on it as long.
    let delay = ui.style().interaction.tooltip_delay;
    let still = ctx.input(|input| input.pointer.time_since_last_movement());
    let rested = still >= delay;
    if !rested {
        ctx.request_repaint_after_secs(delay - still);
    }
    let frame = ctx.cumulative_frame_nr();
    let card = cards
        .want(&key, rested, frame, |remote| {
            let id = key.binary_id.clone();
            remote.request(&ctx, &source.worker, move |worker, current| {
                read_card(worker, &id, address, current)
            });
        })
        .cloned();
    drop(cards);
    if card
        .as_ref()
        .is_some_and(|card| card.as_ref().is_ok_and(Card::is_code))
    {
        return Hovered::None;
    }
    show(ui, name, address, card.as_ref(), CODE_HINT);
    Hovered::Card
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::xrefs::XrefKind;

    fn facts() -> GlobalFacts {
        GlobalFacts {
            address: 0x1_0000_c0d8,
            status: Status::Complete,
            mapped: Some(true),
            section: Some("__bss".into()),
            segment: Some("__DATA".into()),
            writable: Some(true),
            kind: Some("data".into()),
            bytes: Some("0000000000000000".into()),
            value: Some("0x0".into()),
            ..GlobalFacts::default()
        }
    }

    fn key(revision: u64, address: u64) -> CardKey {
        CardKey {
            binary_id: "a".repeat(64),
            revision,
            address,
        }
    }

    fn card() -> Card {
        Card {
            facts: facts(),
            xrefs: Ok(XrefCount {
                total: 3,
                more: false,
                kinds: vec![("read".into(), 2), ("write".into(), 1)],
                note: None,
            }),
        }
    }

    #[test]
    fn the_text_card_lists_facts_references_and_the_hint() {
        let tip = text("g_10000c0d8", 0x1_0000_c0d8, None, None, LIST_HINT);
        assert!(tip.contains("Reading what the engine knows"), "{tip}");
        assert!(tip.ends_with(LIST_HINT));
        let read = Ok(facts());
        let tip = text("g_10000c0d8", 0x1_0000_c0d8, Some(&read), None, LIST_HINT);
        assert!(tip.starts_with("g_10000c0d8\n0x10000c0d8\n"), "{tip}");
        assert!(tip.contains("Value: 0x0 (inferred)"), "{tip}");
        assert!(!tip.contains("Xrefs"), "not read in the list: {tip}");
        let xrefs = card().xrefs;
        let tip = text("g", 0x1_0000_c0d8, Some(&read), Some(&xrefs), CODE_HINT);
        assert!(
            tip.contains("Xrefs: 3 references (2 read, 1 write) (inferred)"),
            "{tip}"
        );
        let failed = Err("resolve_data failed: busy".to_owned());
        let tip = text("g", 0x10, Some(&failed), None, CODE_HINT);
        assert!(
            tip.contains("resolve_data failed: busy") || tip.contains("busy"),
            "{tip}"
        );
    }

    #[test]
    fn reference_counts_read_plainly() {
        let page = XrefPage {
            total: Some(1),
            by_kind: vec![(XrefKind::Read, 1)],
            ..XrefPage::default()
        };
        assert_eq!(XrefCount::of(&page).label(), "1 reference");
        assert_eq!(XrefCount::of(&XrefPage::default()).label(), "None found");
        let unknown_total = XrefPage {
            next_offset: Some(256),
            ..XrefPage::default()
        };
        assert!(XrefCount::of(&unknown_total).more);
        let more = XrefCount {
            total: 256,
            more: true,
            kinds: vec![("read".into(), 256)],
            note: None,
        };
        assert_eq!(more.label(), "256 references+");
    }

    #[test]
    fn cards_are_kept_per_binary_revision_and_read_once() {
        let mut cards = Cards::default();
        let mut started = 0;
        // Passing over it: no read.
        assert!(
            cards
                .want(&key(1, 0x10), false, 1, |_| started += 1)
                .is_none()
        );
        assert_eq!(started, 0);
        assert!(
            cards
                .want(&key(1, 0x10), true, 1, |_| started += 1)
                .is_none()
        );
        // Asked again while in flight: no second read.
        assert!(
            cards
                .want(&key(1, 0x10), true, 1, |_| started += 1)
                .is_none()
        );
        assert_eq!(started, 1);
        cards.pending = None;
        cards.keep(key(1, 0x10), Ok(card()));
        assert!(
            cards
                .want(&key(1, 0x10), true, 1, |_| started += 1)
                .is_some()
        );
        assert_eq!(started, 1, "kept: not read again");
        // Another token while one is in flight: the older read is dropped
        // and one read runs at a time.
        cards.want(&key(1, 0x20), true, 1, |_| started += 1);
        cards.want(&key(1, 0x30), true, 1, |_| started += 1);
        assert_eq!(started, 3);
        assert_eq!(cards.pending, Some(key(1, 0x30)));
        // A new revision (a rename) reads it again and forgets the old.
        assert!(
            cards
                .want(&key(2, 0x10), true, 1, |_| started += 1)
                .is_none()
        );
        assert_eq!(started, 4);
        cards.pending = None;
        cards.keep(key(2, 0x10), Ok(card()));
        assert!(!cards.ready.contains_key(&key(1, 0x10)));
        // Bounded.
        for address in 0..(MAX_CARDS as u64 + 10) {
            cards.keep(key(2, 0x1000 + address), Ok(card()));
        }
        assert_eq!(cards.ready.len(), MAX_CARDS);
        assert_eq!(cards.order.len(), MAX_CARDS);
    }

    #[test]
    fn a_failed_read_is_read_again_on_a_later_hover() {
        let mut cards = Cards::default();
        let mut started = 0;
        cards.want(&key(1, 0x10), true, 1, |_| started += 1);
        cards.pending = None;
        cards.keep(key(1, 0x10), Err("busy".into()));
        // The same tooltip, next frames: the error stays, no new read.
        assert!(matches!(
            cards.want(&key(1, 0x10), true, 2, |_| started += 1),
            Some(Err(_))
        ));
        assert_eq!(started, 1);
        // A new hover right away: still the error (too soon).
        cards.want(&key(1, 0x20), true, 3, |_| started += 1);
        cards.pending = None;
        assert!(matches!(
            cards.want(&key(1, 0x10), true, 4, |_| started += 1),
            Some(Err(_))
        ));
        assert_eq!(started, 2);
        // Later, the same tooltip still open: no read.
        let past = Instant::now() - RETRY_AFTER - Duration::from_millis(10);
        cards.failed.insert(key(1, 0x10), past);
        cards.want(&key(1, 0x10), true, 5, |_| started += 1);
        assert_eq!(started, 2);
        // A new hover after the delay reads it again.
        assert!(
            cards
                .want(&key(1, 0x10), true, 9, |_| started += 1)
                .is_none()
        );
        assert_eq!(started, 3);
        assert_eq!(cards.pending, Some(key(1, 0x10)));
        // A good answer is kept for good.
        cards.pending = None;
        cards.keep(key(1, 0x10), Ok(card()));
        assert!(!cards.failed.contains_key(&key(1, 0x10)));
        assert!(
            cards
                .want(&key(1, 0x10), true, 20, |_| started += 1)
                .is_some()
        );
        assert_eq!(started, 3);
    }

    #[test]
    fn a_token_is_carded_only_for_the_published_binary() {
        let (worker, _events) = Worker::new(|| {});
        let source = Source {
            worker,
            binary_id: "a".repeat(64),
            answered_id: Some("b".repeat(64)),
            revision: 7,
            function: Some(0x1000),
        };
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        assert_eq!(
            key_for(&source, Owner::Binary(Some(&a)), 0x10),
            Some(key(7, 0x10))
        );
        assert_eq!(
            key_for(&source, Owner::Binary(Some(&b)), 0x10),
            Some(key(7, 0x10)),
            "a slice's answer reads with the tab's ID"
        );
        assert_eq!(key_for(&source, Owner::Binary(Some(&c)), 0x10), None);
        assert_eq!(
            key_for(&source, Owner::Function(0x1000), 0x10),
            Some(key(7, 0x10))
        );
        assert_eq!(key_for(&source, Owner::Function(0x2000), 0x10), None);
    }

    #[test]
    fn code_is_not_carded() {
        let mut code = card();
        assert!(!code.is_code());
        code.facts.section = Some("__TEXT,__text".into());
        assert!(code.is_code());
        let mut function = card();
        function.facts.kind = Some("function".into());
        assert!(function.is_code());
    }

    #[test]
    fn the_card_draws_its_facts_and_basis() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let card = Ok(card());
        let mut out = ctx.run_ui(Default::default(), |ui| {
            show(ui, "g_10000c0d8", 0x1_0000_c0d8, Some(&card), CODE_HINT);
        });
        out.textures_delta.clear();
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        for needle in [
            "g_10000c0d8",
            "0x10000c0d8",
            "Section",
            "Value",
            "Bytes",
            "Xrefs",
            "Observed",
            "Inferred",
            CODE_HINT,
        ] {
            assert!(
                texts.iter().any(|t| t.contains(needle)),
                "{needle}: {texts:?}"
            );
        }
    }
}
