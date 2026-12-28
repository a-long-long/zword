// theme-lint: 0
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mcp::client::{CallError, McpClient};
use crate::mcp::session::valid_binary_id;
use crate::views::inspection::DetailPanel;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Details,
    #[serde(alias = "decompile")]
    Pseudocode,
    Disassembly,
    #[serde(alias = "xrefs")]
    References,
    Strings,
    Hex,
    Graph,
    Ir,
    Ssa,
    Hir,
    Functions,
    /// The binary-wide panes. Servers before 0.2.2 do not know them.
    Overview,
    Search,
    Bookmarks,
}

impl View {
    pub fn panel(self) -> Option<DetailPanel> {
        Some(match self {
            Self::Details | Self::Pseudocode | Self::Functions => return None,
            Self::Overview => DetailPanel::Overview,
            Self::Search => DetailPanel::Search,
            Self::Bookmarks => DetailPanel::Bookmarks,
            Self::Disassembly => DetailPanel::Disassembly,
            Self::References => DetailPanel::References,
            Self::Strings => DetailPanel::Strings,
            Self::Hex => DetailPanel::Hex,
            Self::Graph => DetailPanel::Graph,
            Self::Ir => DetailPanel::Ir,
            Self::Ssa => DetailPanel::Ssa,
            Self::Hir => DetailPanel::Hir,
        })
    }

    /// One of the views an older server refuses.
    pub fn binary_wide(self) -> bool {
        matches!(self, Self::Overview | Self::Search | Self::Bookmarks)
    }

    /// The name the server uses.
    pub fn name(self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default()
    }
}

impl From<DetailPanel> for View {
    fn from(panel: DetailPanel) -> Self {
        match panel {
            DetailPanel::Disassembly => Self::Disassembly,
            DetailPanel::References => Self::References,
            DetailPanel::Strings => Self::Strings,
            DetailPanel::Hex => Self::Hex,
            DetailPanel::Graph => Self::Graph,
            DetailPanel::Ir => Self::Ir,
            DetailPanel::Ssa => Self::Ssa,
            DetailPanel::Hir => Self::Hir,
            DetailPanel::Overview => Self::Overview,
            DetailPanel::Search => Self::Search,
            DetailPanel::Bookmarks => Self::Bookmarks,
            // Servers have no changes, classes, globals, diff or types
            // view: the place is the function list.
            DetailPanel::Changes
            | DetailPanel::Classes
            | DetailPanel::Globals
            | DetailPanel::Diff
            | DetailPanel::Types
            | DetailPanel::Debug => Self::Functions,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Lines {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Navigation {
    pub binary_id: String,
    pub address: Option<String>,
    pub lines: Option<Lines>,
    pub view: Option<View>,
    pub note: Option<String>,
}

impl Navigation {
    pub fn parse(value: Value) -> Option<Self> {
        let mut navigation: Self = serde_json::from_value(value).ok()?;
        if !valid_binary_id(&navigation.binary_id) {
            return None;
        }
        if navigation.address.as_ref().is_some_and(|address| {
            !address.starts_with("0x") || crate::app::parse_hex_address(address).is_err()
        }) || navigation.lines.is_some_and(|lines| {
            lines.end <= lines.start
                || lines.end > u32::MAX as usize
                || lines.end - lines.start > 4096
        }) {
            return None;
        }
        if let Some(note) = navigation.note.take() {
            navigation.note = Some(crate::theme::text::display_label(&note));
        }
        Some(navigation)
    }
}

/// What the engine reports about an artifact a session opened, to name it
/// while the engine gives no file name (`source_name`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactFacts {
    /// "Mach-O", "ELF", "PE32+": as people write it.
    pub format: Option<String>,
    pub architecture: Option<String>,
    /// The input's size in bytes.
    pub size: Option<u64>,
}

/// The first 8 characters of a binary ID.
pub fn short_id(binary_id: &str) -> &str {
    binary_id
        .char_indices()
        .nth(8)
        .map_or(binary_id, |(end, _)| &binary_id[..end])
}

/// The name of an artifact whose file name this window does not know (an
/// agent's or an attached session's): "Mach-O · arm64e · 1.2 MiB ·
/// 6c1b760a", or "Artifact 6c1b760a" before anything is known about it.
/// Every such title goes through here, until the engine reports the file
/// name it imported (`source_name`). Never contains a path separator, as
/// tabs keep it as their placeholder path.
pub fn artifact_label(binary_id: &str, facts: Option<&ArtifactFacts>) -> String {
    let short = short_id(binary_id);
    let mut parts: Vec<String> = Vec::new();
    if let Some(facts) = facts {
        parts.extend(facts.format.iter().cloned());
        parts.extend(facts.architecture.iter().cloned());
        parts.extend(facts.size.map(crate::views::file_summary::size_label));
    }
    let label = if parts.is_empty() {
        format!("Artifact {short}")
    } else {
        parts.push(short.to_owned());
        parts.join(" · ")
    };
    label.replace(['/', '\\'], "∕")
}

pub fn progress_label(value: &Value) -> Option<String> {
    match value["status"].as_str()? {
        "running" => {
            let counters = value["candidate_count"]
                .as_u64()
                .zip(value["pending"].as_u64())
                .and_then(|(total, pending)| total.checked_sub(pending).map(|done| (done, total)));
            Some(counters.map_or_else(
                || "Analysis running".into(),
                |(done, total)| format!("{done} / {total} functions"),
            ))
        }
        "finished" if value["stop_reason"] == "cancelled" => Some("Analysis canceled".into()),
        "finished" if value["stop_reason"] == "finished" => Some("Analysis complete".into()),
        "finished" => Some("Analysis paused".into()),
        "failed" => Some("Analysis failed".into()),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Bytes {
    pub address: String,
    pub length: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Focus {
    pub binary_id: String,
    pub address: Option<String>,
    pub lines: Option<Lines>,
    pub bytes: Option<Bytes>,
    pub view: View,
}

/// What the server made of a published focus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Published {
    Sent,
    /// The server knows the binary-wide views.
    ViewsSupported,
    /// It does not (an older engine): report them as `functions`.
    ViewsUnsupported,
}

/// Whether a server's answers say it knows `view`: `session_info` lists
/// `supported_views` from 0.2.2 on, and a refused view comes back as
/// `status: "unsupported"` (or, from an older server, as an argument error).
fn views_supported(session_info: &Value, view: View) -> bool {
    session_info["supported_views"]
        .as_array()
        .is_some_and(|views| views.iter().any(|name| name == &json!(view.name())))
}

fn focus_refused(reply: &Result<Value, CallError>) -> bool {
    match reply {
        Ok(value) => value["status"] == "unsupported",
        Err(CallError::Rpc(_) | CallError::Tool(_)) => true,
        Err(_) => false,
    }
}

#[derive(Default)]
pub struct FocusPublisher {
    last: Option<Focus>,
    sent_initial: bool,
    pending: Option<Receiver<Published>>,
    /// None until the server was asked about the binary-wide views.
    views: Option<bool>,
}

impl FocusPublisher {
    /// The focus as this server can take it.
    fn fit(&self, focus: Option<Focus>) -> Option<Focus> {
        focus.map(|mut focus| {
            if self.views == Some(false) && focus.view.binary_wide() {
                focus.view = View::Functions;
            }
            focus
        })
    }

    pub fn publish(&mut self, client: Arc<McpClient>, focus: Option<Focus>, ctx: &egui::Context) {
        if let Some(pending) = &self.pending {
            match pending.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return,
                Ok(Published::ViewsSupported) => self.views = Some(true),
                Ok(Published::ViewsUnsupported) => {
                    self.views = Some(false);
                    // Send the same place again as `functions`.
                    self.last = None;
                }
                Ok(Published::Sent) | Err(mpsc::TryRecvError::Disconnected) => {}
            }
            self.pending = None;
        }
        let focus = self.fit(focus);
        if self.sent_initial && self.last == focus || !self.sent_initial && focus.is_none() {
            return;
        }
        self.last = focus.clone();
        self.sent_initial = true;
        let ask = focus
            .as_ref()
            .filter(|focus| focus.view.binary_wide() && self.views.is_none())
            .map(|focus| focus.view);
        let (send, receive) = mpsc::channel();
        let ctx = ctx.clone();
        let task = std::thread::Builder::new()
            .name("zword-gui-focus".into())
            .spawn(move || {
                let timeout = Duration::from_secs(4);
                let mut outcome = Published::Sent;
                if let Some(view) = ask {
                    let known = client
                        .call_tool("session_info", json!({}), timeout)
                        .is_ok_and(|info| views_supported(&info, view));
                    if !known {
                        let _ = send.send(Published::ViewsUnsupported);
                        ctx.request_repaint();
                        return;
                    }
                    outcome = Published::ViewsSupported;
                }
                let reply =
                    client.call_tool("set_session_focus", json!({ "focus": focus }), timeout);
                if ask.is_some() && focus_refused(&reply) {
                    outcome = Published::ViewsUnsupported;
                }
                let _ = send.send(outcome);
                ctx.request_repaint();
            });
        if task.is_ok() {
            self.pending = Some(receive);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifacts_are_named_by_format_arch_size_and_short_id() {
        let id = "6c1b760a".to_owned() + &"0".repeat(56);
        assert_eq!(artifact_label(&id, None), "Artifact 6c1b760a");
        assert_eq!(
            artifact_label(&id, Some(&ArtifactFacts::default())),
            "Artifact 6c1b760a"
        );
        let facts = ArtifactFacts {
            format: Some("Mach-O".into()),
            architecture: Some("arm64e".into()),
            size: Some(154_448),
        };
        assert_eq!(
            artifact_label(&id, Some(&facts)),
            "Mach-O · arm64e · 150.8 KiB · 6c1b760a"
        );
        let partial = ArtifactFacts {
            size: Some(12),
            ..Default::default()
        };
        assert_eq!(artifact_label(&id, Some(&partial)), "12 bytes · 6c1b760a");
        // A tab keeps the label as its placeholder path: no separators.
        let odd = ArtifactFacts {
            architecture: Some("x86/64".into()),
            ..Default::default()
        };
        assert!(!artifact_label(&id, Some(&odd)).contains('/'));
        assert_eq!(short_id("abc"), "abc");
    }

    #[test]
    fn navigation_only_accepts_store_ids_and_typed_views() {
        let destination = json!({
            "binary_id": "f".repeat(64),
            "address": "0x140001014",
            "lines": { "start": 8, "end": 11 },
            "view": "ir",
            "note": "Review this branch"
        });
        let parsed = Navigation::parse(destination.clone()).unwrap();
        assert_eq!(parsed.view.and_then(View::panel), Some(DetailPanel::Ir));
        assert_eq!(parsed.lines, Some(Lines { start: 8, end: 11 }));
        for (key, value) in [
            ("binary_id", json!("C:/Windows/System32/where.exe")),
            ("address", json!("file:sample.exe")),
            ("lines", json!({"start": 9, "end": 8})),
            ("view", json!("open")),
            ("path", json!("other.exe")),
        ] {
            let mut bad = destination.clone();
            bad[key] = value;
            assert!(Navigation::parse(bad).is_none(), "accepted {key}");
        }
    }

    #[test]
    fn binary_wide_views_map_to_their_panes() {
        for (panel, name) in [
            (DetailPanel::Overview, "overview"),
            (DetailPanel::Search, "search"),
            (DetailPanel::Bookmarks, "bookmarks"),
        ] {
            let view = View::from(panel);
            assert!(view.binary_wide());
            assert_eq!(view.name(), name);
            assert_eq!(view.panel(), Some(panel));
            let destination = json!({ "binary_id": "a".repeat(64), "view": name });
            assert_eq!(Navigation::parse(destination).unwrap().view, Some(view));
        }
        assert!(!View::Functions.binary_wide());
        assert_eq!(View::from(DetailPanel::Ir), View::Ir);
    }

    #[test]
    fn older_servers_are_told_functions() {
        // 0.2.1 has no supported_views; 0.2.2 lists them.
        assert!(!views_supported(
            &json!({ "session_id": "x" }),
            View::Search
        ));
        assert!(views_supported(
            &json!({ "supported_views": ["functions", "overview", "search", "bookmarks"] }),
            View::Search
        ));
        assert!(!views_supported(
            &json!({ "supported_views": ["functions", "overview"] }),
            View::Bookmarks
        ));
        assert!(focus_refused(&Ok(
            json!({ "status": "unsupported", "supported_views": [] })
        )));
        assert!(focus_refused(&Err(CallError::Tool(
            "unknown variant".into()
        ))));
        assert!(!focus_refused(&Ok(json!({ "status": "complete" }))));
        assert!(!focus_refused(&Err(CallError::Timeout)));
        let focus = Focus {
            binary_id: "a".repeat(64),
            address: None,
            lines: None,
            bytes: None,
            view: View::Overview,
        };
        let mut publisher = FocusPublisher::default();
        assert_eq!(
            publisher.fit(Some(focus.clone())).unwrap().view,
            View::Overview
        );
        publisher.views = Some(false);
        assert_eq!(publisher.fit(Some(focus)).unwrap().view, View::Functions);
    }

    /// Against a real zword-mcp (ZWORD_GUI_MCP, ZWORD_GUI_STORE,
    /// ZWORD_GUI_SAMPLE, ZWORD_GUI_SELECT): the binary-wide views, the
    /// bookmark listing and renamed signatures with this engine, whether
    /// it is 0.2.2 (views, key_prefix, annotated_text) or older (the GUI
    /// falls back and nothing fails).
    #[test]
    fn live_engine_views_bookmarks_and_renamed_names() {
        use crate::worker::{Event, Worker};
        use std::sync::atomic::AtomicBool;
        let (Ok(executable), Ok(base_store), Ok(sample)) = (
            std::env::var("ZWORD_GUI_MCP"),
            std::env::var("ZWORD_GUI_STORE"),
            std::env::var("ZWORD_GUI_SAMPLE"),
        ) else {
            eprintln!("skipped: no real MCP fixture");
            return;
        };
        let address = std::env::var("ZWORD_GUI_SELECT")
            .ok()
            .and_then(|a| crate::app::parse_hex_address(&a).ok());
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let store = builder.tempdir_in(base_store).unwrap();
        let (worker, events) = Worker::new(|| {});
        worker.open(
            crate::worker::ServerSettings {
                executable: executable.into(),
                store: store.path().to_owned(),
                jobs: Some(1),
                debug: None,
            },
            sample.into(),
        );
        let wait = |what: &str, test: &mut dyn FnMut(Event) -> bool| loop {
            let event = events
                .recv_timeout(Duration::from_secs(120))
                .unwrap_or_else(|_| panic!("no {what}"));
            if let Event::FunctionsFailed { message, .. } = &event {
                panic!("{message}");
            }
            if test(event) {
                break;
            }
        };
        let mut binary_id = String::new();
        let mut first = None;
        wait("function list", &mut |event| match event {
            Event::FunctionsPage { page, .. } => {
                binary_id = page.binary_id.unwrap();
                first = page.rows.first().map(|row| row.address);
                true
            }
            _ => false,
        });
        let client = worker.client().unwrap();
        let info = client
            .call_tool("session_info", json!({}), Duration::from_secs(10))
            .unwrap();
        let newer = info["supported_views"].is_array();
        eprintln!(
            "engine {:?}, binary-wide views: {newer}",
            client.info().version
        );

        // Views: Overview is published as `overview`, or as `functions`
        // once an older engine is found out.
        let ctx = egui::Context::default();
        let mut publisher = FocusPublisher::default();
        let focus = Focus {
            binary_id: binary_id.clone(),
            address: None,
            lines: None,
            bytes: None,
            view: View::Overview,
        };
        let started = std::time::Instant::now();
        loop {
            publisher.publish(client.clone(), Some(focus.clone()), &ctx);
            let shown = client
                .call_tool("session_info", json!({}), Duration::from_secs(10))
                .unwrap()["focus"]["view"]
                .clone();
            if publisher.pending.is_none()
                && shown == json!(if newer { "overview" } else { "functions" })
            {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(30), "focus {shown}");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(publisher.views, Some(newer));

        // Bookmarks: listed by key prefix, or by query on an older engine.
        let entry = address.or(first).unwrap();
        let annotate = |edits: Value| {
            let reply = worker
                .call(
                    "annotate",
                    json!({ "binary_id": binary_id, "edits": edits, "by": "user" }),
                    || true,
                )
                .unwrap();
            assert!(
                matches!(reply["status"].as_str(), Some("applied" | "unchanged")),
                "{reply}"
            );
        };
        annotate(json!([
            { "kind": "note", "key": crate::bookmarks::key(entry), "value": "live start" },
            { "kind": "note", "key": "todo", "value": "see bookmark.0x0" },
        ]));
        let no_key_prefix = AtomicBool::new(false);
        let listing =
            crate::bookmarks::list(&worker, &binary_id, &no_key_prefix, &|| true).unwrap();
        assert_eq!(
            no_key_prefix.load(std::sync::atomic::Ordering::Relaxed),
            !newer
        );
        assert_eq!(listing.bookmarks.len(), 1, "{listing:?}");
        assert_eq!(listing.bookmarks[0].address, entry);
        assert_eq!(listing.bookmarks[0].label.as_deref(), Some("live start"));

        // Renamed signature: the stored line keeps the old name.
        let selection = worker.select(binary_id.clone(), entry, None);
        let mut before = None;
        wait("decompilation", &mut |event| match event {
            Event::Decompiled {
                selection: s,
                result,
                ..
            } if s == selection => {
                before = Some(*result);
                true
            }
            _ => false,
        });
        let mut before = before.unwrap();
        let name = format!("live_renamed_{entry:x}");
        annotate(
            json!([{ "kind": "function_name", "address": crate::mcp::tools::hex(entry), "value": name }]),
        );
        worker.refresh_decompile(binary_id.clone(), entry, selection);
        let mut fresh = None;
        wait("refreshed pseudocode", &mut |event| match event {
            Event::DecompileRefreshed {
                selection: s,
                result,
            } if s == selection => {
                fresh = Some(result.unwrap());
                true
            }
            _ => false,
        });
        let stored: Vec<String> = before.lines.iter().map(|l| l.text.clone()).collect();
        before.refresh_names(*fresh.unwrap());
        let shown = before.lines.iter().any(|line| line.shown().contains(&name));
        eprintln!("renamed name shown: {shown}");
        // Rows and their stored text never change.
        assert_eq!(
            before
                .lines
                .iter()
                .map(|l| l.text.clone())
                .collect::<Vec<_>>(),
            stored
        );
        if newer {
            assert!(shown, "no line shows {name}");
            assert!(!stored.iter().any(|text| text.contains(&name)));
        }
    }

    #[test]
    fn progress_handles_missing_and_inconsistent_counters() {
        assert_eq!(
            progress_label(&json!({ "status": "running", "candidate_count": 12, "pending": 7 })),
            Some("5 / 12 functions".into())
        );
        assert_eq!(
            progress_label(&json!({ "status": "running", "candidate_count": 2, "pending": 3 })),
            Some("Analysis running".into())
        );
        assert_eq!(
            progress_label(&json!({ "status": "finished", "stop_reason": "cancelled" })),
            Some("Analysis canceled".into())
        );
    }
}
