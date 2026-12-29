// theme-lint: 0
//! File > Open Firmware Image…: choose a file, see what the engine inferred
//! of it, choose how to open it.
//!
//! The dialog runs an engine of its own (no session, stopped with the
//! dialog), so a choice the engine refuses is said in the dialog and no
//! tab comes of it. The tab then opens the file with the same
//! [`Choice`], which it keeps: a restart, a release and Reopen Closed Tab
//! open the same view again.

use super::*;

use crate::mcp::firmware::Choice;
use crate::remote::Remote;
use crate::theme::text;
use crate::views::firmware::{self as view, Action, Form, Image};
use crate::worker::Worker;
use crate::worker::firmware::Probe;

pub(super) struct FirmwareDialog {
    path: PathBuf,
    /// The tab that failed to open the file and becomes the view's.
    tab: Option<u64>,
    form: Form,
    worker: Worker,
    reading: Remote<Probe>,
    probe: Option<Result<Probe, String>>,
    selecting: Remote<Choice>,
    error: Option<String>,
}

impl Drop for FirmwareDialog {
    fn drop(&mut self) {
        self.reading.cancel();
        self.selecting.cancel();
        self.worker.stop_server_in_background();
    }
}

impl ZwordApp {
    /// Ask for the file, then show the dialog.
    pub(super) fn pick_firmware(&mut self, ctx: &egui::Context) {
        if let Some(path) = interop::pick_file("Open a firmware image", None, None) {
            self.ask_firmware(ctx, path, None);
        }
    }

    /// Show the dialog for `path`. `tab` failed to open it.
    pub(super) fn ask_firmware(&mut self, ctx: &egui::Context, path: PathBuf, tab: Option<u64>) {
        let server = match self.server_settings() {
            Ok(server) => server,
            Err(message) => {
                self.error(message);
                self.show_settings = self.options.server.is_none();
                return;
            }
        };
        let repaint = ctx.clone();
        let (worker, _) = Worker::new(move || repaint.request_repaint());
        // Not a session agents should find.
        worker.set_private_session(true);
        let mut reading = Remote::default();
        let file = path.clone();
        reading.request(ctx, &worker, move |worker, current| {
            worker.probe_firmware(&server, &file, current)
        });
        let form = tab
            .and_then(|uid| self.tab_index(uid))
            .and_then(|index| self.tabs[index].firmware.as_ref())
            .map(Form::of)
            .unwrap_or_default();
        self.firmware = Some(FirmwareDialog {
            path,
            tab,
            form,
            worker,
            reading,
            probe: None,
            selecting: Remote::default(),
            error: None,
        });
    }

    /// Once a frame: the dialog, its engine's answers and what was pressed.
    pub(super) fn firmware_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = &mut self.firmware else {
            return;
        };
        let words = |message: String| text::error_text(&message).message;
        if let Some(read) = dialog.reading.poll() {
            dialog.probe = Some(read.map_err(words));
        }
        match dialog.selecting.poll() {
            Some(Ok(choice)) => {
                let (path, tab) = (dialog.path.clone(), dialog.tab);
                self.firmware = None;
                self.open_firmware(path, choice, tab);
                return;
            }
            Some(Err(message)) => dialog.error = Some(words(message)),
            None => {}
        }
        let image = Image {
            path: &dialog.path,
            probe: dialog.probe.as_ref(),
            opening: dialog.selecting.pending(),
            error: dialog.error.as_deref(),
        };
        match view::show(ctx, &mut dialog.form, &image) {
            Some(Action::Cancel) => self.firmware = None,
            Some(Action::Open) => {
                let Some(Ok(probe)) = &dialog.probe else {
                    return;
                };
                let choice = dialog.form.choice(probe.takes_code);
                let id = probe.binary_id.clone();
                dialog.error = None;
                dialog
                    .selecting
                    .request(ctx, &dialog.worker, move |worker, current| {
                        worker.select_firmware(&id, &choice, current)?;
                        Ok(choice)
                    });
            }
            None => {}
        }
    }

    /// Open `path` as the firmware view `choice`: in `tab`, which failed to
    /// open it, else in the tab that already has this view, else in a new
    /// one.
    pub(super) fn open_firmware(&mut self, path: PathBuf, choice: Choice, tab: Option<u64>) {
        let path = canonical(&path);
        let failed = |tab: &Tab| {
            tab.state
                .binary
                .as_ref()
                .is_some_and(|binary| binary.error.is_some())
        };
        let same = |tab: &Tab| !tab.session.attached && tab.path() == Some(path.as_path());
        if let Some(index) = self
            .tabs
            .iter()
            .position(|tab| same(tab) && !failed(tab) && tab.firmware.as_ref() == Some(&choice))
        {
            self.activate(index);
            return;
        }
        let replaced = tab
            .and_then(|uid| self.tab_index(uid))
            .filter(|&index| same(&self.tabs[index]) && failed(&self.tabs[index]));
        if let Some(index) = replaced {
            self.activate(index);
            self.tabs[index].firmware = Some(choice);
            self.reload_active(path);
            return;
        }
        let mut tab = Tab::new(&self.ctx, LaunchOptions::default());
        tab.firmware = Some(choice);
        if self.load(&mut tab, path, None) {
            let index = self.new_tab_index();
            self.tabs.insert(index, tab);
            self.activate(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::firmware::Inspected;

    fn app() -> ZwordApp {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        ZwordApp::with_context(
            &ctx,
            Settings::default(),
            LaunchOptions {
                // No server: opening a file fails before anything starts.
                server: Some(PathBuf::from("/nonexistent/zword-mcp")),
                ..Default::default()
            },
        )
    }

    fn arm() -> Choice {
        Choice::typed(Some("arm"), "8000", "")
    }

    /// A tab that looks loaded, without a server.
    fn loaded(app: &ZwordApp, path: &Path, firmware: Option<Choice>) -> Tab {
        let mut tab = Tab::new(&app.ctx, LaunchOptions::default());
        tab.state.begin_open(path.to_path_buf(), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("b".repeat(64));
        binary.source_digest = Some([0xaa; 32]);
        tab.firmware = firmware;
        tab
    }

    /// The dialog on an image the engine read, without an engine.
    fn dialog(app: &mut ZwordApp, inspected: Inspected, takes_code: bool) {
        let (worker, _) = Worker::new(|| {});
        app.firmware = Some(FirmwareDialog {
            path: "/images/flash.bin".into(),
            tab: None,
            form: Form::default(),
            worker,
            reading: Remote::default(),
            probe: Some(Ok(Probe {
                binary_id: "a".repeat(64),
                inspected,
                takes_code,
            })),
            selecting: Remote::default(),
            error: None,
        });
    }

    fn frame(app: &mut ZwordApp, events: Vec<egui::Event>) -> Vec<String> {
        let ctx = app.ctx.clone();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 900.0),
            )),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.firmware_dialog(ui.ctx()));
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    fn drawn(app: &mut ZwordApp) -> Vec<String> {
        frame(app, Vec::new());
        frame(app, Vec::new())
    }

    fn key(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn what_was_inferred_is_marked_and_code_ranges_need_an_engine_with_them() {
        let mut app = app();
        let inferred = Inspected {
            kind: Some("raw code".into()),
            arch: Some("aarch64".into()),
            base: Some(0x1_8001_c000),
            confidence: Some("high".into()),
            evidence: vec!["String pointer vote: votes 5".into()],
            notes: Vec::new(),
            file_format: None,
        };
        dialog(&mut app, inferred.clone(), false);
        let shown = drawn(&mut app);
        for text in [
            "Inferred",
            "flash.bin",
            "0x18001c000",
            "high",
            "String pointer vote: votes 5",
            "As inferred (aarch64)",
            "0x18001c000 (inferred)",
        ] {
            assert!(shown.iter().any(|t| t == text), "{text}: {shown:?}");
        }
        let code = |shown: &[String]| shown.iter().any(|t| t == "Code range (optional)");
        assert!(!code(&shown), "{shown:?}");
        dialog(&mut app, inferred, true);
        assert!(code(&drawn(&mut app)));
        // An image nothing is known of has nothing marked as inferred.
        dialog(&mut app, Inspected::default(), false);
        let shown = drawn(&mut app);
        assert!(!shown.iter().any(|t| t == "Inferred"), "{shown:?}");
        assert!(
            shown
                .iter()
                .any(|t| t.starts_with("Nothing could be inferred."))
        );
    }

    #[test]
    fn the_dialog_opens_only_with_an_architecture_and_escape_closes_it() {
        let mut app = app();
        dialog(&mut app, Inspected::default(), false);
        drawn(&mut app);
        // Nothing inferred and nothing chosen: Enter does nothing.
        frame(&mut app, vec![key(egui::Key::Enter)]);
        assert!(!app.firmware.as_ref().unwrap().selecting.pending());
        app.firmware.as_mut().unwrap().form.arch = Some("arm");
        drawn(&mut app);
        frame(&mut app, vec![key(egui::Key::Enter)]);
        assert!(app.firmware.as_ref().unwrap().selecting.pending());
        // Its worker has no engine: the error stays in the dialog and no
        // tab comes of it.
        let waited = Instant::now();
        while app.firmware.as_ref().unwrap().error.is_none() {
            assert!(waited.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
            frame(&mut app, Vec::new());
        }
        assert!(app.tabs.is_empty());
        frame(&mut app, vec![key(egui::Key::Escape)]);
        assert!(app.firmware.is_none());
    }

    #[test]
    fn a_firmware_tab_keeps_its_choice() {
        let mut app = app();
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = canonical(file.path());
        let tab = loaded(&app, &path, Some(arm()));
        app.tabs.push(tab);
        // Saved for the next launch, also through its stored form.
        let saved = serde_json::to_string(&app.saved_tabs()).unwrap();
        let mut again = self::app();
        again.restore_dormant(serde_json::from_str(&saved).unwrap());
        assert_eq!(again.tabs[0].firmware, Some(arm()));
        // Released to save memory, and reopened after closing.
        let ctx = app.ctx.clone();
        app.tabs[0].release(&ctx, 1.0);
        assert!(app.tabs[0].dormant.is_some());
        assert_eq!(app.tabs[0].firmware, Some(arm()));
        app.close(0);
        assert!(app.tabs.is_empty());
        app.reopen_closed();
        assert_eq!(app.tabs[0].firmware, Some(arm()));
        // The shelf knows files by digest: a view's addresses stay out.
        assert!(app.shelf.get(&[0xaa; 32]).is_none());
        // Tabs saved by an older version have no choice.
        let old = r#"{"tabs":[{"path":"/x"}],"groups":{"list":[],"next":0},"active":0}"#;
        if let Ok(old) = serde_json::from_str::<SavedTabs>(old) {
            assert_eq!(old.tabs[0].firmware, None);
        } else {
            panic!("tabs of an older version no longer read");
        }
    }

    #[test]
    fn the_same_view_is_opened_once_and_another_beside_it() {
        let mut app = app();
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = canonical(file.path());
        let tab = loaded(&app, &path, Some(arm()));
        app.tabs.push(tab);
        let other = loaded(&app, Path::new("/other"), None);
        app.tabs.push(other);
        app.active = 1;
        app.open_firmware(path.clone(), arm(), None);
        assert_eq!((app.tabs.len(), app.active), (2, 0));
        // Another base is another view. There is no engine here, so it
        // does not open, but the tab with the first view is left alone.
        app.active = 1;
        app.open_firmware(path, Choice::typed(Some("arm"), "9000", ""), None);
        assert_eq!(app.active, 1);
        assert_eq!(app.tabs[0].firmware, Some(arm()));
    }
}
