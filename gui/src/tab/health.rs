// theme-lint: 0
//! Engine health for a tab: whether its own engine still runs, whether it
//! has the local session agents attach to, and restarting it.
//!
//! Each pass the active tab publishes what it knows to the status bar and
//! the Agents sidebar ([`status_bar::publish_health`]); their Restart and
//! Retry come back through [`status_bar::take_request`].

use std::time::{Duration, Instant};

use super::*;
use crate::views::status_bar::{self, EngineHealth, HealthAction, NoSession};
use crate::worker::OVERDUE;

/// How long an engine whose output closed may take to show how it ended
/// before it is reported as disconnected.
const EXIT_WAIT: Duration = Duration::from_secs(2);
/// How often that is checked meanwhile.
const RECHECK: Duration = Duration::from_millis(50);
/// Lines of the engine's standard error put in the Log when it ends.
const LAST_WORDS: usize = 8;

/// Why there is no session, when neither the engine nor the session folder
/// says. The engine reports only that it could not start one.
pub(crate) const NO_SESSION_FALLBACK: &str =
    "The engine could not start its local session and did not say why.";

/// State of engine health, a field of [`Tab`].
#[derive(Debug, Default)]
pub(super) struct HealthState {
    /// The open (generation) the facts below are for.
    generation: u64,
    /// This tab's own engine ended: what the status bar says.
    stopped: Option<String>,
    /// When the engine's output closed with no end seen yet.
    closed_at: Option<Instant>,
    /// Why this window has no agent session, once that is known.
    no_session: Option<NoSession>,
    saving_since: Option<Instant>,
    starting_since: Option<Instant>,
    overdue: bool,
    confirm_restart: bool,
}

impl Tab {
    /// One pass of health checks; the active tab also publishes the result
    /// and takes the Restart or Retry asked for.
    pub(super) fn poll_health(&mut self, ctx: &egui::Context, active: bool) {
        let generation = self.state.binary.as_ref().map_or(0, |b| b.generation);
        if self.health.generation != generation {
            self.health = HealthState {
                generation,
                ..HealthState::default()
            };
        }
        self.watch_engine(ctx);
        self.check_session();
        self.check_delays(ctx);
        if active {
            let health = self.engine_health();
            if status_bar::take_request(ctx, HealthAction::Restart)
                && (health.stopped.is_some() || health.no_session.is_some() || health.overdue)
            {
                if self.writing() || health.overdue {
                    self.health.confirm_restart = true;
                } else {
                    self.restart_engine();
                }
            }
            status_bar::publish_health(ctx, health);
        }
    }

    /// Count the whole edit, including busy retries and checks between
    /// calls. A long read can also warrant Restart without being a failure.
    fn check_delays(&mut self, ctx: &egui::Context) {
        if self.has_pending_writes() {
            self.health.saving_since.get_or_insert_with(Instant::now);
        } else {
            self.health.saving_since = None;
        }
        // The client is only installed after initialization returns.
        if matches!(self.state.server, crate::model::ServerState::Starting(_)) {
            self.health.starting_since.get_or_insert_with(Instant::now);
        } else {
            self.health.starting_since = None;
        }
        let request = self
            .worker
            .client()
            .and_then(|client| client.oldest_request());
        let since = self
            .health
            .saving_since
            .into_iter()
            .chain(self.health.starting_since)
            .chain(request)
            .min();
        self.health.overdue = since.is_some_and(|start| start.elapsed() >= OVERDUE);
        if let Some(start) = since
            && !self.health.overdue
        {
            ctx.request_repaint_after(OVERDUE.saturating_sub(start.elapsed()));
        }
    }

    pub(crate) fn write_overdue(&self) -> bool {
        self.has_pending_writes()
            && self
                .health
                .saving_since
                .is_some_and(|start| start.elapsed() >= OVERDUE)
    }

    pub(crate) fn take_restart_confirmation(&mut self) -> bool {
        std::mem::take(&mut self.health.confirm_restart)
    }

    #[cfg(test)]
    pub(crate) fn make_write_overdue(&mut self) {
        assert!(self.has_pending_writes());
        self.health.saving_since = Some(Instant::now() - OVERDUE);
    }

    /// What the status bar and the Agents sidebar show for this tab.
    pub(crate) fn engine_health(&self) -> EngineHealth {
        EngineHealth {
            stopped: self.health.stopped.clone(),
            overdue: !self.session.attached
                && self.health.stopped.is_none()
                && (self.health.overdue || self.worker.write_timed_out()),
            no_session: self
                .health
                .no_session
                .clone()
                .filter(|_| self.health.stopped.is_none() && self.session.id.is_none()),
        }
    }

    /// Notice this tab's own engine ending on its own (a crash, a kill from
    /// outside): the status turns bad with how it ended, and the engine's
    /// last words go to the Log. The client reaps it, so its PID is gone
    /// and its session record removed.
    fn watch_engine(&mut self, ctx: &egui::Context) {
        if self.health.stopped.is_some() || self.session.attached {
            return;
        }
        let Some(client) = self.worker.client() else {
            self.health.closed_at = None;
            return;
        };
        if client.config().is_none() || client.is_alive() || client.stopped_here() {
            return;
        }
        let message = match client.exit() {
            Some(exit) => exit.to_string(),
            None => {
                let since = *self.health.closed_at.get_or_insert_with(Instant::now);
                if since.elapsed() < EXIT_WAIT {
                    ctx.request_repaint_after(RECHECK);
                    return;
                }
                "zword-mcp disconnected".to_owned()
            }
        };
        let activity = &mut self.state.activity;
        for line in client.stderr_tail(LAST_WORDS) {
            let line = format!("zword-mcp: {line}");
            if !activity
                .log
                .iter()
                .rev()
                .take(256)
                .any(|seen| *seen == line)
            {
                activity.log(line);
            }
        }
        activity.task = None;
        activity.error(message.clone());
        self.state.server = crate::model::ServerState::Failed {
            message: message.clone(),
        };
        self.health.stopped = Some(message);
        ctx.request_repaint();
    }

    /// Decide once per open whether this window has the local session
    /// agents attach to. The engine reports its session before the first
    /// page of functions, so a listed file with none has none.
    fn check_session(&mut self) {
        if self.health.no_session.is_some()
            || self.health.stopped.is_some()
            || self.session.attached
            || self.session.id.is_some()
            || self.worker.private_session()
            || !matches!(self.state.server, crate::model::ServerState::Ready { .. })
            || self.binary_id().is_none()
        {
            return;
        }
        let said = self.worker.client().and_then(|client| {
            client
                .stderr_tail(LAST_WORDS * 4)
                .into_iter()
                .find(|line| line.contains("local session"))
        });
        let no_session = no_session_reason(said.as_deref());
        self.state.activity.log(format!(
            "warning: This window has no agent session: {}",
            no_session.reason
        ));
        self.health.no_session = Some(no_session);
    }

    /// Restart this tab's own engine at the same place: the window releases
    /// the tab (its place, history and filters saved) and opens it again
    /// with a new engine. Nothing for a tab that follows another session or
    /// has no file.
    pub(crate) fn restart_engine(&mut self) {
        if !self.session.attached && self.dormant.is_none() && self.path().is_some() {
            self.restart = true;
        }
    }
}

/// Why there is no local session: the engine's cause when its line gives
/// one, else what the session folder shows when the GUI can tell, else the
/// fallback. (The engine's line goes to the Log either way.)
fn no_session_reason(engine_said: Option<&str>) -> NoSession {
    if let Some(cause) = engine_said.and_then(engine_cause) {
        return NoSession {
            reason: cause,
            folder: None,
        };
    }
    #[cfg(unix)]
    if let Some(problem) = crate::mcp::session::local_session_problem() {
        return NoSession {
            reason: problem.reason,
            folder: Some(problem.folder.display().to_string()),
        };
    }
    NoSession {
        reason: NO_SESSION_FALLBACK.to_owned(),
        folder: None,
    }
}

/// The cause in the engine's "could not be started" line, if it names one.
/// Today's engine says only "the private local session could not be
/// started. Stdio is available."
fn engine_cause(line: &str) -> Option<String> {
    let line = line
        .trim()
        .strip_prefix("zword-mcp:")
        .unwrap_or(line)
        .trim();
    let (_, rest) = line.split_once("could not be started")?;
    let cause = rest
        .trim()
        .trim_start_matches([':', '.', ','])
        .replace("Stdio is available.", "");
    let cause = cause.trim().trim_end_matches('.').trim();
    (!cause.is_empty()).then(|| format!("{}.", crate::theme::text::sentence_case(cause)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::mcp::client::GRACE;
    use crate::mcp::client::ServerInfo;
    use crate::model::ServerState;

    /// A tab whose engine is ready and whose file is listed, with no
    /// session reported.
    fn listed(ctx: &egui::Context) -> Tab {
        let mut tab = Tab::new(ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        tab.state.server = ServerState::Ready {
            info: ServerInfo::default(),
            executable: "/x/zword-mcp".into(),
            import_root: "/x/import".into(),
        };
        tab
    }

    #[test]
    fn startup_wait_can_be_restarted_and_clears_when_ready() {
        let ctx = egui::Context::default();
        let mut tab = listed(&ctx);
        tab.session.id = Some("b".repeat(24));
        let ready = std::mem::replace(
            &mut tab.state.server,
            ServerState::Starting("engine".into()),
        );
        tab.poll_health(&ctx, true);
        assert!(!tab.engine_health().overdue);
        tab.health.starting_since = Some(Instant::now() - OVERDUE);
        status_bar::request(&ctx, HealthAction::Restart);
        tab.poll_health(&ctx, true);
        assert!(tab.engine_health().overdue && tab.take_restart_confirmation());
        tab.state.server = ready;
        tab.poll_health(&ctx, true);
        assert!(!tab.engine_health().overdue);
    }

    #[test]
    fn a_listed_file_with_no_session_says_so_and_retry_restarts() {
        let ctx = egui::Context::default();
        let mut tab = listed(&ctx);
        tab.poll_health(&ctx, true);
        let missing = tab.engine_health().no_session.expect("no session");
        assert!(!missing.reason.is_empty());
        assert_eq!(status_bar::health(&ctx).no_session, Some(missing));
        assert!(
            tab.state
                .activity
                .log
                .iter()
                .any(|line| line.starts_with("warning: This window has no agent session: "))
        );
        assert!(!tab.restart);
        status_bar::request(&ctx, HealthAction::Restart);
        tab.poll_health(&ctx, true);
        assert!(tab.restart);
        // Only the active tab takes a request.
        let mut other = listed(&ctx);
        status_bar::request(&ctx, HealthAction::Restart);
        other.poll_health(&ctx, false);
        assert!(!other.restart);
        assert!(status_bar::take_request(&ctx, HealthAction::Restart));
    }

    #[test]
    fn a_session_or_the_private_setting_is_not_a_missing_session() {
        let ctx = egui::Context::default();
        let mut with_session = listed(&ctx);
        with_session.session.id = Some("b".repeat(24));
        with_session.poll_health(&ctx, true);
        assert_eq!(with_session.engine_health(), EngineHealth::default());
        // Nothing to restart for: a request restarts nothing.
        status_bar::request(&ctx, HealthAction::Restart);
        with_session.poll_health(&ctx, true);
        assert!(!with_session.restart);
        let mut private = listed(&ctx);
        private.worker.set_private_session(true);
        private.poll_health(&ctx, true);
        assert_eq!(private.engine_health(), EngineHealth::default());
        // Not listed yet: not decided.
        let mut loading = listed(&ctx);
        loading.state.binary.as_mut().unwrap().binary_id = None;
        loading.poll_health(&ctx, true);
        assert_eq!(loading.engine_health(), EngineHealth::default());
        // A tab that follows another session has no engine of its own.
        let mut attached = listed(&ctx);
        attached.session.attached = true;
        attached.restart_engine();
        assert!(!attached.restart);
    }

    /// Against a real zword-mcp (ZWORD_GUI_MCP, ZWORD_GUI_STORE,
    /// ZWORD_GUI_SAMPLE): an engine killed from outside turns the status
    /// bad with the signal within 2 s, is reaped and leaves no session
    /// record, and Restart is offered; an engine stopped by the tab exits by
    /// itself and leaves no record either.
    #[test]
    #[cfg(unix)]
    fn live_a_killed_engine_is_reported_reaped_and_forgotten() {
        let (Ok(executable), Ok(base_store), Ok(sample)) = (
            std::env::var("ZWORD_GUI_MCP"),
            std::env::var("ZWORD_GUI_STORE"),
            std::env::var("ZWORD_GUI_SAMPLE"),
        ) else {
            eprintln!("skipped: no real MCP fixture");
            return;
        };
        let mut builder = tempfile::Builder::new();
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let store = builder.tempdir_in(&base_store).unwrap();
        let files = tempfile::tempdir().unwrap();
        let file = files.path().join("sample");
        std::fs::copy(&sample, &file).unwrap();
        let size = std::fs::metadata(&file).unwrap().len();
        let ctx = egui::Context::default();
        let open = || {
            let mut tab = Tab::new(&ctx, LaunchOptions::default());
            tab.open_file(
                ServerSettings {
                    executable: executable.clone().into(),
                    store: store.path().to_path_buf(),
                    jobs: None,
                    debug: None,
                },
                file.clone(),
                size,
                None,
                false,
                false,
            );
            let deadline = Instant::now() + Duration::from_secs(120);
            while tab.binary_id().is_none() || tab.loading() {
                assert!(Instant::now() < deadline, "the file did not load");
                assert!(!tab.needs_attention(), "{:?}", tab.state.activity.log);
                tab.poll(&ctx, true);
                std::thread::sleep(Duration::from_millis(20));
            }
            let pid = tab.worker.client().and_then(|client| client.pid()).unwrap();
            (tab, pid)
        };
        let listed = |pid: u32| {
            crate::mcp::session::discover_sessions()
                .unwrap_or_default()
                .iter()
                .any(|entry| entry.pid == pid)
        };

        let (mut tab, pid) = open();
        let had_session = tab.session.id.is_some();
        eprintln!("local session: {had_session}");
        assert_eq!(listed(pid), had_session);
        // SAFETY: signals only the engine this test started.
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
        let killed = Instant::now();
        while tab.health.stopped.is_none() {
            assert!(killed.elapsed() < Duration::from_secs(2), "not seen in 2 s");
            tab.poll(&ctx, true);
            std::thread::sleep(Duration::from_millis(10));
        }
        let stopped = "zword-mcp stopped (signal 9)";
        assert_eq!(tab.engine_health().stopped.as_deref(), Some(stopped));
        assert!(matches!(&tab.state.server, ServerState::Failed { message } if message == stopped));
        assert_eq!(tab.state.activity.last_error.as_deref(), Some(stopped));
        // Reaped, and its record is gone.
        // SAFETY: signal 0 only checks that the process exists.
        assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
        assert!(!listed(pid));
        assert_eq!(crate::mcp::session::remove_records_of(pid), 0);
        status_bar::request(&ctx, HealthAction::Restart);
        tab.poll(&ctx, true);
        assert!(tab.restart);
        drop(tab);

        // A tab that closes its engine: the engine exits by itself (no
        // kill) and removes its own record.
        let (tab, pid) = open();
        assert_eq!(listed(pid), had_session);
        let client = tab.worker.client().unwrap();
        let started = Instant::now();
        client.shutdown().unwrap();
        assert!(started.elapsed() < GRACE, "{:?}", started.elapsed());
        // SAFETY: signal 0 only checks that the process exists.
        assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
        assert!(!listed(pid));
        assert_eq!(crate::mcp::session::remove_records_of(pid), 0);
        // Stopped by the tab: no news.
        let mut tab = tab;
        let stopped_at = Instant::now();
        while stopped_at.elapsed() < Duration::from_millis(2500) {
            tab.poll(&ctx, true);
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(tab.engine_health().stopped, None);
        drop(tab);
        assert_eq!(
            crate::mcp::client::wait_for_stopped_servers(Duration::from_secs(10)),
            0
        );
    }

    #[test]
    fn the_engine_line_gives_a_cause_only_when_it_has_one() {
        assert_eq!(
            engine_cause(
                "zword-mcp: the private local session could not be started. Stdio is available."
            ),
            None
        );
        assert_eq!(
            engine_cause(
                "zword-mcp: the private local session could not be started: the socket path is too long. Stdio is available."
            )
            .as_deref(),
            Some("The socket path is too long.")
        );
        assert_eq!(engine_cause("zword-mcp: ready"), None);
        let fallback = no_session_reason(Some(
            "zword-mcp: the private local session could not be started. Stdio is available.",
        ));
        assert!(!fallback.reason.is_empty());
    }
}
