//! Launch options for a host application that runs `zword-mcp` as its
//! stdio MCP server: trusted local path opens, the budget of a call that
//! names none, the most result text one answer carries, and shutdown when
//! idle. Each has a `ZWORD_MCP_*` environment variable; a command-line
//! value wins over it. Only the operator sets them, at start-up: no request
//! reaches them.

use std::{
    ffi::OsString,
    ops::RangeInclusive,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};

pub(super) const ALLOW_PATH_OPEN_ENV: &str = "ZWORD_MCP_ALLOW_PATH_OPEN";
pub(super) const CALL_BUDGET_ENV: &str = "ZWORD_MCP_CALL_BUDGET_MS";
pub(super) const MAX_OUTPUT_ENV: &str = "ZWORD_MCP_MAX_OUTPUT_BYTES";
pub(super) const IDLE_SHUTDOWN_ENV: &str = "ZWORD_MCP_IDLE_SHUTDOWN_SECS";

/// `--call-budget-ms`: from 100 ms to `onecall::MAX_BUDGET_MS`.
pub(super) const CALL_BUDGET_MS: RangeInclusive<u64> = 100..=600_000;
/// `--max-output-bytes`: from the smallest reply budget a tool accepts to
/// the MCP reply limit (`MAX_RESPONSE_BYTES`).
pub(super) const MAX_OUTPUT_BYTES: RangeInclusive<u64> = 1024..=3 * 1024 * 1024;
/// `--idle-shutdown-secs`: 0 (off) to one week.
pub(super) const IDLE_SHUTDOWN_SECS: RangeInclusive<u64> = 0..=604_800;

/// The stderr line of a server with path opens on.
pub(super) const PATH_OPEN_NOTE: &str = "zword-mcp: --allow-path-open: path opens are unrestricted for this server's clients (any file this user can read, except the store and Zword's private state). Local session attachment is off.";

/// The options as given on the command line.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Given {
    pub allow_path_open: bool,
    pub call_budget_ms: Option<u64>,
    pub max_output_bytes: Option<u64>,
    pub idle_shutdown_secs: Option<u64>,
    /// `--listen` was given: the server serves HTTP clients.
    pub listening: bool,
}

/// The effective options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct HostOptions {
    pub allow_path_open: bool,
    /// `None`: the built-in default budget (`onecall::DEFAULT_BUDGET_MS`).
    pub call_budget_ms: Option<u64>,
    /// `None`: only the MCP reply limit, as without the option.
    pub max_output_bytes: Option<usize>,
    /// 0: off.
    pub idle_shutdown_secs: u64,
}

impl HostOptions {
    /// Resolve the command line against the environment (`env` reads one
    /// variable). An environment value that is not valid is an error that
    /// names the variable; so is any of these options on an HTTP server,
    /// where path opens would reach every client.
    pub fn resolve(given: Given, env: impl Fn(&str) -> Option<OsString>) -> Result<Self> {
        let allow_env = match env(ALLOW_PATH_OPEN_ENV) {
            None => false,
            Some(value) if value == "1" => true,
            Some(value) => bail!(
                "{ALLOW_PATH_OPEN_ENV} must be 1 to allow path opens, or unset; it is {value:?}"
            ),
        };
        let allow_path_open = given.allow_path_open || allow_env;
        ensure!(
            !(allow_path_open && given.listening),
            "--allow-path-open (or {ALLOW_PATH_OPEN_ENV}=1) is for a stdio server only and cannot be combined with --listen: every HTTP client could then read any file this user can read"
        );
        let call_budget_ms = match given.call_budget_ms {
            Some(ms) => Some(in_range("--call-budget-ms", ms, &CALL_BUDGET_MS)?),
            None => number(&env, CALL_BUDGET_ENV, &CALL_BUDGET_MS)?,
        };
        let max_output_bytes = match given.max_output_bytes {
            Some(bytes) => Some(in_range("--max-output-bytes", bytes, &MAX_OUTPUT_BYTES)?),
            None => number(&env, MAX_OUTPUT_ENV, &MAX_OUTPUT_BYTES)?,
        }
        .map(|bytes| usize::try_from(bytes).expect("bounded by MAX_OUTPUT_BYTES"));
        let idle_shutdown_secs = match given.idle_shutdown_secs {
            Some(secs) => in_range("--idle-shutdown-secs", secs, &IDLE_SHUTDOWN_SECS)?,
            None => number(&env, IDLE_SHUTDOWN_ENV, &IDLE_SHUTDOWN_SECS)?.unwrap_or(0),
        };
        ensure!(
            !(idle_shutdown_secs > 0 && given.listening),
            "--idle-shutdown-secs (or {IDLE_SHUTDOWN_ENV}) is for a stdio server only and cannot be combined with --listen"
        );
        Ok(Self {
            allow_path_open,
            call_budget_ms,
            max_output_bytes,
            idle_shutdown_secs,
        })
    }

    /// What `initialize` reports in `_meta`, under `zword/launch`.
    pub fn describe(&self, default_budget_ms: u64, reply_limit: usize) -> Value {
        json!({
            "path_open": if self.allow_path_open { "any_readable_file" } else { "import_root_only" },
            "call_budget_ms": self.call_budget_ms.unwrap_or(default_budget_ms),
            "max_output_bytes": self.max_output_bytes.unwrap_or(reply_limit),
            "idle_shutdown_secs": self.idle_shutdown_secs,
        })
    }

    /// The arguments a worker process needs to answer as this server does.
    pub fn worker_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        if self.allow_path_open {
            args.push("--allow-path-open".into());
        }
        if let Some(ms) = self.call_budget_ms {
            args.extend(["--call-budget-ms".into(), ms.to_string().into()]);
        }
        if let Some(bytes) = self.max_output_bytes {
            args.extend(["--max-output-bytes".into(), bytes.to_string().into()]);
        }
        args
    }
}

fn in_range(name: &str, value: u64, range: &RangeInclusive<u64>) -> Result<u64> {
    ensure!(
        range.contains(&value),
        "{name} must be from {} to {}; it is {value}",
        range.start(),
        range.end()
    );
    Ok(value)
}

fn number(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &str,
    range: &RangeInclusive<u64>,
) -> Result<Option<u64>> {
    let Some(value) = env(name) else {
        return Ok(None);
    };
    let parsed = value
        .to_str()
        .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|number| range.contains(number));
    match parsed {
        Some(number) => Ok(Some(number)),
        None => bail!(
            "{name} must be a whole number from {} to {}; it is {value:?}",
            range.start(),
            range.end()
        ),
    }
}

/// Requests in flight and when the last one ended, for idle shutdown.
/// Only `tools/call` (in flight until it answers) and `tools/list` count;
/// `initialize`, `ping`, notifications and the local session's resources
/// do not.
pub(super) struct Activity {
    in_flight: AtomicUsize,
    last: Mutex<Instant>,
    /// Set while an idle server decides to exit: no request starts then.
    closing: AtomicBool,
}

impl Default for Activity {
    fn default() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            last: Mutex::new(Instant::now()),
            closing: AtomicBool::new(false),
        }
    }
}

impl Activity {
    /// A request starts; it ends when the guard is dropped. `None` once
    /// the server is closing: the request is refused, never started.
    pub fn begin(&self) -> Option<Busy<'_>> {
        // Counted before closing is read, and closing is set before the
        // count is read (`try_close`), both sequentially consistent: of a
        // request and a close that race, at least one sees the other.
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        if self.closing.load(Ordering::SeqCst) {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        self.touch();
        Some(Busy(self))
    }

    /// A request that finishes at once (tools/list).
    pub fn touch(&self) {
        let mut last = self.last.lock().unwrap_or_else(|error| error.into_inner());
        *last = Instant::now();
    }

    /// How long no request has been in flight; `None` while one is.
    pub fn quiet_for(&self) -> Option<Duration> {
        if self.in_flight.load(Ordering::SeqCst) > 0 {
            return None;
        }
        let last = *self.last.lock().unwrap_or_else(|error| error.into_inner());
        Some(last.elapsed())
    }

    /// Start closing: from now on no request starts. False, and not
    /// closing, when a request is in flight.
    pub fn try_close(&self) -> bool {
        self.closing.store(true, Ordering::SeqCst);
        if self.in_flight.load(Ordering::SeqCst) > 0 {
            self.reopen();
            return false;
        }
        true
    }

    /// Stop closing: something still runs.
    pub fn reopen(&self) {
        self.closing.store(false, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub fn closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }
}

/// One request in flight (see [`Activity::begin`]).
pub(super) struct Busy<'a>(&'a Activity);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(super) use zword::store::pseudo_fs::pseudo_file_system;
#[cfg(test)]
use zword::store::pseudo_fs::{
    LINUX_PSEUDO_FILE_SYSTEMS, bsd_pseudo_file_system, linux_pseudo_file_system,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn defaults_change_nothing() {
        let options = HostOptions::resolve(Given::default(), env(&[])).unwrap();
        assert_eq!(options, HostOptions::default());
        assert!(options.worker_args().is_empty());
        let described = options.describe(2000, 3 * 1024 * 1024);
        assert_eq!(described["path_open"], "import_root_only");
        assert_eq!(described["call_budget_ms"], 2000);
        assert_eq!(described["max_output_bytes"], 3 * 1024 * 1024);
        assert_eq!(described["idle_shutdown_secs"], 0);
    }

    #[test]
    fn path_open_env_takes_exactly_one() {
        let on = HostOptions::resolve(Given::default(), env(&[(ALLOW_PATH_OPEN_ENV, "1")]));
        assert!(on.unwrap().allow_path_open);
        for value in ["0", "", "true", "yes", " 1", "1 ", "01"] {
            let error =
                HostOptions::resolve(Given::default(), env(&[(ALLOW_PATH_OPEN_ENV, value)]))
                    .unwrap_err()
                    .to_string();
            assert!(error.contains(ALLOW_PATH_OPEN_ENV), "{value:?}: {error}");
        }
        let flag = Given {
            allow_path_open: true,
            ..Given::default()
        };
        assert!(
            HostOptions::resolve(flag, env(&[]))
                .unwrap()
                .allow_path_open
        );
    }

    #[test]
    fn path_open_and_idle_shutdown_refuse_listen() {
        let listening = Given {
            listening: true,
            ..Given::default()
        };
        let by_flag = Given {
            allow_path_open: true,
            ..listening
        };
        let error = HostOptions::resolve(by_flag, env(&[]))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("--listen") && error.contains("stdio"),
            "{error}"
        );
        let error = HostOptions::resolve(listening, env(&[(ALLOW_PATH_OPEN_ENV, "1")]))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("--listen") && error.contains(ALLOW_PATH_OPEN_ENV),
            "{error}"
        );
        let idle = Given {
            idle_shutdown_secs: Some(5),
            ..listening
        };
        assert!(HostOptions::resolve(idle, env(&[])).is_err());
        assert!(HostOptions::resolve(listening, env(&[(IDLE_SHUTDOWN_ENV, "5")])).is_err());
        // Off is accepted with --listen, and so are the limits.
        let off = HostOptions::resolve(listening, env(&[(IDLE_SHUTDOWN_ENV, "0")])).unwrap();
        assert_eq!(off.idle_shutdown_secs, 0);
        let limits = HostOptions::resolve(
            listening,
            env(&[(CALL_BUDGET_ENV, "5000"), (MAX_OUTPUT_ENV, "65536")]),
        )
        .unwrap();
        assert_eq!(limits.call_budget_ms, Some(5000));
        assert_eq!(limits.max_output_bytes, Some(65536));
    }

    #[test]
    fn numbers_are_bounded_and_the_flag_wins() {
        for (name, low, high) in [
            (CALL_BUDGET_ENV, "99", "600001"),
            (MAX_OUTPUT_ENV, "1023", "3145729"),
            (IDLE_SHUTDOWN_ENV, "", "604801"),
        ] {
            for value in [low, high, "ten", "-1", "1e3", "+5"] {
                let error = HostOptions::resolve(Given::default(), env(&[(name, value)]))
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(name), "{name}={value:?}: {error}");
            }
        }
        let given = Given {
            call_budget_ms: Some(100),
            max_output_bytes: Some(1024),
            idle_shutdown_secs: Some(604_800),
            ..Given::default()
        };
        let options = HostOptions::resolve(
            given,
            env(&[
                (CALL_BUDGET_ENV, "nonsense"),
                (MAX_OUTPUT_ENV, "nonsense"),
                (IDLE_SHUTDOWN_ENV, "nonsense"),
            ]),
        )
        .unwrap();
        assert_eq!(options.call_budget_ms, Some(100));
        assert_eq!(options.max_output_bytes, Some(1024));
        assert_eq!(options.idle_shutdown_secs, 604_800);
        let from_env = HostOptions::resolve(
            Given::default(),
            env(&[
                (CALL_BUDGET_ENV, "600000"),
                (MAX_OUTPUT_ENV, "3145728"),
                (IDLE_SHUTDOWN_ENV, "30"),
            ]),
        )
        .unwrap();
        assert_eq!(from_env.call_budget_ms, Some(600_000));
        assert_eq!(from_env.max_output_bytes, Some(3_145_728));
        assert_eq!(from_env.idle_shutdown_secs, 30);
        let too_high = Given {
            call_budget_ms: Some(600_001),
            ..Given::default()
        };
        assert!(HostOptions::resolve(too_high, env(&[])).is_err());
        assert_eq!(
            from_env.worker_args(),
            [
                "--call-budget-ms",
                "600000",
                "--max-output-bytes",
                "3145728"
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn activity_counts_requests_in_flight() {
        let activity = Activity::default();
        let busy = activity.begin().unwrap();
        assert_eq!(activity.quiet_for(), None);
        let second = activity.begin().unwrap();
        drop(busy);
        assert_eq!(activity.quiet_for(), None);
        drop(second);
        assert!(
            activity
                .quiet_for()
                .is_some_and(|quiet| quiet < Duration::from_secs(5))
        );
    }

    #[test]
    fn a_closing_server_starts_no_request_and_closes_only_when_none_runs() {
        let activity = Activity::default();
        let busy = activity.begin().unwrap();
        // A request in flight: the close is called off.
        assert!(!activity.try_close());
        assert!(!activity.closing());
        drop(busy);
        assert!(activity.try_close());
        assert!(activity.closing());
        // Refused while closing, and not counted.
        assert!(activity.begin().is_none());
        assert!(activity.quiet_for().is_some());
        activity.reopen();
        assert!(activity.begin().is_some());
    }

    #[test]
    fn requests_racing_a_close_are_either_refused_or_seen() {
        use std::sync::Arc;
        for _ in 0..500 {
            let activity = Arc::new(Activity::default());
            let racer = activity.clone();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let wait = barrier.clone();
            let request = std::thread::spawn(move || {
                wait.wait();
                racer.begin().map(std::mem::forget).is_some()
            });
            barrier.wait();
            let closed = activity.try_close();
            let started = request.join().unwrap();
            // Never both: a request that started is never closed under.
            assert!(!(closed && started), "a request started while closing");
        }
    }

    #[test]
    fn pseudo_file_systems_are_named_and_fuse_is_admitted() {
        // FUSE_SUPER_MAGIC: sshfs, AppImage, the document portal.
        assert_eq!(linux_pseudo_file_system(0x6573_5546), None);
        // tmpfs, ext4, btrfs, xfs, overlayfs, 9p, NFS, hugetlbfs, autofs.
        for real in [
            0x0102_1994_u32,
            0xef53,
            0x9123_683e,
            0x5846_5342,
            0x794c_7630,
            0x0102_1997,
            0x6969,
            0x9584_58f6,
            0x0187,
        ] {
            assert_eq!(linux_pseudo_file_system(real), None, "{real:#x}");
        }
        for (magic, name) in LINUX_PSEUDO_FILE_SYSTEMS {
            assert_eq!(linux_pseudo_file_system(*magic), Some(*name));
        }
        for name in [
            "proc",
            "sysfs",
            "fusectl",
            "selinuxfs",
            "smackfs",
            "nfsd",
            "securityfs",
            "debugfs",
            "tracefs",
            "bpf",
            "cgroup",
            "cgroup2",
            "configfs",
            "efivarfs",
            "pstore",
            "devpts",
            "mqueue",
            "binfmt_misc",
        ] {
            assert!(
                LINUX_PSEUDO_FILE_SYSTEMS
                    .iter()
                    .any(|(_, known)| *known == name),
                "{name}"
            );
        }
        assert_eq!(bsd_pseudo_file_system("fdesc"), Some("fdesc"));
        assert_eq!(bsd_pseudo_file_system("devfs"), Some("devfs"));
        for real in [
            "apfs", "hfs", "ufs", "zfs", "msdos", "exfat", "nfs", "smbfs", "macfuse",
        ] {
            assert_eq!(bsd_pseudo_file_system(real), None, "{real}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn opened_files_on_proc_and_sys_are_classified() {
        let proc = std::fs::File::open("/proc/self/status").unwrap();
        assert_eq!(pseudo_file_system(&proc), Some("proc"));
        let ordinary = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(pseudo_file_system(&ordinary), None);
        if let Ok(sys) = std::fs::File::open("/sys/kernel/mm/transparent_hugepage/enabled") {
            assert_eq!(pseudo_file_system(&sys), Some("sysfs"));
        }
    }

    /// macOS and FreeBSD: `/dev/null` is on devfs. A `/dev/fd/N` alias is
    /// refused by the walk into `/dev` (the duplicate's own `fstatfs` names
    /// the file system of the file it duplicates).
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn opened_device_files_are_classified() {
        let null = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(pseudo_file_system(&null), Some("devfs"));
        let ordinary = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(pseudo_file_system(&ordinary), None);
    }
}
