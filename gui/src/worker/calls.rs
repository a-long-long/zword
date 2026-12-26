// theme-lint: 0
//! Call tree reads: one level (a page of callers or callees) of one
//! function at a time, asked for only when the tree shows that function's
//! node open.
//!
//! [`Levels`] keeps every level read for a binary, keyed by the function's
//! address, so a function met again elsewhere in the tree (or under a new
//! root) needs no second read. Reads go out in small batches on a pane's
//! [`Remote`]; a new binary drops them.

use std::collections::HashMap;

use super::{Worker, check_next_offset};
use crate::mcp::calls::CallDirection;
use crate::mcp::tools::{ReferencePage, ReferenceRow, Status};
use crate::remote::Remote;

/// One page of the level under the function at `address`.
pub fn read_level(
    worker: &Worker,
    binary_id: &str,
    direction: CallDirection,
    address: u64,
    offset: usize,
    current: &dyn Fn() -> bool,
) -> Result<ReferencePage, String> {
    let reply = worker.call(
        direction.tool(),
        direction.arguments(binary_id, address, offset),
        current,
    )?;
    let page = direction.parse(&reply)?;
    check_next_offset(offset, page.next_offset)?;
    Ok(page)
}

/// How one page is read (a test reads from a table).
pub type LevelFn = fn(
    &Worker,
    &str,
    CallDirection,
    u64,
    usize,
    &dyn Fn() -> bool,
) -> Result<ReferencePage, String>;

/// Pages a batch reads at most: the levels opened since the last batch.
pub const LEVEL_BATCH: usize = 8;

/// The callers or callees of one function, as far as read.
#[derive(Debug, Default)]
pub struct Level {
    pub rows: Vec<ReferenceRow>,
    /// The first page's status, or a later page's when not complete.
    pub status: Option<Status>,
    pub total: Option<usize>,
    pub warnings: Vec<String>,
    /// The next page's offset, while there is one.
    pub next: Option<usize>,
    /// The page that failed, and why.
    pub error: Option<(usize, String)>,
    /// The page being read.
    pub pending: Option<usize>,
}

impl Level {
    /// The first page is in.
    pub fn answered(&self) -> bool {
        self.status.is_some()
    }

    /// The engine said this level may be missing rows (a bounded index), or
    /// a page could not be read.
    pub fn partial(&self) -> bool {
        self.error.is_some() || self.status.as_ref().is_some_and(|s| *s != Status::Complete)
    }

    /// Rows the engine has beyond those read.
    pub fn remaining(&self) -> Option<usize> {
        self.total
            .map(|total| total.saturating_sub(self.rows.len()))
            .filter(|&left| left > 0)
    }

    fn receive(&mut self, offset: usize, result: Result<ReferencePage, String>) {
        if self.pending != Some(offset) {
            return;
        }
        self.pending = None;
        match result {
            Ok(page) => {
                if offset == 0 {
                    self.rows.clear();
                    self.warnings.clear();
                    self.status = Some(page.status);
                } else if page.status != Status::Complete {
                    self.status = Some(page.status);
                }
                self.rows.extend(page.rows);
                self.total = page.total.or(self.total);
                self.next = page.next_offset.filter(|&next| next > offset);
                for warning in page.warnings {
                    if !self.warnings.contains(&warning) {
                        self.warnings.push(warning);
                    }
                }
            }
            Err(message) => self.error = Some((offset, message)),
        }
    }
}

type Batch = Vec<(u64, usize, Result<ReferencePage, String>)>;

/// Every level read for one tree direction of one binary.
pub struct Levels {
    direction: CallDirection,
    job: LevelFn,
    levels: HashMap<u64, Level>,
    /// Pages asked for since the last batch went out, in order.
    wanted: Vec<(u64, usize)>,
    in_flight: Vec<(u64, usize)>,
    remote: Remote<Batch>,
    /// Pages ever received: a view keyed on it rebuilds after new ones.
    revision: u64,
}

impl Levels {
    pub fn new(direction: CallDirection) -> Self {
        Self::with_job(direction, read_level)
    }

    pub fn with_job(direction: CallDirection, job: LevelFn) -> Self {
        Self {
            direction,
            job,
            levels: HashMap::new(),
            wanted: Vec::new(),
            in_flight: Vec::new(),
            remote: Remote::default(),
            revision: 0,
        }
    }

    pub fn direction(&self) -> CallDirection {
        self.direction
    }

    /// Forget every level and the batch in flight (a new binary).
    pub fn reset(&mut self) {
        self.remote.cancel();
        self.levels.clear();
        self.wanted.clear();
        self.in_flight.clear();
        self.revision += 1;
    }

    /// Forget the levels the engine called partial, so a new root reads
    /// them again (the index may have grown since).
    pub fn forget_partial(&mut self) {
        let before = self.levels.len();
        self.levels
            .retain(|_, level| level.pending.is_some() || !level.partial());
        if self.levels.len() != before {
            self.revision += 1;
        }
    }

    pub fn get(&self, address: u64) -> Option<&Level> {
        self.levels.get(&address)
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// A batch is being read.
    pub fn busy(&self) -> bool {
        self.remote.pending()
    }

    /// Pages asked for and not yet sent.
    pub fn wanted(&self) -> &[(u64, usize)] {
        &self.wanted
    }

    /// Ask for the first page of the level under `address`, once.
    pub fn want(&mut self, address: u64) {
        if self.levels.contains_key(&address) {
            return;
        }
        self.levels.insert(
            address,
            Level {
                pending: Some(0),
                ..Level::default()
            },
        );
        self.wanted.push((address, 0));
    }

    /// Ask for the next page under `address`, when there is one and no
    /// page is being read or failed.
    pub fn more(&mut self, address: u64) {
        if let Some(level) = self.levels.get_mut(&address)
            && level.pending.is_none()
            && level.error.is_none()
            && let Some(next) = level.next
        {
            level.pending = Some(next);
            self.wanted.push((address, next));
        }
    }

    /// Ask again for the page under `address` that failed.
    pub fn retry(&mut self, address: u64) {
        if let Some(level) = self.levels.get_mut(&address)
            && let Some((offset, _)) = level.error.take()
        {
            level.pending = Some(offset);
            self.wanted.push((address, offset));
        }
    }

    /// Take a page that arrived.
    pub fn receive(&mut self, address: u64, offset: usize, result: Result<ReferencePage, String>) {
        if let Some(level) = self.levels.get_mut(&address) {
            level.receive(offset, result);
            self.revision += 1;
        }
    }

    /// Take the pages that arrived and send the next batch.
    pub fn pump(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str) {
        if let Some(result) = self.remote.poll() {
            let sent = std::mem::take(&mut self.in_flight);
            match result {
                Ok(pages) => {
                    for (address, offset, page) in pages {
                        self.receive(address, offset, page);
                    }
                    // A page the batch did not reach (it stopped early).
                    for (address, offset) in sent {
                        self.receive(address, offset, Err("The read was cut short.".into()));
                    }
                }
                Err(message) => {
                    for (address, offset) in sent {
                        self.receive(address, offset, Err(message.clone()));
                    }
                }
            }
        }
        if self.remote.pending() || self.wanted.is_empty() {
            return;
        }
        let batch: Vec<(u64, usize)> = self
            .wanted
            .drain(..self.wanted.len().min(LEVEL_BATCH))
            .collect();
        self.in_flight.clone_from(&batch);
        let job = self.job;
        let direction = self.direction;
        let binary_id = binary_id.to_owned();
        self.remote.request(ctx, worker, move |worker, current| {
            let mut pages = Vec::with_capacity(batch.len());
            for (address, offset) in batch {
                if !current() {
                    break;
                }
                let page = job(worker, &binary_id, direction, address, offset, current);
                pages.push((address, offset, page));
            }
            Ok(pages)
        });
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn row(address: u64) -> ReferenceRow {
        ReferenceRow {
            address: Some(address),
            name: None,
            annotated_name: None,
            library: None,
            via: Some("call".into()),
            call_sites: Vec::new(),
            call_site_count: 0,
            navigable: true,
        }
    }

    /// Function `a` calls `a + 1` and `a + 2`; 0 fails; 100 has two pages.
    fn fake(
        _: &Worker,
        _: &str,
        _: CallDirection,
        address: u64,
        offset: usize,
        _: &dyn Fn() -> bool,
    ) -> Result<ReferencePage, String> {
        match (address, offset) {
            (0, _) => Err("callees: no such function".into()),
            (100, 0) => Ok(ReferencePage {
                status: Status::Complete,
                rows: vec![row(101)],
                total: Some(2),
                next_offset: Some(1),
                warnings: Vec::new(),
                limit_hit: None,
            }),
            (100, _) => Ok(ReferencePage {
                status: Status::Partial,
                rows: vec![row(102)],
                total: Some(2),
                next_offset: None,
                warnings: vec!["bounded".into()],
                limit_hit: None,
            }),
            _ => Ok(ReferencePage {
                status: Status::Complete,
                rows: vec![row(address + 1), row(address + 2)],
                total: Some(2),
                next_offset: None,
                warnings: Vec::new(),
                limit_hit: None,
            }),
        }
    }

    fn settle(levels: &mut Levels, ctx: &egui::Context, worker: &Worker) {
        for _ in 0..500 {
            levels.pump(ctx, worker, "b");
            if !levels.busy() && levels.wanted.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("levels did not settle");
    }

    #[test]
    fn a_level_is_read_once_and_pages_on_request() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut levels = Levels::with_job(CallDirection::Outgoing, fake);
        levels.want(10);
        levels.want(10);
        assert_eq!(levels.wanted(), [(10, 0)], "asked once");
        settle(&mut levels, &ctx, &worker);
        let level = levels.get(10).unwrap();
        assert!(level.answered() && !level.partial());
        assert_eq!(level.rows.len(), 2);
        let revision = levels.revision();
        levels.want(10);
        assert!(
            levels.wanted().is_empty(),
            "a read level is not asked again"
        );
        assert_eq!(levels.revision(), revision);

        levels.want(100);
        settle(&mut levels, &ctx, &worker);
        assert_eq!(levels.get(100).unwrap().remaining(), Some(1));
        levels.more(100);
        levels.more(100);
        assert_eq!(levels.wanted(), [(100, 1)], "one page at a time");
        settle(&mut levels, &ctx, &worker);
        let level = levels.get(100).unwrap();
        assert_eq!(level.rows.len(), 2);
        assert_eq!(level.next, None);
        assert!(level.partial(), "a partial later page marks the level");
        assert_eq!(level.warnings, ["bounded"]);
    }

    #[test]
    fn a_failed_level_says_why_and_can_be_retried() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut levels = Levels::with_job(CallDirection::Incoming, fake);
        levels.want(0);
        settle(&mut levels, &ctx, &worker);
        let level = levels.get(0).unwrap();
        assert!(level.partial());
        assert_eq!(level.error.as_ref().map(|(offset, _)| *offset), Some(0));
        levels.retry(0);
        assert_eq!(levels.wanted(), [(0, 0)]);
        assert_eq!(levels.get(0).unwrap().pending, Some(0));
        settle(&mut levels, &ctx, &worker);
        levels.forget_partial();
        assert!(levels.get(0).is_none(), "partial levels are read again");
        levels.want(5);
        settle(&mut levels, &ctx, &worker);
        levels.reset();
        assert!(levels.get(5).is_none());
    }

    #[test]
    fn a_stale_page_is_dropped() {
        let mut levels = Levels::with_job(CallDirection::Outgoing, fake);
        levels.want(7);
        levels.receive(
            7,
            3,
            Ok(ReferencePage {
                rows: vec![row(1)],
                ..ReferencePage::default()
            }),
        );
        let level = levels.get(7).unwrap();
        assert!(level.rows.is_empty() && level.pending == Some(0));
    }
}
