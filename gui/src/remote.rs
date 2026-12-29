// theme-lint: 0
//! One background read at a time for a binary-wide pane.
//!
//! A pane owns a [`Remote`], starts a job with [`Remote::request`] and takes
//! the answer with [`Remote::poll`] each frame. A newer request or
//! [`Remote::cancel`] makes every older answer stale: it is dropped instead
//! of overwriting newer rows, and the job's `current` check turns false so
//! retries stop early.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};

use crate::worker::Worker;

type Reply<T> = (u64, Result<T, String>);

pub struct Remote<T> {
    revision: Arc<AtomicU64>,
    pending: Option<u64>,
    send: Sender<Reply<T>>,
    receive: Receiver<Reply<T>>,
}

impl<T> Default for Remote<T> {
    fn default() -> Self {
        let (send, receive) = mpsc::channel();
        Self {
            revision: Arc::default(),
            pending: None,
            send,
            receive,
        }
    }
}

impl<T: Send + 'static> Remote<T> {
    /// Start `job` on its own thread. `job` gets the worker and a check that
    /// stays true while this request is the newest one.
    pub fn request(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        job: impl FnOnce(&Worker, &(dyn Fn() -> bool + Sync)) -> Result<T, String> + Send + 'static,
    ) {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        self.pending = Some(revision);
        let shared = Arc::clone(&self.revision);
        let send = self.send.clone();
        let worker = worker.clone();
        let ctx = ctx.clone();
        let started = std::thread::Builder::new()
            .name("zword-gui-pane".into())
            .spawn(move || {
                let current = || shared.load(Ordering::SeqCst) == revision;
                // A job that panics still answers, so its pane fails with
                // Retry instead of waiting for ever.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    job(&worker, &current)
                }))
                .unwrap_or_else(|panic| Err(panic_message(panic.as_ref())));
                let _ = send.send((revision, result));
                ctx.request_repaint();
            });
        if let Err(error) = started {
            let _ = self.send.send((
                revision,
                Err(format!("Could not start the request: {error}")),
            ));
        }
    }

    /// The answer to the newest request, once it arrives.
    pub fn poll(&mut self) -> Option<Result<T, String>> {
        let mut latest = None;
        while let Ok((revision, result)) = self.receive.try_recv() {
            if Some(revision) == self.pending {
                self.pending = None;
                latest = Some(result);
            }
        }
        latest
    }

    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Forget the request in flight.
    pub fn cancel(&mut self) {
        self.revision.fetch_add(1, Ordering::SeqCst);
        self.pending = None;
    }
}

/// What a panicking job said, as a pane's error.
fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    let said = panic
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned());
    match said {
        Some(message) => format!("The request failed: {message}"),
        None => "The request failed.".into(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn wait<T: Send + 'static>(remote: &mut Remote<T>) -> Option<Result<T, String>> {
        for _ in 0..200 {
            if let Some(result) = remote.poll() {
                return Some(result);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }

    #[test]
    fn only_the_newest_answer_arrives() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut remote = Remote::default();
        let (release, gate) = mpsc::channel::<()>();
        remote.request(&ctx, &worker, move |_, current| {
            gate.recv().unwrap();
            assert!(!current());
            Ok(1)
        });
        remote.request(&ctx, &worker, |_, current| {
            assert!(current());
            Ok(2)
        });
        assert_eq!(wait(&mut remote), Some(Ok(2)));
        release.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(remote.poll(), None);
        assert!(!remote.pending());

        remote.request(&ctx, &worker, |_, _| Err::<i32, _>("no".into()));
        remote.cancel();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(remote.poll(), None);
    }

    #[test]
    fn a_job_that_panics_answers_with_an_error() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut remote = Remote::<i32>::default();
        remote.request(&ctx, &worker, |_, _| panic!("lost the reply"));
        assert_eq!(
            wait(&mut remote),
            Some(Err("The request failed: lost the reply".into()))
        );
        assert!(!remote.pending());
    }
}
