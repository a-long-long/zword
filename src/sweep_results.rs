use std::cell::RefCell;
use std::collections::HashSet;
#[cfg(any(not(windows), test))]
use std::fs::OpenOptions;
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

mod dex_bundle;

pub(crate) use dex_bundle::MAX_DEX_RUN_ROWS;

use crate::io_stats::{self, Op};
use crate::store::is_redirect;
use crate::sweep::{SweepResult, SweepResultStatus, open_lock};

pub(crate) const MAX_BATCH_ROWS: usize = 32;
const MAX_ROW_BYTES: usize = 4096;
const MAX_BATCH_BYTES: usize = MAX_BATCH_ROWS * (MAX_ROW_BYTES + 16) + 2;
const MAX_INDEX: usize = (1 << 22) - 1;
const STATUSES: [SweepResultStatus; 4] = [
    SweepResultStatus::Complete,
    SweepResultStatus::Partial,
    SweepResultStatus::Unsupported,
    SweepResultStatus::Failed,
];
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Diagnostic prefix of a durable failed row recorded for a candidate whose
/// analysis panicked. The message and source location follow the prefix.
pub const PANIC_DIAGNOSTIC_PREFIX: &str = "panic: ";
/// Diagnostic prefix of a durable failed row recorded once a candidate has
/// used every transient-error attempt. It is distinct from analysis failures.
pub const RETRIES_EXHAUSTED_DIAGNOSTIC_PREFIX: &str = "retries_exhausted: ";
/// Diagnostic prefix of a durable failed row recorded when a candidate ran
/// past the caller's wall-clock deadline.
pub const DEADLINE_DIAGNOSTIC_PREFIX: &str = "deadline: ";
/// Diagnostic prefix of a durable failed row recorded for a candidate that
/// was being analyzed when its sweep process ended (a stack overflow or
/// another abort that isolation cannot catch). It is not analyzed again.
pub const ABORTED_DIAGNOSTIC_PREFIX: &str = "aborted: ";
/// Attempts, counted across slices and processes, that may end in a transient
/// store or I/O error before the candidate is recorded as failed.
pub const MAX_TRANSIENT_ATTEMPTS: u32 = 5;
const MAX_DIAGNOSTIC_CHARS: usize = 512;
const MAX_ATTEMPT_RECORD_BYTES: u64 = 16;

thread_local! {
    /// `Some` while this thread isolates a unit of work. The inner value is
    /// the description captured by the panic hook.
    static PANIC_CAPTURE: RefCell<Option<Option<String>>> = const { RefCell::new(None) };
}
static PANIC_HOOK: Once = Once::new();

fn bounded_diagnostic(prefix: &str, detail: &str) -> String {
    prefix
        .chars()
        .chain(detail.chars())
        .take(MAX_DIAGNOSTIC_CHARS)
        .collect()
}

/// Whether `character` could change how text is displayed: C0/C1 controls
/// (ESC starts ANSI and OSC sequences), line and paragraph separators, bidi
/// controls and invisible format characters.
fn is_display_control(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
        )
}

/// Panic text can quote input bytes (a sliced string names the text it
/// sliced). Escape every display control as `\u{..}` and keep at most
/// `max_chars` characters, so a hostile sample cannot inject terminal
/// sequences or extra lines into diagnostics, replies or logs.
pub(crate) fn inert_panic_text(text: &str, max_chars: usize) -> String {
    let mut inert = String::new();
    let mut count = 0;
    let mut push = |character: char| {
        if count == max_chars {
            return false;
        }
        inert.push(character);
        count += 1;
        true
    };
    for character in text.chars() {
        if is_display_control(character) {
            let escaped = format!("\\u{{{:x}}}", u32::from(character));
            if !escaped.chars().all(&mut push) {
                break;
            }
        } else if !push(character) {
            break;
        }
    }
    inert
}

fn payload_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

/// Run one unit of analysis so a panic becomes a bounded diagnostic of the
/// form `panic: <message> at <file>:<line>:<column>` instead of unwinding
/// into the caller's batch. Panics on other threads keep their usual
/// reporting. The release profile unwinds; a build with `panic = "abort"`
/// cannot isolate and still terminates the process.
pub(crate) fn isolate<T>(work: impl FnOnce() -> T) -> std::result::Result<T, String> {
    PANIC_HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let captured = PANIC_CAPTURE
                .try_with(|slot| {
                    let Ok(mut slot) = slot.try_borrow_mut() else {
                        return false;
                    };
                    if slot.is_none() {
                        return false;
                    }
                    let message = payload_message(info.payload());
                    *slot = Some(Some(match info.location() {
                        Some(location) => format!("{message} at {location}"),
                        None => message.to_owned(),
                    }));
                    true
                })
                .unwrap_or(false);
            if !captured {
                previous(info);
            }
        }));
    });
    let outer = PANIC_CAPTURE.with(|slot| slot.replace(Some(None)));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    let captured = PANIC_CAPTURE.with(|slot| slot.replace(outer)).flatten();
    result.map_err(|payload| {
        let detail = captured.unwrap_or_else(|| payload_message(payload.as_ref()).to_owned());
        bounded_diagnostic(
            PANIC_DIAGNOSTIC_PREFIX,
            &inert_panic_text(&detail, MAX_DIAGNOSTIC_CHARS),
        )
    })
}

/// A store or operating-system I/O error can succeed when repeated. Bounds
/// and format errors raised while decoding input bytes, and errors that
/// describe the lasting shape of the store such as a colliding name, are
/// deterministic. So is every error of kind `Other`: the standard library
/// never reports an operating-system failure with that kind, so it marks an
/// error constructed by this crate or a decoder, such as an artifact that
/// exceeds its storage limit. Any other I/O error kind is treated as
/// transient; the bounded attempt count keeps a wrong guess from retrying
/// forever.
pub(crate) fn is_transient(error: &anyhow::Error) -> bool {
    // The original I/O failure may have been transient, but this writer
    // discarded its packs. Repeating the operation cannot recreate them.
    if error.is::<crate::batch_pack::BatchPacksDiscarded>() {
        return false;
    }
    error.chain().any(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            is_transient_kind(io.kind())
        } else if let Some(json) = cause.downcast_ref::<serde_json::Error>() {
            // A writer's error is wrapped by the serializer and is not
            // reachable through the error chain.
            json.io_error_kind().is_some_and(is_transient_kind)
        } else {
            // A poisoned process-local lock clears when its owner is reopened.
            cause.to_string().contains("lock poisoned")
        }
    })
}

/// Whether an operation failed because the process or the system has no more
/// files to open. That says nothing about the function being analyzed, so no
/// attempt is counted for it.
pub(crate) fn out_of_open_files(error: &anyhow::Error) -> bool {
    // ERROR_TOO_MANY_OPEN_FILES, or ENFILE and EMFILE.
    let codes: &[i32] = if cfg!(windows) { &[4] } else { &[23, 24] };
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>()?.raw_os_error())
        .any(|code| codes.contains(&code))
}

/// `error`, which ended a sweep, with what to do where the limit of open
/// files is the reason.
pub(crate) fn explain_open_files(error: anyhow::Error) -> anyhow::Error {
    if out_of_open_files(&error) {
        error.context(
            "the sweep stopped because no more files can be opened: raise the limit of open \
             files (ulimit -n) or use fewer workers, then run the sweep again. Functions \
             already saved stay saved, and none was recorded as failed for this reason",
        )
    } else {
        error
    }
}

fn is_transient_kind(kind: ErrorKind) -> bool {
    !matches!(
        kind,
        ErrorKind::UnexpectedEof
            | ErrorKind::InvalidData
            | ErrorKind::InvalidInput
            | ErrorKind::AlreadyExists
            | ErrorKind::Unsupported
            | ErrorKind::NotADirectory
            | ErrorKind::IsADirectory
            | ErrorKind::DirectoryNotEmpty
            | ErrorKind::InvalidFilename
            | ErrorKind::FileTooLarge
            | ErrorKind::Other
    )
}

/// Count one transient attempt in the claim file while its lock is held. The
/// count survives the process so retries stay bounded across slices. A claim
/// file that cannot be updated reports only this attempt. A claim that is
/// not a regular file, or that is longer than an attempt record, was not
/// written here: it is left untouched and reported as exhausted, so the
/// retries stay bounded without a count.
pub(crate) fn record_transient_attempt(mut claim: &File) -> u32 {
    if !claim
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_ATTEMPT_RECORD_BYTES)
    {
        return MAX_TRANSIENT_ATTEMPTS;
    }
    let mut text = String::new();
    let previous = claim
        .seek(SeekFrom::Start(0))
        .and_then(|_| {
            claim
                .take(MAX_ATTEMPT_RECORD_BYTES)
                .read_to_string(&mut text)
        })
        .ok()
        .and_then(|_| text.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let attempts = previous.saturating_add(1);
    let record = attempts.to_string();
    let _ = claim
        .seek(SeekFrom::Start(0))
        .and_then(|_| claim.write_all(record.as_bytes()))
        .and_then(|()| claim.set_len(record.len() as u64));
    attempts
}

/// The diagnostic of the failed row that ends a candidate's transient retries.
pub(crate) fn retries_exhausted_diagnostic(attempts: u32, last_error: &str) -> String {
    let last: String = last_error.chars().take(256).collect();
    bounded_diagnostic(
        RETRIES_EXHAUSTED_DIAGNOSTIC_PREFIX,
        &format!("{attempts} attempts ended in a transient store or I/O error; last: {last}"),
    )
}

pub(crate) fn deadline_diagnostic(limit: std::time::Duration) -> String {
    bounded_diagnostic(
        DEADLINE_DIAGNOSTIC_PREFIX,
        &format!(
            "analysis exceeded the {} ms per-candidate wall-clock limit and was abandoned",
            limit.as_millis()
        ),
    )
}

/// One member of an isolated batch.
pub(crate) enum Isolated<A> {
    Built(A),
    /// The bounded `panic: ...` diagnostic for this member alone.
    Panicked(String),
}

/// Build one member of a batch so that its panic becomes its own diagnostic.
/// A batch builder runs each member under this after preparing what the
/// members share (the parsed module or assembly) once, so one panicking
/// member costs no second preparation.
pub(crate) fn isolate_member<A>(build: impl FnOnce() -> A) -> Isolated<A> {
    match isolate(build) {
        Ok(built) => Isolated::Built(built),
        Err(diagnostic) => Isolated::Panicked(diagnostic),
    }
}

/// Build a batch in one call; the builder isolates each member itself with
/// `isolate_member`. If the call still panics, in what the members share,
/// build each member alone so only the members that panic again lose their
/// artifact. An error returned by a build still fails the whole slice, as
/// it did before isolation.
pub(crate) fn isolate_batch<K, A>(
    keys: &[K],
    build: impl Fn(&[K]) -> Result<Vec<Isolated<A>>>,
) -> Result<Vec<Isolated<A>>> {
    let complete = |built: Vec<Isolated<A>>, expected: usize| {
        ensure!(
            built.len() == expected,
            "pseudocode batch did not return all claimed members"
        );
        Ok(built)
    };
    if let Ok(built) = isolate(|| build(keys)) {
        return complete(built?, keys.len());
    }
    let mut members = Vec::with_capacity(keys.len());
    for key in keys {
        members.push(match isolate(|| build(std::slice::from_ref(key))) {
            Ok(built) => complete(built?, 1)?.remove(0),
            Err(diagnostic) => Isolated::Panicked(diagnostic),
        });
    }
    Ok(members)
}

/// `isolate_batch` for a builder that does not isolate its members: each
/// member is built alone after a panic, preparing the shared input again.
/// Only for builders whose shared preparation is cheap or cached.
pub(crate) fn isolate_whole_batch<K, A>(
    keys: &[K],
    build: impl Fn(&[K]) -> Result<Vec<A>>,
) -> Result<Vec<Isolated<A>>> {
    isolate_batch(keys, |keys| {
        Ok(build(keys)?.into_iter().map(Isolated::Built).collect())
    })
}

/// Decide what a member's transient error means for its claimed row: `None`
/// leaves the row pending for a later slice, and a diagnostic ends its
/// retries with an explicit failed row.
pub(crate) fn transient_member(claim: &File, error: &anyhow::Error) -> Option<String> {
    let attempts = record_transient_attempt(claim);
    (attempts >= MAX_TRANSIENT_ATTEMPTS)
        .then(|| retries_exhausted_diagnostic(attempts, &format!("{error:#}")))
}

pub(crate) trait BatchRecord: Serialize + DeserializeOwned {
    fn status(&self) -> SweepResultStatus;

    /// Append the compact encoding of this record, or return false when
    /// the record has none: its batch is then stored as JSON.
    fn encode_compact(&self, _previous: Option<&Self>, _out: &mut Vec<u8>) -> bool {
        false
    }

    /// Whether this record can use compact encoding without writing JSON
    /// to enforce the row and batch size limits.
    fn compact_json_is_bounded(&self) -> bool {
        false
    }

    /// Read one record that [`BatchRecord::encode_compact`] wrote.
    fn decode_compact(_previous: Option<&Self>, _input: &mut &[u8]) -> Result<Self> {
        anyhow::bail!("this sweep record has no compact encoding")
    }
}

/// The compact encoding of a native sweep row:
///
/// ```text
/// address   zigzag delta from the previous row's address (the first
///           from 0), LEB128
/// statuses  one byte: row status (bits 0-1), graph status (bits 2-3: 0
///           absent, 1 complete, 2 partial), decompilation status (bits
///           4-6: 0 absent, else 1 + its index)
/// presence  one byte: graph pin, decompilation pin, error, assumptions
/// pins      32 raw bytes each, the digests their 64 lowercase hex digits
///           spell
/// error     LEB128 length and UTF-8 bytes
/// assumed   LEB128
/// ```
///
/// A row whose pins are not lowercase hex digests has no compact encoding.
mod compact_row {
    use anyhow::{Context, Result, bail, ensure};

    use crate::analysis::AnalysisStatus;
    use crate::decompile::DecompilationStatus;
    use crate::sweep::{SweepResult, SweepResultStatus};

    const GRAPH_PIN: u8 = 1;
    const DECOMPILATION_PIN: u8 = 2;
    const ERROR: u8 = 4;
    const ASSUMPTIONS: u8 = 8;
    const ROW_STATUSES: [SweepResultStatus; 4] = [
        SweepResultStatus::Complete,
        SweepResultStatus::Partial,
        SweepResultStatus::Unsupported,
        SweepResultStatus::Failed,
    ];
    const DECOMPILATION_STATUSES: [DecompilationStatus; 4] = [
        DecompilationStatus::Complete,
        DecompilationStatus::Partial,
        DecompilationStatus::Unsupported,
        DecompilationStatus::Failed,
    ];

    fn push_varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn varint(input: &mut &[u8]) -> Result<u64> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = input.split_first().context("sweep row is truncated")?;
            *input = rest;
            let bits = u64::from(byte & 0x7f);
            ensure!(shift < 63 || bits <= 1, "sweep row varint overflows");
            value |= bits << shift;
            if byte & 0x80 == 0 {
                ensure!(byte != 0 || shift == 0, "sweep row varint is not minimal");
                return Ok(value);
            }
        }
        bail!("sweep row varint is too long")
    }

    fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
        ensure!(input.len() >= count, "sweep row is truncated");
        let (head, tail) = input.split_at(count);
        *input = tail;
        Ok(head)
    }

    fn digest(text: &str) -> Option<[u8; 32]> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let value = |digit: u8| match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        };
        let mut out = [0; 32];
        for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
            *byte = value(pair[0])? << 4 | value(pair[1])?;
        }
        Some(out)
    }

    fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        bytes
            .iter()
            .flat_map(|byte| {
                [
                    DIGITS[usize::from(byte >> 4)],
                    DIGITS[usize::from(byte & 15)],
                ]
            })
            .map(char::from)
            .collect()
    }

    pub(super) fn encode(
        row: &SweepResult,
        previous: Option<&SweepResult>,
        out: &mut Vec<u8>,
    ) -> bool {
        let pins = [&row.graph_artifact_id, &row.decompilation_artifact_id];
        let mut digests = Vec::with_capacity(2);
        for pin in pins.into_iter().flatten() {
            match digest(pin) {
                Some(digest) => digests.push(digest),
                None => return false,
            }
        }
        let base = previous.map_or(0, |previous| previous.address);
        let delta = row.address.wrapping_sub(base) as i64;
        push_varint(out, ((delta << 1) ^ (delta >> 63)) as u64);
        let status = ROW_STATUSES
            .iter()
            .position(|status| *status == row.status)
            .expect("every row status is listed") as u8;
        let graph = match row.graph_status {
            None => 0,
            Some(AnalysisStatus::Complete) => 1,
            Some(AnalysisStatus::Partial) => 2,
        };
        let decompilation = row.decompilation_status.map_or(0, |status| {
            1 + DECOMPILATION_STATUSES
                .iter()
                .position(|known| *known == status)
                .expect("every decompilation status is listed") as u8
        });
        out.push(status | graph << 2 | decompilation << 4);
        let mut presence = 0;
        if row.graph_artifact_id.is_some() {
            presence |= GRAPH_PIN;
        }
        if row.decompilation_artifact_id.is_some() {
            presence |= DECOMPILATION_PIN;
        }
        if row.error.is_some() {
            presence |= ERROR;
        }
        if row.assumptions.is_some() {
            presence |= ASSUMPTIONS;
        }
        out.push(presence);
        for digest in digests {
            out.extend_from_slice(&digest);
        }
        if let Some(error) = &row.error {
            push_varint(out, error.len() as u64);
            out.extend_from_slice(error.as_bytes());
        }
        if let Some(assumptions) = row.assumptions {
            push_varint(out, u64::from(assumptions));
        }
        true
    }

    pub(super) fn decode(previous: Option<&SweepResult>, input: &mut &[u8]) -> Result<SweepResult> {
        let base = previous.map_or(0, |previous| previous.address);
        let code = varint(input)?;
        let delta = ((code >> 1) as i64) ^ -((code & 1) as i64);
        let address = base.wrapping_add(delta as u64);
        let statuses = take(input, 1)?[0];
        let presence = take(input, 1)?[0];
        ensure!(
            statuses & 0x80 == 0 && presence & !15 == 0,
            "sweep row has unknown fields"
        );
        let graph_status = match (statuses >> 2) & 3 {
            0 => None,
            1 => Some(AnalysisStatus::Complete),
            2 => Some(AnalysisStatus::Partial),
            _ => bail!("sweep row has an unknown graph status"),
        };
        let decompilation_status = match statuses >> 4 {
            0 => None,
            code => Some(
                *DECOMPILATION_STATUSES
                    .get(usize::from(code) - 1)
                    .context("sweep row has an unknown decompilation status")?,
            ),
        };
        let mut pin = |present: bool| -> Result<Option<String>> {
            Ok(if present {
                Some(hex(take(input, 32)?))
            } else {
                None
            })
        };
        let graph_artifact_id = pin(presence & GRAPH_PIN != 0)?;
        let decompilation_artifact_id = pin(presence & DECOMPILATION_PIN != 0)?;
        let error = if presence & ERROR != 0 {
            let length = varint(input)?;
            ensure!(length <= input.len() as u64, "sweep row error is truncated");
            let bytes = take(input, length as usize)?;
            Some(String::from_utf8(bytes.to_vec()).context("sweep row error is not UTF-8")?)
        } else {
            None
        };
        let assumptions = if presence & ASSUMPTIONS != 0 {
            Some(u32::try_from(varint(input)?).context("sweep row assumption count is too large")?)
        } else {
            None
        };
        Ok(SweepResult {
            address,
            status: ROW_STATUSES[usize::from(statuses & 3)],
            graph_status,
            graph_artifact_id,
            decompilation_status,
            decompilation_artifact_id,
            error,
            assumptions,
        })
    }
}

impl BatchRecord for SweepResult {
    fn status(&self) -> SweepResultStatus {
        self.status
    }

    fn encode_compact(&self, previous: Option<&Self>, out: &mut Vec<u8>) -> bool {
        compact_row::encode(self, previous, out)
    }

    fn compact_json_is_bounded(&self) -> bool {
        // Without an error message the only variable strings are the
        // digests. Allow six JSON bytes per input byte for escaping, plus
        // 256 bytes for field names, typed statuses, nulls and integers.
        let Self {
            address: _,
            status: _,
            graph_status: _,
            graph_artifact_id,
            decompilation_status: _,
            decompilation_artifact_id,
            error,
            assumptions: _,
        } = self;
        const PIN_BYTES: usize = 64;
        const ROW_JSON_BOUND: usize = 256 + 2 * PIN_BYTES * 6;
        // Seven index digits, two brackets and two commas per row, plus
        // the outer brackets.
        const JSON_FITS: bool = ROW_JSON_BOUND <= MAX_ROW_BYTES
            && MAX_INDEX < 10_000_000
            && 2 + MAX_BATCH_ROWS * (ROW_JSON_BOUND + 11) <= MAX_BATCH_BYTES;
        JSON_FITS
            && error.is_none()
            && [graph_artifact_id, decompilation_artifact_id]
                .into_iter()
                .flatten()
                .all(|pin| pin.len() <= PIN_BYTES)
    }

    fn decode_compact(previous: Option<&Self>, input: &mut &[u8]) -> Result<Self> {
        compact_row::decode(previous, input)
    }
}

pub(crate) struct ResultIndex {
    pub statuses: Vec<Option<SweepResultStatus>>,
    files: Vec<ResultFile>,
    file_by_candidate: Vec<Option<usize>>,
    local_root: Option<std::path::PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultIntegrity {
    Pending,
    NoBody,
    Verified,
    Legacy,
    Invalid,
}

#[derive(Debug, Serialize)]
pub struct IntegrityEntry {
    pub index: usize,
    pub recorded_status: Option<SweepResultStatus>,
    pub integrity: ResultIntegrity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IntegrityPage {
    pub binary_id: String,
    pub sweep_id: String,
    pub total: usize,
    pub offset: usize,
    pub entries: Vec<IntegrityEntry>,
    pub next_offset: Option<usize>,
}

struct ResultFile {
    name: String,
    entries: Vec<(usize, SweepResultStatus)>,
    digest: Option<String>,
    body: Body,
}

/// How a batch body is stored.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Body {
    /// A JSON array of `[index, row]` pairs (`.batch`).
    Json,
    /// That JSON array deflated (`.zbatch`); the digest covers the stored
    /// bytes, so every changed bit is reported.
    Deflated,
    /// The compact rows of [`BatchRecord::encode_compact`], back to back,
    /// deflated (`.cbatch`); the digest covers the stored bytes.
    Compact,
    DexRun,
}

/// The suffix of a batch whose body is stored deflated. Every other sweep
/// keeps the plain `.batch` files it has always written.
const COMPRESSED_SUFFIX: &str = ".zbatch";
/// The suffix of a batch of compact rows. Sweeps whose plan is sealed
/// (profiles v46 and later) write these, or `.zbatch` for rows without a
/// compact encoding.
const COMPACT_SUFFIX: &str = ".cbatch";
/// A deflated body never needs more than this many stored bytes: deflate
/// adds at most five bytes per 16 KiB stored block.
pub(crate) const MAX_COMPRESSED_BATCH_BYTES: usize = MAX_BATCH_BYTES + MAX_BATCH_BYTES / 1024 + 64;

#[cfg(test)]
pub(crate) fn scan(results: &Path, candidate_count: usize) -> Result<ResultIndex> {
    scan_from(None, results, candidate_count, 0, ScanMode::Legacy)
}

pub(crate) fn scan_for_store(
    root: &Path,
    results: &Path,
    candidate_count: usize,
) -> Result<ResultIndex> {
    scan_from(Some(root), results, candidate_count, 0, ScanMode::Legacy)
}

#[cfg(test)]
pub(crate) fn scan_batches(results: &Path, count: usize, first_body: usize) -> Result<ResultIndex> {
    scan_from(None, results, count, first_body, ScanMode::Batches)
}

pub(crate) fn scan_batches_for_store(
    root: &Path,
    results: &Path,
    count: usize,
    first_body: usize,
) -> Result<ResultIndex> {
    scan_from(Some(root), results, count, first_body, ScanMode::Batches)
}

#[cfg(test)]
pub(crate) fn scan_dex_bundles(results: &Path, count: usize) -> Result<ResultIndex> {
    scan_from(None, results, count, 0, ScanMode::DexBundles)
}

pub(crate) fn scan_dex_bundles_for_store(
    root: &Path,
    results: &Path,
    count: usize,
) -> Result<ResultIndex> {
    scan_from(Some(root), results, count, 0, ScanMode::DexBundles)
}

#[derive(Clone, Copy)]
enum ScanMode {
    Legacy,
    Batches,
    DexBundles,
}

#[cfg(test)]
thread_local! {
    /// Result directories this thread listed into a [`ResultIndex`].
    pub(crate) static INDEX_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn scan_from(
    root: Option<&Path>,
    results: &Path,
    candidate_count: usize,
    first_body: usize,
    mode: ScanMode,
) -> Result<ResultIndex> {
    #[cfg(test)]
    INDEX_SCANS.with(|scans| scans.set(scans.get() + 1));
    #[cfg(windows)]
    let local_root = root.map(Path::to_path_buf);
    #[cfg(not(windows))]
    let local_root = None;
    let mut index = ResultIndex {
        statuses: Vec::new(),
        files: Vec::new(),
        file_by_candidate: vec![None; candidate_count],
        local_root,
    };
    index.statuses = scan_directory(
        root,
        results,
        candidate_count,
        first_body,
        mode,
        Some(&mut index),
        None,
    )?;
    Ok(index)
}

#[cfg(test)]
pub(crate) fn scan_statuses(
    results: &Path,
    candidate_count: usize,
) -> Result<Vec<Option<SweepResultStatus>>> {
    scan_directory(
        None,
        results,
        candidate_count,
        0,
        ScanMode::Legacy,
        None,
        None,
    )
}

pub(crate) fn scan_statuses_for_store(
    root: &Path,
    results: &Path,
    candidate_count: usize,
) -> Result<Vec<Option<SweepResultStatus>>> {
    scan_directory(
        Some(root),
        results,
        candidate_count,
        0,
        ScanMode::Legacy,
        None,
        None,
    )
}

/// [`scan_statuses_for_store`] for a caller that scans the same directory
/// again and again, as a sweep runner does before every claim: a result
/// file `admitted` already holds is not opened and checked a second time.
pub(crate) fn scan_statuses_for_runner(
    root: &Path,
    results: &Path,
    candidate_count: usize,
    admitted: &mut AdmittedResults,
) -> Result<Vec<Option<SweepResultStatus>>> {
    scan_directory(
        Some(root),
        results,
        candidate_count,
        0,
        ScanMode::Legacy,
        None,
        Some(admitted),
    )
}

/// The result files of one results directory that a runner has admitted
/// ([`crate::store::trust::admit_local_cached_file`]), by name and by the
/// file index their volume gives them.
///
/// On Windows a scan of a store this installation produced admits every
/// result file: it opens the file and checks that the file and the path to
/// it let no untrusted principal read, replace or rewrite them. A runner
/// scans before every claim, so without this record a sweep repeats the
/// check of every published file for every later claim, and its cost grows
/// with the square of the candidate count.
///
/// Skipping the repeat does not let a file in that the repeat would have
/// refused, short of a trusted principal changing it. Every scan still
/// checks the directory and its ancestors first, so nobody else can add,
/// remove or replace a name in it; the admitted file's own access list lets
/// nobody else rewrite or re-permission it; and the scan lists the
/// directory with the file index of each name, so a name that now stands
/// for another object, or for a reparse point, is opened and checked as a
/// new file. A listing of another directory under the same path forgets
/// every admitted file.
#[derive(Default)]
pub(crate) struct AdmittedResults {
    #[cfg(windows)]
    directory: Option<crate::windows_path_trust::windows_profile::DirectoryIdentity>,
    #[cfg(windows)]
    files: std::collections::HashMap<std::ffi::OsString, u64>,
}

#[cfg(all(test, windows))]
impl AdmittedResults {
    /// How many result files are remembered as admitted.
    pub(crate) fn len(&self) -> usize {
        self.files.len()
    }
}

/// One name of a results directory.
enum Listed {
    Entry(fs::DirEntry),
    /// A name listed with its file index, for [`AdmittedResults`].
    #[cfg(windows)]
    Indexed(crate::windows_path_trust::windows_profile::ListedName),
}

impl Listed {
    fn file_name(&self) -> std::ffi::OsString {
        match self {
            Self::Entry(entry) => entry.file_name(),
            #[cfg(windows)]
            Self::Indexed(listed) => listed.name.clone(),
        }
    }

    fn is_file(&self) -> std::io::Result<bool> {
        match self {
            Self::Entry(entry) => crate::store::entry_is_file(entry),
            #[cfg(windows)]
            Self::Indexed(listed) => Ok(listed.is_file()),
        }
    }
}

#[cfg(test)]
pub(crate) fn scan_batch_statuses(
    results: &Path,
    count: usize,
    first_body: usize,
) -> Result<Vec<Option<SweepResultStatus>>> {
    scan_directory(
        None,
        results,
        count,
        first_body,
        ScanMode::Batches,
        None,
        None,
    )
}

pub(crate) fn scan_batch_statuses_for_store(
    root: &Path,
    results: &Path,
    count: usize,
    first_body: usize,
) -> Result<Vec<Option<SweepResultStatus>>> {
    scan_directory(
        Some(root),
        results,
        count,
        first_body,
        ScanMode::Batches,
        None,
        None,
    )
}

#[cfg(test)]
pub(crate) fn scan_dex_bundle_statuses(
    results: &Path,
    count: usize,
) -> Result<Vec<Option<SweepResultStatus>>> {
    scan_directory(None, results, count, 0, ScanMode::DexBundles, None, None)
}

pub(crate) fn scan_dex_bundle_statuses_for_store(
    root: &Path,
    results: &Path,
    count: usize,
) -> Result<Vec<Option<SweepResultStatus>>> {
    scan_directory(
        Some(root),
        results,
        count,
        0,
        ScanMode::DexBundles,
        None,
        None,
    )
}

pub(crate) fn checked_directory(parent: &Path, name: &str, create: bool) -> Result<PathBuf> {
    let path = parent.join(name);
    if create {
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("opening sweep directory {}", path.display()))?;
    ensure!(
        !is_redirect(&metadata) && metadata.is_dir(),
        "invalid sweep directory"
    );
    if create {
        admit_private_write_directory(&path)?;
    }
    Ok(path)
}

pub(crate) fn admit_private_write_directory(path: &Path) -> Result<()> {
    #[cfg(windows)]
    crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
        path,
    )?;
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
}

pub(crate) fn create_private_sweep_file(path: &Path) -> Result<File> {
    #[cfg(windows)]
    {
        crate::windows_path_trust::windows_profile::create_private_generated_file(path)
    }
    #[cfg(not(windows))]
    {
        Ok(OpenOptions::new().write(true).create_new(true).open(path)?)
    }
}

pub(crate) fn open_checked_lock(path: &Path) -> Result<File> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(
            !is_redirect(&metadata) && metadata.is_file(),
            "invalid sweep lock file"
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    open_lock(path)
}

/// A locked file that is unlocked when it is dropped.
///
/// Closing the file is not enough on Unix: a process that another thread starts
/// has a copy of it until `exec`, and the lock lives as long as the copy. A
/// sweep that goes on at that moment would find its own rows claimed.
pub(crate) struct HeldLock(File);

impl HeldLock {
    /// `file` must be locked by the caller.
    pub(crate) fn new(file: File) -> Self {
        Self(file)
    }
}

impl std::ops::Deref for HeldLock {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Hold claims across the caller's work and batch publication. Check the
/// result filenames again after locking to catch any just-published rows.
pub(crate) fn claim_batch(
    claims_dir: &Path,
    first_index: usize,
    max_rows: usize,
    mut scan_statuses: impl FnMut() -> Result<Vec<Option<SweepResultStatus>>>,
) -> Result<Vec<(usize, HeldLock)>> {
    let mut statuses = scan_statuses()?;
    claim_batch_with_hint(
        claims_dir,
        first_index,
        max_rows,
        &mut statuses,
        scan_statuses,
    )
}

pub(crate) fn claim_batch_with_hint(
    claims_dir: &Path,
    first_index: usize,
    max_rows: usize,
    statuses: &mut Vec<Option<SweepResultStatus>>,
    mut scan_statuses: impl FnMut() -> Result<Vec<Option<SweepResultStatus>>>,
) -> Result<Vec<(usize, HeldLock)>> {
    let mut claims = Vec::with_capacity(max_rows);
    let mut next = first_index;
    while claims.len() < max_rows {
        let previous = claims.len();
        while next < statuses.len() && claims.len() < max_rows {
            let index = next;
            next += 1;
            if statuses[index].is_some() {
                continue;
            }
            let claim = open_checked_lock(&claims_dir.join(format!("{index}.lock")))?;
            match io_stats::timed(Op::Lock, || claim.try_lock()) {
                Ok(()) => claims.push((index, HeldLock::new(claim))),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        if claims.len() == previous {
            break;
        }
        *statuses = scan_statuses()?;
        claims.retain(|(index, _)| statuses[*index].is_none());
    }
    Ok(claims)
}

pub(crate) fn claim_adjacent_groups_with_hint(
    claims_dir: &Path,
    max_rows: usize,
    statuses: &mut Vec<Option<SweepResultStatus>>,
    mut scan_statuses: impl FnMut() -> Result<Vec<Option<SweepResultStatus>>>,
) -> Result<(Vec<usize>, Vec<HeldLock>)> {
    let mut rows = Vec::with_capacity(max_rows);
    let mut locks = Vec::new();
    let mut next = 0;
    while rows.len() < max_rows {
        let previous = rows.len();
        while next < statuses.len() && rows.len() < max_rows {
            let first = next;
            next = (first + MAX_BATCH_ROWS).min(statuses.len());
            let mut pending = (first..next).filter(|&index| statuses[index].is_none());
            let Some(first_pending) = pending.next() else {
                continue;
            };
            let group = first / MAX_BATCH_ROWS;
            let lock = open_checked_lock(&claims_dir.join(format!("range-{group}.lock")))?;
            match io_stats::timed(Op::Lock, || lock.try_lock()) {
                Ok(()) => {
                    rows.extend(std::iter::once(first_pending).chain(pending));
                    locks.push(HeldLock::new(lock));
                }
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        if rows.len() == previous {
            break;
        }
        *statuses = scan_statuses()?;
        rows.retain(|&index| statuses[index].is_none());
    }
    rows.truncate(max_rows);
    Ok((rows, locks))
}

fn scan_directory(
    root: Option<&Path>,
    results: &Path,
    candidate_count: usize,
    first_body: usize,
    mode: ScanMode,
    mut index: Option<&mut ResultIndex>,
    admitted: Option<&mut AdmittedResults>,
) -> Result<Vec<Option<SweepResultStatus>>> {
    #[cfg(not(windows))]
    {
        if let Some(root) = root {
            crate::store::trust::admit_local_cached_directory(root, results)?;
        }
        let _ = admitted;
    }
    // The root of a store this installation produced: its results
    // directory is checked here, once for this listing, and each file below.
    #[cfg(windows)]
    let local_root = match root {
        Some(root) if crate::store::trust::admit_local_cached_listing(root, results)? => Some(root),
        _ => None,
    };
    // The admitted files of this directory, and those this scan finds
    // admitted: the names that are gone are forgotten with the old record.
    #[cfg(windows)]
    let mut admitted = admitted.filter(|_| local_root.is_some());
    #[cfg(windows)]
    let mut still_admitted = std::collections::HashMap::new();
    #[cfg(windows)]
    let listing: Box<dyn Iterator<Item = std::io::Result<Listed>>> = match admitted.as_deref_mut() {
        Some(admitted) => {
            let (directory, names) = io_stats::timed(Op::ReadDir, || {
                crate::windows_path_trust::windows_profile::list_directory(results)
            })?;
            if admitted.directory != Some(directory) {
                admitted.files.clear();
                admitted.directory = Some(directory);
            }
            Box::new(names.into_iter().map(|name| Ok(Listed::Indexed(name))))
        }
        None => Box::new(
            io_stats::timed(Op::ReadDir, || fs::read_dir(results))?
                .map(|entry| entry.map(Listed::Entry)),
        ),
    };
    #[cfg(not(windows))]
    let listing = io_stats::timed(Op::ReadDir, || fs::read_dir(results))?
        .map(|entry| entry.map(Listed::Entry));
    let mut statuses = vec![None; candidate_count];
    let mut batch_members = [(0, SweepResultStatus::Complete); MAX_BATCH_ROWS];
    let mut run_members = [(0, SweepResultStatus::Complete); MAX_DEX_RUN_ROWS];
    // The Unix DEX progress scan only needs entry types: a regular
    // DirEntry is already distinct from a symlink. The indexed scan keeps
    // checking paths, and Windows still checks reparse attributes.
    let check_path_metadata = !matches!(mode, ScanMode::Legacy)
        && !(cfg!(unix) && matches!(mode, ScanMode::DexBundles) && index.is_none());
    for entry in listing {
        let entry = entry?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if name.ends_with(".tmp") {
            continue;
        }
        let (entries, digest, body) = if matches!(mode, ScanMode::DexBundles)
            && dex_bundle::matches_filename(&name)
        {
            let (count, digest) = dex_bundle::parse_filename(&name, &mut run_members)
                .with_context(|| format!("invalid DEX result run {name}"))?;
            (&run_members[..count], Some(digest), Body::DexRun)
        } else if name.starts_with("batch-")
            || name.ends_with(".batch")
            || name.ends_with(COMPRESSED_SUFFIX)
            || name.ends_with(COMPACT_SUFFIX)
        {
            let (count, digest, stored) = parse_batch_name(&name, &mut batch_members)
                .with_context(|| format!("invalid sweep batch {name}"))?;
            (&batch_members[..count], Some(digest), stored)
        } else if let Some(stem) = name.strip_suffix(".json") {
            ensure!(
                matches!(mode, ScanMode::Legacy),
                "unexpected individual sweep result"
            );
            let (candidate, suffix) = stem.split_once('-').context("invalid sweep result name")?;
            let index = candidate
                .parse::<usize>()
                .context("invalid sweep result index")?;
            ensure!(candidate == index.to_string(), "invalid sweep result index");
            let status = match suffix {
                "complete" => SweepResultStatus::Complete,
                "partial" => SweepResultStatus::Partial,
                "unsupported" => SweepResultStatus::Unsupported,
                "failed" => SweepResultStatus::Failed,
                _ => anyhow::bail!("invalid sweep result status"),
            };
            batch_members[0] = (index, status);
            (&batch_members[..1], None, Body::Json)
        } else {
            continue;
        };
        ensure!(entry.is_file()?, "invalid sweep result file");
        if check_path_metadata {
            let metadata = fs::symlink_metadata(results.join(&file_name))?;
            ensure!(
                !crate::store::is_redirect(&metadata) && metadata.is_file(),
                "invalid sweep result file"
            );
        }
        #[cfg(windows)]
        if let Some(root) = local_root {
            // The file index this listing gives the name, when the name can
            // be recognized again by it.
            let listed = match &entry {
                Listed::Indexed(listed) if !listed.is_reparse_point() => Some(listed.file_index),
                _ => None,
            };
            let known = listed.is_some()
                && admitted
                    .as_deref()
                    .and_then(|admitted| admitted.files.get(&file_name))
                    .copied()
                    == listed;
            if !known {
                let path = results.join(&file_name);
                let opened = File::open(&path)?;
                crate::store::trust::admit_local_cached_listed_file(root, &path, &opened)?;
                // Remember the file only under the index of the object that
                // was admitted, and only when the listing names that object.
                let opened_index = crate::store::trust::object_identity(&opened)
                    .ok()
                    .map(|identity| identity.inode);
                if listed.is_some() && opened_index == listed {
                    still_admitted.insert(file_name.clone(), opened_index.unwrap_or_default());
                }
            } else if let Some(index) = listed {
                still_admitted.insert(file_name.clone(), index);
            }
        }
        for &(candidate, status) in entries {
            ensure!(
                candidate >= first_body,
                "sweep result index precedes first function body"
            );
            let slot = statuses
                .get_mut(candidate)
                .context("sweep result index exceeds candidate count")?;
            ensure!(
                slot.replace(status).is_none(),
                "duplicate sweep result for candidate {candidate}"
            );
        }
        if let Some(index) = index.as_deref_mut() {
            for &(candidate, _) in entries {
                index.file_by_candidate[candidate] = Some(index.files.len());
            }
            index.files.push(ResultFile {
                entries: entries.to_vec(),
                digest: digest.map(str::to_owned),
                body,
                name: name.into_owned(),
            });
        }
    }
    #[cfg(windows)]
    if let Some(admitted) = admitted {
        admitted.files = still_admitted;
    }
    Ok(statuses)
}

impl ResultIndex {
    fn export_files(&self, names: &[String]) -> Result<&[ResultFile]> {
        let expected: HashSet<_> = names.iter().map(String::as_str).collect();
        ensure!(
            expected.len() == names.len()
                && expected.len() == self.files.len()
                && self.statuses.iter().all(Option::is_some),
            "fresh export result set has changed"
        );
        ensure!(
            self.files.iter().all(|record| {
                expected.contains(record.name.as_str())
                    && matches!(record.body, Body::Deflated | Body::Compact)
            }),
            "fresh export result file has changed"
        );
        Ok(&self.files)
    }

    pub(crate) fn retained_export_batches(
        &self,
        names: &[String],
    ) -> Result<Vec<(String, String)>> {
        self.export_files(names)?
            .iter()
            .map(|record| {
                Ok((
                    record.name.clone(),
                    record
                        .digest
                        .clone()
                        .context("missing result batch digest")?,
                ))
            })
            .collect()
    }

    /// Authenticate the exact stored bodies staged by this export. The known
    /// filenames bind their member indices, statuses, and compressed bytes.
    pub(crate) fn verify_export_batches(&self, directory: &Path, names: &[String]) -> Result<()> {
        // One check of the directory for all of its files below.
        #[cfg(windows)]
        let local_root = match self.local_root.as_deref() {
            Some(root) if crate::store::trust::admit_local_cached_listing(root, directory)? => {
                Some(root)
            }
            _ => None,
        };
        for record in self.export_files(names)? {
            let path = directory.join(&record.name);
            let file = crate::source_index::open_checked(&path, false)?;
            #[cfg(windows)]
            if let Some(root) = local_root {
                crate::store::trust::admit_local_cached_listed_file(root, &path, &file)?;
            }
            let mut hash = Sha256::new();
            let bytes = std::io::copy(
                &mut file.take((MAX_COMPRESSED_BATCH_BYTES + 1) as u64),
                &mut hash,
            )?;
            ensure!(
                bytes <= MAX_COMPRESSED_BATCH_BYTES as u64
                    && record.digest.as_deref() == Some(format!("{:x}", hash.finalize()).as_str()),
                "fresh export result digest mismatch"
            );
        }
        Ok(())
    }

    /// Authenticate the batches intersecting the requested indices. A damaged
    /// batch marks its visible rows invalid while independent batches remain
    /// readable. The status recorded in the filename is retained as evidence.
    pub(crate) fn integrity_page<R: BatchRecord>(
        &self,
        results: &Path,
        binary_id: &str,
        sweep_id: &str,
        first_body: usize,
        offset: usize,
        limit: usize,
        mut check: impl FnMut(usize, &R) -> Result<()>,
    ) -> Result<IntegrityPage> {
        let total = self.statuses.len();
        ensure!(
            offset <= total,
            "integrity page offset exceeds result count"
        );
        let end = offset.saturating_add(limit).min(total);
        let mut entries: Vec<_> = (offset..end)
            .map(|index| IntegrityEntry {
                index,
                recorded_status: self.statuses[index],
                integrity: if index < first_body {
                    ResultIntegrity::NoBody
                } else {
                    ResultIntegrity::Pending
                },
                diagnostic: None,
            })
            .collect();
        let mut seen = HashSet::new();
        for &file_index in self.file_by_candidate[offset..end].iter().flatten() {
            if !seen.insert(file_index) {
                continue;
            }
            let file = &self.files[file_index];
            let path = results.join(&file.name);
            let decoded = file.read::<R>(&path, self.local_root.as_deref());
            for (position, &(index, _)) in file.entries.iter().enumerate() {
                if !(offset..end).contains(&index) {
                    continue;
                }
                let entry = &mut entries[index - offset];
                let checked = match &decoded {
                    Ok(rows) => check(index, &rows[position]),
                    Err(error) => {
                        entry.integrity = ResultIntegrity::Invalid;
                        entry.diagnostic = Some(integrity_diagnostic(error));
                        continue;
                    }
                };
                entry.integrity = match checked {
                    Ok(()) if file.digest.is_some() => ResultIntegrity::Verified,
                    Ok(()) => ResultIntegrity::Legacy,
                    Err(error) => {
                        entry.diagnostic = Some(integrity_diagnostic(&error));
                        ResultIntegrity::Invalid
                    }
                };
            }
        }
        Ok(IntegrityPage {
            binary_id: binary_id.to_owned(),
            sweep_id: sweep_id.to_owned(),
            total,
            offset,
            entries,
            next_offset: (end < total).then_some(end),
        })
    }

    /// Visit selected records grouped by file. Each selected batch is read once.
    pub fn visit(
        &self,
        results: &Path,
        range: Range<usize>,
        visitor: impl FnMut(usize, SweepResult) -> Result<()>,
    ) -> Result<()> {
        self.visit_records(results, range, visitor)
    }

    pub fn visit_records<R: BatchRecord>(
        &self,
        results: &Path,
        range: Range<usize>,
        mut visitor: impl FnMut(usize, R) -> Result<()>,
    ) -> Result<()> {
        let files = self
            .file_by_candidate
            .get(range.clone())
            .context("invalid sweep result range")?;
        let mut seen = HashSet::new();
        // One check of the directory for all of the files read below; each
        // of them has its own.
        #[cfg(windows)]
        let local_root = match self.local_root.as_deref() {
            Some(root)
                if files.iter().any(Option::is_some)
                    && crate::store::trust::admit_local_cached_listing(root, results)? =>
            {
                Some(root)
            }
            _ => None,
        };
        #[cfg(not(windows))]
        let local_root = None;
        for &file in files.iter().flatten() {
            if !seen.insert(file) {
                continue;
            }
            let file = &self.files[file];
            let path = results.join(&file.name);
            let rows = file.read_listed(&path, local_root).map_err(|error| {
                if error.is::<crate::store::trust::UnsafeLocalCache>() {
                    error
                } else {
                    error.context(format!("reading {}", path.display()))
                }
            })?;
            for ((index, _), row) in file.entries.iter().copied().zip(rows) {
                if range.contains(&index) {
                    visitor(index, row)?;
                }
            }
        }
        Ok(())
    }
}

fn integrity_diagnostic(error: &anyhow::Error) -> String {
    format!("{error:#}").chars().take(384).collect()
}

impl ResultFile {
    fn read<R: BatchRecord>(&self, path: &Path, root: Option<&Path>) -> Result<Vec<R>> {
        let file = File::open(path)?;
        if let Some(root) = root {
            crate::store::trust::admit_local_cached_file(root, path, &file)?;
        }
        self.read_from(file)
    }

    /// [`Self::read`] for a file of a directory that was just checked: with
    /// `root`, by `trust::admit_local_cached_listing`.
    fn read_listed<R: BatchRecord>(&self, path: &Path, root: Option<&Path>) -> Result<Vec<R>> {
        let file = File::open(path)?;
        #[cfg(windows)]
        if let Some(root) = root {
            crate::store::trust::admit_local_cached_listed_file(root, path, &file)?;
        }
        let _ = root;
        self.read_from(file)
    }

    fn read_from<R: BatchRecord>(&self, input: impl Read) -> Result<Vec<R>> {
        let mut bytes = Vec::new();
        let limit = match self.body {
            Body::DexRun => dex_bundle::max_body_bytes(self.entries.len()),
            _ if self.digest.is_some() => MAX_BATCH_BYTES,
            _ => MAX_ROW_BYTES,
        };
        let compressed = matches!(self.body, Body::Deflated | Body::Compact);
        if compressed {
            let mut stored = Vec::new();
            input
                .take((MAX_COMPRESSED_BATCH_BYTES + 1) as u64)
                .read_to_end(&mut stored)?;
            ensure!(
                stored.len() <= MAX_COMPRESSED_BATCH_BYTES,
                "sweep result exceeds {MAX_COMPRESSED_BATCH_BYTES} bytes"
            );
            // The name's digest covers the stored bytes, so a changed bit is
            // reported even where the deflate stream would ignore it.
            ensure!(
                self.digest.as_deref() == Some(body_digest(&stored).as_str()),
                "sweep batch digest mismatch"
            );
            let mut inflater = flate2::bufread::DeflateDecoder::new(stored.as_slice());
            (&mut inflater)
                .take((limit + 1) as u64)
                .read_to_end(&mut bytes)
                .context("inflating a sweep batch")?;
            // The stream must end where the stored bytes end.
            ensure!(
                inflater.into_inner().is_empty(),
                "sweep batch has bytes after its deflate stream"
            );
        } else {
            input.take((limit + 1) as u64).read_to_end(&mut bytes)?;
        }
        ensure!(bytes.len() <= limit, "sweep result exceeds {limit} bytes");
        let rows: Vec<R> = if let Some(digest) = &self.digest {
            ensure!(
                compressed || *digest == body_digest(&bytes),
                "sweep batch digest mismatch"
            );
            if self.body == Body::Compact {
                read_compact_batch(&bytes, &self.entries)?
            } else {
                read_batch(&bytes, &self.entries)?
            }
        } else {
            vec![serde_json::from_slice(&bytes)?]
        };
        for ((index, status), row) in self.entries.iter().zip(&rows) {
            ensure!(
                row.status() == *status,
                "sweep result status mismatch for candidate {index}"
            );
        }
        Ok(rows)
    }
}

pub(crate) fn capsule_batch(name: &str, bytes: &[u8]) -> Result<Vec<(usize, SweepResult)>> {
    let mut members = [(0, SweepResultStatus::Failed); MAX_BATCH_ROWS];
    let (count, digest, body) = parse_batch_name(name, &mut members)?;
    let file = ResultFile {
        name: name.to_owned(),
        entries: members[..count].to_vec(),
        digest: Some(digest.to_owned()),
        body,
    };
    let rows = file.read_from(bytes)?;
    Ok(file
        .entries
        .into_iter()
        .map(|(index, _)| index)
        .zip(rows)
        .collect())
}

fn parse_batch_name<'a>(
    name: &'a str,
    entries: &mut [(usize, SweepResultStatus); MAX_BATCH_ROWS],
) -> Result<(usize, &'a str, Body)> {
    let name = name
        .strip_prefix("batch-")
        .context("invalid sweep batch prefix or suffix")?;
    let (name_stem, body) = if let Some(stem) = name.strip_suffix(".batch") {
        (stem, Body::Json)
    } else if let Some(stem) = name.strip_suffix(COMPRESSED_SUFFIX) {
        (stem, Body::Deflated)
    } else {
        (
            name.strip_suffix(COMPACT_SUFFIX)
                .context("invalid sweep batch prefix or suffix")?,
            Body::Compact,
        )
    };
    // A URL-safe base64 payload may itself contain hyphens.
    let (encoded, digest) = name_stem
        .rsplit_once('-')
        .context("missing sweep batch digest")?;
    ensure!(valid_result_digest(digest), "invalid sweep batch digest");
    ensure!(
        !encoded.is_empty() && encoded.len() <= MAX_BATCH_ROWS * 4 && encoded.len() % 4 == 0,
        "invalid sweep batch entry count"
    );
    // Every group encodes three full bytes, so strict no-pad decoding has
    // exactly one valid spelling for each member list.
    let mut payload = [0; MAX_BATCH_ROWS * 3];
    let payload_len = URL_SAFE_NO_PAD.decode_slice(encoded, &mut payload)?;
    for (ordinal, bytes) in payload[..payload_len].chunks_exact(3).enumerate() {
        let packed = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]);
        let index = (packed >> 2) as usize;
        ensure!(
            ordinal == 0 || entries[ordinal - 1].0 < index,
            "sweep batch indices must increase"
        );
        entries[ordinal] = (index, STATUSES[(packed & 3) as usize]);
    }
    Ok((payload_len / 3, digest, body))
}

/// Read the compact rows of a batch: one per member, in member order, and
/// nothing after the last.
fn read_compact_batch<R: BatchRecord>(
    mut bytes: &[u8],
    entries: &[(usize, SweepResultStatus)],
) -> Result<Vec<R>> {
    let mut rows: Vec<R> = Vec::with_capacity(entries.len());
    for _ in entries {
        let before = bytes.len();
        let row = R::decode_compact(rows.last(), &mut bytes)?;
        ensure!(
            before - bytes.len() <= MAX_ROW_BYTES,
            "sweep batch row exceeds {MAX_ROW_BYTES} bytes"
        );
        rows.push(row);
    }
    ensure!(bytes.is_empty(), "unexpected trailing sweep batch data");
    Ok(rows)
}

fn trim_json_space(bytes: &[u8]) -> &[u8] {
    let mut remaining = bytes;
    while let [b' ' | b'\n' | b'\r' | b'\t', tail @ ..] = remaining {
        remaining = tail;
    }
    remaining
}

fn read_batch<R: BatchRecord>(
    bytes: &[u8],
    entries: &[(usize, SweepResultStatus)],
) -> Result<Vec<R>> {
    let mut remaining = trim_json_space(bytes)
        .strip_prefix(b"[")
        .context("sweep batch requires a JSON array")?;
    let mut rows = Vec::with_capacity(entries.len());
    for (ordinal, &(index, _)) in entries.iter().enumerate() {
        if ordinal > 0 {
            remaining = trim_json_space(remaining)
                .strip_prefix(b",")
                .context("sweep batch is missing a row")?;
        }
        let tuple = trim_json_space(remaining)
            .strip_prefix(b"[")
            .context("sweep batch row requires an index and record")?;
        let mut index_reader = serde_json::Deserializer::from_slice(tuple).into_iter::<usize>();
        let row_index = index_reader
            .next()
            .context("sweep batch row lacks an index")??;
        ensure!(
            index == row_index,
            "sweep batch row index mismatch for candidate {index}"
        );
        let record = trim_json_space(&tuple[index_reader.byte_offset()..])
            .strip_prefix(b",")
            .context("sweep batch row is missing a record")?;
        let record = trim_json_space(record);
        // The stream offset gives the input length of the record, including whitespace
        // inside its JSON value.
        let mut reader = serde_json::Deserializer::from_slice(record).into_iter();
        rows.push(reader.next().context("sweep batch is missing a row")??);
        let row_bytes = reader.byte_offset();
        ensure!(
            row_bytes <= MAX_ROW_BYTES,
            "sweep batch row exceeds {MAX_ROW_BYTES} bytes"
        );
        remaining = trim_json_space(&record[row_bytes..])
            .strip_prefix(b"]")
            .context("invalid sweep batch row ending")?;
    }
    let tail = trim_json_space(remaining)
        .strip_prefix(b"]")
        .context("sweep batch has unexpected rows or an invalid array ending")?;
    ensure!(
        trim_json_space(tail).is_empty(),
        "unexpected trailing sweep batch data"
    );
    Ok(rows)
}

fn body_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn valid_result_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn status_code(status: SweepResultStatus) -> u8 {
    match status {
        SweepResultStatus::Complete => 0,
        SweepResultStatus::Partial => 1,
        SweepResultStatus::Unsupported => 2,
        SweepResultStatus::Failed => 3,
    }
}

pub(crate) fn publish_batch(results: &Path, rows: &[(usize, impl BatchRecord)]) -> Result<()> {
    let staged = stage_batch(results, rows, false)?;
    staged.sync()?;
    staged.publish()
}

pub(crate) fn stage_batch_group<R: BatchRecord>(
    results: &Path,
    batches: &[Vec<(usize, R)>],
) -> Result<Vec<StagedBatch>> {
    let staged = batches
        .iter()
        .map(|rows| stage_batch(results, rows, false))
        .collect::<Result<Vec<_>>>()?;
    for batch in &staged {
        batch.sync()?;
    }
    Ok(staged)
}

pub(crate) fn stage_dex_result_run<'a, R: BatchRecord + 'a>(
    results: &Path,
    rows: impl IntoIterator<Item = &'a (usize, R)>,
) -> Result<StagedBatch> {
    let encoded = dex_bundle::encode(results, rows.into_iter())?;
    let staged = stage_encoded_batch(results, encoded)?;
    staged.sync()?;
    Ok(staged)
}

pub(crate) fn publish_staged_groups(
    results: &Path,
    groups: impl IntoIterator<Item = Vec<StagedBatch>>,
) -> Result<()> {
    let mut linked = false;
    let mut publication = Ok(());
    for group in groups {
        let result = group.into_iter().try_for_each(|batch| {
            batch.link()?;
            linked = true;
            Ok(())
        });
        publication = publication.and(result);
    }
    let barrier = if linked {
        crate::store::sync_directory(results)
    } else {
        Ok(())
    };
    publication.and(barrier)
}

/// Publish a batch whose body is stored deflated, under a `.zbatch` name
/// whose digest covers the stored, deflated bytes.
pub(crate) fn publish_compressed_batch(
    results: &Path,
    rows: &[(usize, impl BatchRecord)],
) -> Result<()> {
    let staged = stage_compressed_batch(results, rows)?;
    staged.sync()?;
    staged.publish()
}

/// A privately written result batch. Its bytes may be synced while the
/// artifact packs it references are being committed.
pub(crate) struct StagedBatch {
    temporary: PathBuf,
    destination: PathBuf,
    file: Option<File>,
    synced: AtomicBool,
}

impl StagedBatch {
    pub(crate) fn name(&self) -> &str {
        self.destination
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a generated batch name is ASCII")
    }

    pub(crate) fn sync(&self) -> Result<()> {
        let file = self
            .file
            .as_ref()
            .expect("staged batch still owns its file");
        if !crate::capsule::omit_draft_sync(&self.temporary) {
            io_stats::timed(Op::FileSync, || file.sync_all())?;
        }
        self.synced.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Publish a synced batch after its artifact packs are durable.
    pub(crate) fn publish(self) -> Result<()> {
        let directory = self
            .destination
            .parent()
            .context("sweep result batch has no parent directory")?
            .to_owned();
        self.link()?;
        crate::store::sync_directory(&directory)
    }

    /// Install a synced batch name. The caller holds its claims through the
    /// shared directory barrier that makes the name durable.
    ///
    /// The name holds the members and the SHA-256 of the body, so a file
    /// that already has it is this batch: a retry finds its own link when
    /// the directory sync after it failed. A file with the same bytes is
    /// kept. One with other bytes is damaged and is replaced by the staged
    /// file, as a damaged batch container is.
    pub(crate) fn link(mut self) -> Result<()> {
        ensure!(
            self.synced.load(Ordering::Relaxed),
            "sweep result batch must be synced before publication"
        );
        drop(self.file.take());
        match io_stats::timed(Op::Link, || {
            crate::store::publish_new(&self.temporary, &self.destination)
        }) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => self.keep_or_replace(),
            linked => Ok(linked?),
        }
    }

    fn keep_or_replace(&self) -> Result<()> {
        let body = fs::read(&self.temporary)?;
        let intact = || holds_exactly(&self.destination, &body).unwrap_or(false);
        if intact() {
            return Ok(());
        }
        crate::batch_pack::replace_busy(
            || {
                io_stats::timed(Op::Rename, || {
                    fs::rename(&self.temporary, &self.destination)
                })
            },
            intact,
            crate::batch_pack::REPLACE_BUSY_ATTEMPTS,
            crate::batch_pack::REPLACE_BUSY_PAUSE,
        )
        .with_context(|| {
            format!(
                "replacing damaged sweep result batch {}",
                self.destination.display()
            )
        })
    }
}

/// Whether `path` is a regular file that holds exactly `body`.
fn holds_exactly(path: &Path, body: &[u8]) -> std::io::Result<bool> {
    let file = crate::source_index::open_checked(path, false)?;
    let mut held = Vec::new();
    file.take(body.len() as u64 + 1).read_to_end(&mut held)?;
    Ok(held == body)
}

impl Drop for StagedBatch {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = io_stats::timed(Op::Remove, || fs::remove_file(&self.temporary));
    }
}

pub(crate) fn stage_compressed_batch(
    results: &Path,
    rows: &[(usize, impl BatchRecord)],
) -> Result<StagedBatch> {
    stage_batch(results, rows, true)
}

/// [`stage_compressed_batch`] for the batches of one publication group, in
/// order. The results directory is admitted for writing once, before the
/// group's first file is created, instead of once more before each file.
pub(crate) fn stage_compressed_batches<'a, R: BatchRecord + 'a>(
    results: &Path,
    batches: impl IntoIterator<Item = &'a [(usize, R)]>,
) -> Result<Vec<StagedBatch>> {
    let mut staged = Vec::new();
    for rows in batches {
        let encoded = encode_batch(results, rows, true)?;
        if staged.is_empty() {
            admit_private_write_directory(results)?;
        }
        staged.push(create_staged_batch(results, encoded)?);
    }
    Ok(staged)
}

fn encode_compact_rows<R: BatchRecord>(rows: &[(usize, R)], out: &mut Vec<u8>) -> bool {
    rows.iter().enumerate().all(|(ordinal, (_, row))| {
        let previous = ordinal.checked_sub(1).map(|index| &rows[index].1);
        let start = out.len();
        row.encode_compact(previous, out) && out.len() - start <= MAX_ROW_BYTES
    })
}

pub(crate) struct EncodedBatch {
    pub(crate) destination: PathBuf,
    pub(crate) body: Vec<u8>,
    pub(crate) sha256: String,
}

impl EncodedBatch {
    pub(crate) fn verify_private_members(
        &self,
        name: &str,
        statuses: &[SweepResultStatus],
        first: usize,
    ) -> Result<usize> {
        let mut members = [(0, SweepResultStatus::Failed); MAX_BATCH_ROWS];
        let (count, digest, body) = parse_batch_name(name, &mut members)?;
        ensure!(
            digest == self.sha256
                && body != Body::Json
                && first <= statuses.len()
                && count <= statuses.len() - first
                && members[..count]
                    .iter()
                    .enumerate()
                    .all(|(offset, &(index, status))| {
                        index == first + offset && status == statuses[index]
                    }),
            "private result filename changed its membership or digest"
        );
        Ok(first + count)
    }
}

pub(crate) fn encode_batch(
    results: &Path,
    rows: &[(usize, impl BatchRecord)],
    compressed: bool,
) -> Result<EncodedBatch> {
    ensure!(
        !rows.is_empty() && rows.len() <= MAX_BATCH_ROWS,
        "invalid sweep batch size"
    );
    let mut compact_rows = Vec::new();
    let bounded_json = compressed && rows.iter().all(|(_, row)| row.compact_json_is_bounded());
    let bounded_compact = bounded_json && encode_compact_rows(rows, &mut compact_rows);
    let mut body = Vec::new();
    if !bounded_compact {
        body.push(b'[');
    }
    let mut entries = Vec::with_capacity(rows.len() * 3);
    for (ordinal, (index, row)) in rows.iter().enumerate() {
        ensure!(
            *index <= MAX_INDEX,
            "sweep result index exceeds batch encoding"
        );
        if ordinal > 0 {
            ensure!(
                *index > rows[ordinal - 1].0,
                "sweep batch indices must increase"
            );
        }
        if !bounded_compact {
            append_json_row(&mut body, *index, row, ordinal > 0)?;
        }
        let status = u32::from(status_code(row.status()));
        let packed = ((*index as u32) << 2) | status;
        entries.extend_from_slice(&packed.to_le_bytes()[..3]);
    }
    if !bounded_compact {
        body.push(b']');
        ensure!(
            body.len() <= MAX_BATCH_BYTES,
            "sweep batch exceeds {MAX_BATCH_BYTES} bytes"
        );
    }
    let encoded = URL_SAFE_NO_PAD.encode(entries);
    // Other compact rows must first pass the normal JSON checks. If the
    // first attempt rejected a bounded row, use the JSON just written.
    let compact = bounded_compact
        || (compressed && !bounded_json && encode_compact_rows(rows, &mut compact_rows));
    let (destination, sha256) = if compact {
        // Compact rows are mostly raw SHA-256 pins, which deflate does not
        // shrink: level 9 left them at 100.2% of their size. Stored deflate
        // blocks keep the format and every reader, and cost a copy.
        let mut deflater =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::none());
        deflater.write_all(&compact_rows)?;
        body = deflater.finish()?;
        let digest = body_digest(&body);
        (
            results.join(format!("batch-{encoded}-{digest}{COMPACT_SUFFIX}")),
            digest,
        )
    } else if compressed {
        let level = crate::capsule::draft_deflate_level(results, 9);
        let mut deflater =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
        deflater.write_all(&body)?;
        body = deflater.finish()?;
        // The digest of a deflated batch covers its stored bytes.
        let digest = body_digest(&body);
        (
            results.join(format!("batch-{encoded}-{digest}{COMPRESSED_SUFFIX}")),
            digest,
        )
    } else {
        let digest = body_digest(&body);
        (
            results.join(format!("batch-{encoded}-{digest}.batch")),
            digest,
        )
    };
    Ok(EncodedBatch {
        destination,
        body,
        sha256,
    })
}

fn append_json_row(
    body: &mut Vec<u8>,
    index: usize,
    row: &impl BatchRecord,
    separator: bool,
) -> Result<()> {
    if separator {
        body.push(b',');
    }
    body.push(b'[');
    serde_json::to_writer(&mut *body, &index)?;
    body.push(b',');
    let start = body.len();
    serde_json::to_writer(&mut *body, row)?;
    ensure!(
        body.len() - start <= MAX_ROW_BYTES,
        "sweep batch row exceeds {MAX_ROW_BYTES} bytes"
    );
    body.push(b']');
    Ok(())
}

fn stage_batch(
    results: &Path,
    rows: &[(usize, impl BatchRecord)],
    compressed: bool,
) -> Result<StagedBatch> {
    stage_encoded_batch(results, encode_batch(results, rows, compressed)?)
}

fn stage_encoded_batch(results: &Path, encoded: EncodedBatch) -> Result<StagedBatch> {
    admit_private_write_directory(results)?;
    create_staged_batch(results, encoded)
}

/// Write an encoded batch to a new private file in `results`, which the
/// caller has admitted for writing.
fn create_staged_batch(results: &Path, encoded: EncodedBatch) -> Result<StagedBatch> {
    let EncodedBatch {
        destination, body, ..
    } = encoded;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let temporary = results.join(format!(
        ".sweep-batch-{}-{now}-{serial}.tmp",
        std::process::id()
    ));
    let file = io_stats::timed(Op::Create, || create_private_sweep_file(&temporary))?;
    let mut staged = StagedBatch {
        temporary,
        destination,
        file: Some(file),
        synced: AtomicBool::new(false),
    };
    staged
        .file
        .as_mut()
        .expect("staged batch still owns its file")
        .write_all(&body)?;
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestMaterialization {
        lease: Option<crate::store::Materialization>,
        #[cfg(windows)]
        root: PathBuf,
    }

    impl TestMaterialization {
        fn directory(&self) -> &Path {
            self.lease.as_ref().unwrap().directory()
        }
    }

    impl Drop for TestMaterialization {
        fn drop(&mut self) {
            drop(self.lease.take());
            #[cfg(windows)]
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn test_materialization() -> Result<TestMaterialization> {
        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?);
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        #[cfg(windows)]
        let root = base.join(format!(
            "zword-sweep-results-test-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(not(windows))]
        let root = base;
        #[cfg(windows)]
        {
            crate::windows_path_trust::windows_profile::preflight_confidential_directory(&root)?;
            fs::create_dir(&root)?;
            if let Err(error) = crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(&root) {
                let _ = fs::remove_dir(&root);
                return Err(error);
            }
        }
        let lease = match crate::store::Materialization::new(&root) {
            Ok(lease) => lease,
            Err(error) => {
                #[cfg(windows)]
                let _ = fs::remove_dir_all(&root);
                return Err(error);
            }
        };
        Ok(TestMaterialization {
            lease: Some(lease),
            #[cfg(windows)]
            root,
        })
    }

    #[cfg(windows)]
    fn grant_world_read_directory(path: &Path) -> Result<()> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(R)")
            .output()?;
        ensure!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_nonempty_results_directory_refuses_batch_payload() -> Result<()> {
        let staging = test_materialization()?;
        let results = checked_directory(staging.directory(), "results", true)?;
        fs::write(results.join("existing"), b"fixture")?;
        grant_world_read_directory(&results)?;
        let error = stage_compressed_batch(&results, &[(0, complete(7))])
            .err()
            .context("public results directory was admitted for batch write")?;
        assert!(
            error
                .to_string()
                .contains("nonempty confidential directory"),
            "{error:#}"
        );
        assert_eq!(fs::read_dir(&results)?.count(), 1);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_empty_results_directory_is_repaired_before_batch_payload() -> Result<()> {
        let staging = test_materialization()?;
        let results = checked_directory(staging.directory(), "results", true)?;
        grant_world_read_directory(&results)?;
        let batch = stage_compressed_batch(&results, &[(0, complete(7))])?;
        crate::windows_path_trust::windows_profile::verify_confidential_directory(&results)?;
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(
            &batch.temporary,
        )?)?;
        assert!(fs::metadata(&batch.temporary)?.len() > 0);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn a_group_of_batches_checks_a_public_results_directory_before_its_first_file() -> Result<()> {
        let staging = test_materialization()?;
        let results = checked_directory(staging.directory(), "results", true)?;
        fs::write(results.join("existing"), b"fixture")?;
        grant_world_read_directory(&results)?;
        let rows = [(0, complete(7)), (1, complete(8))];
        let error = stage_compressed_batches(&results, rows.chunks(1))
            .err()
            .context("public results directory was admitted for a group of batches")?;
        assert!(
            error
                .to_string()
                .contains("nonempty confidential directory"),
            "{error:#}"
        );
        assert_eq!(fs::read_dir(&results)?.count(), 1);
        Ok(())
    }

    #[test]
    fn a_group_of_batches_stages_what_each_batch_stages_alone() -> Result<()> {
        let staging = test_materialization()?;
        let results = checked_directory(staging.directory(), "results", true)?;
        let rows: Vec<_> = (0..5)
            .map(|index| (index, complete(0x1000 + index as u64)))
            .collect();
        let alone: Vec<String> = rows
            .chunks(2)
            .map(|batch| Ok(stage_compressed_batch(&results, batch)?.name().to_owned()))
            .collect::<Result<_>>()?;
        let group = stage_compressed_batches(&results, rows.chunks(2))?;
        assert_eq!(
            group.iter().map(StagedBatch::name).collect::<Vec<_>>(),
            alone
        );
        for batch in &group {
            batch.sync()?;
        }
        for batch in group {
            batch.link()?;
        }
        let statuses = scan_batch_statuses(&results, rows.len(), 0)?;
        assert!(statuses.iter().all(Option::is_some));
        assert!(stage_compressed_batches::<SweepResult>(&results, [])?.is_empty());
        Ok(())
    }

    fn complete(address: u64) -> SweepResult {
        SweepResult {
            address,
            status: SweepResultStatus::Complete,
            graph_status: None,
            graph_artifact_id: None,
            decompilation_status: None,
            decompilation_artifact_id: None,
            error: None,
            assumptions: None,
        }
    }

    #[test]
    fn dex_run_is_opt_in_and_binds_rows_across_legacy_batch_boundaries() -> Result<()> {
        let staging = test_materialization()?;
        let results = checked_directory(staging.directory(), "results", true)?;
        let count = MAX_DEX_RUN_ROWS + 1;
        publish_batch(&results, &[(0, complete(100))])?;
        let rows = (1..count)
            .map(|index| {
                let mut row = complete(100 + index as u64);
                row.status = STATUSES[index % STATUSES.len()];
                (index, row)
            })
            .collect::<Vec<_>>();
        let staged = stage_dex_result_run(&results, rows.iter())?;
        let name = staged.name().to_owned();
        assert_eq!(name.len(), 127);
        assert_eq!(
            scan_dex_bundle_statuses(&results, count)?[1..]
                .iter()
                .filter(|status| status.is_some())
                .count(),
            0
        );
        publish_staged_groups(&results, [vec![staged]])?;
        let legacy = scan_batches(&results, count, 0)?;
        assert_eq!(legacy.statuses[0], Some(SweepResultStatus::Complete));
        assert!(legacy.statuses[1..].iter().all(Option::is_none));

        let index = scan_dex_bundles(&results, count)?;
        assert_eq!(scan_dex_bundle_statuses(&results, count)?, index.statuses);
        for (ordinal, row) in rows {
            assert_eq!(index.statuses[ordinal], Some(row.status));
        }
        let mut visited = Vec::new();
        index.visit(&results, 31..35, |ordinal, row| {
            visited.push((ordinal, row.address));
            Ok(())
        })?;
        assert_eq!(visited, [(31, 131), (32, 132), (33, 133), (34, 134)]);
        let check = || {
            index.integrity_page::<SweepResult>(
                &results,
                "binary",
                "plan",
                0,
                120,
                8,
                |_, _| Ok(()),
            )
        };
        assert!(
            check()?
                .entries
                .iter()
                .all(|row| row.integrity == ResultIntegrity::Verified)
        );
        OpenOptions::new()
            .append(true)
            .open(results.join(name))?
            .write_all(b" ")?;
        assert!(
            check()?
                .entries
                .iter()
                .all(|row| row.integrity == ResultIntegrity::Invalid)
        );
        publish_batch(&results, &[(1, complete(101))])?;
        let error = scan_dex_bundle_statuses(&results, count).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("duplicate sweep result for candidate 1")
        );
        Ok(())
    }

    #[test]
    fn dex_run_rejects_out_of_range_or_noncanonical_membership() -> Result<()> {
        let digest = "a".repeat(64);
        let mut members = [(0, SweepResultStatus::Complete); MAX_DEX_RUN_ROWS];
        let valid = format!("db1-3fffff-001-Aw-{digest}.dbr");
        assert_eq!(
            dex_bundle::parse_filename(&valid, &mut members)?,
            (1, digest.as_str())
        );
        assert_eq!(members[0], (MAX_INDEX, SweepResultStatus::Failed));
        for (start, count, statuses) in [
            ("000000", "001", "BA"),
            ("000000", "001", "AB"),
            ("000000", "000", "AA"),
            ("000000", "081", "AA"),
            ("00000A", "001", "AA"),
            ("3fffff", "002", "AA"),
        ] {
            let malformed = format!("db1-{start}-{count}-{statuses}-{digest}.dbr");
            assert!(
                dex_bundle::parse_filename(&malformed, &mut members).is_err(),
                "{malformed}"
            );
        }
        let staging = test_materialization()?;
        let results = checked_directory(staging.directory(), "results", true)?;
        let rows = [(0, complete(100)), (2, complete(102))];
        assert!(stage_dex_result_run(&results, &rows).is_err());
        assert!(fs::read_dir(results)?.next().is_none());
        Ok(())
    }

    /// The name and the bytes of a batch are right and only the entry is a
    /// link: to a batch in the store, to one outside it, or to nothing.
    #[cfg(unix)]
    #[test]
    fn a_planted_link_among_the_results_is_refused() -> Result<()> {
        use std::os::unix::fs::symlink;
        let staging = test_materialization()?;
        let source = checked_directory(staging.directory(), "source", true)?;
        let results = checked_directory(staging.directory(), "results", true)?;
        let outside = crate::strings::fixtures::Scratch::new("batch-outside-the-store");
        publish_batch(&source, &[(0, complete(7))])?;
        let batch = fs::read_dir(&source)?.next().context("no batch")??;
        let planted = results.join(batch.file_name());
        let copy = outside.0.join("copy");
        fs::copy(batch.path(), &copy)?;

        for target in [batch.path(), copy, outside.0.join("gone")] {
            symlink(&target, &planted)?;
            let error = scan_batch_statuses(&results, 1, 0).unwrap_err();
            assert!(
                error.to_string().contains("invalid sweep result file"),
                "{}: {error:#}",
                target.display()
            );
            fs::remove_file(&planted)?;
        }
        fs::copy(batch.path(), &planted)?;
        assert_eq!(
            scan_batch_statuses(&results, 1, 0)?,
            [Some(SweepResultStatus::Complete)]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dex_status_scan_rejects_symlinked_result_runs() -> Result<()> {
        let staging = test_materialization()?;
        let source = checked_directory(staging.directory(), "source", true)?;
        let results = checked_directory(staging.directory(), "results", true)?;
        let staged = stage_dex_result_run(&source, &[(0, complete(100))])?;
        let name = staged.name().to_owned();
        publish_staged_groups(&source, [vec![staged]])?;
        std::os::unix::fs::symlink(source.join(&name), results.join(name))?;

        let error = scan_dex_bundle_statuses(&results, 1).unwrap_err();
        assert!(error.to_string().contains("invalid sweep result file"));
        Ok(())
    }

    #[test]
    fn stale_claim_hint_filters_peer_publications_and_refills() -> Result<()> {
        let staging = test_materialization()?;
        let results = checked_directory(staging.directory(), "results", true)?;
        let claims = checked_directory(staging.directory(), "claims", true)?;
        let mut hint = scan_batch_statuses(&results, 3, 0)?;

        publish_batch(&results, &[(0, complete(7))])?;
        let claims = claim_batch_with_hint(&claims, 0, 2, &mut hint, || {
            scan_batch_statuses(&results, 3, 0)
        })?;
        assert_eq!(hint, [Some(SweepResultStatus::Complete), None, None]);
        assert_eq!(
            claims.iter().map(|(index, _)| *index).collect::<Vec<_>>(),
            [1, 2]
        );
        Ok(())
    }

    /// A copy of the open file, as a process that is being started has one, does
    /// not keep a claim that was given up.
    #[test]
    fn dropped_claims_are_free_while_a_copy_of_the_file_is_open() -> Result<()> {
        let staging = test_materialization()?;
        let directory = checked_directory(staging.directory(), "claims", true)?;
        let single = || claim_batch(&directory, 0, 1, || Ok(vec![None]));
        let held = single()?;
        assert_eq!(held.len(), 1);
        let copy = held[0].1.try_clone()?;
        assert!(single()?.is_empty());
        drop(held);
        assert_eq!(single()?.len(), 1);
        drop(copy);

        let group =
            || claim_adjacent_groups_with_hint(&directory, 1, &mut vec![None], || Ok(vec![None]));
        let (rows, held) = group()?;
        assert_eq!(rows, [0]);
        let copy = held[0].try_clone()?;
        assert!(group()?.0.is_empty());
        drop(held);
        assert_eq!(group()?.0, [0]);
        drop(copy);
        Ok(())
    }

    #[test]
    fn adjacent_claim_groups_exclude_overlap_and_recheck_published_rows() -> Result<()> {
        let staging = test_materialization()?;
        let directory = checked_directory(staging.directory(), "claims", true)?;
        let mut committed = vec![None; 2 * MAX_BATCH_ROWS];
        let mut first_hint = committed.clone();
        committed[0] = Some(SweepResultStatus::Complete);
        let (first, first_guards) =
            claim_adjacent_groups_with_hint(&directory, 1, &mut first_hint, || {
                Ok(committed.clone())
            })?;
        assert_eq!(first, [1]);
        assert_eq!(first_guards.len(), 1);
        let mut second_hint = committed.clone();
        let (second, second_guards) =
            claim_adjacent_groups_with_hint(&directory, MAX_BATCH_ROWS, &mut second_hint, || {
                Ok(committed.clone())
            })?;
        assert_eq!(
            second,
            (MAX_BATCH_ROWS..2 * MAX_BATCH_ROWS).collect::<Vec<_>>()
        );
        assert_eq!(second_guards.len(), 1);
        assert_eq!(fs::read_dir(&directory)?.count(), 2);
        drop(first_guards);

        let mut third_hint = committed.clone();
        committed[1] = Some(SweepResultStatus::Complete);
        let (third, _) = claim_adjacent_groups_with_hint(&directory, 1, &mut third_hint, || {
            Ok(committed.clone())
        })?;
        assert_eq!(third, [2]);
        Ok(())
    }

    #[test]
    fn worker_result_groups_share_a_barrier_even_when_a_link_fails() -> Result<()> {
        let staging = test_materialization()?;
        let results = staging.directory();
        let first_group = [vec![(0, complete(7))], vec![(1, complete(9))]];
        let second_group = [vec![(2, complete(11))]];
        publish_batch(results, &first_group[1])?;
        // The second batch was never synced, so its link is refused.
        let groups = [
            vec![
                stage_batch_group(results, &first_group[..1])?.remove(0),
                stage_batch(results, &first_group[1], false)?,
            ],
            stage_batch_group(results, &second_group)?,
        ];

        crate::store::SYNCED_DIRECTORIES.with(|paths| paths.replace(Some(Vec::new())));
        let publication = publish_staged_groups(results, groups);
        let syncs = crate::store::SYNCED_DIRECTORIES.with(|paths| paths.replace(None));
        assert!(publication.is_err());
        assert_eq!(syncs.unwrap(), [results.to_owned()]);

        let index = scan_batches(results, 3, 0)?;
        let mut addresses = Vec::new();
        index.visit_records(results, 0..3, |_, row: SweepResult| {
            addresses.push(row.address);
            Ok(())
        })?;
        assert_eq!(addresses, [7, 9, 11]);
        Ok(())
    }

    fn stored_batches(results: &Path) -> Result<Vec<PathBuf>> {
        fs::read_dir(results)?
            .map(|entry| Ok(entry?.path()))
            .collect()
    }

    #[test]
    fn linking_an_identical_published_batch_again_keeps_the_published_file() -> Result<()> {
        let staging = test_materialization()?;
        let results = staging.directory();
        let rows = [(0, complete(7)), (1, complete(9))];
        // Both are staged before either is linked.
        let first = stage_compressed_batch(results, &rows)?;
        let second = stage_compressed_batch(results, &rows)?;
        first.sync()?;
        second.sync()?;
        first.publish()?;
        let published = results.join(second.name());
        let inode = || -> Result<u64> {
            Ok(crate::store::trust::object_identity(&File::open(&published)?)?.inode)
        };
        let kept = inode()?;
        second.publish()?;
        // No second file, no staging file left, and not a replaced one.
        assert_eq!(stored_batches(results)?, [published.as_path()]);
        assert_eq!(inode()?, kept);

        // A group that meets it publishes the rest of its batches.
        let group = [rows.to_vec(), vec![(2, complete(11))]];
        let staged = stage_compressed_batches(results, group.iter().map(Vec::as_slice))?;
        for batch in &staged {
            batch.sync()?;
        }
        publish_staged_groups(results, [staged])?;
        assert_eq!(stored_batches(results)?.len(), 2);
        let index = scan_batches(results, 3, 0)?;
        let mut addresses = Vec::new();
        index.visit_records(results, 0..3, |_, row: SweepResult| {
            addresses.push(row.address);
            Ok(())
        })?;
        assert_eq!(addresses, [7, 9, 11]);
        Ok(())
    }

    #[test]
    fn a_damaged_batch_under_the_same_name_is_replaced_and_never_accepted() -> Result<()> {
        let staging = test_materialization()?;
        let results = staging.directory();
        let rows = [(0, complete(7)), (1, complete(9))];
        publish_compressed_batch(results, &rows)?;
        let published = stored_batches(results)?.remove(0);
        let body = fs::read(&published)?;

        let mut changed = body.clone();
        *changed.last_mut().unwrap() ^= 1;
        let longer = [body.as_slice(), b"x"].concat();
        for damage in [&changed[..], &longer, &body[..body.len() - 1], b""] {
            // The staged file was hard-linked under the name, so write a new
            // file instead of changing the linked one in place.
            fs::remove_file(&published)?;
            fs::write(&published, damage)?;
            publish_compressed_batch(results, &rows)?;
            assert_eq!(fs::read(&published)?, body);
            assert_eq!(stored_batches(results)?, [published.as_path()]);
            let index = scan_batches(results, 2, 0)?;
            index.visit_records(results, 0..2, |_, _: SweepResult| Ok(()))?;
        }
        Ok(())
    }

    #[test]
    fn a_batch_name_that_cannot_be_replaced_fails_the_link() -> Result<()> {
        let staging = test_materialization()?;
        let results = staging.directory();
        let rows = [(0, complete(7))];
        let name = encode_batch(results, &rows, true)?.destination;
        fs::create_dir(&name)?;
        let error = publish_compressed_batch(results, &rows).unwrap_err();
        assert!(
            format!("{error:#}").contains("replacing damaged sweep result batch"),
            "{error:#}"
        );
        assert!(name.is_dir());
        assert_eq!(stored_batches(results)?, [name]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_under_a_batch_name_is_replaced_by_the_batch() -> Result<()> {
        let staging = test_materialization()?;
        let results = staging.directory();
        let rows = [(0, complete(7))];
        let encoded = encode_batch(results, &rows, true)?;
        let elsewhere = results.join("elsewhere.tmp");
        fs::write(&elsewhere, &encoded.body)?;
        std::os::unix::fs::symlink(&elsewhere, &encoded.destination)?;
        publish_compressed_batch(results, &rows)?;
        assert!(fs::symlink_metadata(&encoded.destination)?.is_file());
        assert_eq!(fs::read(&encoded.destination)?, encoded.body);
        Ok(())
    }

    #[test]
    fn bounded_compact_staging_matches_json_validated_staging() -> Result<()> {
        #[derive(Serialize, serde::Deserialize)]
        #[serde(transparent)]
        struct JsonValidated(SweepResult);

        impl BatchRecord for JsonValidated {
            fn status(&self) -> SweepResultStatus {
                self.0.status
            }

            fn encode_compact(&self, previous: Option<&Self>, out: &mut Vec<u8>) -> bool {
                self.0.encode_compact(previous.map(|record| &record.0), out)
            }
        }

        let staging = test_materialization()?;
        let root = staging.directory();
        let row = |address| SweepResult {
            status: SweepResultStatus::Partial,
            graph_status: Some(crate::analysis::AnalysisStatus::Partial),
            decompilation_status: Some(crate::decompile::DecompilationStatus::Unsupported),
            graph_artifact_id: Some("ab".repeat(32)),
            decompilation_artifact_id: Some("cd".repeat(32)),
            assumptions: Some(u32::MAX),
            ..complete(address)
        };
        let bounded = [
            (MAX_INDEX - 1, row(u64::MAX - 1)),
            (MAX_INDEX, row(u64::MAX)),
        ];
        let checked = bounded
            .iter()
            .map(|(index, result)| (*index, JsonValidated(row(result.address))))
            .collect::<Vec<_>>();
        assert!(bounded.iter().all(|(_, row)| row.compact_json_is_bounded()));
        let fast = stage_compressed_batch(&root, &bounded)?;
        let measured = stage_compressed_batch(&root, &checked)?;
        assert!(fast.name().ends_with(COMPACT_SUFFIX));
        assert_eq!(fast.name(), measured.name());
        assert_eq!(fs::read(&fast.temporary)?, fs::read(&measured.temporary)?);

        // A NUL takes one compact byte and six JSON bytes. Preserve the
        // existing rejection even though this record has a compact encoding.
        let escaped = SweepResult {
            error: Some("\0".repeat(MAX_ROW_BYTES / 6 + 1)),
            ..complete(1)
        };
        assert!(escaped.encode_compact(None, &mut Vec::new()));
        let error = stage_compressed_batch(&root, &[(0, escaped)])
            .err()
            .context("expected the JSON row limit to reject the batch")?;
        assert!(error.to_string().contains("sweep batch row exceeds"));
        Ok(())
    }

    /// Two rows spelled out from the documented compact encoding.
    #[test]
    fn compact_rows_are_spelled_as_documented_and_round_trip() {
        let first = SweepResult {
            address: 0x1000,
            status: SweepResultStatus::Complete,
            graph_status: Some(crate::analysis::AnalysisStatus::Complete),
            graph_artifact_id: Some("ab".repeat(32)),
            decompilation_status: Some(crate::decompile::DecompilationStatus::Partial),
            decompilation_artifact_id: Some("01".repeat(32)),
            error: None,
            assumptions: Some(3),
        };
        let second = SweepResult {
            address: 0xff0,
            status: SweepResultStatus::Failed,
            error: Some("panic: x".to_owned()),
            ..complete(0)
        };
        let mut bytes = Vec::new();
        assert!(first.encode_compact(None, &mut bytes));
        assert!(second.encode_compact(Some(&first), &mut bytes));
        let mut expected = vec![
            0x80, 0x40, // zigzag(0x1000) = 0x2000
            0x24, // complete, graph complete (1 << 2), decompilation partial (2 << 4)
            0x0b, // graph pin, decompilation pin, assumptions
        ];
        expected.extend([0xab; 32]);
        expected.extend([0x01; 32]);
        expected.push(3);
        expected.extend([31, 3, 4, 8]); // zigzag(-16), failed, error, its length
        expected.extend(b"panic: x");
        assert_eq!(bytes, expected);
        let entries = [
            (5, SweepResultStatus::Complete),
            (9, SweepResultStatus::Failed),
        ];
        let rows: Vec<SweepResult> = read_compact_batch(&bytes, &entries).unwrap();
        assert_eq!(
            serde_json::to_value(&rows).unwrap(),
            serde_json::to_value([&first, &second]).unwrap()
        );
        for cut in 0..bytes.len() {
            assert!(read_compact_batch::<SweepResult>(&bytes[..cut], &entries).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(read_compact_batch::<SweepResult>(&longer, &entries).is_err());
        // A pin that is not a lowercase hex digest has no compact form.
        let odd = SweepResult {
            graph_artifact_id: Some("AB".repeat(32)),
            ..complete(1)
        };
        assert!(!odd.encode_compact(None, &mut Vec::new()));
    }

    /// Sealed sweeps store compact rows (`.cbatch`) and fall back to
    /// deflated JSON (`.zbatch`) for a batch with a row that has no compact
    /// form. Both read back as the rows published.
    #[test]
    fn compact_batches_publish_and_read_back() {
        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let root = base.join(format!(
            "zword-compact-batch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        admit_private_write_directory(&root).unwrap();
        let pinned = SweepResult {
            graph_artifact_id: Some("cd".repeat(32)),
            ..complete(0x4000)
        };
        let odd = SweepResult {
            graph_artifact_id: Some("not a digest".to_owned()),
            ..complete(0x5000)
        };
        let premature = stage_compressed_batch(&root, &[(1, complete(0x4004))]).unwrap();
        let temporary = premature.temporary.clone();
        assert!(premature.publish().is_err());
        assert!(!temporary.exists());
        let staged = stage_compressed_batch(&root, &[(0, pinned), (2, complete(0x4010))]).unwrap();
        assert!(!staged.destination.exists());
        std::thread::scope(|scope| scope.spawn(|| staged.sync()).join().unwrap()).unwrap();
        assert!(!staged.destination.exists());
        staged.publish().unwrap();
        publish_compressed_batch(&root, &[(3, odd)]).unwrap();
        let mut names: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names.len(), 2);
        assert!(names.iter().any(|name| name.ends_with(COMPACT_SUFFIX)));
        assert!(names.iter().any(|name| name.ends_with(COMPRESSED_SUFFIX)));
        let index = scan_batches(&root, 4, 0).unwrap();
        let mut read = Vec::new();
        index
            .visit(&root, 0..4, |position, row| {
                read.push((position, row.address, row.graph_artifact_id));
                Ok(())
            })
            .unwrap();
        read.sort();
        assert_eq!(
            read,
            [
                (0, 0x4000, Some("cd".repeat(32))),
                (2, 0x4010, None),
                (3, 0x5000, Some("not a digest".to_owned())),
            ]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn isolation_turns_a_panic_into_a_bounded_located_diagnostic() {
        assert_eq!(isolate(|| 7), Ok(7));
        let line = line!() + 1;
        let diagnostic = isolate(|| -> u32 { panic!("boom {}", 3) }).unwrap_err();
        let located = format!("panic: boom 3 at {}:{line}:", file!());
        assert!(diagnostic.starts_with(&located), "{diagnostic}");
        let column = &diagnostic[located.len()..];
        assert!(column.parse::<u32>().is_ok(), "{diagnostic}");
        // An index out of bounds carries the standard library's message.
        let empty: Vec<u8> = Vec::new();
        let diagnostic = isolate(|| empty[std::hint::black_box(2)]).unwrap_err();
        assert!(
            diagnostic
                .starts_with("panic: index out of bounds: the len is 0 but the index is 2 at "),
            "{diagnostic}"
        );
        let long = isolate(|| panic!("{}", "x".repeat(4096))).unwrap_err();
        assert_eq!(long.chars().count(), MAX_DIAGNOSTIC_CHARS);
        // Isolation nests, and the thread is usable after each panic.
        let nested = isolate(|| isolate(|| panic!("inner")).unwrap_err());
        assert!(nested.unwrap().starts_with("panic: inner at "));
        assert_eq!(isolate(|| 1), Ok(1));
    }

    /// E1: a panic that quotes sample text (as a str-slice panic does) must
    /// not carry ESC/OSC, C1, bidi or line separators into the diagnostic.
    #[test]
    fn panic_diagnostics_escape_display_controls_and_stay_bounded() {
        let hostile = format!(
            "byte index 3 is not a char boundary; it is inside `\u{1b}]0;owned\u{7}\u{1b}[2J\n\u{202e}\u{85}\u{2028}{}`",
            "x".repeat(4096)
        );
        let diagnostic = isolate(|| -> () { panic!("{hostile}") }).unwrap_err();
        assert!(diagnostic.starts_with(PANIC_DIAGNOSTIC_PREFIX));
        assert!(
            !diagnostic.chars().any(is_display_control),
            "{diagnostic:?}"
        );
        assert!(
            diagnostic.contains("\\u{1b}]0;owned\\u{7}"),
            "{diagnostic:?}"
        );
        assert!(diagnostic.chars().count() <= MAX_DIAGNOSTIC_CHARS);
        assert_eq!(inert_panic_text("a\u{2066}b", 4), "a\\u{");
    }

    #[test]
    fn a_panicking_batch_member_is_isolated_from_the_others() {
        let calls = std::cell::RefCell::new(Vec::new());
        let build = |keys: &[u32]| -> Result<Vec<u32>> {
            calls.borrow_mut().push(keys.to_vec());
            keys.iter()
                .map(|key| match key {
                    3 => panic!("member {key} is malformed"),
                    9 => anyhow::bail!("store unavailable"),
                    key => Ok(key * 10),
                })
                .collect()
        };
        // Without a panic the batch is built by one call.
        let built = isolate_whole_batch(&[1, 2], build).unwrap();
        assert!(matches!(
            built[..],
            [Isolated::Built(10), Isolated::Built(20)]
        ));
        assert_eq!(calls.take(), [vec![1, 2]]);
        // After a panic every member is built alone.
        let built = isolate_whole_batch(&[1, 3, 4], build).unwrap();
        assert_eq!(calls.take(), [vec![1, 3, 4], vec![1], vec![3], vec![4]]);
        let [
            Isolated::Built(10),
            Isolated::Panicked(diagnostic),
            Isolated::Built(40),
        ] = &built[..]
        else {
            panic!("only the malformed member may fail");
        };
        assert!(diagnostic.starts_with("panic: member 3 is malformed at "));
        // An error returned by the build still fails the slice.
        assert!(isolate_whole_batch(&[9, 1], build).is_err());
        assert!(isolate_whole_batch(&[3, 9], build).is_err());
        let short = isolate_whole_batch(&[1, 2], |_| Ok(vec![0_u32]));
        assert!(short.is_err());
    }

    #[test]
    fn transient_errors_are_operating_system_failures_not_input_or_shape_errors() {
        let io = |kind| anyhow::Error::from(std::io::Error::from(kind)).context("saving a pack");
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::Interrupted,
            ErrorKind::TimedOut,
            ErrorKind::NotFound,
            ErrorKind::StorageFull,
        ] {
            assert!(is_transient(&io(kind)), "{kind:?}");
        }
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::InvalidData,
            ErrorKind::InvalidInput,
            ErrorKind::AlreadyExists,
        ] {
            assert!(!is_transient(&io(kind)), "{kind:?}");
        }
        assert!(!is_transient(&anyhow::anyhow!("unsupported opcode")));
        assert!(is_transient(&anyhow::anyhow!("file lock poisoned")));
        let syntax = serde_json::from_str::<u32>("x").unwrap_err();
        assert!(!is_transient(&anyhow::Error::from(syntax)));
    }

    /// A writer that fails every write with one error.
    struct FailingWriter(fn() -> std::io::Error);

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err((self.0)())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn errors_constructed_by_the_engine_are_deterministic_even_when_shaped_as_io() {
        // The standard library documents that it never uses `Other`, and
        // that unclassified operating-system codes are not `Other`. An
        // `Other` error is therefore one this crate or a decoder built, like
        // the storage-limit error of the semantic pack writer.
        let limit = || std::io::Error::other("serialized artifact exceeds storage limit");
        assert_eq!(limit().kind(), ErrorKind::Other);
        assert!(limit().raw_os_error().is_none());
        // 5 is ERROR_ACCESS_DENIED on Windows and EIO on Unix.
        let os = std::io::Error::from_raw_os_error(5);
        assert_ne!(os.kind(), ErrorKind::Other);
        assert!(is_transient(&anyhow::Error::from(os)));
        assert!(!is_transient(&anyhow::Error::from(limit())));
        assert!(!is_transient(
            &anyhow::Error::from(limit()).context("saving a pack")
        ));
        // The serializer wraps its writer's error. The same rule applies.
        let wrapped = serde_json::to_writer(FailingWriter(limit), &7_u32).unwrap_err();
        assert!(wrapped.is_io());
        assert!(!is_transient(&anyhow::Error::from(wrapped)));
        let interrupted = || std::io::Error::from(ErrorKind::TimedOut);
        let wrapped = serde_json::to_writer(FailingWriter(interrupted), &7_u32).unwrap_err();
        assert!(is_transient(
            &anyhow::Error::from(wrapped).context("encoding a row")
        ));
    }

    #[test]
    fn transient_attempts_are_counted_in_the_claim_file_until_exhausted() {
        let staging = test_materialization().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = staging
            .directory()
            .join(format!("zword-attempts-{}-{now}", std::process::id()));
        let error = anyhow::Error::from(std::io::Error::from(ErrorKind::TimedOut));
        for attempt in 1..MAX_TRANSIENT_ATTEMPTS {
            // Each slice opens and locks the claim again.
            let claim = open_lock(&path).unwrap();
            claim.lock().unwrap();
            assert!(transient_member(&claim, &error).is_none());
            drop(claim);
            assert_eq!(fs::read_to_string(&path).unwrap(), attempt.to_string());
        }
        let claim = open_lock(&path).unwrap();
        claim.lock().unwrap();
        let diagnostic = transient_member(&claim, &error).unwrap();
        assert!(
            diagnostic.starts_with("retries_exhausted: 5 attempts ended in a transient"),
            "{diagnostic}"
        );
        drop(claim);
        // A damaged count restarts instead of failing the candidate early.
        fs::write(&path, b"not a count").unwrap();
        let claim = open_lock(&path).unwrap();
        claim.lock().unwrap();
        assert_eq!(record_transient_attempt(&claim), 1);
        drop(claim);
        assert_eq!(fs::read_to_string(&path).unwrap(), "1");
        fs::remove_file(&path).unwrap();
        assert!(
            deadline_diagnostic(std::time::Duration::from_millis(1500))
                .starts_with("deadline: analysis exceeded the 1500 ms")
        );
    }

    #[test]
    fn a_claim_that_is_not_an_attempt_record_is_never_rewritten() {
        let staging = test_materialization().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = staging
            .directory()
            .join(format!("zword-claim-{}-{now}", std::process::id()));
        // One byte more than the longest attempt record.
        let foreign = vec![b'7'; MAX_ATTEMPT_RECORD_BYTES as usize + 1];
        fs::write(&path, &foreign).unwrap();
        let error = anyhow::Error::from(std::io::Error::from(ErrorKind::TimedOut));
        let claim = open_lock(&path).unwrap();
        claim.lock().unwrap();
        // Without a count the retries end at once, so they stay bounded.
        assert_eq!(record_transient_attempt(&claim), MAX_TRANSIENT_ATTEMPTS);
        let diagnostic = transient_member(&claim, &error).unwrap();
        assert!(diagnostic.starts_with(RETRIES_EXHAUSTED_DIAGNOSTIC_PREFIX));
        drop(claim);
        assert_eq!(fs::read(&path).unwrap(), foreign);
        // The longest record itself is still counted.
        let longest = vec![b' '; MAX_ATTEMPT_RECORD_BYTES as usize];
        fs::write(&path, &longest).unwrap();
        let claim = open_lock(&path).unwrap();
        claim.lock().unwrap();
        assert_eq!(record_transient_attempt(&claim), 1);
        drop(claim);
        assert_eq!(fs::read_to_string(&path).unwrap(), "1");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn batch_name_preserves_url_safe_hyphens_and_rejects_invalid_membership() {
        let digest = "0".repeat(64);
        let name = format!("batch-{}-{digest}.batch", "----");
        let mut entries = [(0, SweepResultStatus::Complete); MAX_BATCH_ROWS];
        let (count, _, _) = parse_batch_name(&name, &mut entries).unwrap();
        assert_eq!(entries[..count], [(3_128_318, SweepResultStatus::Failed)]);
        for invalid in ["", "AA==", "AA", "AAAAAAAA", &"A".repeat(132)] {
            let name = format!("batch-{invalid}-{digest}.batch");
            assert!(parse_batch_name(&name, &mut entries).is_err(), "{invalid}");
        }
        assert!(
            parse_batch_name(
                &format!("batch-AAAA-{}.batch", "A".repeat(64)),
                &mut entries
            )
            .is_err()
        );
    }

    #[test]
    fn batch_rows_bind_candidate_indices_and_enforce_bounds() {
        let status = SweepResultStatus::Complete;
        let mut row = complete(7);
        let body = serde_json::to_vec(&[(18, &row)]).unwrap();
        assert_eq!(
            read_batch::<SweepResult>(&body, &[(18, status)]).unwrap()[0].address,
            7
        );
        assert!(read_batch::<SweepResult>(&body, &[(19, status)]).is_err());
        assert!(read_batch::<SweepResult>(&body, &[(18, status), (19, status)]).is_err());
        row.error = Some("x".repeat(MAX_ROW_BYTES));
        let body = serde_json::to_vec(&[(18, &row)]).unwrap();
        let error = read_batch::<SweepResult>(&body, &[(18, status)]).unwrap_err();
        assert!(error.to_string().contains("row exceeds"));
    }

    #[test]
    fn selected_batches_verify_body_digest_and_legacy_collisions() {
        struct TestDirectory(std::path::PathBuf);

        impl Drop for TestDirectory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let path = base.join(format!("zword-batch-test-{}-{now}", std::process::id()));
        fs::create_dir(&path).unwrap();
        admit_private_write_directory(&path).unwrap();
        let directory = TestDirectory(path);
        let results = &directory.0;
        publish_batch(results, &[(0, complete(7)), (3, complete(9))]).unwrap();
        let index = scan(results, 4).unwrap();
        assert_eq!(scan_statuses(results, 4).unwrap(), index.statuses);
        assert!(scan_statuses(results, 3).is_err());
        let mut visited = Vec::new();
        index
            .visit(results, 1..4, |candidate, result| {
                visited.push((candidate, result.address));
                Ok(())
            })
            .unwrap();
        assert_eq!(visited, [(3, 9)]);
        let path = results.join(&index.files[0].name);
        OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(b" ")
            .unwrap();
        let error = index.visit(results, 3..4, |_, _| Ok(())).unwrap_err();
        assert!(format!("{error:#}").contains("digest mismatch"));
        fs::write(results.join("3-complete.json"), b"{}").unwrap();
        let error = scan(results, 4).err().unwrap();
        assert_eq!(
            scan_statuses(results, 4).unwrap_err().to_string(),
            error.to_string()
        );
        assert!(
            error
                .to_string()
                .contains("duplicate sweep result for candidate 3")
        );
    }
}
