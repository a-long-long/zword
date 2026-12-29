//! What the unwind tables say about a function that its text does not show
//! (the unwind-parts layer, profile bit 49).
//!
//! Two kinds of code reach a function without a path of its ordinary
//! control flow, and a text that shows neither would claim more than it
//! shows:
//!
//! - Landing pads. An ELF function's frame description entry (FDE)
//!   may name a language-specific data area (LSDA, the Itanium C++ ABI's
//!   exception table): its call-site rows name, for each range of calls,
//!   the landing pad the unwinder enters when a call there raises. The
//!   graph does not follow those entries, so a `catch` clause, a cleanup
//!   that runs a destructor and resumes unwinding, and every path that
//!   starts there are not in the text. A function with such a pad is
//!   partial, and the text says how many pads it does not show, of which
//!   kind, and where the table is. x86-64 ELF images with an index of their
//!   frame descriptions have had this since the layer was made. Under
//!   semantic bit 60 (`PassSet::OUTPUTS_025_LATER`, [`has_tables_only`]) so
//!   have the ELF images of every other CPU, x86-64 ones without that index,
//!   whose frame descriptions are read one after the other, and x86-64
//!   Mach-O images, whose tables the compact unwind index names or the frame
//!   description does. 32-bit ARM has an index of its own (`.ARM.exidx`).
//!   On x86-64 and AArch64 the pads are shown as routines after the body.
//! - Parts of another function. A compiler moves the unlikely blocks of a
//!   function into a part of their own (GCC's and LLVM's `.cold` parts,
//!   MSVC's chained unwind parts) and the unwind tables describe the part
//!   by a row of its own: an ELF FDE whose first rule already describes a
//!   frame entered elsewhere (`crate::unwind_fragments`), an x64 PE
//!   `RUNTIME_FUNCTION` whose `UNWIND_INFO` has `UNW_FLAG_CHAININFO` and
//!   names the primary record of the function. Decompiled from its own
//!   start, such a part reads the registers and stack slots of the
//!   function it belongs to; its text is not a function's. It stays
//!   available, under a header that names the row and the function it
//!   belongs to, and it is partial, with the lowest confidence.
//!
//! The layer also says when an x86-64 ELF function returns a `long
//! double`: the System V ABI returns it in st(0), the lifter does not
//! model the x87 register stack, and the text would show no result and no
//! reason ([`x87_result`]).
//!
//! What is observed and what is inferred is said line by line. Observed:
//! the FDE or `RUNTIME_FUNCTION` and where it is, its first rule or its
//! chain, the exception table's address and call-site rows, the jump by
//! which an ELF part leaves its row and the row it reaches. Inferred: that
//! the part runs in that function's frame, and for an ELF part, that the
//! function whose row its jump reaches is the one it was split from.
//!
//! The image's answers come through the callee source
//! (`CalleeSource::unwind_entry`, `CalleeSource::unwind_owner`) and are
//! recorded in the callee log, so a stored artifact replays them. Every
//! read is bounded; a table this reader does not understand is reported as
//! not read, never guessed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::analysis::{FunctionGraph, MACHO_LONG_TABLE_WARNING, MACHO_TYPED_TABLE_WARNING};
use crate::image::{FrameRows, Image};
use crate::unwind_fragments::{self, Layout, LsdaActions};

use super::Decompilation;
use super::calls::CalleeSource;
use super::confidence::Confidence;
use super::profile::SemanticProfile;

/// The first line of the header of a part of another function.
pub const PART_NOTE: &str = "// unwind part: ";
/// The line that counts the landing pads the text does not show.
pub const PADS_NOTE: &str = "// landing pads not shown: ";
/// The line of an exception table that was not read.
pub const TABLE_NOTE: &str = "// exception table not read: ";

/// Landing pads and call-site ranges one line lists before it counts.
const MAX_LISTED: usize = 8;
/// Call-site ranges kept for one landing pad.
const MAX_SITES: usize = 4;
/// Distinct jump targets out of an ELF part asked about.
const MAX_EXITS: usize = 16;
/// Chained unwind records followed from one PE row.
const MAX_CHAIN: usize = 32;
/// The largest PE exception directory read.
const MAX_DIRECTORY_BYTES: u64 = 16 << 20;
/// The largest read of mapped bytes the image allows at once.
const READ_CHUNK: usize = crate::image::MAX_MAPPED_BYTE_READ;

/// What the unwind tables say about the code at a function start, where
/// they say something its text must account for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindEntry {
    /// The range the row covers.
    pub start: u64,
    pub end: u64,
    /// Where the row is described: the FDE (ELF), or the exception
    /// directory entry (PE, `None` when the directory is not sorted in the
    /// file, so that the entry's place is not the row's order).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_file_offset: Option<u64>,
    /// What the record is, where it is not an FDE or a directory entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_kind: Option<RecordKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<PartEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exceptions: Option<ExceptionTable>,
}

/// A record other than a frame description that names an exception table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// The descriptor of a Mach-O compact-unwind index.
    CompactUnwind,
    /// The row of a 32-bit ARM exception index.
    ArmExidx,
}

/// Why the row is a part of another function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PartEvidence {
    /// An ELF FDE whose first rule, before any location advance, describes
    /// a frame entered elsewhere; with the exception table of another row
    /// that names a landing pad inside the part, when exactly one does.
    ElfMidFrame {
        rule: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pad_owner: Option<PadOwner>,
        /// An incomplete scan or conflicting owners prevent attribution.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pad_owner_unread: Option<String>,
        /// The one function row whose direct jumps enter the part (profile
        /// bit 110, `CalleeSource::unwind_entry_with`): absent when none
        /// does, and for an answer made without the question.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch_owner: Option<BranchOwner>,
        /// Why the jumps into the part name no single function: several
        /// rows jump into it, a jump could not be attributed, or the scan
        /// was cut short.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch_owner_unread: Option<String>,
    },
    /// An x64 PE `UNWIND_INFO` with `UNW_FLAG_CHAININFO`, whose chain of
    /// `RUNTIME_FUNCTION` records ends at the function's primary record.
    PeChained {
        unwind_info: u64,
        /// The first chained `RUNTIME_FUNCTION`, stored after the unwind
        /// codes (or named by the row itself).
        chained_record: u64,
        primary_start: u64,
        primary_end: u64,
        /// Chained records followed to the primary.
        links: u32,
    },
    /// The row names a chain but its primary could not be established.
    PeChainUnresolved {
        /// The row's original UnwindData, including the indirect bit.
        unwind_data: u32,
    },
}

/// An ELF function's exception table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionTable {
    /// The table's address, when the FDE's pointer decodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsda: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsda_file_offset: Option<u64>,
    /// Why the table was not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread: Option<String>,
    /// The landing pads, in address order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pads: Vec<LandingPad>,
    /// Call-site rows with a landing pad.
    #[serde(default)]
    pub rows: u32,
    /// Where the reader stopped: a row there lies outside the FDE's range
    /// or starts before the row above it ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<u64>,
    /// The stop is the LSDA of another part sharing this action table.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split_header: bool,
}

/// One landing pad and what leads there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandingPad {
    pub address: u64,
    /// The first call-site ranges whose calls land here.
    pub sites: Vec<(u64, u64)>,
    #[serde(default)]
    pub more_sites: u32,
    #[serde(default)]
    pub cleanup: bool,
    #[serde(default)]
    pub catches: u32,
    #[serde(default)]
    pub catch_all: bool,
    #[serde(default)]
    pub filters: u32,
}

impl LandingPad {
    /// What runs at the pad, as the action chains name it.
    fn kind(&self) -> &'static str {
        let catches = self.catches > 0 || self.catch_all;
        match (catches, self.cleanup, self.filters > 0) {
            (true, true, _) => "catch and cleanup",
            (true, false, _) => "catch",
            (false, true, false) => "cleanup",
            (false, true, true) => "cleanup and exception specification",
            (false, false, true) => "exception specification",
            (false, false, false) => "handler",
        }
    }
}

/// An unwind row that is no part of another function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRow {
    pub start: u64,
    pub end: u64,
    /// The FDE that describes the row.
    pub record: u64,
}

/// A row whose exception table names a landing pad outside the row: LLVM
/// moves the landing pads of a split function into its cold part and names
/// them from the function's own table, through the LPStart it gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PadOwner {
    pub start: u64,
    pub end: u64,
    /// The row's FDE and the exception table it names.
    pub record: u64,
    pub lsda: u64,
    /// The landing pad, outside the row.
    pub pad: u64,
}

/// The function row whose direct jumps are the only ones that enter a
/// part: the compiler moved the part's blocks out of that function and left
/// the branches to them behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchOwner {
    pub start: u64,
    pub end: u64,
    /// The FDE that describes the row.
    pub record: u64,
    /// The first of the row's jumps into the part, and its target.
    pub from: u64,
    pub target: u64,
    /// The row's jumps into the part.
    pub jumps: u32,
}

/// Landing pads outside their rows one image may record.
const MAX_PAD_OWNERS: usize = 1 << 16;
/// Bounds across one image. Ubuntu's x86-64 libLLVM-20 has 126,595
/// unwind rows and no LSDAs. Allow over twice that many rows with explicit
/// LPStart, up to 512 bytes on average at that ceiling. The initial probe
/// is separately bounded by the image's limit on total unwind rows.
const MAX_OWNER_FDES: usize = 1 << 18;
const MAX_OWNER_LSDA_BYTES: usize = 128 << 20;
const MAX_OWNER_STEPS: usize = 2 << 20;
/// The two explicit tables in the clang-split fixture need 32 and 36
/// bytes. Distro libicui18n's local tables have median 16, p95 74 bytes.
const OWNER_FIRST_READ: usize = 64;
const OWNER_READ_LIMIT: &str = "landing pad owner scan exceeded its read limit";
const OWNER_PAD_LIMIT: &str = "landing pad owner limit reached";
const OWNER_FDE_UNREAD: &str = "landing pad owner scan could not read an unwind row";
const OWNER_AMBIGUOUS: &str = "multiple unwind rows name landing pads in this part";
const OWNER_TABLE_STOP: &str = "landing pad owner scan stopped inside an exception table";
const OWNER_CANCELLED: &str = "landing pad owner scan cancelled";

#[derive(Debug, Default, PartialEq, Eq)]
struct PadOwners {
    owners: Vec<PadOwner>,
    /// With unsigned site offsets a skipped table can refer only above
    /// LPStart (zero means no pad). Otherwise it could refer anywhere.
    missing_from: Option<(u64, &'static str)>,
}

impl PadOwners {
    fn skipped(&mut self, base: Option<u64>, reason: &'static str) {
        let first = base.map_or(0, |address| address.saturating_add(1));
        if self.missing_from.is_none_or(|(old, _)| first < old) {
            self.missing_from = Some((first, reason));
        }
    }
}

type OwnerScan = Result<std::sync::Arc<PadOwners>, &'static str>;

/// Bytes of executable segments one image's branch scan reads.
const MAX_BRANCH_SCAN_BYTES: u64 = 1 << 30;
/// Byte patterns of a direct jump into a part kept for decoding.
const MAX_BRANCH_HITS: usize = 1 << 20;
/// Bytes of function rows decoded to confirm those patterns.
const MAX_BRANCH_DECODE_BYTES: u64 = 1 << 30;
const BRANCH_SCAN_LIMIT: &str = "branch owner scan exceeded its read limit";
const BRANCH_HIT_LIMIT: &str = "branch owner scan found more jumps into unwind parts than it keeps";
const BRANCH_UNREAD: &str = "branch owner scan could not read executable bytes";
const BRANCH_CANCELLED: &str = "branch owner scan cancelled";
const BRANCH_OUTSIDE: &str = "bytes outside every unwind row may hold a jump into it";
const BRANCH_FROM_PART: &str = "a direct jump from another unwind part enters it";
const BRANCH_UNDECODED: &str =
    "an unwind row that may hold a jump into it does not decode from its start";

/// Who jumps into one part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchSources {
    /// The direct jumps of one function row, and of no other.
    One(BranchOwner),
    /// The direct jumps of two or more function rows; the first two.
    Several(u64, u64),
    /// A possible jump that no function row accounts for.
    Unknown(&'static str),
}

/// For each part some direct jump may enter, by row index, who jumps into
/// it. A part without an entry is the target of no direct jump.
#[derive(Debug, Default, PartialEq, Eq)]
struct BranchOwners(Vec<(usize, BranchSources)>);

type BranchScan = Result<std::sync::Arc<BranchOwners>, &'static str>;

/// The image's unwind rows, read once per image.
#[derive(Debug)]
pub(crate) enum UnwindIndex {
    /// ELF x86-64: the unwind index rows.
    Elf(ElfRows),
    /// ELF of another architecture ([`has_tables_only`]). Only the exception
    /// tables are read from its frame descriptions, each when its function is
    /// asked about.
    ElfTables(FrameRows),
    /// ELF x86-64 without an index that reads: as `ElfTables`, but only a
    /// profile with semantic bit 60 asks ([`UnwindIndex::later`]).
    ElfLater(FrameRows),
    /// 32-bit ARM ELF: each function start with its row of the exception
    /// index, sorted.
    ArmExidx(Vec<(u64, u64)>),
    /// Mach-O x86-64.
    Macho(crate::image::MachoExceptionRows),
    /// The tables of the image do not read: what they say of any function is
    /// not known.
    Unread(String),
    /// PE32+ x64: the exception directory.
    Pe(PeRows),
}

#[derive(Debug)]
pub(crate) struct ElfRows {
    /// (function start, FDE), sorted.
    rows: Vec<(u64, u64)>,
    /// For each row, what its FDE says, read once when the rows are read:
    /// the length of the range it covers and [`ROW_READ`], [`ROW_PART`],
    /// [`ROW_LSDA`]. A question about a row neither flag marks reads
    /// nothing.
    facts: Vec<(u32, u8)>,
    /// LSDA addresses in row order for readable, non-part rows with
    /// tables. Reuse the FDE read above when probing for explicit LPStart.
    owner_tables: Vec<u64>,
    /// (LSDA address, row) for parts. LLVM can leave the pads in the
    /// hot function, so LPStart alone does not identify the next header.
    part_headers: Vec<(u64, usize)>,
    /// The landing pads that lie outside the row whose exception table
    /// names them, by pad: read on the first question about a part.
    pad_owners: [std::sync::Mutex<Option<OwnerScan>>; 2],
    /// The function rows whose direct jumps enter each part: read on the
    /// first question about a part under profile bit 110.
    branch_owners: std::sync::Mutex<Option<BranchScan>>,
}

/// The row's FDE and CIE were read, and the FDE starts at the row.
const ROW_READ: u8 = 1;
/// The FDE describes a part entered in another function's frame.
const ROW_PART: u8 = 2;
/// The FDE names a language-specific data area.
const ROW_LSDA: u8 = 4;
/// The FDE has an LSDA pointer this reader could not decode.
const ROW_BAD_POINTER: u8 = 8;

impl ElfRows {
    /// The rows of the unwind index, each FDE read once (the CIEs once
    /// each): what [`Self::entry`] and [`UnwindIndex::owner`] answer from
    /// without reading again.
    fn read(image: &Image, rows: Vec<(u64, u64)>) -> Option<Self> {
        let mut cies = unwind_fragments::CieCache::default();
        let mut facts = Vec::with_capacity(rows.len());
        let mut owner_tables = Vec::new();
        let mut part_headers = Vec::new();
        for &(start, fde) in &rows {
            if facts.len().is_multiple_of(256) && super::cancel::requested() {
                return None;
            }
            let Some(description) =
                unwind_fragments::describe_with(&mut cies, start, fde, |at, limit| {
                    read(image, at, limit)
                })
            else {
                facts.push((0, 0));
                continue;
            };
            let Ok(length) = u32::try_from(description.end - description.begin) else {
                facts.push((0, 0));
                continue;
            };
            let mut flags = ROW_READ;
            if description.mid_frame.is_some() {
                flags |= ROW_PART;
            }
            if let Some(lsda) = description.lsda {
                flags |= ROW_LSDA;
                match lsda {
                    Ok(address) if flags & ROW_PART != 0 => {
                        part_headers.push((address, facts.len()))
                    }
                    Ok(address) => owner_tables.push(address),
                    Err(_) => flags |= ROW_BAD_POINTER,
                }
            }
            facts.push((length, flags));
        }
        part_headers.sort_unstable();
        Some(Self {
            rows,
            facts,
            owner_tables,
            part_headers,
            pad_owners: Default::default(),
            branch_owners: Default::default(),
        })
    }

    /// The row with the greatest start at or below `address`: its index,
    /// start and FDE.
    fn row_at(&self, address: u64) -> Option<(usize, u64, u64)> {
        let index = self
            .rows
            .partition_point(|row| row.0 <= address)
            .checked_sub(1)?;
        let (start, fde) = self.rows[index];
        Some((index, start, fde))
    }
    /// Keep each profile's complete, partial or failed answer once per
    /// image. Cancellation and verified-capture failures are per request.
    fn pad_owners(&self, image: &Image, x64_evidence: bool) -> OwnerScan {
        let mut held = self.pad_owners[usize::from(x64_evidence)]
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(known) = &*held {
            return known.clone();
        }
        let found =
            self.scan_pad_owners(image, MAX_OWNER_LSDA_BYTES, MAX_OWNER_STEPS, x64_evidence);
        if super::cancel::requested() || matches!(found, Err(OWNER_CANCELLED)) {
            return Err(OWNER_CANCELLED);
        }
        if image.capture_failure().is_some() {
            return Err("landing pad owner scan could not read the capture");
        }
        *held = Some(found.clone());
        found
    }

    fn scan_pad_owners(
        &self,
        image: &Image,
        mut read_bytes: usize,
        mut steps: usize,
        x64_evidence: bool,
    ) -> OwnerScan {
        let mut tables = BTreeMap::new();
        let mut candidates = MAX_OWNER_FDES;
        let mut found = PadOwners::default();
        let mut addresses = self.owner_tables.iter();
        for (&(start, fde), &(length, flags)) in self.rows.iter().zip(&self.facts) {
            if super::cancel::requested() {
                return Err(OWNER_CANCELLED);
            }
            if flags & ROW_READ == 0 {
                if !x64_evidence {
                    return Err(OWNER_FDE_UNREAD);
                }
                found.skipped(None, OWNER_FDE_UNREAD);
                continue;
            }
            if flags & (ROW_LSDA | ROW_PART) != ROW_LSDA {
                continue;
            }
            if !x64_evidence {
                candidates = candidates.checked_sub(1).ok_or(OWNER_READ_LIMIT)?;
            }
            if flags & ROW_BAD_POINTER != 0 {
                if !x64_evidence {
                    return Err(unwind_fragments::UNSUPPORTED_LSDA_POINTER);
                }
                found.skipped(None, unwind_fragments::UNSUPPORTED_LSDA_POINTER);
                continue;
            }
            let lsda = *addresses.next().ok_or(OWNER_FDE_UNREAD)?;
            let end = start.saturating_add(u64::from(length));
            // An explicit LPStart makes pads independent of the FDE
            // start. Its length still decides where the rows stop.
            let (pads, _) = match tables.entry((lsda, length)) {
                std::collections::btree_map::Entry::Occupied(known) => known.into_mut(),
                std::collections::btree_map::Entry::Vacant(slot) => {
                    // The FDE has already been read. Probe one byte per
                    // row at most, even when LPStart is omitted.
                    if x64_evidence {
                        read_bytes = read_bytes.checked_sub(1).ok_or(OWNER_READ_LIMIT)?;
                    }
                    let Some(encoding) =
                        read(image, lsda, 1).and_then(|bytes| bytes.first().copied())
                    else {
                        let reason = "landing pad owner scan could not read LPStart";
                        if !x64_evidence {
                            return Err(reason);
                        }
                        found.skipped(None, reason);
                        continue;
                    };
                    if encoding == 0xff {
                        continue;
                    }
                    if x64_evidence {
                        candidates = candidates.checked_sub(1).ok_or(OWNER_READ_LIMIT)?;
                    }
                    let (table, bytes, split) = if x64_evidence {
                        let mut bytes = vec![encoding];
                        match read_owner_lsda(
                            self,
                            image,
                            lsda,
                            start..end,
                            &mut bytes,
                            &mut read_bytes,
                            &mut steps,
                        ) {
                            Ok((table, split)) => (table, bytes, split),
                            Err(reason) if owner_limit(reason) => return Err(reason),
                            Err(reason) => {
                                found.skipped(
                                    unwind_fragments::unsigned_pad_base(&bytes, lsda),
                                    reason,
                                );
                                slot.insert((Vec::new(), None));
                                continue;
                            }
                        }
                    } else {
                        let (table, bytes) = read_lsda(
                            image,
                            lsda,
                            start..end,
                            Layout::LE64,
                            &mut read_bytes,
                            &mut steps,
                        )?;
                        if table.stopped_at.is_some() {
                            candidates = candidates.checked_sub(1).ok_or(OWNER_READ_LIMIT)?;
                        }
                        let split =
                            split_header(self, image, &table, &bytes, lsda, &mut steps, false)?;
                        (table, bytes, split)
                    };
                    let stopped = (table.stopped_at.is_some() && !split)
                        .then(|| unwind_fragments::unsigned_pad_base(&bytes, lsda));
                    let mut pads: Vec<_> = table
                        .rows
                        .into_iter()
                        .filter_map(|row| row.landing_pad)
                        .collect();
                    pads.sort_unstable();
                    pads.dedup();
                    slot.insert((pads, stopped))
                }
            };
            steps = steps
                .checked_sub(pads.len())
                .ok_or(unwind_fragments::LSDA_WORK_LIMIT)?;
            for &pad in pads.iter() {
                if (start..end).contains(&pad) {
                    continue;
                }
                if found.owners.len() >= MAX_PAD_OWNERS {
                    return Err(OWNER_PAD_LIMIT);
                }
                found.owners.push(PadOwner {
                    start,
                    end,
                    record: fde,
                    lsda,
                    pad,
                });
            }
        }
        // A shorter FDE can clip a shared table. Check the greatest
        // length per LSDA before trusting any candidate from that table.
        let mut previous = None;
        for (&(lsda, _), &(_, stopped)) in tables.iter().rev() {
            if super::cancel::requested() {
                return Err(OWNER_CANCELLED);
            }
            if previous != Some(lsda)
                && let Some(base) = stopped
            {
                if !x64_evidence {
                    return Err(OWNER_TABLE_STOP);
                }
                found.skipped(base, OWNER_TABLE_STOP);
            }
            previous = Some(lsda);
        }
        found
            .owners
            .sort_unstable_by_key(|owner| (owner.pad, owner.start));
        Ok(std::sync::Arc::new(found))
    }

    /// The part row that covers `address`: its index.
    fn part_at(&self, address: u64) -> Option<usize> {
        let (index, start, _) = self.row_at(address)?;
        let (length, flags) = self.facts[index];
        (flags & (ROW_READ | ROW_PART) == (ROW_READ | ROW_PART)
            && address - start < u64::from(length))
        .then_some(index)
    }

    /// Keep the complete or failed answer once per image. Cancellation and
    /// verified-capture failures are per request.
    fn branch_owners(&self, image: &Image) -> BranchScan {
        let mut held = self
            .branch_owners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(known) = &*held {
            return known.clone();
        }
        let found = self
            .scan_branch_owners(image, MAX_BRANCH_SCAN_BYTES, MAX_BRANCH_DECODE_BYTES)
            .map(std::sync::Arc::new);
        if super::cancel::requested() || matches!(found, Err(BRANCH_CANCELLED)) {
            return Err(BRANCH_CANCELLED);
        }
        if image.capture_failure().is_some() {
            return Err("branch owner scan could not read the capture");
        }
        *held = Some(found.clone());
        found
    }

    /// Which function rows jump into each part, in two passes over the
    /// image's executable bytes.
    ///
    /// The first pass reads the executable bytes from the first unwind row
    /// to the end of the last once (headers and read-only data that share
    /// a segment with the code lie outside the rows, and hold no code the
    /// tables describe) and keeps each
    /// position where the bytes of a direct jump (`jmp rel8/rel32`,
    /// `jcc rel8/rel32`, `loop`, `jrcxz`) would target a part from outside
    /// it. Every direct jump has its opcode at some position, so no jump
    /// is missed; a position inside another instruction or in data may
    /// match by chance. The second pass decodes each row that holds such
    /// a position from its start, as the row's instructions lie one
    /// after the other, and keeps the jumps the decoder confirms. A jump
    /// from another part, and a position no row accounts for (outside
    /// every row, or behind bytes that do not decode), leave the part it
    /// would target without an owner by this rule.
    fn scan_branch_owners(
        &self,
        image: &Image,
        mut scan_bytes: u64,
        mut decode_bytes: u64,
    ) -> Result<BranchOwners, &'static str> {
        let part_rows = || {
            self.rows.iter().zip(&self.facts).filter(|(_, facts)| {
                facts.1 & (ROW_READ | ROW_PART) == (ROW_READ | ROW_PART) && facts.0 != 0
            })
        };
        let Some(low) = part_rows().map(|(row, _)| row.0).next() else {
            return Ok(BranchOwners::default());
        };
        let high = part_rows()
            .map(|(row, facts)| row.0.saturating_add(u64::from(facts.0)))
            .max()
            .unwrap_or(low);
        let read_rows = || {
            self.rows
                .iter()
                .zip(&self.facts)
                .filter(|(_, facts)| facts.1 & ROW_READ != 0)
        };
        let first_row = read_rows().map(|(row, _)| row.0).next().unwrap_or(low);
        let last_row = read_rows()
            .map(|(row, facts)| row.0.saturating_add(u64::from(facts.0)))
            .max()
            .unwrap_or(high);
        // (position of the opcode, part row index).
        let mut hits: Vec<(u64, usize)> = Vec::new();
        for segment in image
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
        {
            let end = segment
                .address
                .saturating_add(segment.file_size.min(segment.memory_size))
                .min(last_row);
            // The bytes not yet examined, from `base` on: an opcode needs
            // up to five bytes after it, which the next read brings.
            let mut window: Vec<u8> = Vec::with_capacity(READ_CHUNK + 8);
            let mut base = segment.address.max(first_row);
            if base >= end {
                continue;
            }
            loop {
                if super::cancel::requested() {
                    return Err(BRANCH_CANCELLED);
                }
                let next = base.saturating_add(window.len() as u64);
                if next < end {
                    let want = usize::try_from(end - next)
                        .unwrap_or(READ_CHUNK)
                        .min(READ_CHUNK);
                    let chunk = read(image, next, want)
                        .filter(|chunk| !chunk.is_empty())
                        .ok_or(BRANCH_UNREAD)?;
                    scan_bytes = scan_bytes
                        .checked_sub(chunk.len() as u64)
                        .ok_or(BRANCH_SCAN_LIMIT)?;
                    window.extend_from_slice(&chunk);
                }
                let last = base.saturating_add(window.len() as u64) >= end;
                let stop = if last {
                    window.len()
                } else {
                    window.len().saturating_sub(5)
                };
                for (at, &opcode) in window[..stop].iter().enumerate() {
                    let (length, relative) = match opcode {
                        0xe9 => match window.get(at + 1..at + 5) {
                            Some(raw) => (
                                5,
                                i64::from(i32::from_le_bytes(raw.try_into().expect("four bytes"))),
                            ),
                            None => continue,
                        },
                        0xeb | 0x70..=0x7f | 0xe0..=0xe3 => match window.get(at + 1) {
                            Some(&raw) => (2, i64::from(raw as i8)),
                            None => continue,
                        },
                        0x0f => match (window.get(at + 1), window.get(at + 2..at + 6)) {
                            (Some(0x80..=0x8f), Some(raw)) => (
                                6,
                                i64::from(i32::from_le_bytes(raw.try_into().expect("four bytes"))),
                            ),
                            _ => continue,
                        },
                        _ => continue,
                    };
                    let source = base + at as u64;
                    let target = source.wrapping_add(length).wrapping_add_signed(relative);
                    if target < low || target >= high {
                        continue;
                    }
                    let Some(part) = self.part_at(target) else {
                        continue;
                    };
                    // A jump inside the part is its own flow.
                    if self.part_at(source) == Some(part) {
                        continue;
                    }
                    if hits.len() == MAX_BRANCH_HITS {
                        return Err(BRANCH_HIT_LIMIT);
                    }
                    hits.push((source, part));
                }
                window.drain(..stop);
                base += stop as u64;
                if last {
                    break;
                }
            }
        }
        hits.sort_unstable();
        let mut found: BTreeMap<usize, BranchSources> = BTreeMap::new();
        let mut at = 0;
        while at < hits.len() {
            if super::cancel::requested() {
                return Err(BRANCH_CANCELLED);
            }
            let (source, part) = hits[at];
            // The row that holds the position, if one does: a function's
            // or another part's.
            let row = self.row_at(source).and_then(|(index, start, fde)| {
                let (length, flags) = self.facts[index];
                let end = start.saturating_add(u64::from(length));
                (flags & ROW_READ != 0 && source < end).then_some((
                    start,
                    end,
                    fde,
                    (flags & ROW_PART != 0).then_some(index),
                ))
            });
            let Some((start, end, fde, source_part)) = row else {
                found.insert(part, BranchSources::Unknown(BRANCH_OUTSIDE));
                at += 1;
                continue;
            };
            let after = at + hits[at..].partition_point(|hit| hit.0 < end);
            // Decode from the row's start through the last position kept:
            // the longest instruction is 15 bytes.
            let wanted = (hits[after - 1].0 - start)
                .saturating_add(16)
                .min(end - start);
            decode_bytes = decode_bytes.checked_sub(wanted).ok_or(BRANCH_SCAN_LIMIT)?;
            let bytes = read_up_to(image, start, usize::try_from(wanted).unwrap_or(usize::MAX));
            let mut decoder =
                iced_x86::Decoder::with_ip(64, &bytes, start, iced_x86::DecoderOptions::NONE);
            let mut instruction = iced_x86::Instruction::default();
            // Where decoding stopped: positions from there on are not
            // accounted for.
            let mut decoded_to = start;
            while decoder.can_decode() {
                decoder.decode_out(&mut instruction);
                if instruction.is_invalid() {
                    break;
                }
                decoded_to = instruction.next_ip();
                if !matches!(
                    instruction.flow_control(),
                    iced_x86::FlowControl::UnconditionalBranch
                        | iced_x86::FlowControl::ConditionalBranch
                ) || !matches!(instruction.op0_kind(), iced_x86::OpKind::NearBranch64)
                {
                    continue;
                }
                let target = instruction.near_branch_target();
                let Some(part) = self.part_at(target) else {
                    continue;
                };
                if let Some(source_part) = source_part {
                    // A part's jump into another part says the two belong
                    // together, not to which function.
                    if source_part != part {
                        found.insert(part, BranchSources::Unknown(BRANCH_FROM_PART));
                    }
                    continue;
                }
                match found.entry(part) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(BranchSources::One(BranchOwner {
                            start,
                            end,
                            record: fde,
                            from: instruction.ip(),
                            target,
                            jumps: 1,
                        }));
                    }
                    std::collections::btree_map::Entry::Occupied(mut slot) => {
                        match slot.get_mut() {
                            BranchSources::One(owner) if owner.start == start => {
                                owner.jumps = owner.jumps.saturating_add(1);
                            }
                            BranchSources::One(owner) => {
                                let first = owner.start;
                                slot.insert(BranchSources::Several(first, start));
                            }
                            BranchSources::Several(..) | BranchSources::Unknown(_) => {}
                        }
                    }
                }
            }
            for &(source, part) in &hits[at..after] {
                if source >= decoded_to {
                    found.insert(part, BranchSources::Unknown(BRANCH_UNDECODED));
                }
            }
            at = after;
        }
        Ok(BranchOwners(found.into_iter().collect()))
    }

    /// The one function row whose direct jumps enter the part at row
    /// `index`: `Ok(None)` when no direct jump enters it, `Err` with why
    /// the jumps name no single function.
    fn branch_owner(&self, image: &Image, index: usize) -> Result<Option<BranchOwner>, String> {
        let scan = self.branch_owners(image).map_err(str::to_owned)?;
        let Ok(at) = scan.0.binary_search_by_key(&index, |entry| entry.0) else {
            return Ok(None);
        };
        match scan.0[at].1 {
            BranchSources::One(owner) => Ok(Some(owner)),
            BranchSources::Several(first, second) => Err(format!(
                "direct jumps from several unwind rows enter it (0x{first:x} and 0x{second:x} among them)"
            )),
            BranchSources::Unknown(reason) => Err(reason.to_owned()),
        }
    }

    /// An unread table invalidates a unique owner only when the part
    /// could contain a pad named by a row that was skipped.
    fn pad_owner(
        &self,
        image: &Image,
        range: std::ops::Range<u64>,
        x64_evidence: bool,
    ) -> Result<Option<PadOwner>, &'static str> {
        let index = self.pad_owners(image, x64_evidence)?;
        if let Some((first, reason)) = index.missing_from
            && first < range.end
        {
            return Err(reason);
        }
        let first = index
            .owners
            .partition_point(|owner| owner.pad < range.start);
        let mut inside = index.owners[first..]
            .iter()
            .take_while(|owner| owner.pad < range.end);
        let Some(&owner) = inside.next() else {
            return Ok(None);
        };
        if inside.any(|other| other.start != owner.start) {
            // Do not let the jump heuristic override conflicting LSDAs.
            return if x64_evidence {
                Err(OWNER_AMBIGUOUS)
            } else {
                Ok(None)
            };
        }
        Ok(Some(owner))
    }
}

#[derive(Debug)]
pub(crate) struct PeRows {
    image_base: u64,
    directory: u64,
    /// `RUNTIME_FUNCTION` rows (begin, end, unwind data), by begin.
    rows: Vec<[u32; 3]>,
    /// The rows were sorted in the file, so that a row's place gives its
    /// entry's address.
    in_file_order: bool,
}

fn read(image: &Image, address: u64, limit: usize) -> Option<Vec<u8>> {
    image
        .read_mapped_prefix(address, limit.clamp(1, READ_CHUNK))
        .ok()
        .map(|mapped| mapped.bytes)
}

/// Up to `limit` mapped bytes at `address`, read in the image's chunks;
/// fewer where the mapping ends.
fn read_up_to(image: &Image, address: u64, limit: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < limit {
        let Some(at) = address.checked_add(bytes.len() as u64) else {
            break;
        };
        let want = (limit - bytes.len()).min(READ_CHUNK);
        let Some(chunk) = read(image, at, want) else {
            break;
        };
        let short = chunk.len() < want;
        bytes.extend_from_slice(&chunk);
        if short || chunk.is_empty() {
            break;
        }
    }
    bytes
}

fn file_offset(image: &Image, address: u64) -> Option<u64> {
    image
        .read_mapped_prefix(address, 1)
        .ok()
        .map(|mapped| mapped.file_offset)
}

impl UnwindIndex {
    /// The rows of an x86-64 ELF or PE32+ image, or of an ELF image whose
    /// exception tables alone are read; `None` for any other image and for
    /// one without rows.
    pub(crate) fn build(image: &Image) -> Option<Self> {
        let elf_rows = || {
            let mut rows = image.unwind_index_rows().ok()?;
            // Keep folded aliases for cover checks, but choose the
            // first FDE per start for the strictly ordered part index.
            rows.dedup_by_key(|row| row.0);
            (!rows.is_empty()).then_some(rows)
        };
        let unread = |error: anyhow::Error| Some(Self::Unread(format!("{error:#}")));
        let frames = |kind: fn(FrameRows) -> Self| match image.frame_rows() {
            Ok(rows) => rows.map(kind),
            Err(error) => unread(error),
        };
        let (format, architecture) = (&image.info.format, &image.info.architecture);
        match (format.as_str(), architecture.as_str()) {
            ("elf", "x86_64") => match elf_rows() {
                // No answer here is a cancelled read, not a missing index.
                Some(rows) => ElfRows::read(image, rows).map(Self::Elf),
                None => frames(Self::ElfLater),
            },
            ("pe", "x86_64") => PeRows::read(image).map(Self::Pe),
            ("macho", "x86_64") => match image.macho_exception_rows() {
                Ok(rows) => rows.map(Self::Macho),
                Err(error) => unread(error),
            },
            ("elf", "arm") => match image.arm_exidx_rows() {
                Ok(Some(rows)) => Some(Self::ArmExidx(rows)),
                // The older ABI of 32-bit ARM Linux used frame descriptions.
                Ok(None) => frames(Self::ElfTables),
                Err(error) => unread(error),
            },
            _ if has_tables_only(format, architecture) => frames(Self::ElfTables),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn entry(&self, image: &Image, entry: u64) -> Option<UnwindEntry> {
        self.entry_for(image, entry, true)
    }

    /// See `CalleeSource::unwind_entry_for`.
    #[cfg(test)]
    pub(crate) fn entry_for(
        &self,
        image: &Image,
        entry: u64,
        x64_evidence: bool,
    ) -> Option<UnwindEntry> {
        self.entry_with(image, entry, x64_evidence, false)
    }

    /// See `CalleeSource::unwind_entry_with`.
    pub(crate) fn entry_with(
        &self,
        image: &Image,
        entry: u64,
        x64_evidence: bool,
        branch_owner: bool,
    ) -> Option<UnwindEntry> {
        match self {
            Self::Elf(rows) => elf_entry(rows, image, entry, x64_evidence, branch_owner),
            Self::Pe(rows) => rows.entry(image, entry),
            _ if image.info.format == "elf" && image.info.architecture == "x86_64" => None,
            _ => self.table(image, entry),
        }
    }

    /// See `CalleeSource::unwind_entry_later`.
    pub(crate) fn later(&self, image: &Image, entry: u64) -> Option<UnwindEntry> {
        match self {
            Self::Elf(_) | Self::Pe(_) => None,
            Self::Macho(rows) => macho_table(rows, image, entry, true),
            _ => self.table(image, entry),
        }
    }

    /// What the exception table of the function at `entry` says, for an image
    /// whose tables alone are read.
    fn table(&self, image: &Image, entry: u64) -> Option<UnwindEntry> {
        match self {
            Self::Elf(_) | Self::Pe(_) => None,
            Self::ElfTables(rows) | Self::ElfLater(rows) => frame_table(rows, image, entry),
            Self::ArmExidx(rows) => arm_table(rows, image, entry),
            Self::Macho(rows) => macho_table(rows, image, entry, false),
            Self::Unread(reason) => Some(unread_entry(entry, entry, None, reason)),
        }
    }

    /// See `CalleeSource::saved_vector_registers`: the XMM registers the
    /// unwind codes of the PE32+ exception directory entry that starts at
    /// `entry` save, `None` for an ELF image, a function no entry starts
    /// at, an entry whose unwind data is another entry's, or codes that do
    /// not decode.
    pub(crate) fn saved_vector_registers(&self, image: &Image, entry: u64) -> Option<u16> {
        match self {
            Self::Pe(rows) => rows.saved_vector_registers(image, entry),
            _ => None,
        }
    }

    /// See `CalleeSource::unwind_owner`.
    pub(crate) fn owner(&self, _image: &Image, address: u64) -> Option<OwnerRow> {
        let Self::Elf(elf) = self else {
            return None;
        };
        let (index, start, fde) = elf.row_at(address)?;
        let (length, flags) = elf.facts[index];
        let end = start.saturating_add(u64::from(length));
        (flags & (ROW_READ | ROW_PART) == ROW_READ && address < end).then_some(OwnerRow {
            start,
            end,
            record: fde,
        })
    }
}

/// Whether the exception tables of an image's functions are read, and
/// nothing else of its unwind rows. x86-64 ELF and PE images have rules of
/// their own.
pub(crate) fn has_tables_only(format: &str, architecture: &str) -> bool {
    match format {
        "elf" => architecture != "x86_64",
        "macho" => architecture == "x86_64",
        _ => false,
    }
}

const FDE_UNREAD: &str = "the function's frame description entry does not read";

/// The start of an exception table or of its record that did not read.
fn unread_entry(entry: u64, end: u64, record: Option<u64>, reason: &str) -> UnwindEntry {
    UnwindEntry {
        start: entry,
        end,
        record,
        record_file_offset: None,
        record_kind: None,
        part: None,
        exceptions: Some(ExceptionTable {
            lsda: None,
            lsda_file_offset: None,
            unread: Some(reason.to_owned()),
            pads: Vec::new(),
            rows: 0,
            stopped_at: None,
            split_header: false,
        }),
    }
}

/// What the exception table `lsda` of the function at `region` says, named by
/// `record`; `None` when it names no landing pad.
fn table_entry(
    image: &Image,
    region: std::ops::Range<u64>,
    record: u64,
    record_kind: Option<RecordKind>,
    lsda: Result<u64, &'static str>,
    layout: Layout,
) -> Option<UnwindEntry> {
    let exceptions = exception_table(None, image, lsda, region.clone(), layout, false);
    let speaks = exceptions.unread.is_some()
        || !exceptions.pads.is_empty()
        || exceptions.stopped_at.is_some();
    speaks.then(|| UnwindEntry {
        start: region.start,
        end: region.end,
        record: Some(record),
        record_file_offset: file_offset(image, record),
        record_kind,
        part: None,
        exceptions: Some(exceptions),
    })
}

/// What the exception table of the function at `entry` says. `None` for one
/// without a row of its own, without a table and without a landing pad. An
/// FDE that does not read may name a table, so it is reported as one unread,
/// and so is a function without a row where some record of the section does
/// not say whose it is.
fn frame_table(frames: &FrameRows, image: &Image, entry: u64) -> Option<UnwindEntry> {
    let FrameRows {
        rows,
        unread,
        layout,
    } = frames;
    let Ok(index) = rows.binary_search_by_key(&entry, |row| row.0) else {
        return (*unread > 0).then(|| {
            let reason = format!(
                "{unread} frame description{} of the file {} not read, and may be this function's",
                if *unread == 1 { "" } else { "s" },
                if *unread == 1 { "does" } else { "do" },
            );
            unread_entry(entry, entry, None, &reason)
        });
    };
    let fde = rows[index].1;
    let description =
        unwind_fragments::describe_table(entry, fde, *layout, |at, limit| read(image, at, limit));
    let (end, lsda) = match description {
        Some(description) => (description.end, description.lsda?),
        None => (
            rows.get(index + 1).map_or(entry, |next| next.0),
            Err(FDE_UNREAD),
        ),
    };
    table_entry(image, entry..end, fde, None, lsda, *layout)
}

/// Why the exception table `listed` of a compact-unwind index is not known to
/// be that of the function its `row` leaves to a frame description: libunwind
/// takes the table from there alone.
fn macho_tables_differ(
    frames: Option<&FrameRows>,
    image: &Image,
    row: &crate::macho_unwind::Row,
    listed: u64,
) -> Option<&'static str> {
    let described = frames
        .and_then(|frames| {
            let at = frames.rows.binary_search_by_key(&row.start, |row| row.0);
            Some((frames, frames.rows[at.ok()?].1))
        })
        .map(|(frames, fde)| {
            unwind_fragments::describe_table(row.start, fde, frames.layout, |at, limit| {
                read(image, at, limit)
            })
        });
    match described {
        // The row's own flag is a statement of the index.
        None | Some(None) if row.flagged => None,
        None => Some(crate::macho_unwind::NO_FRAME_DESCRIPTION),
        Some(None) => Some(FDE_UNREAD),
        Some(Some(description)) => match description.lsda {
            Some(Ok(table)) if table == listed => None,
            Some(Ok(_)) => Some(crate::macho_unwind::FRAME_NAMES_ANOTHER),
            Some(Err(reason)) => Some(reason),
            None => Some(crate::macho_unwind::FRAME_NAMES_NONE),
        },
    }
}

/// What the compact-unwind index of an x86-64 Mach-O image, or the frame
/// description it leaves the function to, says about the function at `entry`.
/// With `compared`, a table that both name has to be the same one.
fn macho_table(
    rows: &crate::image::MachoExceptionRows,
    image: &Image,
    entry: u64,
    compared: bool,
) -> Option<UnwindEntry> {
    let mut index_unread = None;
    let row = match &rows.compact {
        Ok(rows) => rows.as_deref().and_then(|rows| {
            let index = rows.binary_search_by_key(&entry, |row| row.start).ok()?;
            Some(rows[index])
        }),
        Err(reason) => {
            index_unread = Some(format!(
                "the file's compact unwind index does not read: {reason}"
            ));
            None
        }
    };
    if let Some(row) = row.filter(|row| !row.framed || row.table.is_some()) {
        let Some((descriptor, lsda)) = row.table else {
            let reason = "its compact unwind row has one and the index does not list it";
            return row
                .unlisted
                .then(|| unread_entry(entry, row.end, None, reason));
        };
        let frames = rows.frames.as_ref().ok().and_then(Option::as_ref);
        if compared
            && row.in_frames
            && let Some(reason) = macho_tables_differ(frames, image, &row, lsda)
        {
            return Some(unread_entry(entry, row.end, Some(descriptor), reason));
        }
        return table_entry(
            image,
            entry..row.end,
            descriptor,
            Some(RecordKind::CompactUnwind),
            Ok(lsda),
            Layout::LE64,
        );
    }
    let frames = match &rows.frames {
        Ok(frames) => frames.as_ref(),
        Err(reason) => {
            let reason = format!("the file's frame descriptions do not read: {reason}");
            // The index says that the function has one.
            return (index_unread.is_some() || row.is_some_and(|row| row.in_frames))
                .then(|| unread_entry(entry, entry, None, &reason));
        }
    };
    let found = frames.filter(|frames| {
        frames.unread > 0
            || frames
                .rows
                .binary_search_by_key(&entry, |row| row.0)
                .is_ok()
    });
    match found {
        Some(frames) => frame_table(frames, image, entry),
        None => match index_unread {
            Some(reason) => Some(unread_entry(entry, entry, None, &reason)),
            None => row.filter(|row| row.in_frames).map(|row| {
                let reason = "the frame description its compact unwind row refers to was not found";
                unread_entry(entry, row.end, None, reason)
            }),
        },
    }
}

/// What the exception index of a 32-bit ARM image says about the function at
/// `entry` (Exception Handling ABI for the Arm Architecture).
fn arm_table(rows: &[(u64, u64)], image: &Image, entry: u64) -> Option<UnwindEntry> {
    const CANT_UNWIND: u32 = 1;
    let layout = image.frame_layout()?;
    // Of several rows for one start the last one covers its code.
    let next = rows.partition_point(|row| row.0 <= entry);
    let (start, at) = *rows.get(next.checked_sub(1)?)?;
    if start != entry {
        return None;
    }
    let end = rows.get(next).map_or_else(
        || {
            let segments = image.info.segments.iter();
            let mut ends = segments.map(|segment| (segment.address, segment.memory_size));
            ends.find(|&(address, size)| entry.wrapping_sub(address) < size)
                .map_or(entry, |(address, size)| address.saturating_add(size))
        },
        |row| row.0,
    );
    let kind = Some(RecordKind::ArmExidx);
    let word = |at: u64| layout.u32(&read(image, at, 4)?);
    let unread = |reason: &'static str| {
        let mut entry = unread_entry(entry, end, Some(at), reason);
        entry.record_file_offset = file_offset(image, at);
        entry.record_kind = kind;
        Some(entry)
    };
    let Some(content) = word(at + 4) else {
        return unread("the row of the exception index does not read");
    };
    // Unwinding stops here, or the row itself holds the unwind instructions
    // of a function without handlers.
    if content == CANT_UNWIND || content & 0x8000_0000 != 0 {
        return None;
    }
    let table = unwind_fragments::prel31(content, at + 4);
    let Some(first) = word(table) else {
        return unread("the exception table entry is not in mapped bytes");
    };
    if first & 0x8000_0000 != 0 {
        // A personality routine of the ABI: the unwind instructions, then the
        // ABI's own descriptors up to a zero word.
        let more = match first >> 24 & 0x0f {
            0 => 0,
            1 | 2 => first >> 16 & 0xff,
            _ => return unread("the exception table entry names a reserved personality routine"),
        };
        return match word(table + 4 + 4 * u64::from(more)) {
            Some(0) => None,
            Some(_) => unread("its handlers are in the ARM ABI's own descriptors"),
            None => unread("the exception table entry runs past mapped bytes"),
        };
    }
    // The C++ personality routine: its address, the count of further words of
    // unwind instructions in the top byte, and the table behind them.
    let Some(instructions) = word(table + 4) else {
        return unread("the exception table entry runs past mapped bytes");
    };
    let lsda = table + 8 + 4 * u64::from(instructions >> 24);
    table_entry(image, entry..end, at, kind, Ok(lsda), layout)
}

fn elf_entry(
    elf: &ElfRows,
    image: &Image,
    entry: u64,
    x64_evidence: bool,
    branch_owner: bool,
) -> Option<UnwindEntry> {
    let (index, start, fde) = elf.row_at(entry)?;
    // Only a part or a row with an exception table has anything to say.
    if start != entry || elf.facts[index].1 & (ROW_PART | ROW_LSDA) == 0 {
        return None;
    }
    let description = unwind_fragments::describe(start, fde, |at, limit| read(image, at, limit))?;
    let part = description.mid_frame.map(|rule| {
        let owner = elf.pad_owner(image, start..description.end, x64_evidence);
        let branch = branch_owner.then(|| elf.branch_owner(image, index));
        PartEvidence::ElfMidFrame {
            rule,
            pad_owner: owner.ok().flatten(),
            pad_owner_unread: owner.err().map(str::to_owned),
            branch_owner: branch
                .as_ref()
                .and_then(|branch| branch.as_ref().ok().copied().flatten()),
            branch_owner_unread: branch.and_then(Result::err),
        }
    });
    let exceptions = description
        .lsda
        .map(|lsda| {
            let region = start..description.end;
            exception_table(Some(elf), image, lsda, region, Layout::LE64, x64_evidence)
        })
        .filter(|table| {
            table.unread.is_some()
                || !table.pads.is_empty()
                || (table.stopped_at.is_some() && !table.split_header)
        });
    if part.is_none() && exceptions.is_none() {
        return None;
    }
    Some(UnwindEntry {
        start,
        end: description.end,
        record: Some(fde),
        record_file_offset: file_offset(image, fde),
        record_kind: None,
        part,
        exceptions,
    })
}

fn owner_limit(reason: &str) -> bool {
    matches!(
        reason,
        OWNER_CANCELLED | OWNER_READ_LIMIT | unwind_fragments::LSDA_WORK_LIMIT
    )
}

/// The LPStart probe is already in `bytes`. Grow by reading only the
/// missing suffix, charging mapped bytes and each parse attempt. Keep
/// the prefix on an error so LPStart can still constrain the affected parts.
fn read_owner_lsda(
    elf: &ElfRows,
    image: &Image,
    address: u64,
    region: std::ops::Range<u64>,
    bytes: &mut Vec<u8>,
    read_bytes: &mut usize,
    steps: &mut usize,
) -> Result<(unwind_fragments::Lsda, bool), &'static str> {
    let mut target = OWNER_FIRST_READ;
    loop {
        if super::cancel::requested() {
            return Err(OWNER_CANCELLED);
        }
        let want = (target - bytes.len()).min(*read_bytes);
        if want == 0 {
            return Err(OWNER_READ_LIMIT);
        }
        let start = address
            .checked_add(bytes.len() as u64)
            .ok_or(OWNER_TABLE_STOP)?;
        let next = read_up_to(image, start, want);
        *read_bytes -= next.len();
        bytes.extend_from_slice(&next);
        // An action used only by the cold part can lie beyond a prefix
        // sufficient for every hot row. Retry both headers together.
        let parsed =
            unwind_fragments::parse_lsda(bytes, address, region.clone(), Layout::LE64, steps)
                .and_then(|table| {
                    let split = split_header(elf, image, &table, bytes, address, steps, true)?;
                    Ok((table, split))
                });
        match parsed {
            Ok(result) => return Ok(result),
            Err(reason)
                if owner_limit(reason)
                    || matches!(
                        reason,
                        unwind_fragments::LSDA_BYTE_LIMIT
                            | unwind_fragments::LSDA_ROW_LIMIT
                            | unwind_fragments::LSDA_CHAIN_LIMIT
                    )
                    || next.len() < want
                    || target == unwind_fragments::MAX_LSDA_BYTES
                    || reason.starts_with("unsupported ") =>
            {
                return Err(reason);
            }
            Err(_) if *steps == 0 => return Err(unwind_fragments::LSDA_WORK_LIMIT),
            Err(_) => target = (target * 2).min(unwind_fragments::MAX_LSDA_BYTES),
        }
    }
}

/// Read one chunk first, then up to the per-table bound. Charge both
/// attempts against the scan even if neither decodes.
fn read_lsda(
    image: &Image,
    address: u64,
    region: std::ops::Range<u64>,
    layout: Layout,
    read_bytes: &mut usize,
    steps: &mut usize,
) -> Result<(unwind_fragments::Lsda, Vec<u8>), &'static str> {
    let mut budgeted_read = |limit| -> Result<Vec<u8>, &'static str> {
        *read_bytes = read_bytes.checked_sub(limit).ok_or(OWNER_READ_LIMIT)?;
        Ok(read_up_to(image, address, limit))
    };
    let mut bytes = budgeted_read(READ_CHUNK)?;
    if bytes.is_empty() {
        return Err("the exception table is not in mapped bytes");
    }
    let mut parsed = unwind_fragments::parse_lsda(&bytes, address, region.clone(), layout, steps);
    if parsed.is_err() && bytes.len() == READ_CHUNK {
        if *steps == 0 {
            return Err(unwind_fragments::LSDA_WORK_LIMIT);
        }
        bytes = budgeted_read(unwind_fragments::MAX_LSDA_BYTES)?;
        parsed = unwind_fragments::parse_lsda(&bytes, address, region, layout, steps);
    }
    Ok((parsed?, bytes))
}

/// Every landing pad of the exception table at `table`, in address order, for
/// a function whose unwind row covers `region`. An error where not all of them
/// are known to be code of the function: the table does not read, or the
/// reader stops before its end, or a pad lies outside the region.
pub(crate) fn all_landing_pads(
    image: &Image,
    table: u64,
    region: std::ops::Range<u64>,
) -> Result<Box<[u64]>, &'static str> {
    let (mut read_bytes, mut steps) = (MAX_OWNER_LSDA_BYTES, MAX_OWNER_STEPS);
    let (table, _) = read_lsda(
        image,
        table,
        region.clone(),
        Layout::LE64,
        &mut read_bytes,
        &mut steps,
    )?;
    if table.stopped_at.is_some() {
        return Err(OWNER_TABLE_STOP);
    }
    let mut pads: Vec<u64> = table
        .rows
        .iter()
        .filter_map(|row| row.landing_pad)
        .collect();
    pads.sort_unstable();
    pads.dedup();
    if pads.iter().all(|pad| region.contains(pad)) {
        Ok(pads.into())
    } else {
        Err("a landing pad lies outside the function")
    }
}

/// LLVM can include a cold part's header in the declared call-site span.
/// Require the cold FDE to point to that very header and both tables to
/// agree on LPStart and the start of the shared action table.
fn split_header(
    elf: &ElfRows,
    image: &Image,
    table: &unwind_fragments::Lsda,
    bytes: &[u8],
    address: u64,
    steps: &mut usize,
    x64_evidence: bool,
) -> Result<bool, &'static str> {
    let Some(offset) = table.stopped_at else {
        return Ok(false);
    };
    let header = address.checked_add(offset as u64).ok_or(OWNER_TABLE_STOP)?;
    let region = if x64_evidence {
        // LLVM can keep pads in the hot row. Locate the cold FDE by its
        // actual LSDA pointer instead of treating LPStart as its address.
        let first = elf.part_headers.partition_point(|&(at, _)| at < header);
        let Some(&(at, index)) = elf.part_headers.get(first) else {
            return Ok(false);
        };
        if at != header
            || elf
                .part_headers
                .get(first + 1)
                .is_some_and(|&(next, _)| next == header)
        {
            return Ok(false);
        }
        let begin = elf.rows[index].0;
        begin..begin.saturating_add(u64::from(elf.facts[index].0))
    } else {
        let Some((index, begin, fde)) = elf.row_at(table.landing_pad_base) else {
            return Ok(false);
        };
        if begin != table.landing_pad_base || elf.facts[index].1 & ROW_PART == 0 {
            return Ok(false);
        }
        let cold = unwind_fragments::describe(begin, fde, |at, limit| read(image, at, limit))
            .ok_or(OWNER_FDE_UNREAD)?;
        if cold.lsda != Some(Ok(header)) {
            return Ok(false);
        }
        begin..cold.end
    };
    let other = unwind_fragments::parse_lsda(
        bytes.get(offset..).ok_or(OWNER_TABLE_STOP)?,
        header,
        region,
        Layout::LE64,
        steps,
    )?;
    Ok(other.landing_pad_base == table.landing_pad_base
        && offset.checked_add(other.actions_start) == Some(table.actions_start))
}

/// The exception table the FDE names, read as `unwind_fragments::parse_lsda`
/// reads it: first the bytes of one read, then up to its bound when the
/// table runs past them. `elf` has the rows that tell the header of a split
/// part from a damaged table.
fn exception_table(
    elf: Option<&ElfRows>,
    image: &Image,
    lsda: Result<u64, &'static str>,
    region: std::ops::Range<u64>,
    layout: Layout,
    x64_evidence: bool,
) -> ExceptionTable {
    let unread = |lsda: Option<u64>, reason: &str| ExceptionTable {
        lsda,
        lsda_file_offset: lsda.and_then(|address| file_offset(image, address)),
        unread: Some(reason.to_owned()),
        pads: Vec::new(),
        rows: 0,
        stopped_at: None,
        split_header: false,
    };
    let address = match lsda {
        Ok(address) => address,
        Err(reason) => return unread(None, reason),
    };
    let mut read_bytes = MAX_OWNER_LSDA_BYTES;
    let mut steps = MAX_OWNER_STEPS;
    let (table, bytes) =
        match read_lsda(image, address, region, layout, &mut read_bytes, &mut steps) {
            Ok(table) => table,
            Err(reason) => return unread(Some(address), reason),
        };
    let mut pads: BTreeMap<u64, LandingPad> = BTreeMap::new();
    let mut rows = 0_u32;
    for row in &table.rows {
        let Some(pad) = row.landing_pad else {
            continue;
        };
        rows = rows.saturating_add(1);
        let entry = pads.entry(pad).or_insert_with(|| LandingPad {
            address: pad,
            sites: Vec::new(),
            more_sites: 0,
            cleanup: false,
            catches: 0,
            catch_all: false,
            filters: 0,
        });
        if entry.sites.len() < MAX_SITES {
            entry.sites.push((row.protected_start, row.protected_end));
        } else {
            entry.more_sites = entry.more_sites.saturating_add(1);
        }
        let LsdaActions {
            cleanup,
            catches,
            catch_all,
            filters,
        } = row.actions;
        entry.cleanup |= cleanup;
        entry.catch_all |= catch_all;
        entry.catches = entry.catches.max(catches);
        entry.filters = entry.filters.max(filters);
    }
    let stopped_at = match table.stopped_at {
        Some(offset) => match address.checked_add(offset as u64) {
            Some(at) => Some(at),
            None => return unread(Some(address), "the exception table's address overflows"),
        },
        None => None,
    };
    ExceptionTable {
        lsda: Some(address),
        lsda_file_offset: file_offset(image, address),
        unread: None,
        pads: pads.into_values().collect(),
        rows,
        stopped_at,
        split_header: elf.is_some_and(|elf| {
            split_header(
                elf,
                image,
                &table,
                &bytes,
                address,
                &mut steps,
                x64_evidence,
            )
            .unwrap_or(false)
        }),
    }
}

impl PeRows {
    fn read(image: &Image) -> Option<Self> {
        let layout = image.pe64_layout()?;
        let directory = layout.exception_directory?;
        let size = directory.end.checked_sub(directory.start)?;
        if size < 12 || size > MAX_DIRECTORY_BYTES {
            return None;
        }
        let wanted = (size - size % 12) as usize;
        let bytes = read_up_to(image, directory.start, wanted);
        if bytes.len() != wanted {
            return None;
        }
        let mut rows: Vec<[u32; 3]> = bytes
            .chunks_exact(12)
            .map(|row| {
                let word = |at: usize| u32::from_le_bytes(row[at..at + 4].try_into().unwrap());
                [word(0), word(4), word(8)]
            })
            .collect();
        let in_file_order = rows.windows(2).all(|pair| pair[0][0] < pair[1][0]);
        if !in_file_order {
            // The loader sorts the directory by begin address; so does
            // the lookup here, and the entries' places no longer count.
            rows.sort_unstable_by_key(|row| row[0]);
        }
        Some(Self {
            image_base: layout.image_base,
            directory: directory.start,
            rows,
            in_file_order,
        })
    }

    /// The XMM registers the `UWOP_SAVE_XMM128` and `UWOP_SAVE_XMM128_FAR`
    /// codes of the entry starting at `entry` save (see
    /// [`UnwindIndex::saved_vector_registers`]).
    fn saved_vector_registers(&self, image: &Image, entry: u64) -> Option<u16> {
        let rva = u32::try_from(entry.checked_sub(self.image_base)?).ok()?;
        let index = self.rows.binary_search_by_key(&rva, |row| row[0]).ok()?;
        let [_, _, unwind] = self.rows[index];
        if unwind & 1 != 0 {
            return None;
        }
        let address = self.image_base.checked_add(u64::from(unwind))?;
        let header = read(image, address, 4)?;
        let &[version, _, count, _] = header.get(..4)? else {
            return None;
        };
        // Version 2 adds epilog codes whose slots this reading does not
        // count.
        if version & 7 != 1 {
            return None;
        }
        let bytes = usize::from(count) * 2;
        let codes = if bytes == 0 {
            Vec::new()
        } else {
            read(image, address.checked_add(4)?, bytes)?
        };
        if codes.len() < bytes {
            return None;
        }
        saved_xmm_codes(&codes)
    }

    fn entry(&self, image: &Image, entry: u64) -> Option<UnwindEntry> {
        let rva = u32::try_from(entry.checked_sub(self.image_base)?).ok()?;
        let index = self.rows.binary_search_by_key(&rva, |row| row[0]).ok()?;
        let [begin, end, unwind] = self.rows[index];
        if end <= begin {
            return None;
        }
        let address = |rva: u32| self.image_base.checked_add(u64::from(rva));
        // A low-bit link or the first CHAININFO flag is evidence even
        // when the rest of the header or the next record does not read.
        enum Link {
            Primary,
            Chained(Option<u32>),
        }
        let link = |data: u32| {
            if data & 1 != 0 {
                return Some(Link::Chained(Some(data & !1)));
            }
            let header = read(image, address(data)?, 4)?;
            if (header.first()? >> 3) & 4 == 0 {
                return (header.len() == 4).then_some(Link::Primary);
            }
            Some(Link::Chained(header.get(..4).and_then(|header| {
                let codes = (u32::from(header[2]) + 1) & !1;
                data.checked_add(4 + codes * 2)
            })))
        };
        let Link::Chained(first) = link(unwind)? else {
            return None;
        };
        let follow = || {
            let first = first?;
            let mut next = first;
            for links in 1..MAX_CHAIN {
                let record = read(image, address(next)?, 12)?;
                let record = record.get(..12)?;
                let word = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().unwrap());
                if word(0) == begin || word(4) <= word(0) {
                    return None;
                }
                match link(word(8))? {
                    Link::Primary => {
                        return Some(PartEvidence::PeChained {
                            unwind_info: address(unwind & !1)?,
                            chained_record: address(first)?,
                            primary_start: address(word(0))?,
                            primary_end: address(word(4))?,
                            links: links as u32,
                        });
                    }
                    Link::Chained(record) => next = record?,
                }
            }
            None
        };
        let part = follow().unwrap_or(PartEvidence::PeChainUnresolved {
            unwind_data: unwind,
        });
        let record = self
            .in_file_order
            .then(|| self.directory.checked_add(12 * index as u64))
            .flatten();
        Some(UnwindEntry {
            start: entry,
            end: address(end)?,
            record,
            record_file_offset: record.and_then(|record| file_offset(image, record)),
            record_kind: None,
            part: Some(part),
            exceptions: None,
        })
    }
}

/// The XMM registers an x64 `UNWIND_INFO`'s codes save, bit `i` for XMM
/// `i`: those of `UWOP_SAVE_XMM128` (two slots) and `UWOP_SAVE_XMM128_FAR`
/// (three), stepping over every other code by the slots it takes. `None`
/// when a code is unknown or runs past the array.
pub(crate) fn saved_xmm_codes(codes: &[u8]) -> Option<u16> {
    let slots = codes.len() / 2;
    let mut saved = 0u16;
    let mut at = 0usize;
    while at < slots {
        let operation = codes[at * 2 + 1];
        let (op, info) = (operation & 0xf, operation >> 4);
        let taken = match op {
            // UWOP_PUSH_NONVOL, UWOP_ALLOC_SMALL, UWOP_SET_FPREG,
            // UWOP_PUSH_MACHFRAME
            0 | 2 | 3 | 10 => 1,
            // UWOP_ALLOC_LARGE: a 16-bit or a 32-bit size
            1 if info == 0 => 2,
            1 if info == 1 => 3,
            // UWOP_SAVE_NONVOL, UWOP_SAVE_NONVOL_FAR
            4 => 2,
            5 => 3,
            // The old UWOP_SAVE_XMM: two slots; the old
            // UWOP_SAVE_XMM_FAR: three
            6 => 2,
            7 => 3,
            8 => {
                saved |= 1 << info;
                2
            }
            9 => {
                saved |= 1 << info;
                3
            }
            _ => return None,
        };
        at += taken;
    }
    (at == slots).then_some(saved)
}

/// What the layer adds to one function's output: header lines in front of
/// the text and the reasons the function is partial.
#[derive(Debug, Default)]
pub(super) struct Report {
    lines: Vec<String>,
    unknowns: Vec<(Option<u64>, String)>,
    /// The function is a part of another: its confidence is the lowest.
    part: bool,
    /// The landing pads of the function's exception table.
    pub(super) pads: Option<Pads>,
}

/// The report for `graph` under `profile`, from the image's answers;
/// `None` when the profile has no unwind-parts layer, the graph is of an
/// image whose rows are not read under it, or the tables say nothing the
/// text must account for.
pub(super) fn report(
    graph: &FunctionGraph,
    profile: &SemanticProfile,
    callees: &dyn CalleeSource,
) -> Option<Report> {
    let (format, architecture) = (graph.format.as_str(), graph.architecture.as_str());
    if (format, architecture) == ("macho", "aarch64") {
        return profile
            .has_outputs_027()
            .then(|| unread_arm64_table(graph))
            .flatten();
    }
    let later = profile.has_outputs_025_later();
    let read = architecture == "x86_64" && matches!(format, "elf" | "pe")
        || later && has_tables_only(format, architecture);
    if !read || !profile.has_unwind_parts() {
        return None;
    }
    let mut report = Report::default();
    let owners = profile.has_unwind_owners();
    let entry = if format == "macho" && profile.has_outputs_027() {
        callees.unwind_entry_later(graph.entry)
    } else if owners {
        callees.unwind_entry_with(graph.entry, profile.has_x64_call_evidence(), true)
    } else {
        callees.unwind_entry_for(graph.entry, profile.has_x64_call_evidence())
    };
    let entry = entry.or_else(|| {
        (later && (format, architecture) == ("elf", "x86_64"))
            .then(|| callees.unwind_entry_later(graph.entry))
            .flatten()
    });
    if let Some(entry) = entry.filter(|entry| entry.start == graph.entry) {
        from_unwind_entry(&mut report, &entry, graph, callees, owners);
    }
    if let Some((at, depth)) = x87_result(graph, later) {
        report.lines.push(format!(
            "{RESULT_NOTE}the return at 0x{at:x} leaves {depth} value{} on the x87 register stack: a long double result in st(0) under the System V x86-64 ABI, which this text does not show",
            if depth == 1 { "" } else { "s" }
        ));
        report.unknowns.push((
            Some(at),
            format!("the long double result the return at 0x{at:x} leaves in st(0) is not shown"),
        ));
    }
    (!report.lines.is_empty() || report.pads.is_some()).then_some(report)
}

/// The line for a Mach-O arm64 function whose exception table the graph
/// analysis did not follow. The graph's warning is the reason the function
/// is partial; the line tells a reader of the text alone what is missing.
fn unread_arm64_table(graph: &FunctionGraph) -> Option<Report> {
    let warned = |text: &str| graph.warnings.iter().any(|warning| warning == text);
    let reason = if warned(MACHO_TYPED_TABLE_WARNING) {
        "it names types of exceptions to catch, and its personality routine is not one that is known from a system library"
    } else if warned(MACHO_LONG_TABLE_WARNING) {
        "it has more call sites than are followed"
    } else {
        return None;
    };
    Some(Report {
        lines: vec![format!(
            "{TABLE_NOTE}{reason}; the code that runs when an exception is thrown is not shown"
        )],
        ..Report::default()
    })
}

/// What the unwind tables say of the function's start, into `report`.
/// `owners` is the unwind-owners rule set (profile bit 110).
fn from_unwind_entry(
    report: &mut Report,
    entry: &UnwindEntry,
    graph: &FunctionGraph,
    callees: &dyn CalleeSource,
    owners: bool,
) {
    match &entry.part {
        Some(PartEvidence::ElfMidFrame {
            rule,
            pad_owner,
            pad_owner_unread,
            branch_owner,
            branch_owner_unread,
        }) => {
            elf_part(
                report,
                entry,
                rule,
                *pad_owner,
                pad_owner_unread.as_deref(),
                owners.then_some(Branches {
                    owner: *branch_owner,
                    unread: branch_owner_unread.as_deref(),
                }),
                graph,
                callees,
            );
        }
        Some(PartEvidence::PeChainUnresolved { unwind_data }) => {
            report.lines.push(format!(
                "{PART_NOTE}chain not followed to a primary record, decompiled alone from 0x{:x}: partial",
                entry.start
            ));
            let evidence = if unwind_data & 1 != 0 {
                "the indirect record bit is set"
            } else {
                "its UNWIND_INFO has UNW_FLAG_CHAININFO"
            };
            report.lines.push(format!(
                "// observed: RUNTIME_FUNCTION 0x{:x}..0x{:x} has UnwindData 0x{unwind_data:x}, {evidence}",
                entry.start, entry.end
            ));
            report.unknowns.push((
                Some(entry.start),
                "unwind chain not followed to a primary record, entry frame unknown".to_owned(),
            ));
            report.part = true;
        }
        Some(PartEvidence::PeChained {
            unwind_info,
            chained_record,
            primary_start,
            primary_end,
            links,
        }) => {
            let owner = owner_name(*primary_start, callees);
            report.lines.push(format!(
                "{PART_NOTE}code split from the function at 0x{primary_start:x}{owner}, decompiled alone from 0x{:x}: partial, it runs in that function's frame",
                entry.start
            ));
            let place = match (entry.record, entry.record_file_offset) {
                (Some(record), Some(offset)) => {
                    format!(
                        " (exception directory entry at 0x{record:x}, file offset 0x{offset:x})"
                    )
                }
                (Some(record), None) => format!(" (exception directory entry at 0x{record:x})"),
                _ => String::new(),
            };
            // A low-bit link names the chained record directly. For
            // CHAININFO the record follows at least the four-byte header.
            let link = if unwind_info == chained_record {
                "has its indirect record bit set".to_owned()
            } else {
                format!("names UNWIND_INFO at 0x{unwind_info:x} with UNW_FLAG_CHAININFO")
            };
            report.lines.push(format!(
                "// observed: RUNTIME_FUNCTION 0x{:x}..0x{:x}{place} {link}; the chained RUNTIME_FUNCTION at 0x{chained_record:x} leads, in {links} link{}, to the primary RUNTIME_FUNCTION 0x{primary_start:x}..0x{primary_end:x}",
                entry.start,
                entry.end,
                if *links == 1 { "" } else { "s" },
            ));
            report.lines.push(
                "// inferred: it runs in that function's frame: what it reads before writing is that function's state, not arguments, and a parameter or result shown is such a value".to_owned(),
            );
            report.unknowns.push((
                Some(entry.start),
                format!(
                    "unwind part of the function at 0x{primary_start:x}: decompiled alone, its entry state is that function's frame, which this text does not show"
                ),
            ));
            report.part = true;
        }
        None => {}
    }
    if let Some(table) = &entry.exceptions {
        landing_pads(report, entry, table, graph);
    }
}

/// ` (name)` for a function the callee source names, else nothing.
fn owner_name(address: u64, callees: &dyn CalleeSource) -> String {
    callees
        .defined_name(address)
        .or_else(|| callees.name(address))
        .map_or_else(String::new, |name| format!(" ({name})"))
}

/// What the branch scan says of a part, under the unwind-owners rules
/// (profile bit 110).
#[derive(Debug, Clone, Copy)]
struct Branches<'a> {
    owner: Option<BranchOwner>,
    unread: Option<&'a str>,
}

/// Whether the code at `entry` is the lazy-binding header of a procedure
/// linkage table: `push [rip+a]; jmp [rip+a+8]` (the second and third GOT
/// words, System V x86-64 psABI) and nothing else. The header is entered
/// from the table's entries and continues in the dynamic linker; the FDE
/// that covers the table starts there with the frame those entries left
/// (`DW_CFA_def_cfa_offset 16`), which reads as a frame entered elsewhere,
/// but the header is a part of no function.
fn plt_header(entry: &UnwindEntry, graph: &FunctionGraph) -> bool {
    let mut records: Vec<_> = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .collect();
    records.sort_unstable_by_key(|record| record.address);
    let [push, jump] = records.as_slice() else {
        return false;
    };
    // The word a `rip`-relative operand names: the displacement counts
    // from the end of the instruction.
    let slot = |record: &crate::analysis::InstructionRecord, opcode: [u8; 2], bnd: bool| {
        let bytes = record.bytes.as_slice();
        let bytes = match bytes.strip_prefix(&[0xf2]) {
            Some(rest) if bnd => rest,
            _ => bytes,
        };
        let displacement: [u8; 4] = bytes.strip_prefix(&opcode)?.try_into().ok()?;
        record
            .address
            .checked_add(record.bytes.as_slice().len() as u64)?
            .checked_add_signed(i64::from(i32::from_le_bytes(displacement)))
    };
    let Some(pushed) = slot(push, [0xff, 0x35], false) else {
        return false;
    };
    push.address == entry.start
        && jump.address == push.address + 6
        && slot(jump, [0xff, 0x25], true) == pushed.checked_add(8)
}

#[allow(clippy::too_many_arguments)]
fn elf_part(
    report: &mut Report,
    entry: &UnwindEntry,
    rule: &str,
    pad_owner: Option<PadOwner>,
    pad_owner_unread: Option<&str>,
    branches: Option<Branches<'_>>,
    graph: &FunctionGraph,
    callees: &dyn CalleeSource,
) {
    if branches.is_some() && plt_header(entry, graph) {
        return;
    }
    let own = entry.start..entry.end;
    // The jumps by which the part leaves its row: the graph follows them
    // into the code of the function the part belongs to.
    let mut exits: BTreeMap<u64, u64> = BTreeMap::new();
    let mut exit_limit = false;
    'records: for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
        if !own.contains(&record.address) || record.flow == "call" {
            continue;
        }
        for &target in &record.successors {
            let full = exits.len() == MAX_EXITS;
            if !own.contains(&target)
                && let std::collections::btree_map::Entry::Vacant(exit) = exits.entry(target)
            {
                if full {
                    exit_limit = true;
                    break 'records;
                }
                exit.insert(record.address);
            }
        }
    }
    let mut owners: BTreeMap<u64, (OwnerRow, u64, u64)> = BTreeMap::new();
    // Under the unwind-owners rules, the jumps that enter another row at
    // its first instruction, as (jump, target): a tail call leaves the
    // part for another function and says nothing of the part's own.
    let mut tail_calls: Vec<(u64, u64)> = Vec::new();
    for (&target, &from) in &exits {
        if let Some(row) = callees.unwind_owner(target) {
            if branches.is_some() && row.start == target {
                tail_calls.push((from, target));
                continue;
            }
            owners.entry(row.start).or_insert((row, from, target));
        }
    }
    let fde = entry.record.unwrap_or_default();
    let place = entry
        .record_file_offset
        .map_or_else(String::new, |offset| format!(" (file offset 0x{offset:x})"));
    let observed_row = format!(
        "// observed: the FDE at 0x{fde:x}{place} covers 0x{:x}..0x{:x} and specifies {rule} at entry",
        entry.start, entry.end
    );
    // The function the part belongs to: the one row its jumps reach, or
    // the one row whose exception table names a landing pad inside it;
    // both when both say the same. Under the unwind-owners rules also the
    // one function row whose direct jumps enter it, which must agree with
    // the others where they name a row.
    let by_jump = match owners.values().collect::<Vec<_>>().as_slice() {
        [only] => Some(**only),
        _ => None,
    };
    let branch = branches.and_then(|branches| branches.owner);
    let branch_unread = branches.and_then(|branches| branches.unread);
    let disagrees = |start: u64| branch.is_some_and(|branch| branch.start != start);
    let owner = match (by_jump, pad_owner) {
        _ if pad_owner_unread.is_some() => None,
        // More exits than are read: the rows of the exits not read are
        // unknown, so the jumps out name no owner. The one function whose
        // jumps enter the part still does, when no exit read reaches
        // another function's row and no landing pad names another.
        _ if exit_limit => branch
            .filter(|branch| {
                branch_unread.is_none()
                    && owners.keys().all(|&start| start == branch.start)
                    && pad_owner.is_none_or(|pad| pad.start == branch.start)
            })
            .map(|branch| branch.start),
        (Some((row, _, _)), Some(pad)) if pad.start != row.start => None,
        (Some((row, _, _)), _) if disagrees(row.start) => None,
        (Some((row, _, _)), _) => Some(row.start),
        (None, Some(pad)) if owners.is_empty() && !disagrees(pad.start) => Some(pad.start),
        (None, None) if owners.is_empty() && branch_unread.is_none() => {
            branch.map(|branch| branch.start)
        }
        _ => None,
    };
    let Some(owner) = owner else {
        report.lines.push(format!(
            "{PART_NOTE}code split from a function this text does not identify, decompiled alone from 0x{:x}: partial, it runs in that function's frame",
            entry.start
        ));
        report.lines.push(observed_row);
        let mut why = Vec::new();
        if exit_limit {
            why.push(format!(
                "the exit limit of {MAX_EXITS} distinct jump targets was exceeded"
            ));
        } else if owners.is_empty() && !tail_calls.is_empty() {
            why.push(format!(
                "its jumps out enter other unwind rows only at their first instruction, as a tail call does ({})",
                listed(tail_calls.iter(), |(from, target)| format!(
                    "0x{from:x} to 0x{target:x}"
                ))
            ));
        } else if owners.is_empty() {
            why.push(
                "no jump out of the part reaches an unwind row of another function".to_owned(),
            );
        } else {
            why.push(format!(
                "jumps out of the part reach the unwind rows of {}",
                listed(owners.keys(), |start| format!("0x{start:x}"))
            ));
        }
        match (pad_owner_unread, pad_owner) {
            (Some(reason), _) => {
                why.push(reason.to_owned());
                report.unknowns.push((Some(entry.start), reason.to_owned()));
            }
            (None, Some(pad)) => why.push(format!(
                "the exception table of the row 0x{:x} names a landing pad in it",
                pad.start
            )),
            (None, None) => {
                why.push("no other row's exception table names a landing pad in it".to_owned())
            }
        }
        if branches.is_some() {
            match (branch_unread, branch) {
                (Some(reason), _) => why.push(reason.to_owned()),
                (None, Some(branch)) => why.push(format!(
                    "the direct jumps into it lie in the unwind row 0x{:x} (0x{:x} to 0x{:x})",
                    branch.start, branch.from, branch.target
                )),
                (None, None) => {
                    why.push("no direct jump from another unwind row enters it".to_owned())
                }
            }
        }
        report
            .lines
            .push(format!("// not identified: {}", why.join("; ")));
        report.lines.push(
            "// inferred: it runs in another function's frame: what it reads before writing is that function's state, not arguments".to_owned(),
        );
        report.unknowns.push((
            Some(entry.start),
            "unwind part of a function not identified: decompiled alone, its entry state is that function's frame, which this text does not show".to_owned(),
        ));
        report.part = true;
        return;
    };
    let name = owner_name(owner, callees);
    report.lines.push(format!(
        "{PART_NOTE}code split from the function at 0x{owner:x}{name}, decompiled alone from 0x{:x}: partial, it runs in that function's frame",
        entry.start
    ));
    report.lines.push(observed_row);
    if let Some((row, from, target)) = by_jump {
        report.lines.push(format!(
            "// observed: the jump at 0x{from:x} to 0x{target:x} leaves it for the unwind row 0x{:x}..0x{:x} (FDE at 0x{:x})",
            row.start, row.end, row.record
        ));
    }
    if exit_limit {
        report.lines.push(format!(
            "// observed: it leaves by more than {MAX_EXITS} distinct jump targets; the first {MAX_EXITS} reach no other function's unwind row, the rest were not read"
        ));
    }
    if let Some(pad) = pad_owner {
        report.lines.push(format!(
            "// observed: the exception table at 0x{:x} of the unwind row 0x{:x}..0x{:x} (FDE at 0x{:x}) names 0x{:x}, inside this part, as a landing pad",
            pad.lsda, pad.start, pad.end, pad.record, pad.pad
        ));
    }
    if let Some(branch) = branch {
        report.lines.push(format!(
            "// observed: the direct jumps into it ({}, the first at 0x{:x} to 0x{:x}) all lie in the unwind row 0x{:x}..0x{:x} (FDE at 0x{:x})",
            branch.jumps, branch.from, branch.target, branch.start, branch.end, branch.record
        ));
    }
    report.lines.push(format!(
        "// inferred: it belongs to the function at 0x{owner:x} and runs in its frame: what it reads before writing is that function's state, not arguments{}",
        if by_jump.is_some() {
            "; code past the jump is that function's"
        } else {
            ""
        }
    ));
    report.unknowns.push((
        Some(entry.start),
        format!(
            "unwind part of the function at 0x{owner:x}: decompiled alone, its entry state is that function's frame, which this text does not show"
        ),
    ));
    report.part = true;
}

/// The landing pads of one function's exception table, for the text: the
/// lines and the reason that need to know which pads the pipeline showed
/// after the body are made by [`apply`].
#[derive(Debug)]
pub(super) struct Pads {
    /// The function's own row.
    own: std::ops::Range<u64>,
    pads: Vec<LandingPad>,
    /// The pads whose address is an instruction of the function's graph.
    in_graph: Vec<u64>,
    /// ` at 0x... (file offset 0x...)` of the table.
    at: String,
    /// The observed line of the table.
    observed: String,
    /// The architecture of the function.
    architecture: String,
}

/// The registers that hold the exception object, the selector and the stack
/// pointer when a landing pad is entered; `None` for an architecture whose
/// pads are not shown.
fn entry_registers(architecture: &str) -> Option<[&'static str; 3]> {
    match architecture {
        "x86_64" => Some(["rax", "edx", "rsp"]),
        "aarch64" => Some(["x0", "x1", "sp"]),
        _ => None,
    }
}

impl Pads {
    /// The pads to show after the body, at most [`MAX_PAD_ROUTINES`], in
    /// address order; none on an architecture whose pads are not shown.
    pub(super) fn to_show(&self) -> impl Iterator<Item = u64> + '_ {
        let shown = entry_registers(&self.architecture).map_or(0, |_| MAX_PAD_ROUTINES);
        self.pads.iter().take(shown).map(|pad| pad.address)
    }

    /// The pad's kind, and where its code is.
    fn item(&self, pad: &LandingPad) -> String {
        let mut item = format!("0x{:x} {}", pad.address, pad.kind());
        if self.in_graph.contains(&pad.address) {
            item.push_str(", its code shown in the body as ordinary flow");
        } else if !self.own.contains(&pad.address) {
            item.push_str(", outside this row");
        }
        item
    }

    /// The comment lines in front of a pad's routine.
    fn notes(&self, pad: &LandingPad) -> Vec<String> {
        let [object, selector, stack] = entry_registers(&self.architecture).unwrap_or_default();
        let sites = listed(pad.sites.iter(), |&(start, end)| {
            format!("0x{start:x}..0x{end:x}")
        });
        let more = if pad.more_sites > 0 {
            format!(" and {} more ranges", pad.more_sites)
        } else {
            String::new()
        };
        vec![
            format!(
                "{ROUTINE_NOTE}0x{:x}: code of this function that only the unwinder enters, shown as a routine of its own",
                pad.address
            ),
            format!(
                "// observed: the exception table{} names it for the calls in {sites}{more} ({})",
                self.at,
                pad.kind()
            ),
            format!(
                "// inferred: the unwinder enters it in this function's frame as the raising call left it, {object} = the exception object (struct _Unwind_Exception *), {selector} = the selector of the clause that matched (0 for a cleanup), as the C++ personality routine sets them; its {stack} is this frame's at that call, not the entry {stack} of the body"
            ),
        ]
    }
}

/// Landing pads shown after the body as routines of their own, at most.
const MAX_PAD_ROUTINES: usize = 16;
/// The first line in front of a landing pad's routine.
pub const ROUTINE_NOTE: &str = "// landing pad ";
/// The line that counts the landing pads shown after the body.
pub const SHOWN_NOTE: &str = "// landing pads shown after the body: ";

/// The bounds of the graph analysis of one landing pad's code.
pub(crate) const PAD_LIMITS: crate::analysis::Limits = crate::analysis::Limits {
    max_instructions: 4096,
    max_blocks: 512,
};

fn landing_pads(
    report: &mut Report,
    entry: &UnwindEntry,
    table: &ExceptionTable,
    graph: &FunctionGraph,
) {
    let record = match entry.record_kind {
        None => "FDE",
        Some(RecordKind::CompactUnwind) => "compact unwind descriptor",
        Some(RecordKind::ArmExidx) => "exception index row",
    };
    let row_name = if entry.record_kind.is_none() {
        "FDE"
    } else {
        "function"
    };
    let named_by = entry.record.map_or_else(String::new, |at| {
        format!(", named by the {record} at 0x{at:x}")
    });
    let at = match (table.lsda, table.lsda_file_offset) {
        (Some(lsda), Some(offset)) => format!(" at 0x{lsda:x} (file offset 0x{offset:x})"),
        (Some(lsda), None) => format!(" at 0x{lsda:x}"),
        _ => String::new(),
    };
    if let Some(reason) = &table.unread {
        report.lines.push(format!(
            "{TABLE_NOTE}the exception table{at}{named_by}: {reason}; landing pads it may name are not shown"
        ));
        report.unknowns.push((
            table.lsda,
            format!(
                "the exception table{at} was not read: {reason}; landing pads it may name are not shown"
            ),
        ));
        return;
    }
    if let Some(row) = table.stopped_at
        && !table.split_header
    {
        let reason = format!(
            "reading the exception table{at} stopped at 0x{row:x}, where a call-site range is outside the {row_name} or overlaps an earlier range. Further landing pads may be missing"
        );
        if table.pads.is_empty() {
            report.lines.push(format!("{TABLE_NOTE}{reason}"));
        }
        report.unknowns.push((Some(row), reason));
    }
    if table.pads.is_empty() {
        return;
    }
    let in_graph = table
        .pads
        .iter()
        .map(|pad| pad.address)
        .filter(|&pad| {
            graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .any(|record| record.address == pad)
        })
        .collect();
    let sites = listed_with_more(
        table.pads.iter().flat_map(|pad| {
            pad.sites
                .iter()
                .map(move |&(start, end)| (start, end, pad.address))
        }),
        table.pads.iter().map(|pad| u64::from(pad.more_sites)).sum(),
        |(start, end, pad)| format!("0x{start:x}..0x{end:x} to 0x{pad:x}"),
    );
    let stopped = table.stopped_at.map_or_else(String::new, |row| {
        format!(
            "; its rows end at 0x{row:x}, where a row lies outside the {row_name}'s range or before the row above it"
        )
    });
    let observed = format!(
        "// observed: the exception table{at}{named_by}, has {} call-site row{} with a landing pad: {sites}{stopped}",
        table.rows,
        if table.rows == 1 { "" } else { "s" },
    );
    report.pads = Some(Pads {
        own: entry.start..entry.end,
        pads: table.pads.clone(),
        in_graph,
        at,
        observed,
        architecture: graph.architecture.clone(),
    });
}

/// The first [`MAX_LISTED`] items, then how many more there are.
fn listed<T>(items: impl Iterator<Item = T>, show: impl Fn(T) -> String) -> String {
    listed_with_more(items, 0, show)
}

/// Include any items the reader already counted but did not keep.
fn listed_with_more<T>(
    items: impl Iterator<Item = T>,
    mut more: u64,
    show: impl Fn(T) -> String,
) -> String {
    let mut shown = Vec::new();
    for item in items {
        if shown.len() < MAX_LISTED {
            shown.push(show(item));
        } else {
            more += 1;
        }
    }
    let mut text = shown.join("; ");
    if more > 0 {
        text.push_str(&format!("; and {more} more"));
    }
    text
}

/// What became of one landing pad the pipeline was asked to show: the
/// decompilation of its routine, or why there is none.
pub(super) type PadRoutine = Result<Decompilation, String>;

/// Put the report into the output: the header in front of the text, the
/// landing pads' routines after it, each reason as an unknown, and the
/// lowest confidence for a part. `routines` holds what became of each pad
/// [`Pads::to_show`] named.
pub(super) fn apply(
    decompilation: &mut Decompilation,
    mut report: Report,
    mut routines: BTreeMap<u64, PadRoutine>,
) {
    let mut header = std::mem::take(&mut report.lines);
    let mut after = Vec::new();
    if let Some(pads) = report.pads.take() {
        // The routines that fit in the text, in address order.
        let mut lines = decompilation.lines.len() + header.len() + 2;
        let mut bytes: usize = decompilation
            .lines
            .iter()
            .map(|line| line.text.len() + 1)
            .sum::<usize>()
            + header.iter().map(|line| line.len() + 1).sum::<usize>()
            + pads.observed.len()
            + 2 * 512;
        let mut shown = Vec::new();
        let mut missing = Vec::new();
        for pad in &pads.pads {
            let routine = match routines.remove(&pad.address) {
                Some(Ok(routine)) => {
                    let notes = pads.notes(pad);
                    let added = notes.iter().map(|note| note.len() + 1).sum::<usize>()
                        + routine
                            .lines
                            .iter()
                            .map(|line| line.text.len() + 1)
                            .sum::<usize>();
                    let count = notes.len() + routine.lines.len();
                    if lines + count >= super::MAX_LINES || bytes + added >= super::MAX_TEXT_BYTES {
                        Err("the text would exceed the pseudocode limit".to_owned())
                    } else {
                        lines += count;
                        bytes += added;
                        Ok((notes, routine))
                    }
                }
                Some(Err(reason)) => Err(reason),
                None if entry_registers(&pads.architecture).is_none() => {
                    Err("not shown for this architecture".to_owned())
                }
                None => Err(format!(
                    "more than {MAX_PAD_ROUTINES} landing pads are not shown as routines"
                )),
            };
            match routine {
                Ok(routine) => shown.push((pad, routine)),
                Err(reason) => missing.push((pad, reason)),
            }
        }
        if !shown.is_empty() {
            header.push(format!(
                "{SHOWN_NOTE}{} ({}), routines of their own that the unwinder enters when a call in a guarded range raises",
                shown.len(),
                listed(shown.iter(), |(pad, _)| pads.item(pad))
            ));
        }
        if !missing.is_empty() {
            header.push(format!(
                "{PADS_NOTE}{} ({}), entered by the unwinder when a call in a guarded range raises; this text shows only the paths on which no call raises",
                missing.len(),
                listed(missing.iter(), |(pad, reason)| format!(
                    "{}: {reason}",
                    pads.item(pad)
                ))
            ));
        }
        header.push(pads.observed.clone());
        if !missing.is_empty() {
            report.unknowns.push((
                missing.first().map(|(pad, _)| pad.address),
                format!(
                    "{} landing pad{} not shown: code the unwinder enters when a call raises (the exception table{})",
                    missing.len(),
                    if missing.len() == 1 { "" } else { "s" },
                    pads.at
                ),
            ));
        }
        for (pad, (notes, routine)) in shown {
            let address = pad.address;
            after.extend(notes.into_iter().map(super::pe_catch::comment));
            let from = format!("sub_{address:x}");
            let to = format!("landing_pad_{address:x}");
            after.extend(routine.lines.into_iter().map(|mut line| {
                // The tokens index the routine's own provenance document,
                // which is not stored.
                line.tokens = Vec::new();
                if line.text.contains(&from) {
                    line.text = line.text.replace(&from, &to);
                }
                line
            }));
            if routine.status != super::DecompilationStatus::Complete && routine.unknowns.is_empty()
            {
                report
                    .unknowns
                    .push((Some(address), "landing pad routine is partial".to_owned()));
            }
            for unknown in routine.unknowns {
                report.unknowns.push((
                    unknown.address.or(Some(address)),
                    format!("in a landing pad: {}", unknown.reason),
                ));
            }
            decompilation.omitted_unknowns += routine.omitted_unknowns;
            if let (Some(total), Some(part)) =
                (decompilation.confidence.as_mut(), routine.confidence)
            {
                total.abi_assumed_calls += part.abi_assumed_calls;
                total.prototype_calls += part.prototype_calls;
                total.documented_arc_signature_calls += part.documented_arc_signature_calls;
                total.summary_calls += part.summary_calls;
                total.heuristic_arity_calls += part.heuristic_arity_calls;
                total.alias_assumptions += part.alias_assumptions;
                total.live_unknown_values += part.live_unknown_values;
                total.unstructured_edges += part.unstructured_edges;
                total.min = total.min.min(part.min);
            }
        }
    }
    let header: Vec<_> = header.into_iter().map(super::pe_catch::comment).collect();
    decompilation.lines.splice(0..0, header);
    decompilation.lines.extend(after);
    for (address, reason) in report.unknowns {
        decompilation.unknown(address, reason);
    }
    if report.part
        && let Some(confidence) = decompilation.confidence.as_mut()
    {
        confidence.min = Confidence::Low;
    }
}

/// The first line of a result the x87 register stack holds at a return.
pub const RESULT_NOTE: &str = "// result not shown: ";

/// The change one x86-64 instruction makes to the depth of the x87
/// register stack, from its bytes (Intel SDM vol. 2, the x87 opcode maps
/// D8 to DF): `Some(0)` for an instruction that is no x87 instruction,
/// `None` for one whose change this reader does not know (a state load or
/// reset), which leaves the depth unknown.
fn x87_change(bytes: &[u8]) -> Option<i32> {
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 => at += 1,
            0x40..=0x4f => at += 1,
            _ => break,
        }
    }
    let Some(&opcode) = bytes.get(at) else {
        return Some(0);
    };
    if !(0xd8..=0xdf).contains(&opcode) {
        return Some(0);
    }
    let modrm = *bytes.get(at + 1)?;
    let reg = (modrm >> 3) & 7;
    if modrm < 0xc0 {
        // Memory operands.
        return match (opcode, reg) {
            // fld m32/m64/m80, fild m16/m32/m64, fbld.
            (0xd9 | 0xdd, 0) | (0xdb, 0 | 5) | (0xdf, 0 | 4 | 5) => Some(1),
            // fstp m32/m64/m80, fisttp, fistp, fbstp, fcomp, ficomp.
            (0xd9, 3) | (0xdd, 1 | 3) | (0xdb, 1 | 3 | 7) | (0xdf, 1 | 3 | 6 | 7) => Some(-1),
            (0xd8 | 0xdc | 0xda | 0xde, 3) => Some(-1),
            // fldenv, frstor and fnsave load or reset the whole state.
            (0xd9, 4) | (0xdd, 4 | 6) => None,
            _ => Some(0),
        };
    }
    Some(match opcode {
        0xd8 | 0xdc => i32::from(reg == 3).wrapping_neg(), // fcomp st(i)
        0xd9 => match modrm {
            0xc0..=0xc7 | 0xe8..=0xee | 0xf2 | 0xf4 | 0xfb => 1, // fld st(i), constants, fptan, fxtract, fsincos
            0xf1 | 0xf3 | 0xf9 => -1,                            // fyl2x, fpatan, fyl2xp1
            _ => 0,
        },
        0xda => {
            if modrm == 0xe9 {
                -2 // fucompp
            } else {
                0
            }
        }
        0xdb => {
            if modrm == 0xe3 {
                return None; // fninit
            }
            0
        }
        0xdd => match modrm {
            0xd8..=0xdf | 0xe8..=0xef => -1, // fstp st(i), fucomp st(i)
            _ => 0,
        },
        0xde => {
            if modrm == 0xd9 {
                -2 // fcompp
            } else {
                -1 // faddp, fmulp, fsubp, fsubrp, fdivp, fdivrp
            }
        }
        _ => match modrm {
            // 0xdf: ffreep, fucomip, fcomip.
            0xc0..=0xc7 | 0xe8..=0xf7 => -1,
            _ => 0,
        },
    })
}

/// Where an x86-64 ELF function returns with values left on the x87
/// register stack: the System V ABI returns a `long double` in st(0) (and
/// a complex one in st(0) and st(1)); the lifter does not model the stack,
/// so the text shows no such result. Read from the graph's bytes for a
/// function with no call (whose callee could push a result of its own),
/// no indirect branch, and one depth on every path into each block;
/// `None` otherwise, and for a function whose returns leave the stack
/// empty.
fn x87_result(graph: &FunctionGraph, later: bool) -> Option<(u64, i32)> {
    if !(graph.format == "elf" || later && graph.format == "macho")
        || graph.architecture != "x86_64"
    {
        return None;
    }
    let records = || graph.blocks.iter().flat_map(|block| &block.instructions);
    // Most functions hold no x87 instruction: nothing else is read.
    if !records().any(|record| x87_change(record.bytes.as_slice()) != Some(0)) {
        return None;
    }
    if records().any(|record| {
        matches!(
            record.flow.as_str(),
            "call" | "indirect_call" | "indirect_branch"
        )
    }) {
        return None;
    }
    let blocks: std::collections::HashMap<u64, &crate::analysis::Block> = graph
        .blocks
        .iter()
        .map(|block| (block.start, block))
        .collect();
    let mut depth_at = std::collections::HashMap::from([(graph.entry, 0_i32)]);
    let mut work = vec![graph.entry];
    let mut found = None;
    while let Some(start) = work.pop() {
        let block = blocks.get(&start)?;
        let mut depth = depth_at[&start];
        for record in &block.instructions {
            depth += x87_change(record.bytes.as_slice())?;
            if !(0..=8).contains(&depth) {
                return None;
            }
            if record.flow == "return" && depth > 0 && found.is_none() {
                found = Some((record.address, depth));
            }
        }
        for &next in &block.successors {
            match depth_at.entry(next) {
                std::collections::hash_map::Entry::Occupied(known) => {
                    if *known.get() != depth {
                        return None;
                    }
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(depth);
                    work.push(next);
                }
            }
        }
    }
    found
}

/// What a decompile reply says of the layer's header in the first lines of
/// a text: the landing pads not shown and shown, and the part's owner.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    /// Landing pads the text does not show; `Some(None)` for a table that
    /// was not read.
    pub pads: Option<Option<usize>>,
    /// Landing pads shown after the body as routines of their own.
    pub shown: Option<usize>,
    /// The function a part belongs to; `Some(None)` when not identified.
    pub part_of: Option<Option<u64>>,
    /// The return that leaves a long double result on the x87 stack.
    pub x87_result: Option<u64>,
}

impl Header {
    /// Read the header from the lines of a text, in order.
    pub(crate) fn read<'a>(lines: impl Iterator<Item = &'a str>) -> Self {
        let mut found = Self::default();
        for line in lines {
            let line = line.trim_start();
            if !line.starts_with("//") {
                break;
            }
            let count = |rest: &str| rest.split(' ').next().and_then(|count| count.parse().ok());
            if let Some(rest) = line.strip_prefix(PADS_NOTE) {
                found.pads = Some(count(rest));
            } else if let Some(rest) = line.strip_prefix(SHOWN_NOTE) {
                found.shown = count(rest);
            } else if line.starts_with(TABLE_NOTE) {
                found.pads = Some(None);
            } else if let Some(rest) = line.strip_prefix(RESULT_NOTE) {
                found.x87_result = rest.strip_prefix("the return at 0x").and_then(|rest| {
                    let end = rest
                        .find(|c: char| !c.is_ascii_hexdigit())
                        .unwrap_or(rest.len());
                    u64::from_str_radix(&rest[..end], 16).ok()
                });
            } else if let Some(rest) = line.strip_prefix(PART_NOTE) {
                let owner = rest
                    .strip_prefix("code split from the function at 0x")
                    .and_then(|rest| {
                        let end = rest
                            .find(|c: char| !c.is_ascii_hexdigit())
                            .unwrap_or(rest.len());
                        u64::from_str_radix(&rest[..end], 16).ok()
                    });
                found.part_of = Some(owner);
            }
        }
        found
    }
}

#[cfg(test)]
#[path = "unwind_parts_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "unwind_owner_tests.rs"]
pub(crate) mod owner_tests;
