//! Structural decoding of the instruction array in a standard DEX code_item.
//! https://source.android.com/docs/core/runtime/dalvik-bytecode
//! https://source.android.com/docs/core/runtime/instruction-formats

use super::{
    DexCodeItem, DexCodePage, DexDefinedMethod, DexIssue, DexMethodLocator, DexStatus, MAX_ROWS,
    ReadResult, failure, located_method_code, method_code, read_u16, read_u32, unsupported,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub(crate) const COVERAGE: &str = "Linear instruction and payload boundaries, relative control and payload operands, and encoded table indexes. Branch destination boundaries, switch cases, index resolution, register verification, exception handlers, and bytecode semantics are unverified.";

#[derive(Debug, Clone, Serialize)]
pub struct DexInstructionPage {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub class_index: usize,
    pub method: Option<DexDefinedMethod>,
    pub code_item: Option<DexCodeItem>,
    pub instructions: Option<DexInstructionRows>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexInstructionRows {
    pub unit_start: usize,
    pub total_code_units: usize,
    pub next_unit_start: Option<usize>,
    pub items: Vec<DexInstruction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexInstruction {
    pub unit_offset: usize,
    pub file_offset: usize,
    pub code_units: usize,
    pub opcode_unit: u16,
    pub mnemonic: Cow<'static, str>,
    pub format: Cow<'static, str>,
    pub target: Option<DexTarget>,
    pub index: Option<DexOperandIndex>,
    pub prototype_index: Option<u16>,
    pub payload: Option<DexPayload>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DexTargetKind {
    Branch,
    PackedSwitchPayload,
    SparseSwitchPayload,
    ArrayDataPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexTarget {
    pub kind: DexTargetKind,
    pub relative_code_units: i32,
    pub unit_offset: usize,
    pub file_offset: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DexIndexKind {
    String,
    Type,
    Field,
    Method,
    Prototype,
    CallSite,
    MethodHandle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexOperandIndex {
    pub kind: DexIndexKind,
    pub value: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DexPayload {
    PackedSwitch { size: u16, first_key: i32 },
    SparseSwitch { size: u16 },
    ArrayData { element_width: u16, size: u32 },
}

/// Profiles v1 through v4 checked every array payload. Version 5 and the
/// current structural decoder check the width at each fill-array-data use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArrayWidthCheck {
    Payload,
    Reference,
}

/// Start a method at unit zero and continue using the returned unit offset.
/// A later offset is checked by scanning the prefix without retaining its rows.
pub fn method_instructions(
    bytes: &[u8],
    class_index: usize,
    method_index: u32,
    unit_start: usize,
    row_count: usize,
) -> DexInstructionPage {
    let (mut result, code) = open_method(
        bytes,
        method_code(bytes, class_index, method_index, 0, 0),
        ArrayWidthCheck::Reference,
    );
    if let Some(code) = code {
        let (rows, issue) = code.page(unit_start, row_count);
        result.instructions = rows;
        if let Some((status, issue)) = issue {
            result.status = status;
            result.issue = Some(issue);
        }
    }
    result
}

/// Streams a bounded instruction prefix, preserving the diagnostic at the first
/// undecodable unit or where the row budget is exhausted.
pub(crate) fn visit_method<E>(
    bytes: &[u8],
    class_index: usize,
    method_index: u32,
    width_check: ArrayWidthCheck,
    max_rows: usize,
    visit: impl FnMut(DexInstruction) -> Result<(), E>,
) -> Result<(DexInstructionPage, usize), E> {
    visit_code(
        bytes,
        method_code(bytes, class_index, method_index, 0, 0),
        width_check,
        max_rows,
        visit,
    )
}

pub(crate) fn visit_located_method<E>(
    bytes: &[u8],
    locator: &DexMethodLocator,
    width_check: ArrayWidthCheck,
    max_rows: usize,
    visit: impl FnMut(DexInstruction) -> Result<(), E>,
) -> Result<(DexInstructionPage, usize), E> {
    visit_code(
        bytes,
        located_method_code(bytes, locator),
        width_check,
        max_rows,
        visit,
    )
}

fn visit_code<E>(
    bytes: &[u8],
    raw: DexCodePage,
    width_check: ArrayWidthCheck,
    max_rows: usize,
    mut visit: impl FnMut(DexInstruction) -> Result<(), E>,
) -> Result<(DexInstructionPage, usize), E> {
    let (mut result, code) = open_method(bytes, raw, width_check);
    let Some(code) = code else {
        if let Some(method) = &result.method
            && result.issue.is_none()
        {
            let (status, issue) =
                unsupported(method.encoded_method_offset, "DEX method has no code item");
            result.status = status;
            result.issue = Some(issue);
        }
        return Ok((result, 0));
    };
    let mut cursor = 0;
    for _ in 0..max_rows {
        if cursor == code.units() {
            return Ok((result, cursor));
        }
        match code.decode(cursor) {
            Ok(row) => {
                cursor += row.code_units;
                visit(row)?;
            }
            Err((status, issue)) => {
                result.status = status;
                result.issue = Some(issue);
                return Ok((result, cursor));
            }
        }
    }
    if cursor < code.units() {
        result.issue = Some(DexIssue {
            offset: Some(code.file_offset + cursor * 2),
            message: "Dalvik instruction artifact row budget exhausted",
        });
    }
    Ok((result, cursor))
}

fn open_method(
    bytes: &[u8],
    raw: DexCodePage,
    width_check: ArrayWidthCheck,
) -> (DexInstructionPage, Option<Code<'_>>) {
    let result = DexInstructionPage {
        status: raw.status,
        issue: raw.issue,
        coverage: COVERAGE,
        class_index: raw.class_index,
        method: raw.method,
        code_item: raw.code_item,
        instructions: None,
    };
    let code = result.code_item.as_ref().map(|item| Code {
        bytes: &bytes[item.instruction_bytes_offset
            ..item.instruction_bytes_offset + item.instruction_code_units * 2],
        file_offset: item.instruction_bytes_offset,
        version: &bytes[4..7],
        width_check,
    });
    (result, code)
}

/// Instruction starts already proven for one recently paged method, so a
/// client continuing at `next_unit_start` does not re-decode the prefix on
/// every page. Branch and payload checks read the whole array, so an entry is
/// matched by its full instruction bytes and DEX version. Only the current
/// structural decoder uses this cache. A hit gives
/// the same answer as a decode from unit zero. Small methods are cheap to
/// rescan and are not cached; four entries of at most 16 MiB bound memory.
struct Boundaries {
    version: Box<[u8]>,
    code: Box<[u8]>,
    /// One bit per unit offset, including the end of the array.
    starts: Vec<u64>,
    /// Every instruction start up to and including this one is recorded.
    frontier: usize,
}

const PAGE_CACHE_MIN_UNITS: usize = 1024;
const PAGE_CACHE_MAX_BYTES: usize = 16 << 20;
const PAGE_CACHE_ENTRIES: usize = 4;
static PAGE_CACHE: std::sync::Mutex<Vec<Boundaries>> = std::sync::Mutex::new(Vec::new());

impl Boundaries {
    fn take(code: &Code<'_>) -> Option<Self> {
        if code.units() < PAGE_CACHE_MIN_UNITS || code.bytes.len() > PAGE_CACHE_MAX_BYTES {
            return None;
        }
        let mut cache = PAGE_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let found = cache
            .iter()
            .position(|entry| *entry.code == *code.bytes && *entry.version == *code.version);
        Some(match found {
            Some(index) => cache.remove(index),
            None => {
                let mut entry = Self {
                    version: code.version.into(),
                    code: code.bytes.into(),
                    starts: vec![0; code.units() / 64 + 1],
                    frontier: 0,
                };
                entry.mark(0);
                entry
            }
        })
    }

    fn put(self) {
        let mut cache = PAGE_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= PAGE_CACHE_ENTRIES {
            cache.remove(0);
        }
        cache.push(self);
    }

    fn is_start(&self, at: usize) -> bool {
        self.starts
            .get(at / 64)
            .is_some_and(|word| word & (1 << (at % 64)) != 0)
    }

    /// Callers mark only offsets reached by decoding from a recorded start,
    /// so the recorded starts stay contiguous up to `frontier`.
    fn mark(&mut self, at: usize) {
        if let Some(word) = self.starts.get_mut(at / 64) {
            *word |= 1 << (at % 64);
            self.frontier = self.frontier.max(at);
        }
    }
}

#[cfg(test)]
thread_local! {
    static DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct Code<'a> {
    bytes: &'a [u8],
    file_offset: usize,
    version: &'a [u8],
    width_check: ArrayWidthCheck,
}

impl Code<'_> {
    fn units(&self) -> usize {
        self.bytes.len() / 2
    }

    fn word(&self, at: usize) -> u16 {
        read_u16(self.bytes, at * 2)
    }

    fn dword(&self, at: usize) -> u32 {
        read_u32(self.bytes, at * 2)
    }

    fn page(
        &self,
        start: usize,
        count: usize,
    ) -> (Option<DexInstructionRows>, Option<(DexStatus, DexIssue)>) {
        let mut known = Boundaries::take(self);
        let result = self.page_with(start, count, known.as_mut());
        if let Some(known) = known {
            known.put();
        }
        result
    }

    fn page_with(
        &self,
        start: usize,
        count: usize,
        mut known: Option<&mut Boundaries>,
    ) -> (Option<DexInstructionRows>, Option<(DexStatus, DexIssue)>) {
        let total = self.units();
        if start > total {
            return (
                None,
                Some(failure(
                    self.file_offset + self.bytes.len(),
                    "Dalvik page starts after the method",
                )),
            );
        }
        let mut cursor = match known.as_deref() {
            Some(known) if start <= known.frontier => {
                if known.is_start(start) {
                    start
                } else {
                    // The decoded chain stepped over `start`.
                    start + 1
                }
            }
            Some(known) => known.frontier,
            None => 0,
        };
        while cursor < start {
            match self.decode(cursor) {
                Ok(row) => {
                    cursor += row.code_units;
                    if let Some(known) = known.as_deref_mut() {
                        known.mark(cursor);
                    }
                }
                Err(issue) => return (None, Some(issue)),
            }
        }
        if cursor != start {
            return (
                None,
                Some(failure(
                    self.file_offset + start * 2,
                    "Dalvik page start is inside an instruction or payload",
                )),
            );
        }

        let limit = count.min(MAX_ROWS);
        let mut items = Vec::new();
        let mut issue = None;
        while cursor < total && items.len() < limit {
            match self.decode(cursor) {
                Ok(row) => {
                    cursor += row.code_units;
                    if let Some(known) = known.as_deref_mut() {
                        known.mark(cursor);
                    }
                    items.push(row);
                }
                Err(error) => {
                    issue = Some(error);
                    break;
                }
            }
        }
        let next_unit_start = (issue.is_none() && cursor < total).then_some(cursor);
        (
            Some(DexInstructionRows {
                unit_start: start,
                total_code_units: total,
                next_unit_start,
                items,
            }),
            issue,
        )
    }

    fn decode(&self, at: usize) -> ReadResult<DexInstruction> {
        #[cfg(test)]
        DECODES.with(|decodes| decodes.set(decodes.get() + 1));
        let file_offset = self.file_offset + at * 2;
        let opcode_unit = self.word(at);
        let opcode = opcode_unit as u8;
        let mut row = DexInstruction {
            unit_offset: at,
            file_offset,
            code_units: 0,
            opcode_unit,
            mnemonic: Cow::Borrowed(""),
            format: Cow::Borrowed(""),
            target: None,
            index: None,
            prototype_index: None,
            payload: None,
        };
        if opcode == 0 && opcode_unit != 0 {
            self.decode_payload(at, &mut row)?;
            return Ok(row);
        }

        let (mnemonic, format, index) = OPCODES[opcode as usize];
        if mnemonic.is_empty() {
            return Err(unsupported(
                file_offset,
                "reserved or nonstandard Dalvik opcode",
            ));
        }
        if (opcode >= 0xfa && self.version < &b"038"[..])
            || (opcode >= 0xfe && self.version < &b"039"[..])
        {
            return Err(unsupported(
                file_offset,
                "Dalvik opcode is unsupported in this DEX version",
            ));
        }
        let width = usize::from(format.as_bytes()[0] - b'0');
        if width > self.units() - at {
            return Err(failure(file_offset, "truncated Dalvik instruction"));
        }
        if matches!(format, "10x" | "20t" | "30t" | "32x") && opcode_unit >> 8 != 0 {
            return Err(failure(
                file_offset,
                "nonzero reserved bits in Dalvik instruction",
            ));
        }
        if matches!(format, "35c" | "45cc") && opcode_unit >> 12 > 5 {
            return Err(failure(file_offset, "invalid Dalvik register list size"));
        }
        row.mnemonic = Cow::Borrowed(mnemonic);
        row.format = Cow::Borrowed(format);
        row.code_units = width;
        if let Some(kind) = index {
            let value = if opcode == 0x1b {
                self.dword(at + 1)
            } else {
                u32::from(self.word(at + 1))
            };
            row.index = Some(DexOperandIndex { kind, value });
        }
        if matches!(opcode, 0xfa | 0xfb) {
            row.prototype_index = Some(self.word(at + 3));
        }
        row.target = self.target(at, opcode_unit)?;
        Ok(row)
    }

    fn target(&self, at: usize, opcode_unit: u16) -> ReadResult<Option<DexTarget>> {
        use DexTargetKind::*;
        let opcode = opcode_unit as u8;
        let (kind, ident, relative_code_units) = match opcode {
            0x28 => (Branch, None, i32::from((opcode_unit >> 8) as i8)),
            0x29 | 0x32..=0x3d => (Branch, None, i32::from(self.word(at + 1) as i16)),
            0x2a => (Branch, None, self.dword(at + 1) as i32),
            0x26 => (ArrayDataPayload, Some(0x0300), self.dword(at + 1) as i32),
            0x2b => (PackedSwitchPayload, Some(0x0100), self.dword(at + 1) as i32),
            0x2c => (SparseSwitchPayload, Some(0x0200), self.dword(at + 1) as i32),
            _ => return Ok(None),
        };
        let file_offset = self.file_offset + at * 2;
        if relative_code_units == 0 && opcode != 0x2a {
            return Err(failure(
                file_offset,
                "zero relative offset in Dalvik instruction",
            ));
        }
        let unit_offset = at
            .checked_add_signed(relative_code_units as isize)
            .filter(|&target| target < self.units())
            .ok_or_else(|| {
                failure(
                    file_offset,
                    "Dalvik target is outside the instruction array",
                )
            })?;
        if let Some(ident) = ident {
            if unit_offset % 2 != 0 || self.word(unit_offset) != ident {
                return Err(failure(
                    file_offset,
                    "Dalvik payload target has the wrong alignment or identifier",
                ));
            }
            if opcode == 0x26
                && self.width_check == ArrayWidthCheck::Reference
                && unit_offset + 1 < self.units()
                && !matches!(self.word(unit_offset + 1), 1 | 2 | 4 | 8)
            {
                return Err(failure(
                    file_offset,
                    "fill-array-data targets an invalid Dalvik array element width",
                ));
            }
        }
        Ok(Some(DexTarget {
            kind,
            relative_code_units,
            unit_offset,
            file_offset: self.file_offset + unit_offset * 2,
        }))
    }

    fn decode_payload(&self, at: usize, row: &mut DexInstruction) -> ReadResult<()> {
        let offset = row.file_offset;
        let header_units = match row.opcode_unit {
            0x0100 | 0x0300 => 4,
            0x0200 => 2,
            _ => return Err(unsupported(offset, "unknown Dalvik payload identifier")),
        };
        let remaining = self.units() - at;
        if at % 2 != 0 {
            return Err(failure(offset, "unaligned Dalvik payload"));
        }
        if remaining < header_units {
            return Err(failure(offset, "truncated Dalvik payload header"));
        }
        let size_or_width = self.word(at + 1);
        let (mnemonic, payload, data_units) = match row.opcode_unit {
            0x0100 => (
                "packed-switch-payload",
                DexPayload::PackedSwitch {
                    size: size_or_width,
                    first_key: self.dword(at + 2) as i32,
                },
                u64::from(size_or_width) * 2,
            ),
            0x0200 => (
                "sparse-switch-payload",
                DexPayload::SparseSwitch {
                    size: size_or_width,
                },
                u64::from(size_or_width) * 4,
            ),
            0x0300 => {
                // ART sizes this payload without checking the width, so an
                // unreferenced payload may carry any width (issue #86). A
                // referenced payload is checked in `target`.
                let element_width = size_or_width;
                if self.width_check == ArrayWidthCheck::Payload
                    && !matches!(element_width, 1 | 2 | 4 | 8)
                {
                    return Err(failure(offset, "invalid Dalvik array element width"));
                }
                let size = self.dword(at + 2);
                (
                    "fill-array-data-payload",
                    DexPayload::ArrayData {
                        element_width,
                        size,
                    },
                    (u64::from(size) * u64::from(element_width)).div_ceil(2),
                )
            }
            _ => unreachable!(),
        };
        if data_units > (remaining - header_units) as u64 {
            return Err(failure(offset, "truncated Dalvik payload body"));
        }
        row.code_units = header_units + data_units as usize;
        row.mnemonic = Cow::Borrowed(mnemonic);
        row.format = Cow::Borrowed("payload");
        row.payload = Some(payload);
        Ok(())
    }
}

use DexIndexKind::*;

// Opcode order and formats follow the public DEX bytecode specification.
// Empty entries cover reserved and runtime-only optimized opcodes.
const OPCODES: [(&str, &str, Option<DexIndexKind>); 256] = [
    // 00..0f
    ("nop", "10x", None),
    ("move", "12x", None),
    ("move/from16", "22x", None),
    ("move/16", "32x", None),
    ("move-wide", "12x", None),
    ("move-wide/from16", "22x", None),
    ("move-wide/16", "32x", None),
    ("move-object", "12x", None),
    ("move-object/from16", "22x", None),
    ("move-object/16", "32x", None),
    ("move-result", "11x", None),
    ("move-result-wide", "11x", None),
    ("move-result-object", "11x", None),
    ("move-exception", "11x", None),
    ("return-void", "10x", None),
    ("return", "11x", None),
    // 10..1f
    ("return-wide", "11x", None),
    ("return-object", "11x", None),
    ("const/4", "11n", None),
    ("const/16", "21s", None),
    ("const", "31i", None),
    ("const/high16", "21h", None),
    ("const-wide/16", "21s", None),
    ("const-wide/32", "31i", None),
    ("const-wide", "51l", None),
    ("const-wide/high16", "21h", None),
    ("const-string", "21c", Some(String)),
    ("const-string/jumbo", "31c", Some(String)),
    ("const-class", "21c", Some(Type)),
    ("monitor-enter", "11x", None),
    ("monitor-exit", "11x", None),
    ("check-cast", "21c", Some(Type)),
    // 20..2f
    ("instance-of", "22c", Some(Type)),
    ("array-length", "12x", None),
    ("new-instance", "21c", Some(Type)),
    ("new-array", "22c", Some(Type)),
    ("filled-new-array", "35c", Some(Type)),
    ("filled-new-array/range", "3rc", Some(Type)),
    ("fill-array-data", "31t", None),
    ("throw", "11x", None),
    ("goto", "10t", None),
    ("goto/16", "20t", None),
    ("goto/32", "30t", None),
    ("packed-switch", "31t", None),
    ("sparse-switch", "31t", None),
    ("cmpl-float", "23x", None),
    ("cmpg-float", "23x", None),
    ("cmpl-double", "23x", None),
    // 30..3f
    ("cmpg-double", "23x", None),
    ("cmp-long", "23x", None),
    ("if-eq", "22t", None),
    ("if-ne", "22t", None),
    ("if-lt", "22t", None),
    ("if-ge", "22t", None),
    ("if-gt", "22t", None),
    ("if-le", "22t", None),
    ("if-eqz", "21t", None),
    ("if-nez", "21t", None),
    ("if-ltz", "21t", None),
    ("if-gez", "21t", None),
    ("if-gtz", "21t", None),
    ("if-lez", "21t", None),
    ("", "", None),
    ("", "", None),
    // 40..4f
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("aget", "23x", None),
    ("aget-wide", "23x", None),
    ("aget-object", "23x", None),
    ("aget-boolean", "23x", None),
    ("aget-byte", "23x", None),
    ("aget-char", "23x", None),
    ("aget-short", "23x", None),
    ("aput", "23x", None),
    ("aput-wide", "23x", None),
    ("aput-object", "23x", None),
    ("aput-boolean", "23x", None),
    ("aput-byte", "23x", None),
    // 50..5f
    ("aput-char", "23x", None),
    ("aput-short", "23x", None),
    ("iget", "22c", Some(Field)),
    ("iget-wide", "22c", Some(Field)),
    ("iget-object", "22c", Some(Field)),
    ("iget-boolean", "22c", Some(Field)),
    ("iget-byte", "22c", Some(Field)),
    ("iget-char", "22c", Some(Field)),
    ("iget-short", "22c", Some(Field)),
    ("iput", "22c", Some(Field)),
    ("iput-wide", "22c", Some(Field)),
    ("iput-object", "22c", Some(Field)),
    ("iput-boolean", "22c", Some(Field)),
    ("iput-byte", "22c", Some(Field)),
    ("iput-char", "22c", Some(Field)),
    ("iput-short", "22c", Some(Field)),
    // 60..6f
    ("sget", "21c", Some(Field)),
    ("sget-wide", "21c", Some(Field)),
    ("sget-object", "21c", Some(Field)),
    ("sget-boolean", "21c", Some(Field)),
    ("sget-byte", "21c", Some(Field)),
    ("sget-char", "21c", Some(Field)),
    ("sget-short", "21c", Some(Field)),
    ("sput", "21c", Some(Field)),
    ("sput-wide", "21c", Some(Field)),
    ("sput-object", "21c", Some(Field)),
    ("sput-boolean", "21c", Some(Field)),
    ("sput-byte", "21c", Some(Field)),
    ("sput-char", "21c", Some(Field)),
    ("sput-short", "21c", Some(Field)),
    ("invoke-virtual", "35c", Some(Method)),
    ("invoke-super", "35c", Some(Method)),
    // 70..7f
    ("invoke-direct", "35c", Some(Method)),
    ("invoke-static", "35c", Some(Method)),
    ("invoke-interface", "35c", Some(Method)),
    ("", "", None),
    ("invoke-virtual/range", "3rc", Some(Method)),
    ("invoke-super/range", "3rc", Some(Method)),
    ("invoke-direct/range", "3rc", Some(Method)),
    ("invoke-static/range", "3rc", Some(Method)),
    ("invoke-interface/range", "3rc", Some(Method)),
    ("", "", None),
    ("", "", None),
    ("neg-int", "12x", None),
    ("not-int", "12x", None),
    ("neg-long", "12x", None),
    ("not-long", "12x", None),
    ("neg-float", "12x", None),
    // 80..8f
    ("neg-double", "12x", None),
    ("int-to-long", "12x", None),
    ("int-to-float", "12x", None),
    ("int-to-double", "12x", None),
    ("long-to-int", "12x", None),
    ("long-to-float", "12x", None),
    ("long-to-double", "12x", None),
    ("float-to-int", "12x", None),
    ("float-to-long", "12x", None),
    ("float-to-double", "12x", None),
    ("double-to-int", "12x", None),
    ("double-to-long", "12x", None),
    ("double-to-float", "12x", None),
    ("int-to-byte", "12x", None),
    ("int-to-char", "12x", None),
    ("int-to-short", "12x", None),
    // 90..9f
    ("add-int", "23x", None),
    ("sub-int", "23x", None),
    ("mul-int", "23x", None),
    ("div-int", "23x", None),
    ("rem-int", "23x", None),
    ("and-int", "23x", None),
    ("or-int", "23x", None),
    ("xor-int", "23x", None),
    ("shl-int", "23x", None),
    ("shr-int", "23x", None),
    ("ushr-int", "23x", None),
    ("add-long", "23x", None),
    ("sub-long", "23x", None),
    ("mul-long", "23x", None),
    ("div-long", "23x", None),
    ("rem-long", "23x", None),
    // a0..af
    ("and-long", "23x", None),
    ("or-long", "23x", None),
    ("xor-long", "23x", None),
    ("shl-long", "23x", None),
    ("shr-long", "23x", None),
    ("ushr-long", "23x", None),
    ("add-float", "23x", None),
    ("sub-float", "23x", None),
    ("mul-float", "23x", None),
    ("div-float", "23x", None),
    ("rem-float", "23x", None),
    ("add-double", "23x", None),
    ("sub-double", "23x", None),
    ("mul-double", "23x", None),
    ("div-double", "23x", None),
    ("rem-double", "23x", None),
    // b0..bf
    ("add-int/2addr", "12x", None),
    ("sub-int/2addr", "12x", None),
    ("mul-int/2addr", "12x", None),
    ("div-int/2addr", "12x", None),
    ("rem-int/2addr", "12x", None),
    ("and-int/2addr", "12x", None),
    ("or-int/2addr", "12x", None),
    ("xor-int/2addr", "12x", None),
    ("shl-int/2addr", "12x", None),
    ("shr-int/2addr", "12x", None),
    ("ushr-int/2addr", "12x", None),
    ("add-long/2addr", "12x", None),
    ("sub-long/2addr", "12x", None),
    ("mul-long/2addr", "12x", None),
    ("div-long/2addr", "12x", None),
    ("rem-long/2addr", "12x", None),
    // c0..cf
    ("and-long/2addr", "12x", None),
    ("or-long/2addr", "12x", None),
    ("xor-long/2addr", "12x", None),
    ("shl-long/2addr", "12x", None),
    ("shr-long/2addr", "12x", None),
    ("ushr-long/2addr", "12x", None),
    ("add-float/2addr", "12x", None),
    ("sub-float/2addr", "12x", None),
    ("mul-float/2addr", "12x", None),
    ("div-float/2addr", "12x", None),
    ("rem-float/2addr", "12x", None),
    ("add-double/2addr", "12x", None),
    ("sub-double/2addr", "12x", None),
    ("mul-double/2addr", "12x", None),
    ("div-double/2addr", "12x", None),
    ("rem-double/2addr", "12x", None),
    // d0..df
    ("add-int/lit16", "22s", None),
    ("rsub-int", "22s", None),
    ("mul-int/lit16", "22s", None),
    ("div-int/lit16", "22s", None),
    ("rem-int/lit16", "22s", None),
    ("and-int/lit16", "22s", None),
    ("or-int/lit16", "22s", None),
    ("xor-int/lit16", "22s", None),
    ("add-int/lit8", "22b", None),
    ("rsub-int/lit8", "22b", None),
    ("mul-int/lit8", "22b", None),
    ("div-int/lit8", "22b", None),
    ("rem-int/lit8", "22b", None),
    ("and-int/lit8", "22b", None),
    ("or-int/lit8", "22b", None),
    ("xor-int/lit8", "22b", None),
    // e0..ef
    ("shl-int/lit8", "22b", None),
    ("shr-int/lit8", "22b", None),
    ("ushr-int/lit8", "22b", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    // f0..ff
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("", "", None),
    ("invoke-polymorphic", "45cc", Some(Method)),
    ("invoke-polymorphic/range", "4rcc", Some(Method)),
    ("invoke-custom", "35c", Some(CallSite)),
    ("invoke-custom/range", "3rc", Some(CallSite)),
    ("const-method-handle", "21c", Some(MethodHandle)),
    ("const-method-type", "21c", Some(Prototype)),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn with_code(units: &[u16], check: impl FnOnce(Code<'_>)) {
        let bytes: Vec<_> = units.iter().flat_map(|word| word.to_le_bytes()).collect();
        check(Code {
            bytes: &bytes,
            file_offset: 0x100,
            version: b"039",
            width_check: ArrayWidthCheck::Reference,
        });
    }

    #[test]
    fn continuation_skips_switch_and_array_payload_data() {
        with_code(
            &[
                0x002b, 4, 0, 0x000e, 0x0100, 1, 0xffff, 0xffff, 3, 0, 0x0300, 1, 3, 0, 0x0100,
                0x002b,
            ],
            |code| {
                let (page, issue) = code.page(0, 1);
                assert!(issue.is_none());
                let page = page.unwrap();
                assert_eq!(page.next_unit_start, Some(3));
                assert_eq!(page.items[0].target.as_ref().unwrap().file_offset, 0x108);
                let (page, issue) = code.page(3, 2);
                assert!(issue.is_none());
                let page = page.unwrap();
                assert_eq!(page.next_unit_start, Some(10));
                assert!(matches!(
                    page.items[1].payload,
                    Some(DexPayload::PackedSwitch {
                        size: 1,
                        first_key: -1
                    })
                ));
                assert_eq!(code.page(5, 1).1.unwrap().0, DexStatus::Failed);
                let (page, issue) = code.page(10, 1);
                assert!(issue.is_none());
                let page = page.unwrap();
                assert_eq!(page.items[0].code_units, 6);
                assert!(page.next_unit_start.is_none());
            },
        );
    }

    #[test]
    fn malformed_and_reserved_rows_preserve_decoded_prefix() {
        for (units, expected) in [
            (&[0x000e, 0x00e3][..], DexStatus::Unsupported),
            (&[0x000e, 0x0018, 1][..], DexStatus::Failed),
            (&[0x000e, 0xfe28][..], DexStatus::Failed),
            (&[0x000e, 0x002b, 3, 0, 0x0200, 0][..], DexStatus::Failed),
            (&[0x000e, 0, 0x0200, 1, 2, 0, 1][..], DexStatus::Failed),
            (
                &[0x000e, 0, 0x0300, 8, 0xffff, 0xffff][..],
                DexStatus::Failed,
            ),
            (&[0x000e, 0x0100, 0, 0, 0][..], DexStatus::Failed),
        ] {
            with_code(units, |code| {
                let (page, issue) = code.page(0, 64);
                assert_eq!(issue.unwrap().0, expected);
                let page = page.unwrap();
                assert_eq!(page.items[0].mnemonic, "return-void");
                assert!(page.next_unit_start.is_none());
            });
        }
    }

    #[test]
    fn continued_pages_resume_from_proven_starts_with_identical_output() {
        // const/16 v0, #7 (two units) then nop, repeated; a distinct literal
        // keeps this array out of any other test's cache entry.
        let mut units = Vec::new();
        for _ in 0..3000 {
            units.extend([0x0013, 0x7a51, 0x0000]);
        }
        units.push(0x000e);
        with_code(&units, |code| {
            let show = |page: &(Option<DexInstructionRows>, Option<(DexStatus, DexIssue)>)| {
                format!("{}|{:?}", serde_json::to_string(&page.0).unwrap(), page.1)
            };
            let decodes = || DECODES.with(|decodes| decodes.get());
            let (mut start, mut pages, mut cached) = (Some(0), 0, 0);
            while let Some(at) = start {
                let before = decodes();
                let page = code.page(at, 64);
                cached += decodes() - before;
                assert_eq!(show(&page), show(&code.page_with(at, 64, None)));
                start = page.0.unwrap().next_unit_start;
                pages += 1;
            }
            assert_eq!(pages, 6001usize.div_ceil(64));
            // Rescanning each prefix would decode about 280K rows here.
            assert_eq!(cached, 6001);
            for at in [1, 2, 4, 9000, 9001] {
                assert_eq!(show(&code.page(at, 2)), show(&code.page_with(at, 2, None)));
            }
        });
    }

    #[test]
    fn fill_array_data_accepts_every_legal_width_odd_size_and_padding() {
        for width in [1u16, 2, 4, 8] {
            let size = 3u32;
            // const/4 v0, #0; fill-array-data v0, +5; return-void; nop pad;
            // then the payload at unit 6.
            let mut units = vec![0x0012, 0x0026, 5, 0, 0x000e, 0x0000, 0x0300, width, 3, 0];
            let data_units = (size as usize * usize::from(width)).div_ceil(2);
            units.extend(std::iter::repeat_n(0x5aa5, data_units));
            with_code(&units, |code| {
                let (page, issue) = code.page(0, 64);
                assert!(issue.is_none(), "width {width}: {issue:?}");
                let page = page.unwrap();
                assert_eq!(page.items.len(), 5);
                assert_eq!(page.items[1].target.as_ref().unwrap().unit_offset, 6);
                assert_eq!(page.items[4].code_units, 4 + data_units);
                assert!(page.next_unit_start.is_none());
            });
        }
    }

    // Issue #86: ART sizes an array payload as 4 + (width * size + 1) / 2
    // units without checking the width, so a payload no fill-array-data
    // references may carry any width (a known anti-disassembly pattern).
    // Only a referenced payload needs a width of 1, 2, 4 or 8.
    #[test]
    fn unreferenced_array_payload_with_nonstandard_width_is_data() {
        for (width, size, data_units) in [(3u16, 1u16, 2usize), (0, 5, 0), (0x7fff, 1, 0x4000)] {
            // goto/16 +N; payload; return-void.
            let after = 2 + 4 + data_units;
            let mut units = vec![0x0029, after as u16, 0x0300, width, size, 0];
            units.extend(std::iter::repeat_n(0x1111, data_units));
            units.push(0x000e);
            with_code(&units, |code| {
                let (page, issue) = code.page(0, 64);
                assert!(issue.is_none(), "width {width}: {issue:?}");
                let page = page.unwrap();
                assert_eq!(page.items.len(), 3);
                assert!(matches!(
                    page.items[1].payload,
                    Some(DexPayload::ArrayData { element_width, .. }) if element_width == width
                ));
                assert_eq!(page.items[2].unit_offset, after);
                assert_eq!(page.items[2].mnemonic, "return-void");
            });
        }
        // A fill-array-data that targets such a payload is still malformed.
        with_code(
            &[0x0026, 4, 0, 0x000e, 0x0300, 3, 1, 0, 0x0201, 0x0003],
            |code| {
                let (page, issue) = code.page(0, 64);
                let (status, issue) = issue.unwrap();
                assert_eq!(status, DexStatus::Failed);
                assert_eq!(issue.offset, Some(0x100));
                assert!(page.unwrap().items.is_empty());
            },
        );
    }

    #[test]
    fn backward_fill_array_data_rejects_a_nonstandard_width_at_the_use() {
        // goto/16 +8, width-3 payload, fill-array-data v0, -6, return-void.
        with_code(
            &[
                0x29, 8, 0x0300, 3, 1, 0, 0x0201, 3, 0x26, 0xfffa, 0xffff, 0x0e,
            ],
            |code| {
                let (page, issue) = code.page(0, 2);
                assert!(issue.is_none());
                assert_eq!(page.unwrap().next_unit_start, Some(8));
                let (page, issue) = code.page(8, 1);
                assert!(page.unwrap().items.is_empty());
                assert_eq!(
                    issue,
                    Some(failure(
                        0x110,
                        "fill-array-data targets an invalid Dalvik array element width"
                    ))
                );
            },
        );
    }

    #[test]
    fn sparse_switch_consumes_keys_and_targets_as_data() {
        with_code(
            &[0x002c, 4, 0, 0x000e, 0x0200, 1, 0x0100, 0, 3, 0],
            |code| {
                let (page, issue) = code.page(0, 3);
                assert!(issue.is_none());
                let page = page.unwrap();
                assert_eq!(page.items.len(), 3);
                assert_eq!(page.items[2].mnemonic, "sparse-switch-payload");
                assert_eq!(page.items[2].code_units, 6);
                assert!(page.next_unit_start.is_none());
            },
        );
    }

    #[test]
    fn extracts_signed_branch_and_extended_indexes() {
        with_code(
            &[0x001b, 0x5678, 0x1234, 0xfd28, 0x10fa, 7, 0, 9],
            |mut code| {
                assert_eq!(code.decode(0).unwrap().index.unwrap().value, 0x1234_5678);
                assert_eq!(code.decode(3).unwrap().target.unwrap().unit_offset, 0);
                let polymorphic = code.decode(4).unwrap();
                assert_eq!(polymorphic.index.unwrap().value, 7);
                assert_eq!(polymorphic.prototype_index, Some(9));
                code.version = b"037";
                assert_eq!(code.decode(4).unwrap_err().0, DexStatus::Unsupported);
            },
        );
    }
}
