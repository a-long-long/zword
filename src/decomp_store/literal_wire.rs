//! Sparse literal answers for Mach-O, ELF and PE. A mask selects nonempty
//! tables, in bit order. Each starts with its count and resets the address
//! delta to the function entry. The existing callee body follows directly.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};

use crate::decompile::literals::{
    FIRST_READ_BYTES, FunctionValue, ImportPointer, StringWindow, WindowAnswer,
};
use crate::decompile::names::AddressName;

use super::MAX_CALLEE_LOG_BYTES;
use super::callee_log::{MAX_STRING_BYTES, Reader, push_varint, unzigzag, zigzag};
use super::literal_answers::{LiteralAnswers, MAX_ANSWERS, MAX_CF_BYTES, MAX_WINDOW};

const READS: u8 = 1;
const IMPORTS: u8 = 2;
const SYMBOLS: u8 = 4;
const FUNCTIONS: u8 = 8;
const KINDS: u8 = 16;
const ADDRESSES: u8 = 32;
const WINDOWS: u8 = 64;
const ALL: u8 = READS | IMPORTS | SYMBOLS | FUNCTIONS | KINDS | ADDRESSES | WINDOWS;

const LAYERED: u8 = 1;
const PREVIOUS: u8 = 2;
const PURE: u8 = 4;
const WIDE: u8 = 8;
// v11 only. A retry has just its key (address delta, flags and max).
// The previous full first probe supplies all bytes needed to reject it.
const RETRY: u8 = LAYERED | 16;

const TOO_LARGE: &str = "serialized artifact exceeds storage limit";

fn varint_size(value: u64) -> u64 {
    u64::from((64 - value.leading_zeros()).max(1).div_ceil(7))
}

/// The keyed maps are ordered, so adjacent reads of a given location
/// suffice to check every width and window size without another index.
fn validate(answers: &LiteralAnswers, compact: bool) -> Result<u64> {
    let mut prior: Option<(u64, u16, u64)> = None;
    for (&(address, bits), &value) in &answers.reads {
        ensure!(
            matches!(bits, 8 | 16 | 32 | 64) && value <= u64::MAX >> (64 - bits),
            "invalid literal read width or value"
        );
        if let Some((last, width, low)) = prior
            && last == address
        {
            ensure!(
                value & (u64::MAX >> (64 - width)) == low,
                "inconsistent little-endian literal reads"
            );
        }
        prior = Some((address, bits, value));
    }
    for import in answers.imports.values() {
        ensure!(
            !import.name.is_empty() && !import.raw.is_empty(),
            "missing literal import name"
        );
    }
    // function_value is asked only after a successful function_start.
    let mut starts = answers.functions.keys();
    for address in answers.kinds.keys() {
        ensure!(
            starts.any(|start| start == address),
            "literal classification without a function start"
        );
    }
    for answer in answers.addresses.values() {
        if let AddressName::CfString(bytes) = answer {
            ensure!(bytes.len() <= MAX_CF_BYTES, TOO_LARGE);
            ensure!(!bytes.contains(&0), "NUL inside a literal CFString");
        }
    }
    let mut prior: Option<(u64, bool, u16, &StringWindow)> = None;
    let mut omitted = 0;
    let mut windows = answers.windows.iter().peekable();
    while let Some((&(address, layered, max), answer)) = windows.next() {
        ensure!(usize::from(max) <= MAX_WINDOW, TOO_LARGE);
        let previous = prior.filter(|&(last, method, ..)| (last, method) == (address, layered));
        let sole_retry = compact
            && layered
            && usize::from(max) > FIRST_READ_BYTES
            && previous.is_some_and(|(_, _, limit, _)| usize::from(limit) == FIRST_READ_BYTES)
            && windows.peek().is_none_or(|((at, ..), _)| *at != address);
        let WindowAnswer::Bytes(window) = answer else {
            let (_, _, _, first) = previous.context("missing first literal window")?;
            ensure!(
                sole_retry && first.rejects_retry(address),
                "invalid literal retry"
            );
            // Charge the entire original payload against the whole log,
            // including its length varint and optional preceding byte.
            omitted +=
                u64::from(max) + varint_size(u64::from(max)) + u64::from(first.previous.is_some());
            prior = None;
            continue;
        };
        ensure!(window.bytes.len() <= usize::from(max), TOO_LARGE);
        // A second read can have no budget left. Even there, preserve
        // the successful read and its charge for the preceding byte.
        ensure!(max == 0 || !window.bytes.is_empty(), "empty literal window");
        if let Some((_, _, limit, shorter)) = previous {
            let end = window.bytes.len().min(usize::from(limit));
            ensure!(
                shorter.bytes == window.bytes[..end]
                    && shorter.previous == window.previous
                    && shorter.pure == window.pure
                    && shorter.wide == window.wide,
                "inconsistent literal windows"
            );
            ensure!(
                !sole_retry
                    || window.bytes.len() != usize::from(max)
                    || !shorter.rejects_retry(address),
                "noncanonical literal retry"
            );
        }
        prior = Some((address, layered, max, window));
    }
    ensure!(compact == (omitted != 0), "missing compact literal retries");
    Ok(omitted)
}

/// Apply the whole-log byte limit before appending variable-length fields
/// as well as keys. The caller also checks the completed log.
struct Writer<'a> {
    out: &'a mut Vec<u8>,
    mask: usize,
    remaining: usize,
    previous: u64,
    limit: u64,
}

impl Writer<'_> {
    fn room(&self, bytes: u64) -> Result<()> {
        ensure!(
            u64::try_from(self.out.len())?.saturating_add(bytes) <= self.limit,
            TOO_LARGE
        );
        Ok(())
    }

    fn byte(&mut self, byte: u8) -> Result<()> {
        self.room(1)?;
        self.out.push(byte);
        Ok(())
    }

    fn number(&mut self, value: u64) -> Result<()> {
        self.room(varint_size(value))?;
        push_varint(self.out, value);
        Ok(())
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let length = u64::try_from(bytes.len())?;
        ensure!(length <= MAX_STRING_BYTES, TOO_LARGE);
        self.number(length)?;
        self.room(length)?;
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn table(&mut self, entry: u64, bit: u8, count: usize) -> Result<()> {
        if count != 0 {
            self.remaining = self.remaining.checked_sub(count).context(TOO_LARGE)?;
            self.out[self.mask] |= bit;
            self.number(u64::try_from(count)?)?;
            self.previous = entry;
        }
        Ok(())
    }

    fn key(&mut self, address: u64) -> Result<()> {
        self.number(zigzag(address.wrapping_sub(self.previous).cast_signed()))?;
        self.previous = address;
        Ok(())
    }
}

pub(super) fn encode(
    out: &mut Vec<u8>,
    entry: u64,
    answers: &LiteralAnswers,
    compact: bool,
) -> Result<u64> {
    let omitted = validate(answers, compact)?;
    let mut w = Writer {
        mask: out.len(),
        out,
        remaining: MAX_ANSWERS,
        previous: entry,
        limit: MAX_CALLEE_LOG_BYTES
            .checked_sub(omitted)
            .context(TOO_LARGE)?,
    };
    w.byte(0)?;
    w.table(entry, READS, answers.reads.len())?;
    for (&(address, bits), &value) in &answers.reads {
        w.key(address)?;
        w.byte(u8::try_from(bits)?)?;
        w.number(value)?;
    }
    w.table(entry, IMPORTS, answers.imports.len())?;
    for (&address, import) in &answers.imports {
        w.key(address)?;
        w.bytes(import.name.as_bytes())?;
        w.bytes(import.raw.as_bytes())?;
        w.byte(u8::from(import.library.is_some()))?;
        if let Some(library) = &import.library {
            w.bytes(library.as_bytes())?;
        }
    }
    w.table(entry, SYMBOLS, answers.symbols.len())?;
    for (&address, (start, name)) in &answers.symbols {
        w.key(address)?;
        w.number(
            address
                .checked_sub(*start)
                .context("literal symbol starts after its use")?,
        )?;
        w.bytes(name.as_bytes())?;
    }
    w.table(entry, FUNCTIONS, answers.functions.len())?;
    for (&address, (name, inferred)) in &answers.functions {
        w.key(address)?;
        w.bytes(name.as_bytes())?;
        w.byte(u8::from(*inferred))?;
    }
    w.table(entry, KINDS, answers.kinds.len())?;
    for (&address, kind) in &answers.kinds {
        w.key(address)?;
        w.byte(match kind {
            FunctionValue::Address => 1,
            FunctionValue::Data => 2,
            FunctionValue::Exact => bail!("redundant literal function classification"),
        })?;
    }
    w.table(entry, ADDRESSES, answers.addresses.len())?;
    for (&address, name) in &answers.addresses {
        w.key(address)?;
        match name {
            AddressName::Data => w.byte(0)?,
            AddressName::Landing => w.byte(1)?,
            AddressName::ImportThunk(name) => {
                w.byte(2)?;
                w.bytes(name.as_bytes())?;
            }
            AddressName::CfString(bytes) => {
                w.byte(3)?;
                w.bytes(bytes)?;
            }
        }
    }
    w.table(entry, WINDOWS, answers.windows.len())?;
    for (&(address, layered, max), answer) in &answers.windows {
        w.key(address)?;
        let WindowAnswer::Bytes(window) = answer else {
            w.byte(RETRY)?;
            w.number(u64::from(max))?;
            continue;
        };
        let flags = (u8::from(layered) * LAYERED)
            | (u8::from(window.previous.is_some()) * PREVIOUS)
            | (u8::from(window.pure) * PURE)
            | (u8::from(window.wide) * WIDE);
        w.byte(flags)?;
        w.number(u64::from(max))?;
        if let Some(previous) = window.previous {
            w.byte(previous)?;
        }
        w.bytes(&window.bytes)?;
    }
    ensure!(w.out[w.mask] != 0, "empty literal answers");
    Ok(omitted)
}

struct Tables {
    entry: u64,
    mask: u8,
    remaining: usize,
}

impl Tables {
    /// Check the aggregate count before allocating. Within a table the
    /// entire request key must increase, including width or window options.
    fn read<K: Ord, V>(
        &mut self,
        input: &mut Reader<'_>,
        bit: u8,
        mut read: impl FnMut(&mut Reader<'_>, u64) -> Result<(K, V)>,
    ) -> Result<BTreeMap<K, V>> {
        let mut map = BTreeMap::new();
        if self.mask & bit == 0 {
            return Ok(map);
        }
        let count = input.count()?;
        ensure!(count > 0, "empty literal answer table");
        self.remaining = self.remaining.checked_sub(count).context(TOO_LARGE)?;
        let mut address = self.entry;
        for _ in 0..count {
            address = address.wrapping_add_signed(unzigzag(input.varint()?));
            let (key, value) = read(input, address)?;
            ensure!(
                map.last_key_value().is_none_or(|(last, _)| *last < key),
                "literal answers are not in request order"
            );
            map.insert(key, value);
        }
        Ok(map)
    }
}

fn bytes(input: &mut Reader<'_>, limit: usize) -> Result<Vec<u8>> {
    let length = input.varint()?;
    ensure!(length <= u64::try_from(limit)?, TOO_LARGE);
    Ok(input.take(length)?.to_vec())
}

pub(super) fn decode(
    input: &mut Reader<'_>,
    entry: u64,
    compact: bool,
) -> Result<(LiteralAnswers, u64)> {
    ensure!(
        u64::try_from(input.0.len())? <= MAX_CALLEE_LOG_BYTES,
        TOO_LARGE
    );
    let mask = input.byte()?;
    ensure!(mask != 0 && mask & !ALL == 0, "invalid literal answer mask");
    let mut tables = Tables {
        entry,
        mask,
        remaining: MAX_ANSWERS,
    };
    let reads = tables.read(input, READS, |input, address| {
        Ok(((address, u16::from(input.byte()?)), input.varint()?))
    })?;
    let imports = tables.read(input, IMPORTS, |input, address| {
        let import = ImportPointer {
            name: input.string()?,
            raw: input.string()?,
            library: input.option(Reader::string)?,
        };
        Ok((address, import))
    })?;
    let symbols = tables.read(input, SYMBOLS, |input, address| {
        let start = address
            .checked_sub(input.varint()?)
            .context("invalid literal symbol offset")?;
        Ok((address, (start, input.string()?)))
    })?;
    let functions = tables.read(input, FUNCTIONS, |input, address| {
        let name = input.string()?;
        let inferred = match input.byte()? {
            0 => false,
            1 => true,
            _ => bail!("invalid literal function flag"),
        };
        Ok((address, (name, inferred)))
    })?;
    let kinds = tables.read(input, KINDS, |input, address| {
        let kind = match input.byte()? {
            1 => FunctionValue::Address,
            2 => FunctionValue::Data,
            _ => bail!("invalid literal function classification"),
        };
        Ok((address, kind))
    })?;
    let addresses = tables.read(input, ADDRESSES, |input, address| {
        let answer = match input.byte()? {
            0 => AddressName::Data,
            1 => AddressName::Landing,
            2 => AddressName::ImportThunk(input.string()?),
            3 => AddressName::CfString(bytes(input, MAX_CF_BYTES)?),
            _ => bail!("invalid literal address kind"),
        };
        Ok((address, answer))
    })?;
    let windows = tables.read(input, WINDOWS, |input, address| {
        let flags = input.byte()?;
        ensure!(
            flags & !(LAYERED | PREVIOUS | PURE | WIDE) == 0 || (compact && flags == RETRY),
            "invalid literal window flags"
        );
        let max = u16::try_from(input.varint()?).context(TOO_LARGE)?;
        ensure!(usize::from(max) <= MAX_WINDOW, TOO_LARGE);
        if flags == RETRY {
            return Ok(((address, true, max), WindowAnswer::RejectedFullRead));
        }
        let window = StringWindow {
            previous: (flags & PREVIOUS != 0).then(|| input.byte()).transpose()?,
            pure: flags & PURE != 0,
            wide: flags & WIDE != 0,
            bytes: bytes(input, usize::from(max))?,
        };
        Ok((
            (address, flags & LAYERED != 0, max),
            WindowAnswer::Bytes(window),
        ))
    })?;
    let answers = LiteralAnswers {
        reads,
        imports,
        symbols,
        functions,
        kinds,
        addresses,
        windows,
    };
    let omitted = validate(&answers, compact)?;
    Ok((answers, omitted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decomp_store::CalleeLog;

    fn encoded(answers: &LiteralAnswers) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        assert_eq!(encode(&mut bytes, 0, answers, false)?, 0);
        Ok(bytes)
    }

    fn reject(bytes: &[u8]) {
        assert!(
            decode(&mut Reader(bytes), 0, false).is_err(),
            "accepted {bytes:?}"
        );
    }

    #[test]
    fn sparse_tables_have_one_encoding_before_the_ordinary_callee_body() -> Result<()> {
        let mut answers = LiteralAnswers::default();
        answers.reads.insert((99, 32), 0);
        answers.reads.insert((99, 64), 1 << 32);
        answers.addresses.insert(102, AddressName::Landing);
        let mut bytes = vec![6, 0];
        assert_eq!(encode(&mut bytes, 100, &answers, false)?, 0);
        assert_eq!(
            bytes,
            [
                6, 0, 33, 2, 1, 32, 0, 0, 64, 0x80, 0x80, 0x80, 0x80, 16, 1, 4, 1
            ]
        );
        let old = CalleeLog::default().encode(100)?;
        assert_eq!(old[0], 4);
        bytes.extend_from_slice(&old[1..]);
        assert_eq!(CalleeLog::decode(&bytes, 100)?.encode(100)?, bytes);
        bytes.push(0);
        assert!(CalleeLog::decode(&bytes, 100).is_err());
        Ok(())
    }

    #[test]
    fn all_answers_round_trip_including_raw_bytes_and_a_spent_read_budget() -> Result<()> {
        let mut answers = LiteralAnswers::default();
        for (bits, value) in [
            (8, 255),
            (16, 65535),
            (32, u64::from(u32::MAX)),
            (64, u64::MAX),
        ] {
            answers.reads.insert((10, bits), value);
        }
        for (address, library) in [(32, None), (40, Some("libSystem".to_owned()))] {
            answers.imports.insert(
                address,
                ImportPointer {
                    name: "value".to_owned(),
                    raw: "_value".to_owned(),
                    library,
                },
            );
        }
        answers.symbols.insert(100, (91, "interior".to_owned()));
        answers.functions.insert(200, ("alias".to_owned(), false));
        answers.functions.insert(210, ("sub_d2".to_owned(), true));
        answers.functions.insert(220, ("table".to_owned(), false));
        answers.kinds.insert(200, FunctionValue::Address);
        answers.kinds.insert(220, FunctionValue::Data);
        answers.addresses.insert(0, AddressName::Data);
        answers
            .addresses
            .insert(300, AddressName::ImportThunk("puts".to_owned()));
        answers
            .addresses
            .insert(400, AddressName::CfString(vec![0xff, 1]));
        answers
            .addresses
            .insert(500, AddressName::CfString(Vec::new()));
        answers.addresses.insert(u64::MAX, AddressName::Landing);
        for (layered, max, bytes) in [
            (false, 0, &[][..]),
            (false, 2, &[0xff, 0][..]),
            (false, 256, &[0xff, 0, 1, 2][..]),
            (true, 256, &[0xff, 0, 1, 2][..]),
        ] {
            answers.windows.insert(
                (600, layered, max),
                WindowAnswer::Bytes(StringWindow {
                    bytes: bytes.to_vec(),
                    previous: Some(if layered { 0 } else { b'a' }),
                    pure: false,
                    wide: false,
                }),
            );
        }
        answers.windows.insert(
            (700, true, 2),
            WindowAnswer::Bytes(StringWindow {
                bytes: vec![1, 0],
                previous: None,
                pure: true,
                wide: true,
            }),
        );
        let bytes = encoded(&answers)?;
        assert_eq!(bytes[0], ALL);
        let mut input = Reader(&bytes);
        let (decoded, omitted) = decode(&mut input, 0, false)?;
        assert_eq!(omitted, 0);
        assert!(input.0.is_empty());
        assert_eq!(decoded, answers);
        assert_eq!(encoded(&decoded)?, bytes);
        for end in 0..bytes.len() {
            reject(&bytes[..end]);
        }
        Ok(())
    }

    #[test]
    fn compact_retries_need_a_complete_failed_first_probe() -> Result<()> {
        let pair = |address, layered, last, returned| {
            let mut answers = LiteralAnswers::default();
            for (max, size) in [(256, 256), (300, returned)] {
                // An invalid text character, then UTF-16 code units. Only
                // the last aligned pair can terminate the first window.
                let mut bytes = [b'A', 0].repeat(150);
                bytes[0] = 1;
                bytes[254] = 0;
                bytes[255] = last;
                bytes.truncate(size);
                answers.windows.insert(
                    (address, layered, max),
                    WindowAnswer::Bytes(StringWindow {
                        bytes,
                        previous: None,
                        pure: false,
                        wide: true,
                    }),
                );
            }
            answers
        };
        let mut answers = pair(0, true, 0, 300);
        let raw = encoded(&answers)?;
        assert!(answers.compact_pe_retries());
        assert!(encoded(&answers).is_err());
        let mut bytes = Vec::new();
        assert_eq!(encode(&mut bytes, 0, &answers, true)?, 302);
        assert_eq!(bytes.len() + 302, raw.len());
        assert_eq!(&bytes[bytes.len() - 4..], &[0, RETRY, 0xac, 2]);
        assert_eq!(decode(&mut Reader(&bytes), 0, true)?, (answers, 302));
        reject(&bytes);
        let invalid = |data: &[u8]| assert!(decode(&mut Reader(data), 0, true).is_err());
        invalid(&raw);
        invalid(&[WINDOWS, 1, 0, RETRY, 0xac, 2]);
        let end = bytes.len();
        for (index, value) in [
            (end - 5, 1), // adjacent zeroes straddle UTF-16 units
            (end - 4, 2), // different address
            (end - 3, RETRY | WIDE),
            (end - 3, RETRY ^ LAYERED),
            (end - 2, 0x80), // duplicate request key
        ] {
            let mut bad = bytes.clone();
            bad[index] = value;
            invalid(&bad);
        }
        // The same bytes at an odd address take the byte-string path.
        assert!(pair(1, true, 1, 300).compact_pe_retries());
        for mut untouched in [
            pair(0, true, 1, 300),
            pair(0, false, 0, 300),
            pair(0, true, 0, 299),
        ] {
            assert!(!untouched.compact_pe_retries());
            assert!(encoded(&untouched).is_ok());
        }
        let mut valid = pair(0, true, 0, 300);
        for value in valid.windows.values_mut() {
            let WindowAnswer::Bytes(window) = value else {
                unreachable!()
            };
            window.bytes[0] = b'A';
        }
        assert!(!valid.compact_pe_retries());
        // A third overlapping request must still agree beyond byte 256.
        let mut overlap = pair(0, true, 0, 300);
        let mut extra = overlap.windows[&(0, true, 300)].clone();
        let WindowAnswer::Bytes(window) = &mut extra else {
            unreachable!()
        };
        window.bytes.truncate(275);
        window.bytes[274] ^= 1;
        overlap.windows.insert((0, true, 275), extra);
        assert!(!overlap.compact_pe_retries());
        assert!(encoded(&overlap).is_err());
        let mut inconsistent = pair(0, true, 0, 300);
        let WindowAnswer::Bytes(long) = inconsistent.windows.get_mut(&(0, true, 300)).unwrap()
        else {
            unreachable!()
        };
        long.bytes[20] ^= 1;
        assert!(!inconsistent.compact_pe_retries());
        assert!(encoded(&inconsistent).is_err());
        Ok(())
    }

    #[test]
    fn invalid_masks_flags_tags_lengths_and_keys_are_rejected() {
        for malformed in [
            &[0][..],
            &[0x80 | READS, 1, 0, 8, 0],
            &[READS, 0],
            &[READS, 0x81, 0, 0, 8, 1], // nonminimal count
            &[READS, 1, 0, 7, 1],
            &[READS, 1, 0, 8, 0x80, 2], // value 256
            &[READS, 2, 0, 8, 1, 0, 8, 1],
            &[READS, 2, 0, 16, 1, 0, 8, 1],
            &[READS, 2, 0, 8, 1, 0, 16, 2], // different low bytes
            &[IMPORTS, 1, 0, 1, b'x', 0, 0],
            &[IMPORTS, 1, 0, 1, b'x', 1, b'y', 2],
            &[SYMBOLS, 1, 0, 1, 1, b'x'], // start underflow
            &[FUNCTIONS, 1, 0, 1, b'x', 2],
            &[FUNCTIONS, 1, 0, 1, 0xff, 1],
            &[KINDS, 1, 0, 1],                               // absent start
            &[FUNCTIONS | KINDS, 1, 0, 1, b'x', 0, 1, 0, 0], // default classification
            &[ADDRESSES, 1, 0, 4],
            &[ADDRESSES, 1, 0, 3, 2, 1, 0], // embedded NUL
            &[ADDRESSES, 2, 2, 0, 1, 1],    // backwards
            &[WINDOWS, 1, 0, 16, 1, 1, 1],
            &[WINDOWS, 1, 0, 0, 1, 0],
            &[WINDOWS, 1, 0, 0, 1, 2, 1, 2],
            &[WINDOWS, 2, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1],
            &[WINDOWS, 2, 0, LAYERED, 1, 1, 1, 0, 0, 1, 1, 1],
            &[WINDOWS, 2, 0, 0, 1, 1, 1, 0, 0, 2, 2, 2, 1], // conflicting bytes
            &[WINDOWS, 2, 0, 0, 1, 1, 1, 0, PURE, 2, 1, 1],
            &[WINDOWS, 2, 0, 0, 2, 1, 1, 0, 0, 3, 2, 1, 2], // conflicting extent
        ] {
            reject(malformed);
        }
    }

    #[test]
    fn cannot_write_empty_redundant_or_contradictory_evidence() {
        let mut answers = LiteralAnswers::default();
        assert!(encoded(&answers).is_err());
        answers.symbols.insert(1, (2, "later".to_owned()));
        assert!(encoded(&answers).is_err());
        answers.symbols.clear();
        answers.kinds.insert(4, FunctionValue::Address);
        assert!(encoded(&answers).is_err());
        answers.functions.insert(4, ("alias".to_owned(), false));
        answers.kinds.insert(4, FunctionValue::Exact);
        assert!(encoded(&answers).is_err());
        answers.kinds.clear();
        answers.reads.insert((5, 8), 1);
        answers.reads.insert((5, 32), 0);
        assert!(encoded(&answers).is_err());
    }

    #[test]
    fn field_limits_are_inclusive_and_checked_before_copying() -> Result<()> {
        let mut answers = LiteralAnswers::default();
        let max = u16::try_from(MAX_WINDOW)?;
        answers.windows.insert(
            (1, false, max),
            WindowAnswer::Bytes(StringWindow {
                bytes: vec![0; MAX_WINDOW],
                previous: None,
                pure: false,
                wide: false,
            }),
        );
        answers
            .addresses
            .insert(2, AddressName::CfString(vec![1; MAX_CF_BYTES]));
        answers
            .functions
            .insert(3, ("x".repeat(usize::try_from(MAX_STRING_BYTES)?), false));
        let (decoded, omitted) = decode(&mut Reader(&encoded(&answers)?), 0, false)?;
        assert_eq!(omitted, 0);
        assert_eq!(decoded, answers);
        answers.functions.get_mut(&3).unwrap().0.push('x');
        assert!(encoded(&answers).is_err());
        answers.functions.clear();
        answers
            .addresses
            .insert(2, AddressName::CfString(vec![1; MAX_CF_BYTES + 1]));
        assert!(encoded(&answers).is_err());
        answers.addresses.clear();
        let WindowAnswer::Bytes(window) = answers.windows.get_mut(&(1, false, max)).unwrap() else {
            unreachable!()
        };
        window.bytes.push(0);
        assert!(encoded(&answers).is_err());
        for (mut bytes, size, reason) in [
            (vec![WINDOWS, 1, 0, 0], u64::from(max) + 1, TOO_LARGE),
            (vec![WINDOWS, 1, 0, 0], u64::MAX, TOO_LARGE),
            (
                vec![ADDRESSES, 1, 0, 3],
                u64::try_from(MAX_CF_BYTES)? + 1,
                TOO_LARGE,
            ),
            (
                vec![ADDRESSES, 1, 0, 2],
                MAX_STRING_BYTES + 1,
                "callee answer name is too long",
            ),
        ] {
            push_varint(&mut bytes, size);
            let err = decode(&mut Reader(&bytes), 0, false).unwrap_err();
            assert_eq!(err.to_string(), reason);
        }
        Ok(())
    }

    #[test]
    fn counts_and_bytes_are_shared_across_tables() -> Result<()> {
        // Reader::count sees enough bytes for the declared number. Reject
        // before reading rows because the first table already spent one.
        let mut bytes = vec![READS | ADDRESSES, 1, 0, 8, 0];
        push_varint(&mut bytes, u64::try_from(MAX_ANSWERS)?);
        bytes.resize(bytes.len() + MAX_ANSWERS, 0);
        assert_eq!(
            decode(&mut Reader(&bytes), 0, false)
                .unwrap_err()
                .to_string(),
            TOO_LARGE
        );

        let mut answers = LiteralAnswers::default();
        answers.reads.insert((0, 8), 0);
        let limit = usize::try_from(MAX_CALLEE_LOG_BYTES)?;
        let mut out = vec![0; limit - 5];
        assert_eq!(encode(&mut out, 0, &answers, false)?, 0);
        assert_eq!(out.len(), limit);
        out.truncate(limit - 4);
        assert!(encode(&mut out, 0, &answers, false).is_err());
        assert!(out.len() <= limit);
        out.resize(limit + 1, 0);
        out[..5].copy_from_slice(&[READS, 1, 0, 8, 0]);
        assert_eq!(
            decode(&mut Reader(&out), 0, false).unwrap_err().to_string(),
            TOO_LARGE
        );
        Ok(())
    }
}
