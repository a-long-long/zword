//! What a firmware file with addresses is for, and its view: the ranges of the
//! file, in a stored snapshot of their bytes, mapped where the file says.
//!
//! The view is an ordinary raw firmware view ([`raw_firmware`]), so a program
//! gives the same functions and pseudocode here and as a raw image at the same
//! base. The addresses are observed. The processor is the user's word, a UF2
//! family ID, or inferred from an exception vector table; where none of the
//! three says it, no view is made.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use super::{File, Format, Image, Range, families};
use crate::{
    arm32::ArmMode,
    firmware_base::RawArch,
    m68k::{Abi, Cpu},
    native_view,
    raw_firmware::{
        self, CodeRange, ContainerFile, M68kOptions, MAX_VIEW_SEGMENTS, RawFirmwareView,
        SelectOptions, ViewSegment,
    },
    store,
};

/// Ranges and images one answer lists.
const MAX_LISTED: usize = 64;
/// A range of at most this size that is [`FAR`] from all others and that
/// nothing points into is taken for settings (option bytes, UICR), not code.
const SETTINGS_BYTES: u64 = 1024;
const FAR: u64 = 64 * 1024;

/// What the user said about the file.
#[derive(Default)]
pub(crate) struct Choice<'a> {
    pub arch: Option<&'a str>,
    /// For Cortex-M the address of the vector table to start from.
    pub base: Option<u64>,
    /// The image of a UF2 file that has several.
    pub child: Option<usize>,
    pub code: &'a [CodeRange],
    pub entries: &'a [u64],
    pub vectors: bool,
    pub abi: Abi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Processor {
    /// With the address of the vector table.
    CortexM(u64),
    Raw(RawArch),
    M68k(Cpu),
}

impl Processor {
    fn name(self) -> &'static str {
        match self {
            Self::CortexM(_) => "cortex-m",
            Self::Raw(arch) => arch.name(),
            Self::M68k(cpu) => cpu.architecture(Abi::None),
        }
    }
}

struct Decided {
    processor: Processor,
    /// `user_supplied`, `uf2_family` or `inferred`.
    basis: &'static str,
    /// What it was inferred from.
    evidence: Option<String>,
}

/// The first two words of a vector table, checked against the file.
struct Vectors {
    initial_sp: u32,
    reset: u32,
}

fn vectors(image: &Image, table: u64) -> Result<Vectors> {
    let words = image
        .word(table)
        .and_then(|sp| Some((sp, image.word(table + 4)?)));
    let (initial_sp, reset) =
        words.with_context(|| format!("the file has no vector table at 0x{table:x}"))?;
    ensure!(
        table.is_multiple_of(4),
        "a Cortex-M vector table is word-aligned, and 0x{table:x} is not"
    );
    raw_firmware::check_cortex_m_vectors(initial_sp, reset)?;
    let handler = u64::from(reset & !1);
    ensure!(
        image
            .range_of(handler)
            .is_some_and(|range| handler + 2 <= range.end())
            && !(table..table + 8).contains(&handler),
        "the reset handler of the vector table at 0x{table:x} would be at 0x{handler:x}, where \
         the file has no code"
    );
    Ok(Vectors { initial_sp, reset })
}

/// Where a vector table can begin: at the start of a range, or behind the
/// 256-byte second boot stage of an RP2040, which ends in its own checksum.
fn table_places(image: &Image) -> impl Iterator<Item = u64> {
    image.ranges.iter().map(|range| {
        let behind_boot = image.slice(range).first_chunk::<256>().is_some_and(|boot| {
            let (code, sum) = boot.split_at(252);
            crc32_mpeg2(code) == u32::from_le_bytes(sum.try_into().unwrap())
        });
        range.address + if behind_boot { 256 } else { 0 }
    })
}

/// CRC-32/MPEG-2, which the RP2040's boot ROM checks.
pub(super) fn crc32_mpeg2(bytes: &[u8]) -> u32 {
    bytes.iter().fold(u32::MAX, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte) << 24, |crc, _| {
            crc << 1 ^ if crc >> 31 == 1 { 0x04c1_1db7 } else { 0 }
        })
    })
}

/// Evidence that a Cortex-M vector table is at `table`, beyond what
/// [`vectors`] checks: a stack in RAM, and two more words that agree.
fn cortex_m_evidence(file: &File, image: &Image, table: u64) -> Option<String> {
    let found = vectors(image, table).ok()?;
    if !(0x1000_0004..=0x4000_0000).contains(&found.initial_sp) {
        return None;
    }
    let handler = |slot: u64| {
        image
            .word(table + slot * 4)
            .is_some_and(|word| word & 1 == 1 && image.range_of(u64::from(word & !1)).is_some())
    };
    let more = if handler(2) && handler(3) {
        "the NMI and HardFault handlers are Thumb addresses in the file too"
    } else if file
        .entry
        .as_ref()
        .is_some_and(|entry| entry.address & !1 == u64::from(found.reset & !1))
    {
        "the start record names the same reset handler"
    } else {
        return None;
    };
    Some(format!(
        "vector table at 0x{table:x}: initial stack pointer 0x{:x}, reset handler 0x{:x} (Thumb); \
         {more}",
        found.initial_sp, found.reset
    ))
}

/// Whether a range begins with an A32 vector table: at least five of its eight
/// words are branches or loads of PC.
fn a32_table(image: &Image, range: &Range) -> bool {
    let branches = (0..8)
        .filter_map(|slot| image.word(range.address + slot * 4))
        .filter(|word| word & 0xff00_0000 == 0xea00_0000 || word & 0xffff_f000 == 0xe59f_f000);
    range.address.is_multiple_of(4) && branches.count() >= 5
}

/// The processor by the user's word, else by the file. The error is the
/// sentence that says what is missing.
fn decide(file: &File, image: &Image, choice: &Choice<'_>) -> Result<Decided> {
    let decided = |processor, basis| Decided {
        processor,
        basis,
        evidence: None,
    };
    let table = || match choice.base {
        Some(base) => vectors(image, base).map(|_| base),
        None => table_places(image)
            .find(|&table| vectors(image, table).is_ok())
            .context(
                "no address range of the file begins with a Cortex-M vector table; pass its \
                 address as --base",
            ),
    };
    if let Some(arch) = choice.arch {
        let processor = match arch {
            "cortex-m" => Processor::CortexM(table()?),
            "aarch64" | "arm64" => Processor::Raw(RawArch::Aarch64),
            "arm" | "arm32" | "armv7" => Processor::Raw(RawArch::Arm32),
            crate::m68k::M68000_ARCHITECTURE => Processor::M68k(Cpu::M68000),
            crate::m68k::M68020_ARCHITECTURE => Processor::M68k(Cpu::M68020),
            _ => bail!(
                "--arch {arch} is not for {}: use cortex-m, arm, aarch64, m68k or m68020",
                file.format.a_name()
            ),
        };
        return Ok(decided(processor, "user_supplied"));
    }
    if let Some((chip, cpu)) = image.family.and_then(families::of) {
        return Ok(match cpu {
            families::Cpu::CortexM => decided(Processor::CortexM(table()?), "uf2_family"),
            families::Cpu::Arm => decided(Processor::Raw(RawArch::Arm32), "uf2_family"),
            _ => bail!(
                "its family ID says that it is for the chip {chip}, and Zword does not analyze \
                 {} code of firmware files",
                cpu.name()
            ),
        });
    }
    let places = choice.base.map_or_else(
        || table_places(image).collect::<Vec<_>>(),
        |base| vec![base],
    );
    for table in places {
        if let Some(evidence) = cortex_m_evidence(file, image, table) {
            return Ok(Decided {
                processor: Processor::CortexM(table),
                basis: "inferred",
                evidence: Some(evidence),
            });
        }
    }
    let first = &image.ranges[0];
    if a32_table(image, first) {
        return Ok(Decided {
            processor: Processor::Raw(RawArch::Arm32),
            basis: "inferred",
            evidence: Some(format!(
                "exception vectors of A32 code at 0x{:x}",
                first.address
            )),
        });
    }
    bail!(
        "it does not name its processor{}, and it begins with no ARM exception vectors to infer \
         it from",
        match image.family {
            Some(id) => format!(" (the family ID 0x{id:08x} is not one Zword knows a chip for)"),
            None => String::new(),
        }
    )
}

fn image_name(image: &Image) -> String {
    match image.family {
        None => "no family ID".to_owned(),
        Some(id) => match families::of(id) {
            Some((chip, _)) => chip.to_owned(),
            None => format!("family 0x{id:08x}"),
        },
    }
}

fn pick(file: &File, child: Option<usize>) -> Result<&Image> {
    let count = file.images.len();
    match child {
        Some(index) => file
            .images
            .get(index)
            .with_context(|| format!("the file has no image {index}; it has {count}")),
        None if count == 1 => Ok(&file.images[0]),
        None => {
            let names: Vec<_> = file
                .images
                .iter()
                .take(MAX_LISTED)
                .enumerate()
                .map(|(index, image)| format!("{index} {}", image_name(image)))
                .collect();
            bail!(
                "it holds images for {count} chips ({}): choose one with --child",
                names.join(", ")
            )
        }
    }
}

/// Why the user does not find code in this range, for ranges of data.
fn data_reason(
    image: &Image,
    index: usize,
    cortex_m: bool,
    points_into: &[u64],
) -> Option<&'static str> {
    let range = &image.ranges[index];
    if cortex_m
        && ((0x4000_0000..0x6000_0000).contains(&range.address) || range.address >= 0xa000_0000)
    {
        return Some("a Cortex-M processor runs no code at these addresses");
    }
    let before = index.checked_sub(1).map(|at| &image.ranges[at]);
    let after = image.ranges.get(index + 1);
    let alone = before.is_none_or(|other| range.address - other.end() >= FAR)
        && after.is_none_or(|other| other.address - range.end() >= FAR);
    (image.ranges.len() > 1
        && alone
        && range.size <= SETTINGS_BYTES
        && !points_into.iter().any(|&address| range.contains(address)))
    .then_some("inferred: a small range far from the others that no vector or start record names")
}

fn segment(name: &str, range: &Range, from: u64, to: u64, code: bool) -> ViewSegment {
    ViewSegment {
        name: name.to_owned(),
        address: from,
        file_offset: range.offset + (from - range.address),
        file_size: to - from,
        memory_size: to - from,
        executable: code,
        writable: false,
    }
}

/// The view of `image` for `decided`, whose parent is the snapshot of the
/// image's bytes, and the part of the report about it.
fn build(
    file: &File,
    image: &Image,
    decided: &Decided,
    choice: &Choice<'_>,
    parent: &str,
) -> Result<(RawFirmwareView, Value)> {
    let first = &image.ranges[0];
    let cortex_m = matches!(decided.processor, Processor::CortexM(_));
    let is_m68k = matches!(decided.processor, Processor::M68k(_));
    ensure!(
        cortex_m || choice.base.is_none_or(|base| base == first.address),
        "the file states its addresses, which begin at 0x{:x}: --base does not move them",
        first.address
    );
    ensure!(
        choice.code.is_empty() || matches!(decided.processor, Processor::Raw(_)),
        "--code is for --arch arm or aarch64"
    );
    ensure!(
        is_m68k || (choice.entries.is_empty() && !choice.vectors && choice.abi == Abi::None),
        "--entry, --vectors and --abi are for --arch m68k or m68020"
    );
    ensure!(
        image.ranges.len() <= MAX_VIEW_SEGMENTS,
        "the file has {} separate address ranges, more than the {MAX_VIEW_SEGMENTS} segments a \
         view holds",
        image.ranges.len()
    );
    // A start record counts where the file has the byte it names.
    let start = file.entry.as_ref().map(|entry| entry.address);
    let start = start.filter(|address| image.range_of(address & !1).is_some());
    let mut named: Vec<u64> = start
        .into_iter()
        .chain(choice.entries.iter().copied())
        .collect();
    if let Processor::CortexM(table) = decided.processor {
        let handlers = (1..48).filter_map(|slot| image.word(table + slot * 4));
        named.extend(
            handlers
                .filter(|word| word & 1 == 1)
                .map(|word| u64::from(word & !1)),
        );
    }
    let reasons: Vec<_> = (0..image.ranges.len())
        .map(|index| data_reason(image, index, cortex_m, &named))
        .collect();
    let mut roles = Vec::new();
    for (range, reason) in image.ranges.iter().zip(&reasons) {
        if let Some(reason) = reason
            && choice.code.is_empty()
            && roles.len() < MAX_LISTED
        {
            roles.push(json!({"address": range.address, "size": range.size, "reason": reason}));
        }
    }
    let (mut view, mut report) = match decided.processor {
        Processor::CortexM(table) => cortex_m_view(image, table, start, &reasons)?,
        Processor::Raw(arch) => raw_view(image, arch, start, &reasons, choice, parent)?,
        Processor::M68k(cpu) => m68k_view(image, cpu, start, &reasons, choice, parent)?,
    };
    ensure!(
        view.segments.len() <= MAX_VIEW_SEGMENTS,
        "the file has {} separate address ranges, which make {} segments; a view holds \
         {MAX_VIEW_SEGMENTS}",
        image.ranges.len(),
        view.segments.len()
    );
    if !roles.is_empty() {
        report["data_ranges"] = json!(roles);
    }
    view.parent_binary_id = parent.to_owned();
    file.format.name().clone_into(&mut view.label);
    "declared".clone_into(&mut view.base_state);
    "declared".clone_into(&mut view.base_confidence);
    Ok((view, report))
}

fn empty_view(architecture: &str) -> RawFirmwareView {
    RawFirmwareView {
        version: 1,
        parent_binary_id: String::new(),
        label: String::new(),
        architecture: architecture.to_owned(),
        entry: None,
        entry_mode: None,
        base: None,
        base_state: String::new(),
        base_confidence: String::new(),
        layout_state: String::new(),
        segments: Vec::new(),
        entries: Vec::new(),
        abi: None,
        platform: None,
        container: None,
    }
}

/// As [`raw_firmware::cortex_m`] lays out a flash dump: the two words that are
/// known not to be code, and the rest of the range.
fn cortex_m_view(
    image: &Image,
    table: u64,
    start: Option<u64>,
    reasons: &[Option<&'static str>],
) -> Result<(RawFirmwareView, Value)> {
    let Vectors { initial_sp, reset } = vectors(image, table)?;
    let entry = u64::from(reset & !1);
    let mut view = empty_view("arm");
    for (range, reason) in image.ranges.iter().zip(reasons) {
        if range.contains(table) {
            if range.address < table {
                let boot = segment("flash", range, range.address, table, true);
                view.segments.push(boot);
            }
            let vectors = segment("initial_vectors", range, table, table + 8, false);
            view.segments.push(vectors);
            if table + 8 < range.end() {
                let flash = segment("flash", range, table + 8, range.end(), true);
                view.segments.push(flash);
            }
        } else {
            let name = if reason.is_none() { "flash" } else { "data" };
            let mut other = segment(name, range, range.address, range.end(), reason.is_none());
            // RAM by the memory map of the architecture.
            if (0x2000_0000..0x4000_0000).contains(&range.address) {
                "ram".clone_into(&mut other.name);
                other.writable = true;
            }
            view.segments.push(other);
        }
    }
    ensure!(
        view.segments.iter().any(|segment| segment.executable
            && (segment.address..segment.address + segment.memory_size).contains(&entry)),
        "the reset handler 0x{entry:x} is not in a range that can hold code"
    );
    view.entry = Some(entry);
    view.entry_mode = Some(ArmMode::Thumb);
    view.base = Some(table);
    "flat_flash".clone_into(&mut view.layout_state);
    let mut details = json!({
        "base": table, "base_state": "declared", "initial_sp": initial_sp,
        "reset_vector": reset, "entry": entry, "entry_mode": ArmMode::Thumb,
    });
    if let Some(start) = start.filter(|start| start & !1 != entry) {
        details["note"] = json!(format!(
            "The start record names 0x{start:x}; the processor starts at the reset handler, \
             0x{entry:x}."
        ));
    }
    Ok((
        view,
        json!({"payload_kind": "cortex_m", "cortex_m": details}),
    ))
}

/// Each range as [`raw_firmware::select`] lays out a raw image at its address.
fn raw_view(
    image: &Image,
    arch: RawArch,
    start: Option<u64>,
    reasons: &[Option<&'static str>],
    choice: &Choice<'_>,
    parent: &str,
) -> Result<(RawFirmwareView, Value)> {
    let mut code = vec![Vec::new(); image.ranges.len()];
    for &stated in choice.code {
        let within = image
            .ranges
            .iter()
            .position(|range| range.contains(stated.start) && stated.end <= range.end())
            .with_context(|| {
                format!(
                    "--code 0x{:x}:0x{:x} is not within one address range of the file",
                    stated.start, stated.end
                )
            })?;
        code[within].push(stated);
    }
    let mut view = empty_view(arch.name());
    let mut layouts = Vec::new();
    for (index, range) in image.ranges.iter().enumerate() {
        let data = if choice.code.is_empty() {
            reasons[index].is_some()
        } else {
            code[index].is_empty()
        };
        if data {
            let data = segment("__DATA", range, range.address, range.end(), false);
            view.segments.push(ViewSegment {
                writable: true,
                ..data
            });
            continue;
        }
        let options = SelectOptions {
            base: Some(range.address),
            arch: Some(arch),
            code: std::mem::take(&mut code[index]),
            ..SelectOptions::default()
        };
        let mut report = json!({});
        let part = raw_firmware::raw_view(
            image.slice(range),
            parent,
            range.offset,
            &options,
            String::new(),
            &mut report,
        )?;
        if index == 0 {
            view.entry = part.entry;
        }
        view.layout_state = part.layout_state;
        view.segments.extend(part.segments);
        if layouts.len() < MAX_LISTED {
            layouts.push(report["layout"].take());
        }
    }
    view.base = Some(image.ranges[0].address);
    // A raw image starts at its first byte. So does this one, unless its start
    // record says otherwise and no exception vectors are there.
    let is_code = |address: u64| {
        view.segments.iter().any(|segment| {
            segment.executable
                && (segment.address..segment.address + segment.memory_size).contains(&address)
        })
    };
    let thumb = arch == RawArch::Arm32 && start.is_some_and(|start| start & 1 == 1);
    let start = start.map(|start| if thumb { start & !1 } else { start });
    if let Some(start) = start.filter(|&start| is_code(start))
        && !(arch == RawArch::Arm32 && a32_table(image, &image.ranges[0]))
    {
        view.entry = Some(start);
        view.entry_mode = thumb.then_some(ArmMode::Thumb);
    }
    let report = json!({
        "payload_kind": "raw_code",
        "entry": view.entry,
        "layout": layouts,
    });
    Ok((view, report))
}

fn m68k_view(
    image: &Image,
    cpu: Cpu,
    start: Option<u64>,
    reasons: &[Option<&'static str>],
    choice: &Choice<'_>,
    parent: &str,
) -> Result<(RawFirmwareView, Value)> {
    let first = &image.ranges[0];
    let mut entries = choice.entries.to_vec();
    // Many tools write a start address of 0 when they know none.
    let start = start.filter(|&start| {
        let table = first.address..first.address + crate::m68k::VECTOR_TABLE_BYTES as u64;
        let in_table = choice.vectors && table.contains(&start);
        start.is_multiple_of(2) && start != 0 && !in_table
    });
    let start = start.filter(|start| !entries.contains(start));
    entries.extend(start);
    let others: Vec<_> = image.ranges[1..]
        .iter()
        .zip(&reasons[1..])
        .map(|(range, reason)| {
            let (name, code) = match reason {
                None => ("image", true),
                Some(_) => ("data", false),
            };
            segment(name, range, range.address, range.end(), code)
        })
        .collect();
    let options = M68kOptions {
        cpu,
        base: first.address,
        entries: &entries,
        vectors: choice.vectors,
        others: &others,
    };
    let (report, mut view) =
        raw_firmware::m68k_view(image.slice(first), Some(&options), choice.abi, parent)?;
    for entry in &mut view.entries {
        if Some(entry.address) == start && entry.slot.is_none() {
            "start_record".clone_into(&mut entry.name);
        }
    }
    let mut details = report["m68k"].clone();
    details["base_state"] = json!("declared");
    let report = json!({"payload_kind": report["payload_kind"], "m68k": details});
    Ok((view, report))
}

/// What the file holds, without a word about its processor.
fn summary(file: &File) -> Value {
    let images: Vec<_> = file
        .images
        .iter()
        .take(MAX_LISTED)
        .map(|image| {
            let ranges: Vec<_> = image
                .ranges
                .iter()
                .take(MAX_LISTED)
                .map(|range| {
                    json!({"address": range.address, "end": range.end(), "size": range.size})
                })
                .collect();
            let mut row = json!({
                "data_bytes": image.bytes.len(),
                "ranges": ranges,
                "total_ranges": image.ranges.len(),
            });
            if let Some(id) = image.family {
                let known = families::of(id);
                row["family"] = json!({
                    "id": format!("0x{id:08x}"),
                    "chip": known.map(|(chip, _)| chip),
                    "processor": known.map(|(_, cpu)| cpu.name()),
                });
            }
            row
        })
        .collect();
    let mut summary = json!({
        "format": file.format,
        "records": file.records,
        "images": images,
        "total_images": file.images.len(),
        "entry_record": file.entry,
    });
    if let Some(header) = &file.header {
        summary["header"] = json!(header);
    }
    let mut notes = file.notes.clone();
    if file.images.iter().any(|image| image.ranges.len() > 1) {
        notes.push("The file has no bytes between its ranges; nothing is mapped there.".to_owned());
    }
    summary["notes"] = json!(notes);
    summary
}

fn processor_row(decided: &Decided) -> Value {
    json!({
        "architecture": decided.processor.name(),
        "basis": decided.basis,
        "evidence": decided.evidence,
    })
}

/// The part of an artifact inspection about a file of one of the formats, and
/// why it is not read if it is damaged.
pub(crate) fn describe(path: &Path) -> Result<(Option<Value>, Option<String>)> {
    let file = match super::parse_file(path) {
        Ok(file) => file,
        Err(error) if error.downcast_ref::<std::io::Error>().is_some() => return Err(error),
        Err(error) => return Ok((None, Some(format!("{error:#}")))),
    };
    let mut row = summary(&file);
    let choice = Choice::default();
    match pick(&file, None).and_then(|image| decide(&file, image, &choice)) {
        Ok(decided) => row["processor"] = processor_row(&decided),
        Err(error) => row["processor_unknown"] = json!(format!("{error:#}")),
    }
    row["next"] = json!(advice(&file));
    Ok((Some(row), None))
}

/// What to do with a file that is not analyzed as it is.
fn advice(file: &File) -> String {
    let what = file.format.a_name();
    let select = "map it with CLI firmware select <file>";
    let mcp = "(MCP apple_firmware with operation select";
    let choice = Choice::default();
    match pick(file, None).and_then(|image| {
        let decided = decide(file, image, &choice)?;
        build(file, image, &decided, &choice, "").map(|_| ())
    }) {
        Ok(()) => format!(
            "this is {what}: pass its path instead of its binary ID, or {select} {mcp}) and pass \
             the binary_id it returns"
        ),
        Err(error) if unsupported_chip(file) => format!("this is {what}: {error:#}"),
        Err(error) => format!(
            "this is {what}, and {error:#}: {select} --arch cortex-m, arm, aarch64, m68k or \
             m68020 {mcp} and arch) and pass the binary_id it returns"
        ),
    }
}

/// Whether the file is for one chip only, whose code is not analyzed.
fn unsupported_chip(file: &File) -> bool {
    let [image] = &file.images[..] else {
        return false;
    };
    image
        .family
        .and_then(families::of)
        .is_some_and(|(_, cpu)| !matches!(cpu, families::Cpu::CortexM | families::Cpu::Arm))
}

/// Why the file at `path` cannot be analyzed under its own binary ID.
pub(crate) fn guidance(path: &Path, format: Format) -> String {
    match super::parse_file(path) {
        Ok(file) => advice(&file),
        Err(error) => format!("this is {}, but {error:#}", format.a_name()),
    }
}

/// Inspect the file, or with `store` pin its view for native analysis.
pub(crate) fn operation(
    path: &Path,
    file_id: Option<&str>,
    choice: &Choice<'_>,
    store: Option<&Path>,
) -> Result<Value> {
    let file = super::parse_file(path)?;
    let mut report = json!({
        "status": "complete",
        "payload_kind": "unknown",
        "input_size": std::fs::metadata(path)?.len(),
        "origin": {"container": file.format, "transform": "records_to_memory"},
        "firmware_file": summary(&file),
    });
    let made = pick(&file, choice.child).and_then(|image| {
        let decided = decide(&file, image, choice)?;
        let id = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&image.bytes));
        let made = build(&file, image, &decided, choice, &id)?;
        Ok((image, decided, made))
    });
    let (image, decided, (mut view, part)) = match (made, store) {
        (Ok(made), _) => made,
        (Err(error), None) if choice.arch.is_none() && choice.base.is_none() => {
            report["status"] = json!("unsupported");
            report["note"] = json!(format!("{error:#}"));
            report["next_steps"] = json!([advice(&file)]);
            return Ok(report);
        }
        (Err(error), _) => {
            return Err(error.context(format!("{} is not mapped", file.format.a_name())));
        }
    };
    for (key, value) in part.as_object().into_iter().flatten() {
        report[key] = value.clone();
    }
    report["payload_size"] = json!(image.bytes.len());
    report["processor"] = processor_row(&decided);
    let Some(store) = store else {
        report["next_steps"] = json!([
            "Pass the file's path to functions, decompile, find-string and the other commands, \
             or use firmware select and pass the binary_id it returns."
        ]);
        return Ok(report);
    };
    view.container = Some(ContainerFile {
        format: file.format.id().to_owned(),
        binary_id: file_id
            .context("select needs the input's binary ID")?
            .to_ascii_lowercase(),
        processor_basis: decided.basis.to_owned(),
        processor_evidence: decided.evidence,
        ranges: image.ranges.len(),
    });
    let bytes = native_view::publish(store, &image.bytes)?;
    ensure!(
        bytes.binary_id == view.parent_binary_id,
        "the stored bytes are not those of the file"
    );
    Ok(raw_firmware::publish_view(store, view, report)?.2)
}

/// The view of the file at `path` when the file itself says enough to make
/// one. `None` leaves the file as it is; analyzing it then says why.
pub(crate) fn automatic(
    store: &Path,
    path: &Path,
    file_id: &str,
) -> Result<Option<(String, PathBuf)>> {
    let choice = Choice::default();
    let Ok(file) = super::parse_file(path) else {
        return Ok(None);
    };
    if pick(&file, None)
        .and_then(|image| {
            let decided = decide(&file, image, &choice)?;
            build(&file, image, &decided, &choice, "")
        })
        .is_err()
    {
        return Ok(None);
    }
    let report = operation(path, Some(file_id), &choice, Some(store))?;
    let id = report["binary_id"]
        .as_str()
        .context("the view has no ID")?
        .to_owned();
    let snapshot = store::open_snapshot(store, &id)?;
    Ok(Some((id, snapshot)))
}
