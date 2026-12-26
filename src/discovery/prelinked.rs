//! Split ARM64 kernelcaches collect kext code in an unflagged outer
//! __PLK_TEXT_EXEC,__text section. Only the inner Mach-O instruction
//! sections tell us where code is. The padding between kexts is not code.

use std::{fs::File, io::Read, ops::Range, path::Path};

use anyhow::{Context, Result, ensure};
use object::{
    LittleEndian as LE,
    macho::*,
    read::macho::{MachHeader, Section as _, Segment as _},
};

use crate::{
    image::{Image, MAX_MAPPED_BYTE_READ, MachoDiscovery, Segment},
    kernelcache::MAX_TOTAL_IMAGE_COMMAND_BYTES,
    xnu_plist::{self, PlistValue},
};

const HEADER: usize = 32;
const MAX_COMMAND_BYTES: usize = 64 * 1024;
const MAX_MEMBERS: usize = 16_384;
type Header = MachHeader64<LE>;

/// Choose the discovery marker from a bounded prefix. The discovery pass
/// checks the actual mappings and reads all evidence from the opened image.
pub(crate) fn is_split(mut input: impl Read) -> bool {
    split_subtype(|_, bytes| Ok(input.read_exact(bytes)?))
        .ok()
        .flatten()
        .is_some()
}

/// An index uses the same marker as v193. The x1 subtype has its own
/// sweep policy. Do not cache an I/O failure as a negative probe.
pub(crate) fn split_index_input(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    split_index_probe(|_, bytes| Ok(file.read_exact(bytes)?))
}

pub(super) fn split_index_image(image: &Image) -> Result<bool> {
    if image.kernelcache_backing().is_none()
        || image.fileset_header_range().is_some()
        || image.info.architecture != "aarch64"
    {
        return Ok(false);
    }
    // Captures and paged snapshots must not reopen an unverified path.
    split_index_probe(|offset, bytes| image.read_source(0, offset, bytes))
}

fn split_index_probe(read: impl FnMut(u64, &mut [u8]) -> Result<()>) -> Result<bool> {
    Ok(split_subtype(read)?
        .is_some_and(|subtype| !crate::image::is_arm64e_x1_subtype(CPU_TYPE_ARM64.0, subtype)))
}

fn split_subtype(mut read: impl FnMut(u64, &mut [u8]) -> Result<()>) -> Result<Option<u32>> {
    let mut prefix = [0; HEADER];
    read(0, &mut prefix)?;
    let Ok(header) = Header::parse(&prefix[..], 0) else {
        return Ok(None);
    };
    let size = header.sizeofcmds(LE) as usize;
    if !crate::image::is_thin_arm64_macho(&prefix)
        || header.filetype(LE) != MH_EXECUTE
        || size > MAX_COMMAND_BYTES
    {
        return Ok(None);
    }
    let mut bytes = vec![0; HEADER + size];
    bytes[..HEADER].copy_from_slice(&prefix);
    read(HEADER as u64, &mut bytes[HEADER..])?;
    let Ok(commands) = header.load_commands(LE, &bytes[..], 0) else {
        return Ok(None);
    };
    let (mut text, mut info, mut code) = (false, false, false);
    for command in commands {
        let Some((segment, _)) = command.ok().and_then(|cmd| cmd.segment_64().ok().flatten())
        else {
            continue;
        };
        match segment.name() {
            b"__PRELINK_TEXT" => text = true,
            b"__PRELINK_INFO" => info = true,
            // Merged kernels also have this segment, but its size is zero.
            b"__PLK_TEXT_EXEC" if segment.filesize.get(LE) > 0 => code = true,
            _ => {}
        }
    }
    Ok((text && info && code).then(|| header.cpusubtype(LE).0))
}

pub(super) fn extend(
    image: &Image,
    metadata: &mut Option<MachoDiscovery>,
    warnings: &mut Vec<String>,
) {
    // Never fall back to sweeping every executable segment of a split
    // cache when the outer metadata could not be read.
    let metadata = metadata.get_or_insert_with(|| MachoDiscovery {
        code_ranges: None,
        section_ranges: Vec::new(),
        header_range: None,
        objc_tail_sections: None,
        symbols: Default::default(),
        warnings: Vec::new(),
    });
    let Some(outer) = metadata.code_ranges.as_mut() else {
        metadata.code_ranges = Some(Vec::new());
        warnings.push("split kernelcache has no verified outer instruction sections".into());
        return;
    };
    // A conflicting outer declaration can mark the aggregate as code.
    // Discard it even when the inner declarations turn out to be unusable.
    let outside = |range: &Range<u64>| {
        !image.info.segments.iter().any(|segment| {
            matches!(
                segment.name.as_deref(),
                Some("__PLK_TEXT_EXEC" | "__PRELINK_TEXT" | "__PRELINK_INFO")
            ) && overlap(
                range.start,
                range.end - range.start,
                segment.address,
                segment.memory_size,
            )
        })
    };
    outer.retain(outside);
    metadata.section_ranges.retain(outside);
    match sections(image) {
        Ok((ranges, skipped)) => {
            if skipped != 0 {
                warnings.push(format!("split kernelcache skipped {skipped} member headers with missing or inconsistent instruction metadata"));
            }
            outer.extend_from_slice(&ranges);
            metadata.section_ranges.extend(ranges);
            metadata
                .section_ranges
                .sort_unstable_by_key(|r| (r.start, r.end));
        }
        Err(error) => warnings.push(format!("split kernelcache kext discovery skipped: {error}")),
    }
}

fn read(image: &Image, area: &Segment, start: u64, len: usize) -> Result<Vec<u8>> {
    let delta = start
        .checked_sub(area.address)
        .context("address before segment")?;
    ensure!(
        delta
            .checked_add(len as u64)
            .is_some_and(|n| n <= area.file_size.min(area.memory_size)),
        "metadata extends past segment"
    );
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        let at = bytes.len() as u64;
        let mapped =
            image.read_mapped_bytes(start + at, (len - bytes.len()).min(MAX_MAPPED_BYTE_READ))?;
        ensure!(
            mapped.source_index == 0 && mapped.file_offset == area.file_offset + delta + at,
            "metadata mapping disagrees with segment"
        );
        bytes.extend(mapped.bytes);
    }
    Ok(bytes)
}

fn unique<'a>(image: &'a Image, name: &str) -> Result<&'a Segment> {
    let mut matches = image
        .info
        .segments
        .iter()
        .filter(|s| s.name.as_deref() == Some(name));
    let segment = matches.next().context("missing split segment")?;
    let file_size = image.source_size(0)?;
    ensure!(
        matches.next().is_none()
            && segment.readable
            && segment.address.checked_add(segment.memory_size).is_some()
            && segment
                .file_offset
                .checked_add(segment.file_size)
                .is_some_and(|end| end <= file_size),
        "invalid split segment mapping"
    );
    Ok(segment)
}

fn sections(image: &Image) -> Result<(Vec<Range<u64>>, usize)> {
    ensure!(
        image.kernelcache_backing().is_some()
            && image.fileset_header_range().is_none()
            && image.info.architecture == "aarch64"
            && image.info.encryption.is_none(),
        "unsupported split kernelcache image"
    );
    let top = unique(image, "__TEXT")?;
    let headers = unique(image, "__PRELINK_TEXT")?;
    let info = unique(image, "__PRELINK_INFO")?;
    let code = unique(image, "__PLK_TEXT_EXEC")?;
    ensure!(
        top.file_offset == 0
            && !headers.executable
            && !info.executable
            && code.executable
            && !code.writable,
        "inconsistent split segment protections"
    );
    for area in [headers, info, code] {
        for other in &image.info.segments {
            if std::ptr::eq(area, other) {
                continue;
            }
            ensure!(
                !overlap(
                    area.address,
                    area.memory_size,
                    other.address,
                    other.memory_size
                ) && !overlap(
                    area.file_offset,
                    area.file_size,
                    other.file_offset,
                    other.file_size
                ),
                "overlapping split segment mappings"
            );
        }
    }
    let prefix = read(image, top, top.address, HEADER)?;
    let header = Header::parse(&prefix[..], 0)?;
    let size = header.sizeofcmds(LE) as usize;
    ensure!(
        size <= MAX_COMMAND_BYTES && header.filetype(LE) == MH_EXECUTE,
        "invalid split header"
    );
    let bytes = read(image, top, top.address, HEADER + size)?;
    let mut seen = 0;
    for cmd in header.load_commands(LE, &bytes[..], 0)? {
        let cmd = cmd?;
        ensure!(
            cmd.cmd() != LC_DATA_IN_CODE,
            "outer inline data unsupported"
        );
        let Some((segment, data)) = cmd.segment_64()? else {
            continue;
        };
        let (area, name) = match segment.name() {
            b"__PRELINK_TEXT" => (headers, b"__text"),
            b"__PRELINK_INFO" => (info, b"__info"),
            b"__PLK_TEXT_EXEC" => (code, b"__text"),
            _ => continue,
        };
        let [section] = segment.sections(LE, data)? else {
            anyhow::bail!("ambiguous split section table")
        };
        ensure!(
            segment.flags.get(LE).0 & !SG_NORELOC.0 == 0
                && section.name() == name
                && section.segname == segment.segname
                && section.flags.get(LE).0 == 0
                && section.addr.get(LE) == area.address
                && u64::from(section.offset.get(LE)) == area.file_offset
                && section.size.get(LE) == area.file_size
                && area.file_size == area.memory_size
                && area.file_size != 0,
            "unexpected split section layout"
        );
        seen += 1;
    }
    ensure!(seen == 3, "missing split section");
    ensure!(
        info.file_size <= xnu_plist::MAX_PLIST_BYTES as u64,
        "split plist exceeds byte limit"
    );
    // Errors can quote arbitrary tag names or IDREFs. Keep untrusted
    // plist text out of sweep manifests and paged diagnostics.
    let plist = xnu_plist::parse(&read(image, info, info.address, info.file_size as usize)?)
        .map_err(|_| anyhow::anyhow!("invalid split kernelcache plist"))?;
    let members = field(&plist, "_PrelinkInfoDictionary")?
        .and_then(|v| v.as_array())
        .context("missing prelink dictionary")?;
    ensure!(members.len() <= MAX_MEMBERS, "split member limit exceeded");
    // Each range is tagged with the ordinal of the member that declared it.
    let mut tagged = Vec::new();
    let mut starts = std::collections::HashSet::new();
    let mut skipped = 0;
    let mut remaining = MAX_TOTAL_IMAGE_COMMAND_BYTES;
    for member in members {
        let start = match member_address(member) {
            Ok(Some(address)) => address,
            Ok(None) => continue,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        // Two rows naming one header describe the same code once.
        if !starts.insert(start) {
            continue;
        }
        match member_ranges(image, headers, code, start, &mut remaining) {
            Ok(member) => tagged.extend(member.into_iter().map(|range| (range, starts.len()))),
            Err(_) => skipped += 1,
        }
    }
    let (ranges, overlapping) = disjoint_members(tagged);
    skipped += overlapping;
    ensure!(
        !ranges.is_empty(),
        "no verified split member instruction sections"
    );
    ensure!(
        ranges.windows(2).all(|p| p[0].end <= p[1].start),
        "overlapping split member instruction sections"
    );
    Ok((ranges, skipped))
}

/// The ranges of members whose instruction sections overlap no other
/// member's, and the number of members dropped. An overlap cannot say
/// which declaration is right, so every member involved is skipped.
fn disjoint_members(mut tagged: Vec<(Range<u64>, usize)>) -> (Vec<Range<u64>>, usize) {
    tagged.sort_unstable_by_key(|(range, member)| (range.start, range.end, *member));
    let mut bad = std::collections::HashSet::new();
    let mut group = 0..0;
    let mut end = 0;
    // A group of ranges chained by overlaps: each one after the first
    // starts before the furthest end so far, so it overlaps an earlier one.
    for at in 0..=tagged.len() {
        if let Some((range, _)) = tagged.get(at)
            && at > group.start
            && range.start < end
        {
            group.end = at + 1;
            end = end.max(range.end);
            continue;
        }
        if group.len() > 1 {
            bad.extend(tagged[group.clone()].iter().map(|(_, member)| *member));
        }
        if let Some((range, _)) = tagged.get(at) {
            group = at..at + 1;
            end = range.end;
        }
    }
    let ranges = tagged
        .into_iter()
        .filter(|(_, member)| !bad.contains(member))
        .map(|(range, _)| range)
        .collect();
    (ranges, bad.len())
}

fn field<'a>(value: &'a PlistValue, name: &str) -> Result<Option<&'a PlistValue>> {
    let PlistValue::Dict(entries) = value else {
        anyhow::bail!("expected a split kernelcache dictionary");
    };
    let mut matching = entries.iter().filter(|(key, _)| key == name);
    let first = matching.next().map(|(_, value)| value);
    ensure!(
        matching.next().is_none(),
        "duplicate split kernelcache property"
    );
    Ok(first)
}

// Only a genuinely codeless entry may omit both addresses. An invalid
// source address cannot be replaced by a seemingly valid load address.
fn member_address(member: &PlistValue) -> Result<Option<u64>> {
    let integer = |key| {
        field(member, key)?
            .map(|v| v.as_u64().context("expected an integer"))
            .transpose()
    };
    let load = integer("_PrelinkExecutableLoadAddr")?.filter(|&a| a != i64::MAX as u64);
    let source = integer("_PrelinkExecutableSourceAddr")?.filter(|&a| a != i64::MAX as u64);
    let size = integer("_PrelinkExecutableSize")?;
    let Some(start) = source.or(load) else {
        ensure!(size.unwrap_or(0) == 0, "missing split member address");
        return Ok(None);
    };
    ensure!(
        load.is_none_or(|load| load == start)
            && size != Some(0)
            && field(member, "CFBundleIdentifier")?
                .and_then(PlistValue::as_str)
                .is_some_and(|id| !id.is_empty()),
        "inconsistent split member entry"
    );
    Ok(Some(start))
}

fn overlap(a: u64, n: u64, b: u64, m: u64) -> bool {
    a.max(b) < a.saturating_add(n).min(b.saturating_add(m))
}

// Each kext declares its file offsets relative to the embedded header.
// The same ranges must be mapped by the enclosing read-only executable
// segment. Do not salvage a prefix of a malformed member.
fn member_ranges(
    image: &Image,
    headers: &Segment,
    code: &Segment,
    start: u64,
    remaining: &mut u64,
) -> Result<Vec<Range<u64>>> {
    let prefix = read(image, headers, start, HEADER)?;
    let header = Header::parse(&prefix[..], 0)?;
    let size = header.sizeofcmds(LE) as usize;
    ensure!(
        crate::image::is_thin_arm64_macho(&prefix)
            && header.filetype(LE) == MH_KEXT_BUNDLE
            && size <= MAX_COMMAND_BYTES
    );
    *remaining = remaining
        .checked_sub(size as u64)
        .context("member command limit")?;
    let bytes = read(image, headers, start, HEADER + size)?;
    let header_offset = headers.file_offset + (start - headers.address);
    let mut saw_header = false;
    let mut ranges = Vec::new();
    let mut consumed = 0;
    for cmd in header.load_commands(LE, &bytes[..], 0)? {
        let cmd = cmd?;
        consumed += cmd.cmdsize() as usize;
        ensure!(
            cmd.cmdsize() % 8 == 0
                && !matches!(
                    cmd.cmd(),
                    LC_DATA_IN_CODE | LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 | LC_SEGMENT
                )
        );
        let Some((segment, data)) = cmd.segment_64()? else {
            continue;
        };
        let vm = segment.vmaddr.get(LE);
        let file = segment.fileoff.get(LE);
        let len = segment.filesize.get(LE);
        let memory = segment.vmsize.get(LE);
        let sections = segment.sections(LE, data)?;
        ensure!(data.len() == std::mem::size_of_val(sections));
        if segment.name() == b"__TEXT" {
            ensure!(
                !saw_header
                    && vm == start
                    && file == 0
                    && len.min(memory) >= bytes.len() as u64
                    && len.max(memory) <= headers.file_size - (start - headers.address)
                    && segment.flags.get(LE).0 & !SG_NORELOC.0 == 0
                    && segment.initprot.get(LE) == VM_PROT_READ
            );
            saw_header = true;
        }
        if segment.name() != b"__TEXT_EXEC" {
            let offset = header_offset
                .checked_add(file)
                .context("member offset overflow")?;
            ensure!(
                !overlap(vm, memory, code.address, code.memory_size)
                    && !overlap(offset, len, code.file_offset, code.file_size)
            );
            continue;
        }
        let prot = segment.initprot.get(LE);
        ensure!(
            ranges.is_empty()
                && segment.flags.get(LE).0 == 0
                && prot.contains(VM_PROT_EXECUTE)
                && prot.contains(VM_PROT_READ)
                && !prot.contains(VM_PROT_WRITE)
                && vm >= code.address
                && vm
                    .checked_add(memory)
                    .is_some_and(|end| end <= code.address + code.memory_size)
                && len == memory
                && header_offset.checked_add(file) == Some(code.file_offset + (vm - code.address))
        );
        ensure!((1..=2).contains(&sections.len()));
        for section in sections {
            let addr = section.addr.get(LE);
            let size = section.size.get(LE);
            let flags = section.flags.get(LE);
            let end = addr
                .checked_add(size)
                .context("split section end overflow")?;
            ensure!(
                section.segname == segment.segname
                    && matches!(section.name(), b"__text" | b"__stubs")
                    && flags.contains(S_ATTR_PURE_INSTRUCTIONS)
                    && flags.0 & (S_ATTR_EXT_RELOC.0 | S_ATTR_LOC_RELOC.0) == 0
                    && section.nreloc.get(LE) == 0
                    && matches!(flags.typ(), S_REGULAR | S_SYMBOL_STUBS)
                    && addr >= vm
                    && end <= vm + len
                    && addr % 4 == 0
                    && size % 4 == 0
                    && size > 0
                    && u64::from(section.offset.get(LE)) == file + (addr - vm)
            );
            ranges.push(addr..end);
        }
    }
    ensure!(saw_header && !ranges.is_empty() && consumed == size);
    Ok(ranges)
}

#[cfg(test)]
pub(crate) mod tests;
