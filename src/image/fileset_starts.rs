//! Sweep-only LC_FUNCTION_STARTS reading for an ARM64 fileset kernel.
//!
//! ld64's LinkEdit.hpp emits unsigned differences in section order. The
//! final instruction section can have a lower address than its predecessor.
//! Keep the ordinary reader strict. Here accept just one such step, proved
//! by the next section's mapped start and every remaining record.

use super::{
    BoundedObjectRead, Image, ImageInput, RuntimeStart, RuntimeStartSource, RuntimeStarts, Segment,
    fileset_entry, fileset_load_commands, segment_file_offset,
};
use crate::macho_fileset::{MachFilesetImageInspection, MachFilesetStatus};
use anyhow::{Context, Result, ensure};
use object::{
    LittleEndian as Le,
    macho::*,
    read::macho::{MachHeader, Section as _, Segment as _},
};
use std::{fs::File, ops::Range};

const MAX_TABLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ROWS: usize = 262_144;
const KERNEL: &[u8] = b"com.apple.kernel";

pub(crate) struct OrderedStarts {
    ordinal: usize,
    pub starts: RuntimeStarts,
    pub warning: String,
}

/// Select v196 only for a complete, unambiguous table. A format mismatch
/// retains the original profile. Never turn a read failure into a profile.
pub(crate) fn eligible(file: File, image: &MachFilesetImageInspection) -> Result<bool> {
    let (Some(header), Some(entry)) = (&image.header, &image.entry) else {
        return Ok(false);
    };
    if image.status != MachFilesetStatus::Complete
        || header.cpu_type != CPU_TYPE_ARM64.0
        || header.cpu_subtype & 0x00ff_ffff > CPU_SUBTYPE_ARM64E.0
        || header.file_type != MH_EXECUTE.0
        || entry.id.as_bytes() != KERNEL
    {
        return Ok(false);
    }
    match read(&mut file.into(), entry.file_offset, entry.vmaddr, 0) {
        Ok(rows) => Ok(rows.ordinal == entry.ordinal),
        Err(e) if e.is::<std::io::Error>() => Err(e),
        Err(_) => Ok(false),
    }
}

impl Image {
    pub(crate) fn ordered_fileset_starts(
        &self,
        binary_id: &str,
        limit: usize,
    ) -> Result<OrderedStarts> {
        let header = self
            .fileset_header
            .as_ref()
            .context("expected fileset kernel")?;
        self.verified_fileset_read(
            binary_id,
            false,
            Some(crate::store::default_max_input_bytes()),
            |file| {
                let rows = read(file, header.file_offset, header.vm_range.start, limit)?;
                Ok((rows.ordinal, rows))
            },
        )
    }
}

// The profile probe visits all rows but retains none. A small discovery
// limit still requires proof of the entire table before seeding any row.
fn decode(
    table: &[u8],
    offset: u64,
    base: u64,
    code: &[Range<u64>],
    limit: usize,
) -> Result<(RuntimeStarts, String)> {
    ensure!(code.len() >= 2, "missing instruction sections");
    let mut entries = Vec::new();
    let mut address = base;
    let mut section = 0;
    let mut step = None;
    let mut count = 0;
    let mut pos = 0;
    loop {
        let (delta, size) = crate::leb128::uleb64(&table[pos..])?;
        ensure!(
            size == 1 || table[pos + size - 1] != 0,
            "nonminimal function delta"
        );
        if delta == 0 {
            ensure!(
                table[pos..].iter().all(|&byte| byte == 0),
                "nonzero table padding"
            );
            break;
        }
        ensure!(count < MAX_ROWS, "fileset function start limit");
        let prior = section;
        if let Some(next) = address.checked_add(delta) {
            if next >= code[section].end {
                ensure!(
                    count != 0 && section + 1 < code.len(),
                    "skipped instruction section"
                );
                section += 1;
            }
            address = next;
        } else {
            // A base-only overflow is insufficient. The difference must
            // overflow even the sum from zero. Derive its magnitude without
            // wrapping and require the exact next declared section start.
            ensure!(
                step.is_none()
                    && count != 0
                    && section + 2 == code.len()
                    && delta >= 1 << 63
                    && (address - base).checked_add(delta).is_none(),
                "unproven backward transition"
            );
            section += 1;
            let distance = (!delta).checked_add(1).context("invalid backward delta")?;
            address = address
                .checked_sub(distance)
                .context("backward address underflow")?;
            ensure!(
                address == code[section].start,
                "backward step misses section start"
            );
            step = Some((count, pos));
        }
        ensure!(
            address > base
                && address.is_multiple_of(4)
                && code[section].contains(&address)
                && ((count != 0 && prior == section) || address == code[section].start)
                && code[section].end - address >= 4,
            "function start outside mapped instructions"
        );
        if count < limit {
            entries.push(RuntimeStart {
                address,
                size: None,
                fragment: false,
            });
        }
        pos += size;
        count += 1;
    }
    let (index, at) = step.context("no backward section transition")?;
    let warning = format!(
        "fileset LC_FUNCTION_STARTS: {count} records in instruction section order, backward step at record {} (table +{at:#x}, file {:#x}), {} rows supplied to discovery",
        index + 1,
        offset + at as u64,
        entries.len()
    );
    Ok((
        RuntimeStarts {
            source: RuntimeStartSource::MachOFunctionStarts,
            truncated: count > entries.len(),
            entries,
            skipped_empty: 0,
            skipped_shared_start: 0,
            skipped_removed: 0,
        },
        warning,
    ))
}

struct Reader<'a> {
    file: &'a mut ImageInput,
    len: u64,
    command_bytes: u64,
}

impl Reader<'_> {
    // The same cumulative budget covers the outer header, the kernel and
    // all its siblings. Each command span is read at most once per pass.
    fn header(&mut self, offset: u64, end: u64) -> Result<Vec<u8>> {
        let available = end.checked_sub(offset).context("reversed header range")?;
        ensure!(available >= 32, "short header");
        let mut bytes = vec![0; 32];
        self.file.read_exact_at(offset, &mut bytes)?;
        let header = MachHeader64::<Le>::parse(&bytes[..], 0)?;
        let size = u64::from(header.sizeofcmds(Le));
        ensure!(
            header.is_little_endian()
                && header.cputype(Le) == CPU_TYPE_ARM64
                && header.cpusubtype(Le).id().0 <= CPU_SUBTYPE_ARM64E.0
                && header.ncmds(Le) <= 65_536
                && size <= BoundedObjectRead::MAX_SINGLE_READ
                && size + 32 <= available
                && size <= self.command_bytes,
            "unsupported or oversized ARM64 fileset header"
        );
        self.command_bytes -= size;
        bytes.resize(32 + size as usize, 0);
        self.file.read_exact_at(offset + 32, &mut bytes[32..])?;
        Ok(bytes)
    }
}

// Check every command boundary and the exact table descriptor size.
// File offsets use collection coordinates.
fn table_range(bytes: &[u8], len: u64) -> Result<Option<Range<u64>>> {
    let mut used = 32;
    let mut table = None;
    for command in fileset_load_commands(bytes, 0)? {
        let command = command?;
        ensure!(
            command.cmdsize().is_multiple_of(8),
            "unaligned load command"
        );
        used += command.cmdsize() as usize;
        if command.cmd() == LC_FUNCTION_STARTS {
            ensure!(
                command.cmdsize() == 16 && table.is_none(),
                "ambiguous function starts command"
            );
            let data = command.data::<LinkeditDataCommand<Le>>()?;
            let start = u64::from(data.dataoff.get(Le));
            let end = start + u64::from(data.datasize.get(Le));
            ensure!(end <= len, "function starts outside fileset");
            table = Some(start..end);
        }
    }
    ensure!(used == bytes.len(), "unclaimed command bytes");
    Ok(table)
}

struct Layout {
    segments: Vec<Segment>,
    code: Vec<Range<u64>>,
}

fn disjoint(mut ranges: Vec<Range<u64>>) -> Result<()> {
    ranges.retain(|r| !r.is_empty());
    ranges.sort_unstable_by_key(|r| r.start);
    ensure!(
        ranges.windows(2).all(|pair| pair[0].end <= pair[1].start),
        "overlapping mappings"
    );
    Ok(())
}

impl Layout {
    fn parse(bytes: &[u8], len: u64, kind: FileType) -> Result<Self> {
        ensure!(
            MachHeader64::<Le>::parse(bytes, 0)?.filetype(Le) == kind,
            "unexpected fileset member kind"
        );
        let mut segments = Vec::new();
        let mut code = Vec::new();
        let mut sections = Vec::new();
        for command in fileset_load_commands(bytes, 0)? {
            let command = command?;
            ensure!(
                !matches!(
                    command.cmd(),
                    LC_SEGMENT | LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 | LC_DATA_IN_CODE
                ) && (kind == MH_FILESET || command.cmd() != LC_FILESET_ENTRY),
                "unsupported fileset mapping"
            );
            let Some((raw, data)) = command.segment_64()? else {
                continue;
            };
            let prot = raw.initprot.get(Le);
            let seg = Segment {
                name: Some(std::str::from_utf8(raw.name())?.to_owned()),
                address: raw.vmaddr.get(Le),
                memory_size: raw.vmsize.get(Le),
                file_offset: raw.fileoff.get(Le),
                file_size: raw.filesize.get(Le),
                readable: prot.contains(VM_PROT_READ),
                writable: prot.contains(VM_PROT_WRITE),
                executable: prot.contains(VM_PROT_EXECUTE),
            };
            ensure!(
                segments.len() < 512
                    && seg.file_size <= seg.memory_size
                    && seg.address.checked_add(seg.memory_size).is_some()
                    && seg
                        .file_offset
                        .checked_add(seg.file_size)
                        .is_some_and(|end| end <= len)
                    && raw.flags.get(Le).0 & (SG_HIGHVM.0 | SG_FVMLIB.0 | SG_PROTECTED_VERSION_1.0)
                        == 0
                    && (!seg.executable
                        || (seg.readable
                            && !seg.writable
                            && raw.maxprot.get(Le).contains(VM_PROT_EXECUTE))),
                "invalid fileset segment"
            );
            let entries = raw.sections(Le, data)?;
            ensure!(
                data.len() == entries.len() * 80,
                "segment command size mismatch"
            );
            ensure!(
                raw.name() != b"__LINKEDIT" || entries.is_empty(),
                "sections in __LINKEDIT"
            );
            if kind == MH_EXECUTE {
                for section in entries {
                    let address = section.addr.get(Le);
                    let size = section.size.get(Le);
                    if size == 0 {
                        continue;
                    }
                    let flags = section.flags.get(Le);
                    let offset = u64::from(section.offset.get(Le));
                    ensure!(
                        sections.len() < 4096
                            && section.segname == raw.segname
                            && address >= seg.address
                            && (raw.name() != b"__TEXT"
                                || address - seg.address >= bytes.len() as u64)
                            && address
                                .checked_add(size)
                                .is_some_and(|end| end <= seg.address + seg.memory_size)
                            && (section.file_size(Le).is_none()
                                || segment_file_offset(&seg, address, size) == Some(offset)),
                        "invalid section mapping"
                    );
                    let range = address..address + size;
                    sections.push(range.clone());
                    if flags.0 & (S_ATTR_PURE_INSTRUCTIONS.0 | S_ATTR_SOME_INSTRUCTIONS.0) != 0 {
                        ensure!(
                            seg.executable
                                // Require the kernel's regular pure-code flags exactly.
                                // Debug, stub, relocation and unknown bits conflict.
                                && flags.0 == (S_ATTR_PURE_INSTRUCTIONS.0 | S_ATTR_SOME_INSTRUCTIONS.0)
                                && section.nreloc.get(Le) == 0
                                && 1u64.checked_shl(section.align.get(Le))
                                    .is_some_and(|align| address.is_multiple_of(align))
                                && address.is_multiple_of(4)
                                && size.is_multiple_of(4)
                                && offset.is_multiple_of(4),
                            "invalid instruction section"
                        );
                        code.push(range);
                    }
                }
            }
            segments.push(seg);
        }
        disjoint(sections)?;
        disjoint(
            segments
                .iter()
                .map(|s| s.address..s.address + s.memory_size)
                .collect(),
        )?;
        disjoint(
            segments
                .iter()
                .map(|s| s.file_offset..s.file_offset + s.file_size)
                .collect(),
        )?;
        segments.sort_unstable_by_key(|s| s.address);
        Ok(Self { segments, code })
    }

    // Outer segments are disjoint and sorted. Never scan all of them for
    // each sibling header, section or function.
    fn backs(&self, address: u64, size: u64, offset: u64, executable: bool) -> bool {
        let n = self.segments.partition_point(|s| s.address <= address);
        self.segments[..n].last().is_some_and(|s| {
            s.readable
                && !s.writable
                && s.executable == executable
                && segment_file_offset(s, address, size) == Some(offset)
        })
    }

    fn unique(&self, name: &str) -> Result<&Segment> {
        let mut matches = self
            .segments
            .iter()
            .filter(|s| s.name.as_deref() == Some(name));
        let segment = matches.next().context("missing required segment")?;
        ensure!(
            matches.next().is_none()
                && segment.readable
                && !segment.executable
                && !segment.writable,
            "ambiguous or non-readonly mapping"
        );
        Ok(segment)
    }

    // A shared __LINKEDIT may have a zero-fill tail. The outer mapping
    // must contain the whole VM claim as well as its file-backed bytes.
    fn verify_linkedit(&self, outer: &Segment) -> Result<()> {
        let link = self.unique("__LINKEDIT")?;
        let file = link.file_offset..link.file_offset + link.file_size;
        ensure!(
            Reader::link_vm(outer, &file)? == link.address
                && link.address + link.memory_size <= outer.address + outer.memory_size,
            "conflicting __LINKEDIT mapping"
        );
        Ok(())
    }

    fn table_vm(&self, table: &Range<u64>) -> Result<u64> {
        Reader::link_vm(self.unique("__LINKEDIT")?, table)
    }
}

impl Reader<'_> {
    fn link_vm(link: &Segment, table: &Range<u64>) -> Result<u64> {
        ensure!(
            link.file_offset <= table.start && table.end <= link.file_offset + link.file_size,
            "table outside __LINKEDIT"
        );
        Ok(link.address + (table.start - link.file_offset))
    }
}

fn read(file: &mut ImageInput, offset: u64, vm: u64, limit: usize) -> Result<OrderedStarts> {
    let len = file.len()?;
    ensure!(
        len <= crate::store::default_max_input_bytes(),
        "oversized fileset"
    );
    let mut reader = Reader {
        file,
        len,
        command_bytes: crate::kernelcache::MAX_TOTAL_IMAGE_COMMAND_BYTES,
    };
    let bytes = reader.header(offset, len)?;
    let table = table_range(&bytes, len)?.context("missing function starts")?;
    ensure!(
        (1..=MAX_TABLE_BYTES).contains(&(table.end - table.start)),
        "table size limit"
    );
    let kernel = Layout::parse(&bytes, len, MH_EXECUTE)?;
    let text = kernel.unique("__TEXT")?;
    ensure!(
        text.file_offset == offset && text.address == vm && text.file_size >= bytes.len() as u64,
        "kernel base disagrees with fileset entry"
    );
    let entry = fileset_entry(
        fileset_load_commands(&bytes[..], 0)?,
        &kernel.segments,
        offset,
        CPU_TYPE_ARM64,
    )?;
    ensure!(
        entry.is_none_or(|a| !(vm..vm + bytes.len() as u64).contains(&a)),
        "kernel entry in header"
    );
    let table_vm = kernel.table_vm(&table)?;
    let mut data = vec![0; (table.end - table.start) as usize];
    reader.file.read_exact_at(table.start, &mut data)?;
    let (starts, warning) = decode(&data, table.start, vm, &kernel.code, limit)?;

    // Only a proven backward step needs a collection-wide check.
    let outer_bytes = reader.header(0, len)?;
    ensure!(
        table_range(&outer_bytes, len)?.is_none(),
        "ambiguous outer fileset"
    );
    let outer = Layout::parse(&outer_bytes, len, MH_FILESET)?;
    let header = outer.unique("__TEXT")?;
    ensure!(
        header.file_offset == 0
            && header.file_size >= outer_bytes.len() as u64
            && outer.backs(vm, bytes.len() as u64, offset, false)
            && outer.table_vm(&table)? == table_vm,
        "conflicting kernel header or table mappings"
    );
    for segment in kernel
        .segments
        .iter()
        .filter(|s| s.executable && s.file_size > 0)
    {
        ensure!(
            outer.backs(
                segment.address,
                segment.file_size,
                segment.file_offset,
                true
            ),
            "conflicting executable mappings"
        );
    }
    let ordinal = reader.check_siblings(&outer_bytes, &outer, &kernel, &table)?;
    Ok(OrderedStarts {
        ordinal,
        starts,
        warning,
    })
}

// The kernel's nonoverlapping segments permit two binary searches per
// sibling segment, independent of the number of function records.
fn intersects(ranges: &[Range<u64>], start: u64, size: u64) -> bool {
    size != 0
        && ranges
            .get(ranges.partition_point(|r| r.end <= start))
            .is_some_and(|r| r.start < start + size)
}

impl Reader<'_> {
    // Shared __LINKEDIT storage is common. The selected table itself
    // must be disjoint from every sibling's function table.
    fn check_siblings(
        &mut self,
        bytes: &[u8],
        outer: &Layout,
        kernel: &Layout,
        table: &Range<u64>,
    ) -> Result<usize> {
        let text = kernel.unique("__TEXT")?;
        let mut files = Vec::new();
        let mut vms = Vec::new();
        for s in &kernel.segments {
            if s.file_size != 0 {
                files.push(s.file_offset..s.file_offset + s.file_size);
            }
            if s.memory_size != 0 {
                vms.push(s.address..s.address + s.memory_size);
            }
        }
        files.sort_unstable_by_key(|r| r.start);
        vms.sort_unstable_by_key(|r| r.start);
        let outer_link = outer.unique("__LINKEDIT")?;
        kernel.verify_linkedit(outer_link)?;
        let mut entries = Vec::new();
        let mut ordinal = None;
        for command in fileset_load_commands(bytes, 0)? {
            let command = command?;
            if command.cmd() != LC_FILESET_ENTRY {
                continue;
            }
            let entry = command.data::<FilesetEntryCommand<Le>>()?;
            let offset = entry.fileoff.get(Le);
            let vm = entry.vmaddr.get(Le);
            let id = command.string(Le, entry.entry_id)?;
            ensure!(
                entries.len() < 16_384
                    && offset >= bytes.len() as u64
                    && offset < self.len
                    && entry.entry_id.offset.get(Le) >= 32
                    && entry.reserved.get(Le) == 0
                    && !id.is_empty()
                    && id.len() <= 4096
                    && std::str::from_utf8(id).is_ok(),
                "invalid fileset entry"
            );
            if id == KERNEL {
                ensure!(
                    ordinal.replace(entries.len()).is_none()
                        && offset == text.file_offset
                        && vm == text.address,
                    "ambiguous kernel entry"
                );
            }
            entries.push((offset, vm));
        }
        entries.sort_unstable();
        let ordinal = ordinal.context("missing kernel entry")?;
        ensure!(
            entries[0].0 == text.file_offset,
            "kernel header is not first"
        );
        entries.push((self.len, 0));
        for pair in entries[1..].windows(2) {
            let (offset, vm) = pair[0];
            let header = self.header(offset, pair[1].0)?;
            let peer = Layout::parse(&header, self.len, MH_KEXT_BUNDLE)?;
            peer.verify_linkedit(outer_link)?;
            let anchor = peer.unique("__TEXT")?;
            ensure!(
                offset == anchor.file_offset
                    && vm == anchor.address
                    && anchor.file_size >= header.len() as u64
                    && outer.backs(vm, header.len() as u64, offset, false),
                "unanchored sibling header"
            );
            if let Some(other) = table_range(&header, self.len)? {
                ensure!(
                    (other.end <= table.start || other.start >= table.end)
                        && peer.table_vm(&other)? == Self::link_vm(outer_link, &other)?,
                    "ambiguous sibling function table"
                );
            }
            for s in &peer.segments {
                if s.name.as_deref() != Some("__LINKEDIT") {
                    ensure!(
                        !intersects(&files, s.file_offset, s.file_size)
                            && !intersects(&vms, s.address, s.memory_size),
                        "sibling overlaps kernel"
                    );
                }
            }
        }
        Ok(ordinal)
    }
}

#[cfg(test)]
#[path = "../../tests/kernel_fixture.rs"]
mod fixture;

#[cfg(test)]
pub(crate) mod tests {
    use super::{ImageInput, MAX_TABLE_BYTES, OrderedStarts, Result, fixture::*, read};
    const COMMAND: u64 = 0x1000 + 32 + 72 + 152 * 3 + 72;
    const TABLE: u64 = 0x7000;
    const FIRST: u64 = 0x1000 + 32 + 72;

    fn uleb(mut value: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        while value >= 128 {
            bytes.push(value as u8 | 128);
            value >>= 7;
        }
        bytes.push(value as u8);
        bytes
    }

    fn table() -> Vec<u8> {
        let mut bytes = vec![0x80, 0x60, 4, 0xfc, 0x3f, 4];
        // 0x6004 -> 0x5000 in section order.
        bytes.extend(uleb(u64::MAX - 0x1003));
        bytes.extend([4, 0, 0]);
        bytes
    }

    fn fixture(data: &[u8]) -> Bytes {
        let mut bytes = Bytes(vec![0; 0x8000]);
        let segment = |name: &str, offset, size, prot| {
            segment_command(name, va(offset), size, offset, size, prot, &[])
        };
        let code = |offset| {
            let mut s = Bytes(segment_command(
                "__TEXT_EXEC",
                va(offset),
                8,
                offset,
                8,
                5,
                &[("__text", va(offset), 8)],
            ));
            s.u32(72 + 64, 0x8000_0400);
            s.0
        };
        let command = |offset: u32| {
            [0x26, 16, offset, data.len() as u32]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect()
        };
        let link = segment("__LINKEDIT", TABLE, 0x1000, 1);
        bytes.put(
            0,
            &mach_header(
                12,
                &[
                    segment("__TEXT", 0, 0x1000, 1),
                    segment("__PRELINK_TEXT", 0x1000, 0x2000, 1),
                    segment("__TEXT_EXEC", 0x4000, 0x3000, 5),
                    link.clone(),
                    fileset_entry("com.apple.kernel", va(0x1000), 0x1000),
                    fileset_entry("other", va(0x2000), 0x2000),
                ],
            ),
        );
        bytes.put(
            0x1000,
            &mach_header(
                2,
                &[
                    segment("__TEXT", 0x1000, 0x1000, 1),
                    code(0x4000),
                    code(0x6000),
                    code(0x5000),
                    link.clone(),
                    command(TABLE as u32),
                ],
            ),
        );
        bytes.put(
            0x2000,
            &mach_header(
                11,
                &[segment("__TEXT", 0x2000, 0x1000, 1), link, command(0x7800)],
            ),
        );
        for offset in [0x4000, 0x6000, 0x5000] {
            bytes.code(offset, &[RET, RET]);
        }
        bytes.u32(8, 2);
        bytes.u32(0x1008, 0xc0000002);
        bytes.put(TABLE, data);
        bytes
    }

    pub(crate) fn kernel() -> Vec<u8> {
        fixture(&table()).0
    }

    pub(crate) fn cssc_kernel(parent: u32) -> (Vec<u8>, u64) {
        // One LC_FUNCTION_STARTS delta of 0x3000 from the member's __TEXT.
        let mut bytes = fixture(&[0x80, 0x60, 0]);
        bytes.u32(8, parent);
        bytes.u32(0x2008, 0xc000_000c); // explicit x1 sibling
        bytes.code(0x4000, &[0x1aca_6529, RET]); // umax w9, w9, w10
        (bytes.0, va(0x4000))
    }

    fn parse(bytes: Bytes, limit: usize) -> Result<OrderedStarts> {
        read(
            &mut ImageInput::from_bytes(bytes.0.into()),
            0x1000,
            va(0x1000),
            limit,
        )
    }

    #[test]
    fn v196_checks_every_start_but_stores_only_the_requested_rows() -> Result<()> {
        let expected = [0x4000, 0x4004, 0x6000, 0x6004, 0x5000, 0x5004].map(va);
        for limit in 0..=7 {
            let result = parse(fixture(&table()), limit)?;
            assert_eq!(result.starts.truncated, limit < 6);
            assert!(
                result
                    .warning
                    .contains("record 5 (table +0x6, file 0x7006)")
            );
            assert!(result.starts.entries.iter().all(|e| e.size.is_none()));
            assert_eq!(
                result
                    .starts
                    .entries
                    .iter()
                    .map(|e| e.address)
                    .collect::<Vec<_>>(),
                expected[..limit.min(6)]
            );
        }
        Ok(())
    }

    #[test]
    fn v196_requires_exactly_one_proven_step_and_a_canonical_complete_table() {
        let data = table();
        for end in 0..18 {
            assert!(
                parse(fixture(&data[..end]), 1).is_err(),
                "short table {end}"
            );
        }
        for (index, value) in [
            (1, 0x61),
            (2, 3),
            (2, 0),
            (3, 0xf8),
            (5, 8),
            (6, data[6] - 4),
            (15, 0),
            (15, 2),
            (15, 0x81),
            (16, 8),
            (16, 1),
            (18, 1),
        ] {
            let mut bad = data.clone();
            bad[index] = value;
            assert!(parse(fixture(&bad), 1).is_err(), "byte {index} = {value}");
        }
        for suffix in [
            vec![0x84, 0, 0],
            vec![0x80, 0],
            vec![0x80],
            [uleb(u64::MAX - 0xfff), vec![0]].concat(),
        ] {
            let mut bad = data[..16].to_vec();
            bad.extend(suffix);
            assert!(parse(fixture(&bad), 1).is_err());
        }
        let mut too_many = vec![4; super::MAX_ROWS + 1];
        too_many.push(0);
        let end = 4 * super::MAX_ROWS as u64 + 8;
        let err = super::decode(&too_many, 0, 0, &[4..end, 0..4], 1)
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "fileset function start limit");
        let mut one_instruction_late = data[..6].to_vec();
        one_instruction_late.extend(uleb(u64::MAX - 0xfff));
        one_instruction_late.push(0);
        assert!(parse(fixture(&one_instruction_late), 1).is_err());
        let mut base_only = data[..6].to_vec();
        base_only.extend(uleb(1 << 62));
        base_only.push(0);
        assert!(parse(fixture(&base_only), 1).is_err());
    }

    #[test]
    fn v196_rejects_ambiguous_headers_table_backing_and_instruction_sections() {
        let outer_exec = 32 + 72 * 2;
        let outer_link = outer_exec + 72;
        let last = FIRST + 152 * 2;
        for (at, value) in [
            (32 + 72 * 4 + 24, 8),
            (32 + 72 * 4 + 28, 1),
            (0x2000 + 32 + 40, 0x4000),
            (0x2000 + 32 + 24, va(0x4000) as u32),
            (0x2000 + 32 + 72 * 2 + 8, 0x4000),
            (8, 12),
            (0x1008, 12),
            (0x100c, 11),
            (0x1000 + 32 + 40, 0x1010),
            (COMMAND + 8, 0x6ffc),
            (COMMAND + 12, MAX_TABLE_BYTES as u32 + 1),
            (0x2000 + 32 + 72 * 2 + 8, 0x7004),
            (outer_exec + 60, 1),
            (outer_exec + 40, 0x3ffc),
            (outer_exec + 68, 1),
            (outer_link + 24, va(TABLE) as u32 + 4),
            (outer_link + 40, 0x6ffc),
            (FIRST + 60, 1),
            (FIRST + 68, 1),
            (FIRST + 72 + 64, 0),
            (last + 24, va(0x6000) as u32),
            (last + 72 + 48, 0x5004),
            (last + 72 + 64, 0x80000001),
            (last + 72 + 64, 0x8200_0400),
            (last + 72 + 64, 0x8400_0400),
            (last + 72 + 64, 0x8000_0000),
            (last + 72 + 52, 64),
            (last + 72 + 40, 6),
            (last + 72 + 16, 0),
            (last + 72 + 60, 1),
        ] {
            let mut bad = fixture(&table());
            bad.u32(at, value);
            assert!(parse(bad, 6).is_err(), "offset {at:#x} = {value:#x}");
        }
        for name in [b"__TEXT".as_slice(), b"__LINKEDIT"] {
            let mut bad = fixture(&table());
            bad.put(FIRST + 8, &[0; 16]);
            bad.put(FIRST + 8, name);
            bad.put(FIRST + 72 + 16, &[0; 16]);
            bad.put(FIRST + 72 + 16, name);
            assert!(parse(bad, 6).is_err());
        }
        // A peer starts immediately before a kernel instruction. Its
        // __TEXT claims that instruction as a load command.
        let mut crossing = fixture(&table());
        let peer = 32 + 72 * 4 + 56;
        crossing.u64(peer + 8, va(0x3fe0));
        crossing.u64(peer + 16, 0x3fe0);
        crossing.u64(32 + 72 + 32, 0x3000);
        crossing.u64(32 + 72 + 48, 0x3000);
        crossing.0.copy_within(0x2000..0x2100, 0x3fe0);
        crossing.u64(0x4000 + 24, va(0x3fe0));
        crossing.u64(0x4000 + 40, 0x3fe0);
        assert!(parse(crossing, 6).is_err());
        // Independent overlap in file and VM coordinates, with a valid
        // anchored kext header and a disjoint function table.
        for (vm, file) in [(va(0x4000), 0x3000), (va(0x3000), 0x4000)] {
            let mut conflict = fixture(&table());
            conflict.u32(0x2010, 4);
            conflict.u32(0x2014, 3 * 72 + 16);
            conflict.put(
                0x2020 + 2 * 72 + 16,
                &segment_command("__TEXT_EXEC", vm, 4, file, 4, 5, &[]),
            );
            assert!(
                parse(conflict, 6)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("sibling overlaps kernel")
            );
        }
        // Linkedit bytes end just before the first kernel instruction.
        // A sibling's zero-fill tail cannot claim that instruction.
        let kernel_link = FIRST + 152 * 3;
        let sibling_link = 0x2000 + 32 + 72;
        let mut adjacent = fixture(&table());
        for cmd in [outer_link, kernel_link, sibling_link] {
            adjacent.u64(cmd + 24, va(0x3000));
        }
        assert!(parse(Bytes(adjacent.0.clone()), 6).is_ok());
        adjacent.u64(sibling_link + 32, 0x1004);
        assert!(
            parse(adjacent, 6)
                .err()
                .unwrap()
                .to_string()
                .contains("conflicting __LINKEDIT")
        );
        let mut kernel_tail = fixture(&table());
        kernel_tail.u64(kernel_link + 32, 0x1004);
        assert!(
            parse(kernel_tail, 6)
                .err()
                .unwrap()
                .to_string()
                .contains("conflicting __LINKEDIT")
        );
        let mut duplicate = fixture(&table());
        duplicate.u32(0x1010, 7);
        duplicate.u32(0x1014, 72 * 2 + 152 * 3 + 16 * 2);
        duplicate.0.copy_within(
            COMMAND as usize..COMMAND as usize + 16,
            COMMAND as usize + 16,
        );
        assert!(parse(duplicate, 6).is_err());
    }
}
