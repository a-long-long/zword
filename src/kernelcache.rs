//! Apple kernelcaches: MH_FILESET kernel collections (iOS 15+, macOS 11+
//! Boot/System/Aux KCs), prelinked kernelcaches with `__PRELINK_INFO`
//! (merged iOS 12-14 and older split layouts), and plain kernels.
//!
//! The reader never copies the file. Metadata comes from bounded positional
//! reads through a small page cache. Every name, pointer and image carries
//! where it came from: load commands, fileset entries, the prelink plist,
//! fixup chains (observed), or a structural scan (inferred).

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::kernel_fixups::{self, ChainedStarts};
use crate::thread_starts::{self, AuthInfo, ThreadStarts};
use crate::xnu_plist::{self, PlistValue};

mod system;

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_EXECUTE: u32 = 2;
pub const MH_KEXT_BUNDLE: u32 = 0xb;
pub const MH_FILESET: u32 = 0xc;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x2;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_UUID: u32 = 0x1b;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_SOURCE_VERSION: u32 = 0x2a;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_FILESET_ENTRY: u32 = 0x8000_0035;
const VM_PROT_EXECUTE: u32 = 4;

const MAX_COMMAND_BYTES: u32 = 16 * 1024 * 1024;
const MAX_COMMANDS: u32 = 65_536;
const MAX_SECTIONS: u32 = 4096;
const MAX_IMAGES: usize = 16_384;
/// Merged owner IDs can be copied for every symbol in the interval.
const MAX_MERGED_BUNDLE_ID_BYTES: usize = 128;
/// Load-command bytes read for all embedded images of one collection. Each
/// image may declare up to `MAX_COMMAND_BYTES`, and thousands of fileset or
/// prelink entries may name one header, so the per-image bound alone lets a
/// small file retain `MAX_IMAGES` x 16 MiB of parsed segments. Collections
/// use a few KiB per image (a few MiB in total for a macOS kernel
/// collection of several hundred images); 32 MiB is the per-image bound
/// twice over. Images past the budget are listed as failed with the reason
/// and the collection is partial.
pub const MAX_TOTAL_IMAGE_COMMAND_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FIXUP_SLOTS: usize = 64 * 1024 * 1024;
const MAX_FIXUP_BLOB: u32 = 64 * 1024 * 1024;
const MAX_SYMBOL_TABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_STRING_TABLE_BYTES: u32 = 64 * 1024 * 1024;
const MAX_FUNCTION_STARTS_BYTES: u32 = 16 * 1024 * 1024;
/// Bytes kept of one symbol name (the longest mangled kernel names are a
/// few hundred bytes).
const MAX_SYMBOL_NAME_BYTES: usize = 4096;
const PAGE: u64 = 16 * 1024;
const CACHE_PAGES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// `MH_FILESET` kernel collection with `LC_FILESET_ENTRY` members.
    Fileset,
    /// Kernel Mach-O carrying `__PRELINK_INFO` and embedded kexts.
    Prelinked,
    /// A kernel Mach-O without embedded kexts.
    Standalone,
}

/// Where a datum came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Read from load commands or fileset entries.
    LoadCommand,
    /// Read from the `_PrelinkInfoDictionary` plist.
    PrelinkInfo,
    /// Identity from the plist's ModuleIndex. Code ownership is inferred
    /// from consecutive __kmod_start pointers, not per-kext load commands.
    MergedPrelink,
    /// Found by scanning for an embedded Mach-O header (inferred).
    HeaderScan,
    /// The top-level kernel of a prelinked cache, named by convention.
    Convention,
}

// ---------------------------------------------------------------------------
// Positional reads with a bounded page cache.

pub struct Source {
    file: Mutex<File>,
    pub size: u64,
    opened: Option<crate::snapshot_verify::Stamp>,
    cache: Mutex<PageCache>,
}

#[derive(Default)]
struct PageCache {
    pages: HashMap<u64, (Arc<Vec<u8>>, u64)>,
    tick: u64,
}

impl Source {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let size = file.metadata()?.len();
        Ok(Self {
            opened: crate::snapshot_verify::stamp(&file).ok(),
            file: Mutex::new(file),
            size,
            cache: Mutex::new(PageCache::default()),
        })
    }

    /// For hashing and verifying the admitted file without reopening its path.
    /// All positional reads seek under this same lock.
    pub(crate) fn locked_file(&self) -> std::sync::MutexGuard<'_, File> {
        self.file.lock().expect("file lock poisoned")
    }

    /// Compare resident pages with the raw hash stream. A dirty mapped page
    /// or a same-tick edit can change bytes without changing the file stamp.
    pub(crate) fn hash_checking_pages(&self, file: &mut File) -> Result<String> {
        // Keep just the bounded set of Arc references. The page lock is
        // released before I/O, and page() drops it before taking the file lock.
        let pages = self
            .cache
            .lock()
            .expect("page cache poisoned")
            .pages
            .clone();
        crate::store::hash_open_file_bounded_with(file, self.size, |mut offset, mut bytes| {
            // A read can return short, including in the middle of a page.
            while !bytes.is_empty() {
                let within = (offset % PAGE) as usize;
                let take = bytes.len().min(PAGE as usize - within);
                if let Some((page, _)) = pages.get(&(offset / PAGE)) {
                    ensure!(
                        page.get(within..within + take) == Some(&bytes[..take]),
                        "kernel collection differs from a cached page at 0x{offset:x}"
                    );
                }
                bytes = &bytes[take..];
                offset += take as u64;
            }
            Ok(())
        })
    }

    /// Parsed metadata and cached pages belong to the file as it was opened.
    pub(crate) fn check_unchanged(&self) -> Result<()> {
        let file = self.locked_file();
        if let Some(opened) = &self.opened {
            ensure!(
                &crate::snapshot_verify::stamp(&file)? == opened,
                "kernel collection changed after opening; reopen before analysis"
            );
        } else {
            ensure!(
                file.metadata()?.len() == self.size,
                "kernel collection changed size"
            );
        }
        Ok(())
    }

    fn page(&self, index: u64) -> Result<Arc<Vec<u8>>> {
        {
            let mut cache = self.cache.lock().expect("page cache poisoned");
            cache.tick += 1;
            let tick = cache.tick;
            if let Some((page, used)) = cache.pages.get_mut(&index) {
                *used = tick;
                return Ok(page.clone());
            }
        }
        let start = index * PAGE;
        let length = PAGE.min(self.size.saturating_sub(start)) as usize;
        let mut bytes = vec![0; length];
        {
            let mut file = self.file.lock().expect("file lock poisoned");
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut bytes)?;
        }
        let page = Arc::new(bytes);
        let mut cache = self.cache.lock().expect("page cache poisoned");
        if cache.pages.len() >= CACHE_PAGES {
            let oldest = cache
                .pages
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                cache.pages.remove(&oldest);
            }
        }
        let tick = cache.tick;
        cache.pages.insert(index, (page.clone(), tick));
        Ok(page)
    }

    /// Read exactly `buffer.len()` bytes at `offset`.
    pub fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buffer.len() as u64)
            .context("read range overflow")?;
        ensure!(
            end <= self.size,
            "read 0x{offset:x}..0x{end:x} is beyond the file"
        );
        if buffer.len() as u64 > 4 * PAGE {
            let mut file = self.file.lock().expect("file lock poisoned");
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(buffer)?;
            return Ok(());
        }
        let mut done = 0usize;
        while done < buffer.len() {
            let at = offset + done as u64;
            let page = self.page(at / PAGE)?;
            let within = (at % PAGE) as usize;
            let take = (page.len() - within).min(buffer.len() - done);
            buffer[done..done + take].copy_from_slice(&page[within..within + take]);
            done += take;
        }
        Ok(())
    }

    pub fn read_vec(&self, offset: u64, length: u64, limit: u64) -> Result<Vec<u8>> {
        ensure!(
            length <= limit,
            "read of {length} bytes exceeds the {limit}-byte bound"
        );
        // Before the buffer exists: a declared length the file cannot back
        // must not cost an allocation of that length.
        ensure!(
            offset
                .checked_add(length)
                .is_some_and(|end| end <= self.size),
            "read of {length} bytes at 0x{offset:x} is beyond the file"
        );
        let mut bytes = vec![0; usize::try_from(length)?];
        self.read_at(offset, &mut bytes)?;
        Ok(bytes)
    }

    pub fn u32_at(&self, offset: u64) -> Result<u32> {
        let mut bytes = [0; 4];
        self.read_at(offset, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn u64_at(&self, offset: u64) -> Result<u64> {
        let mut bytes = [0; 8];
        self.read_at(offset, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }
}

// ---------------------------------------------------------------------------
// Mach-O load commands.

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    /// File offset as declared by the load command.
    pub file_offset: u64,
    pub file_size: u64,
    pub max_protection: u32,
    pub initial_protection: u32,
    pub flags: u32,
    pub sections: Vec<Section>,
}

impl Segment {
    pub fn executable(&self) -> bool {
        self.initial_protection & VM_PROT_EXECUTE != 0 || self.name.contains("TEXT_EXEC")
    }

    pub fn contains(&self, address: u64) -> bool {
        address >= self.vmaddr && address - self.vmaddr < self.vmsize
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MachO {
    pub file_offset: u64,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub flags: u32,
    pub segments: Vec<Segment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip)]
    pub symtab: Option<(u32, u32, u32, u32)>,
    #[serde(skip)]
    pub chained_fixups: Option<(u32, u32)>,
    #[serde(skip)]
    pub function_starts: Option<(u32, u32)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_platform: Option<u32>,
    #[serde(skip)]
    pub fileset_entries: Vec<(String, u64, u64)>,
}

impl MachO {
    pub(crate) fn is_kernel_image(&self) -> bool {
        matches!(self.cpu_type, CPU_TYPE_ARM64 | CPU_TYPE_X86_64)
            && (self.file_type == MH_FILESET
                || (self.file_type == MH_EXECUTE
                    && self.segments.iter().any(|segment| {
                        matches!(
                            segment.name.as_str(),
                            "__PRELINK_TEXT" | "__PRELINK_INFO" | "__KLD"
                        )
                    })))
    }

    /// The address of the Mach-O header: the segment mapping file offset 0
    /// of this image, else the lowest segment address.
    pub fn header_address(&self) -> Option<u64> {
        self.segments
            .iter()
            .find(|segment| segment.name == "__TEXT")
            .or_else(|| self.segments.iter().min_by_key(|segment| segment.vmaddr))
            .map(|segment| segment.vmaddr)
    }

    pub fn section(&self, segment: &str, name: &str) -> Option<&Section> {
        self.segments
            .iter()
            .flat_map(|candidate| &candidate.sections)
            .find(|section| section.segment == segment && section.name == name)
    }

    pub fn segment(&self, name: &str) -> Option<&Segment> {
        self.segments.iter().find(|segment| segment.name == name)
    }

    pub fn architecture(&self) -> &'static str {
        match self.cpu_type {
            CPU_TYPE_ARM64 if self.cpu_subtype & 0xff == 2 => "arm64e",
            CPU_TYPE_ARM64 => "arm64",
            CPU_TYPE_X86_64 => "x86_64",
            _ => "unknown",
        }
    }
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn le64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn prelink_segment(name: &str) -> bool {
    name.starts_with("__PRELINK") || name.starts_with("__PLK")
}

/// Some standalone kernels reserve both prelink segments and their sections.
/// Check declarations, not how many bytes happened to be readable. A misplaced
/// section matters too, since MachO::section searches by its declared owner.
fn permits_empty_prelink(segment: &Segment, command: &[u8]) -> bool {
    if command.len() != 72 + segment.sections.len() * 80 {
        return false;
    }
    if !prelink_segment(&segment.name) {
        return !segment.sections.iter().any(|s| prelink_segment(&s.segment));
    }
    // Compare the full owner field and check section_64.nreloc before
    // the command bytes are dropped. Section does not retain relocations.
    segment.vmsize == 0
        && segment.file_size == 0
        && segment
            .sections
            .iter()
            .zip(command[72..].chunks_exact(80))
            .all(|(section, raw)| {
                section.size == 0 && raw[16..32] == command[8..24] && le32(raw, 60) == 0
            })
}

/// Parse a little-endian 64-bit Mach-O header and its load commands.
pub fn parse_macho(source: &Source, file_offset: u64) -> Result<MachO> {
    Ok(parse_macho_inner(source, file_offset, false, true)?.0)
}

/// An embedded image of a collection. Only a fileset's Intel members
/// carry the nested fixup tables that need the strict command checks; a
/// legacy prelinked kernel's kexts are read as leniently as before.
fn parse_member(source: &Source, file_offset: u64, in_fileset: bool) -> Result<MachO> {
    Ok(parse_macho_inner(source, file_offset, false, in_fileset)?.0)
}

fn parse_macho_inner(
    source: &Source,
    file_offset: u64,
    check_reservations: bool,
    in_fileset: bool,
) -> Result<(MachO, bool)> {
    let mut header = [0; 32];
    source.read_at(file_offset, &mut header)?;
    ensure!(
        le32(&header, 0) == MH_MAGIC_64,
        "no 64-bit little-endian Mach-O header at 0x{file_offset:x}"
    );
    let command_count = le32(&header, 16);
    let command_bytes = le32(&header, 20);
    ensure!(
        command_count <= MAX_COMMANDS && command_bytes <= MAX_COMMAND_BYTES,
        "Mach-O at 0x{file_offset:x} declares {command_count} commands in {command_bytes} bytes"
    );
    let commands = source.read_vec(
        file_offset + 32,
        u64::from(command_bytes),
        u64::from(MAX_COMMAND_BYTES),
    )?;
    let mut image = MachO {
        file_offset,
        cpu_type: le32(&header, 4),
        cpu_subtype: le32(&header, 8),
        file_type: le32(&header, 12),
        flags: le32(&header, 24),
        ..MachO::default()
    };
    // Intel also consumes nested fixup tables. On ARM64 only the outer
    // fileset supplies the chain metadata used for pointer reads.
    let fileset_cpu = match image.cpu_type {
        CPU_TYPE_X86_64 if image.file_type == MH_FILESET || (file_offset != 0 && in_fileset) => {
            Some("Intel")
        }
        CPU_TYPE_ARM64 if image.file_type == MH_FILESET && file_offset == 0 => Some("ARM64"),
        _ => None,
    };
    let mut reserved_prelink =
        check_reservations && file_offset == 0 && image.file_type == MH_EXECUTE;
    let mut at = 0usize;
    for _ in 0..command_count {
        ensure!(at + 8 <= commands.len(), "load commands are truncated");
        let command = le32(&commands, at);
        let size = le32(&commands, at + 4) as usize;
        ensure!(
            size >= 8 && size % 4 == 0 && at + size <= commands.len(),
            "load command at 0x{:x} has invalid size {size}",
            file_offset + 32 + at as u64
        );
        let body = &commands[at..at + size];
        match command {
            LC_SEGMENT_64 => {
                ensure!(size >= 72, "short LC_SEGMENT_64");
                let section_count = le32(body, 64);
                ensure!(
                    section_count <= MAX_SECTIONS && 72 + section_count as usize * 80 <= size,
                    "LC_SEGMENT_64 sections exceed the command"
                );
                let name = fixed_name(&body[8..24]);
                let sections = (0..section_count as usize)
                    .map(|index| {
                        let section = &body[72 + index * 80..72 + (index + 1) * 80];
                        Section {
                            name: fixed_name(&section[..16]),
                            segment: fixed_name(&section[16..32]),
                            address: le64(section, 32),
                            size: le64(section, 40),
                            file_offset: le32(section, 48),
                            flags: le32(section, 64),
                        }
                    })
                    .collect();
                let segment = Segment {
                    name,
                    vmaddr: le64(body, 24),
                    vmsize: le64(body, 32),
                    file_offset: le64(body, 40),
                    file_size: le64(body, 48),
                    max_protection: le32(body, 56),
                    initial_protection: le32(body, 60),
                    flags: le32(body, 68),
                    sections,
                };
                if reserved_prelink {
                    reserved_prelink = permits_empty_prelink(&segment, body);
                }
                image.segments.push(segment);
            }
            // Keep the permissive reader for existing consumers, but do not
            // treat ignored or overwritten declarations as clean reservations.
            LC_SYMTAB if size >= 24 => {
                reserved_prelink &= size == 24 && image.symtab.is_none();
                image.symtab = Some((
                    le32(body, 8),
                    le32(body, 12),
                    le32(body, 16),
                    le32(body, 20),
                ));
            }
            LC_UUID if size >= 24 => {
                reserved_prelink &= size == 24 && image.uuid.is_none();
                image.uuid = Some(body[8..24].iter().map(|b| format!("{b:02x}")).collect());
            }
            LC_FUNCTION_STARTS if size >= 16 => {
                reserved_prelink &= size == 16 && image.function_starts.is_none();
                image.function_starts = Some((le32(body, 8), le32(body, 12)));
            }
            LC_DYLD_CHAINED_FIXUPS => {
                let valid = size == 16 && image.chained_fixups.is_none();
                reserved_prelink &= valid;
                if let Some(cpu) = fileset_cpu {
                    ensure!(valid, "invalid or duplicate {cpu} LC_DYLD_CHAINED_FIXUPS");
                }
                if size >= 16 {
                    image.chained_fixups = Some((le32(body, 8), le32(body, 12)));
                }
            }
            LC_SOURCE_VERSION if size >= 16 => {
                reserved_prelink &= size == 16 && image.source_version.is_none();
                let version = le64(body, 8);
                image.source_version = Some(format!(
                    "{}.{}.{}.{}.{}",
                    version >> 40,
                    (version >> 30) & 0x3ff,
                    (version >> 20) & 0x3ff,
                    (version >> 10) & 0x3ff,
                    version & 0x3ff
                ));
            }
            LC_BUILD_VERSION if size >= 24 => {
                if reserved_prelink {
                    reserved_prelink = le32(body, 20) as usize <= (size - 24) / 8;
                }
                image.build_platform = Some(le32(body, 8));
            }
            LC_UNIXTHREAD if size >= 16 => {
                let flavor = le32(body, 8);
                // ARM_THREAD_STATE64 (6): pc after x0-x28, fp, lr, sp.
                // x86_THREAD_STATE64 (4): rip after 16 general registers.
                let pc_at = match flavor {
                    6 => Some(16 + 32 * 8),
                    4 => Some(16 + 16 * 8),
                    _ => None,
                };
                if reserved_prelink {
                    let words = le32(body, 12) as usize;
                    reserved_prelink = image.entry.is_none()
                        && words <= (size - 16) / 4
                        && pc_at.is_none_or(|pc| pc + 8 <= 16 + words * 4);
                }
                if let Some(pc_at) = pc_at.filter(|pc_at| pc_at + 8 <= size) {
                    image.entry = Some(le64(body, pc_at));
                }
            }
            LC_FILESET_ENTRY
                if image.cpu_type == CPU_TYPE_X86_64
                    && image.file_type == MH_FILESET
                    && size < 32 =>
            {
                bail!("short Intel LC_FILESET_ENTRY")
            }
            LC_FILESET_ENTRY if size >= 32 => {
                let name_offset = le32(body, 24) as usize;
                ensure!(
                    name_offset < size,
                    "fileset entry name is outside its command"
                );
                image.fileset_entries.push((
                    fixed_name(&body[name_offset..]),
                    le64(body, 8),
                    le64(body, 16),
                ));
            }
            LC_SYMTAB | LC_UUID | LC_FUNCTION_STARTS | LC_SOURCE_VERSION | LC_BUILD_VERSION
            | LC_UNIXTHREAD | LC_FILESET_ENTRY => reserved_prelink = false,
            _ => {}
        }
        at += size;
    }
    if let Some(cpu) = fileset_cpu {
        ensure!(
            at == commands.len(),
            "trailing {cpu} fileset load command bytes"
        );
    }
    let header_end = 32 + u64::from(command_bytes);
    let reserved_prelink = reserved_prelink
        && at == commands.len()
        && image.fileset_entries.is_empty()
        && ["__PRELINK_TEXT", "__PRELINK_INFO"]
            .iter()
            .all(|name| image.segments.iter().filter(|s| s.name == *name).count() == 1)
        // Empty reservations alone, or a mapping of just the load commands,
        // are not evidence of a standalone executable.
        && image.segments.iter().any(|s| {
            !prelink_segment(&s.name)
                && s.initial_protection & VM_PROT_EXECUTE != 0
                && s.file_size.min(s.vmsize) > header_end.saturating_sub(s.file_offset)
                && s.vmaddr.checked_add(s.vmsize).is_some()
                && s.file_offset
                    .checked_add(s.file_size)
                    .is_some_and(|end| end <= source.size)
        });
    Ok((image, reserved_prelink))
}

// ---------------------------------------------------------------------------
// The kernelcache.

#[derive(Debug, Clone, Serialize)]
pub struct KextSegment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    /// The collection file offset the address maps to, when mapped.
    pub mapped_file_offset: Option<u64>,
    /// From the segment command, or the containing section's file
    /// mapping at the module boundary for a merged prelinked image.
    pub declared_file_offset: u64,
    pub file_size: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KextImage {
    pub index: usize,
    pub bundle_id: String,
    pub kernel: bool,
    pub evidence: Evidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Address of the image's Mach-O header.
    pub load_address: Option<u64>,
    pub header_file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fileset_ordinal: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prelink_executable_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kmod_info: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub segments: Vec<KextSegment>,
    pub status: Status,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip)]
    pub macho: Option<MachO>,
}

impl KextImage {
    pub fn executable_ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.segments
            .iter()
            .filter(|segment| segment.executable && segment.vmsize != 0)
            // Header fields: an end past 2^64 is clamped, as in `build_ranges`.
            .map(|segment| {
                (
                    segment.vmaddr,
                    segment.vmaddr.saturating_add(segment.vmsize),
                )
            })
    }

    pub fn contains(&self, address: u64) -> bool {
        self.segments
            .iter()
            .any(|segment| address >= segment.vmaddr && address - segment.vmaddr < segment.vmsize)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum FixupSummary {
    None,
    /// A table is declared, but its slots could not be indexed.
    Unreadable,
    Chained {
        pointer_formats: Vec<String>,
        slot_count: usize,
        auth_count: usize,
        external_count: usize,
        /// Count of nested tables, excluding the outer collection table.
        #[serde(skip_serializing_if = "Option::is_none")]
        member_tables: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        inferred_local_level: Option<u8>,
        #[serde(
            skip_serializing_if = "Option::is_none",
            serialize_with = "system::serialize_base"
        )]
        target_base: Option<u64>,
        chains_cut: usize,
        unsupported_formats: Vec<u16>,
        warnings: Vec<String>,
    },
    Threaded {
        stride: u64,
        chain_count: usize,
        slot_count: usize,
        auth_count: usize,
        chains_cut: usize,
        warnings: Vec<String>,
    },
}

/// Decoded fixup locations. Slots are stored as 32-bit offsets from `base`
/// (4 bytes per slot) so a kernel collection with a million pointers keeps
/// its table in 4 MiB.
enum Fixups {
    None,
    Unreadable,
    Chained {
        complete: bool,
        base: u64,
        slots: Vec<u32>,
        /// Sorted `(first slot offset, pointer format)`: each run of slots
        /// up to the next entry uses the format.
        formats: Vec<(u32, u16)>,
    },
    Threaded {
        complete: bool,
        base: u64,
        stride: u64,
        slots: Vec<u32>,
    },
}

fn slot_offset(base: u64, address: u64) -> Option<u32> {
    u32::try_from(address.checked_sub(base)?).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerProvenance {
    /// A slot on a chained-fixup chain, decoded by its pointer format.
    ChainedFixup,
    /// A slot on a `__thread_starts` chain.
    ThreadedRebase,
    /// The image declares no fixups; the stored value is the unslid target.
    UnfixedRaw,
    /// Complete fixup metadata shows this is not a slot the loader adjusts.
    NotAFixup,
    /// Only the stored bytes are known. The fixups were not fully decoded.
    IncompleteFixups,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct PointerRead {
    pub address: u64,
    pub raw: u64,
    pub target: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthInfo>,
    /// Level and offset when the target has no known local base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<(u8, u64)>,
    pub provenance: PointerProvenance,
}

/// A decoded IM4P wrapper, when the input was one.
#[derive(Debug, Clone, Serialize)]
pub struct Img4Origin {
    pub parent_binary_id: String,
    pub origin_id: Option<String>,
    pub decoded: serde_json::Value,
}

/// Maps the merged kernel's plist indices to its two pointer tables.
/// The starts array ends in a sentinel for the last module's upper bound.
#[derive(Default)]
struct MergedModules {
    unique: HashMap<u64, bool>,
    info: Vec<Option<u64>>,
    starts: Vec<u64>,
}

pub struct Kernelcache {
    pub path: PathBuf,
    pub source: Source,
    pub layout: Layout,
    /// A standalone kernel with empty prelink reservations uses a distinct
    /// analysis key because earlier readers reported a partial header scan.
    pub(crate) reserved_prelink: bool,
    pub top: MachO,
    pub images: Vec<KextImage>,
    pub status: Status,
    pub warnings: Vec<String>,
    pub fixup_summary: FixupSummary,
    fixups: Fixups,
    intel: Option<kernel_fixups::IntelCollection>,
    /// Sorted (start, file-backed length, file offset, largest end of
    /// earlier mappings). The last field detects overlapping input spans.
    mapping: Vec<(u64, u64, u64, u64)>,
    /// Merged executable address ranges of the collection and its images.
    exec_ranges: Vec<(u64, u64)>,
    /// Image segments sorted by start: `(start, end, image index)`.
    image_ranges: Vec<(u64, u64, usize)>,
    /// Non-overlapping merged code ranges, sorted by start.
    merged_ranges: Vec<(u64, u64, usize)>,
    /// Load-command bytes of embedded images read so far
    /// (`MAX_TOTAL_IMAGE_COMMAND_BYTES`).
    image_command_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct KernelcacheSummary {
    pub status: Status,
    pub layout: Layout,
    pub architecture: &'static str,
    /// Raw outer fileset CPU fields, independent of the embedded images.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_type: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_subtype: Option<u32>,
    pub file_type: u32,
    pub file_size: u64,
    pub base_address: Option<u64>,
    pub kernel_entry: Option<u64>,
    pub image_count: usize,
    pub kext_count: usize,
    pub top_segments: Vec<serde_json::Value>,
    pub fixups: FixupSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl Kernelcache {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_inner(path, true)
    }

    /// A newly decoded pointer can change inferred function names. Keep
    /// published indexes and their rebuilds on the original analysis key
    /// and the original prelink and chained-fixup interpretation.
    pub(crate) fn open_for_index(path: &Path) -> Result<Self> {
        Self::open_inner(path, false)
    }

    fn open_inner(path: &Path, check_reservations: bool) -> Result<Self> {
        let source = Source::open(path)?;
        ensure!(
            source.size >= 32,
            "file is too small for a Mach-O kernelcache"
        );
        let (top, reserved_prelink) = parse_macho_inner(&source, 0, check_reservations, false)
            .context("reading the kernelcache Mach-O header")?;
        ensure!(
            matches!(top.cpu_type, CPU_TYPE_ARM64 | CPU_TYPE_X86_64),
            "kernelcache CPU type 0x{:x} is unsupported",
            top.cpu_type
        );
        let mut mapping: Vec<_> = top
            .segments
            .iter()
            .filter(|segment| segment.file_size != 0 && segment.vmsize != 0)
            .map(|segment| {
                (
                    segment.vmaddr,
                    // Only what the file holds is mapped: a declared size
                    // past the end would make every address "file-backed",
                    // and a scan over the segment would run for its
                    // declared 2^62 bytes instead of the file's.
                    segment
                        .vmsize
                        .min(segment.file_size)
                        .min(source.size.saturating_sub(segment.file_offset)),
                    segment.file_offset,
                    0,
                )
            })
            .filter(|&(_, length, ..)| length != 0)
            .collect();
        mapping.sort_unstable();
        let mut high = 0;
        for (start, length, _, prior_end) in &mut mapping {
            *prior_end = high;
            high = high.max(start.saturating_add(*length));
        }
        let mut cache = Self {
            path: path.to_path_buf(),
            source,
            layout: Layout::Standalone,
            reserved_prelink,
            intel: system::intel_collection(&top),
            top,
            images: Vec::new(),
            status: Status::Complete,
            warnings: Vec::new(),
            fixup_summary: FixupSummary::None,
            fixups: Fixups::None,
            mapping,
            exec_ranges: Vec::new(),
            image_ranges: Vec::new(),
            merged_ranges: Vec::new(),
            image_command_bytes: 0,
        };
        match cache.top.file_type {
            MH_FILESET => {
                cache.layout = Layout::Fileset;
                cache.load_fileset();
                cache.prepare_intel_chains();
                cache.load_fixups();
            }
            MH_EXECUTE => {
                // Merged module tables contain fixup slots. Their decoding
                // only needs the top-level header and mapping.
                cache.load_fixups();
                cache.load_prelinked();
            }
            other => bail!("Mach-O file type 0x{other:x} is not a kernel or kernel collection"),
        }
        cache.build_ranges();
        if cache
            .images
            .iter()
            .any(|image| image.status != Status::Complete)
            && cache.status == Status::Complete
        {
            cache.status = Status::Partial;
        }
        Ok(cache)
    }

    pub fn architecture(&self) -> &'static str {
        self.top.architecture()
    }

    pub fn is_arm64(&self) -> bool {
        self.top.cpu_type == CPU_TYPE_ARM64
    }

    pub fn base_address(&self) -> Option<u64> {
        self.top.header_address()
    }

    pub fn summary(&self) -> KernelcacheSummary {
        KernelcacheSummary {
            status: self.status,
            layout: self.layout,
            architecture: self.architecture(),
            cpu_type: (self.layout == Layout::Fileset).then_some(self.top.cpu_type),
            cpu_subtype: (self.layout == Layout::Fileset).then_some(self.top.cpu_subtype),
            file_type: self.top.file_type,
            file_size: self.source.size,
            base_address: self.base_address(),
            kernel_entry: self.kernel().and_then(|kernel| {
                kernel
                    .macho
                    .as_ref()
                    .and_then(|macho| macho.entry)
                    .or(self.top.entry)
            }),
            image_count: self.images.len(),
            kext_count: self.images.iter().filter(|image| !image.kernel).count(),
            top_segments: self
                .top
                .segments
                .iter()
                .map(|segment| {
                    serde_json::json!({
                        "name": segment.name,
                        "vmaddr": segment.vmaddr,
                        "vmsize": segment.vmsize,
                        "file_offset": segment.file_offset,
                        "file_size": segment.file_size,
                        "initial_protection": segment.initial_protection,
                    })
                })
                .collect(),
            fixups: self.fixup_summary.clone(),
            warnings: self.warnings.clone(),
        }
    }

    pub fn kernel(&self) -> Option<&KextImage> {
        self.images.iter().find(|image| image.kernel)
    }

    pub fn image_by_bundle(&self, bundle_id: &str) -> Option<&KextImage> {
        self.images
            .iter()
            .find(|image| image.bundle_id == bundle_id)
            .or_else(|| {
                self.images
                    .iter()
                    .find(|image| image.bundle_id.eq_ignore_ascii_case(bundle_id))
            })
    }

    /// The image that owns an address: the smallest containing segment
    /// among all images, so a kext wins over a kernel segment enclosing it.
    pub fn image_for(&self, address: u64) -> Option<&KextImage> {
        let end = self
            .image_ranges
            .partition_point(|&(start, ..)| start <= address);
        // Hundreds of adjacent merged modules can lie inside the kernel's
        // __TEXT_EXEC. Keep them out of the bounded segment lookback so a
        // gap or the tail after the sentinel still belongs to the kernel.
        // Strictly increasing __kmod_start bounds allow just one candidate.
        let merged_end = self
            .merged_ranges
            .partition_point(|&(start, ..)| start <= address);
        let mut best = self.merged_ranges[..merged_end]
            .last()
            .and_then(|&(start, stop, image)| (address < stop).then_some((image, stop - start)));
        for &(start, stop, image) in self.image_ranges[..end].iter().rev().take(64) {
            if address < stop && best.is_none_or(|(_, size)| stop - start < size) {
                best = Some((image, stop - start));
            }
        }
        best.map(|(image, _)| &self.images[image])
    }

    fn build_ranges(&mut self) {
        let mut exec: Vec<(u64, u64)> = self
            .top
            .segments
            .iter()
            .filter(|segment| segment.executable() && segment.vmsize != 0)
            .map(|segment| {
                (
                    segment.vmaddr,
                    segment.vmaddr.saturating_add(segment.vmsize),
                )
            })
            .collect();
        let mut ranges = Vec::new();
        let mut modules = Vec::new();
        for image in &self.images {
            if image.evidence == Evidence::MergedPrelink {
                // These intervals are already covered by the kernel's
                // executable segment.
                modules.extend(
                    image
                        .executable_ranges()
                        .map(|(start, end)| (start, end, image.index)),
                );
                continue;
            }
            exec.extend(image.executable_ranges());
            for segment in &image.segments {
                if segment.vmsize != 0 && segment.name != "__LINKEDIT" {
                    ranges.push((
                        segment.vmaddr,
                        segment.vmaddr.saturating_add(segment.vmsize),
                        image.index,
                    ));
                }
            }
        }
        exec.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(exec.len());
        for (start, end) in exec {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        ranges.sort_unstable();
        self.exec_ranges = merged;
        self.image_ranges = ranges;
        modules.sort_unstable();
        self.merged_ranges = modules;
    }

    /// Merged executable ranges, sorted.
    pub fn executable_ranges(&self) -> &[(u64, u64)] {
        &self.exec_ranges
    }

    /// Map a virtual address to a collection file offset.
    pub fn file_offset(&self, address: u64) -> Option<u64> {
        let index = self
            .mapping
            .partition_point(|&(start, ..)| start <= address)
            .checked_sub(1)?;
        let (start, length, offset, _) = self.mapping[index];
        (address - start < length).then(|| offset + (address - start))
    }

    /// Return the segment base and file offset at address only when one
    /// unambiguous mapping backs every byte, including the interior.
    fn single_mapping(&self, address: u64, length: u64) -> Option<(u64, u64)> {
        let end = address.checked_add(length)?;
        let next = self
            .mapping
            .partition_point(|&(start, ..)| start <= address);
        let (base, size, file, prior_end) = self.mapping[next.checked_sub(1)?];
        if address < prior_end
            || end - base > size
            || self
                .mapping
                .get(next)
                .is_some_and(|&(start, ..)| start < end)
        {
            return None;
        }
        Some((base, file.checked_add(address - base)?))
    }

    /// Read one packed kmod_info_64_v1_t without stitching disjoint mappings.
    pub(crate) fn read_kmod_info(&self, address: u64, record: &mut [u8; 196]) -> bool {
        self.single_mapping(address, record.len() as u64)
            .is_some_and(|(_, offset)| self.source.read_at(offset, record).is_ok())
    }

    pub fn is_executable(&self, address: u64) -> bool {
        let index = self
            .exec_ranges
            .partition_point(|&(start, _)| start <= address);
        index
            .checked_sub(1)
            .is_some_and(|index| address < self.exec_ranges[index].1)
    }

    // Both reads and scans require the endpoints to map to file offsets
    // the same distance apart. Defer diagnostics until a caller needs them.
    fn check_read_end(&self, address: u64, offset: u64, length: u64) -> Result<(), &'static str> {
        let end = address.checked_add(length).ok_or("address overflow")?;
        let last = self
            .file_offset(end - 1)
            .ok_or("read crosses the end of a mapping")?;
        if last != offset + length - 1 {
            return Err("read crosses a mapping gap");
        }
        Ok(())
    }

    pub fn read_va(&self, address: u64, buffer: &mut [u8]) -> Result<()> {
        let offset = self
            .file_offset(address)
            .with_context(|| format!("0x{address:x} is not file-backed"))?;
        self.check_read_end(address, offset, buffer.len() as u64)
            .map_err(anyhow::Error::msg)?;
        self.source.read_at(offset, buffer)
    }

    /// Scans skip unbacked or split chunks one page at a time. Avoid
    /// formatting an error and capturing a backtrace for each such page.
    pub(crate) fn read_scan_chunk(&self, address: u64, buffer: &mut [u8]) -> bool {
        let Some(offset) = self.file_offset(address) else {
            return false;
        };
        self.check_read_end(address, offset, buffer.len() as u64)
            .is_ok()
            && self.source.read_at(offset, buffer).is_ok()
    }

    pub fn u64_va(&self, address: u64) -> Option<u64> {
        let mut bytes = [0; 8];
        self.read_va(address, &mut bytes).ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    pub fn u32_va(&self, address: u64) -> Option<u32> {
        let mut bytes = [0; 4];
        self.read_va(address, &mut bytes).ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// Read a NUL-terminated string of at most `max` bytes.
    pub fn c_string(&self, address: u64, max: usize) -> Option<String> {
        let mut bytes = vec![0; max.min(4096)];
        let mut length = bytes.len();
        while length > 0 && self.read_va(address, &mut bytes[..length]).is_err() {
            length /= 2;
        }
        let bytes = &bytes[..length];
        let end = bytes.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&bytes[..end]).ok().map(str::to_owned)
    }

    pub fn has_fixups(&self) -> bool {
        !matches!(self.fixups, Fixups::None)
    }

    /// Statically resolve the pointer stored at `address` (slide 0).
    pub fn read_pointer(&self, address: u64) -> Option<PointerRead> {
        let raw = self.u64_va(address)?;
        let read = match &self.fixups {
            Fixups::None => PointerRead {
                address,
                raw,
                target: Some(raw),
                auth: None,
                external: None,
                provenance: PointerProvenance::UnfixedRaw,
            },
            Fixups::Unreadable => unresolved_pointer(address, raw, false),
            Fixups::Chained {
                complete,
                base,
                slots,
                formats,
            } => match slot_offset(*base, address)
                .map(|offset| (offset, slots.binary_search(&offset)))
            {
                Some((offset, Ok(_))) => {
                    let format = formats
                        .partition_point(|&(first, _)| first <= offset)
                        .checked_sub(1)
                        .map(|index| formats[index].1)?;
                    let decoded =
                        kernel_fixups::decode_in_collection(format, raw, *base, self.intel)?;
                    PointerRead {
                        address,
                        raw,
                        target: decoded.target,
                        auth: decoded.auth,
                        external: decoded.external,
                        provenance: PointerProvenance::ChainedFixup,
                    }
                }
                _ => unresolved_pointer(address, raw, *complete),
            },
            Fixups::Threaded {
                complete,
                base,
                stride,
                slots,
            } => match slot_offset(*base, address).map(|offset| slots.binary_search(&offset)) {
                Some(Ok(_)) => {
                    let decoded = thread_starts::decode_slot(raw, *base, *stride)?;
                    PointerRead {
                        address,
                        raw,
                        target: Some(decoded.target),
                        auth: decoded.auth,
                        external: None,
                        provenance: PointerProvenance::ThreadedRebase,
                    }
                }
                _ => unresolved_pointer(address, raw, *complete),
            },
        };
        Some(read)
    }

    /// The pointer target at `address` when the slot is a fixup (or the image
    /// has no fixups at all).
    pub fn pointer_target(&self, address: u64) -> Option<u64> {
        let read = self.read_pointer(address)?;
        match read.provenance {
            PointerProvenance::NotAFixup | PointerProvenance::IncompleteFixups => None,
            _ => read.target,
        }
    }

    /// The pointer at `address` when it targets executable memory.
    pub fn code_pointer(&self, address: u64) -> Option<u64> {
        self.pointer_target(address)
            .filter(|&target| self.is_executable(target))
    }

    /// Number of decoded fixup slots, when chains were decoded.
    pub fn fixup_slot_count(&self) -> Option<usize> {
        match &self.fixups {
            Fixups::None | Fixups::Unreadable => None,
            Fixups::Chained { slots, .. } | Fixups::Threaded { slots, .. } => Some(slots.len()),
        }
    }

    /// True when `address` is a decoded fixup slot.
    pub fn is_fixup_slot(&self, address: u64) -> bool {
        match &self.fixups {
            Fixups::None | Fixups::Unreadable => false,
            Fixups::Chained { base, slots, .. } | Fixups::Threaded { base, slots, .. } => {
                slot_offset(*base, address)
                    .is_some_and(|offset| slots.binary_search(&offset).is_ok())
            }
        }
    }

    /// Visit the slots worth testing as pointer-table candidates, in address
    /// order: fixup slots when chains exist, else every 8-byte aligned word
    /// of non-executable, file-backed segments (at most `limit` words).
    pub fn for_each_candidate_slot(&self, limit: usize, mut visit: impl FnMut(u64)) {
        match &self.fixups {
            Fixups::Chained { base, slots, .. } | Fixups::Threaded { base, slots, .. } => {
                for &offset in slots.iter().take(limit) {
                    visit(base + u64::from(offset));
                }
            }
            Fixups::Unreadable => {}
            Fixups::None => {
                let mut count = 0usize;
                for segment in &self.top.segments {
                    if segment.executable()
                        || segment.file_size == 0
                        || segment.name == "__LINKEDIT"
                    {
                        continue;
                    }
                    // Only what the file holds is read (as in `mapping`), and
                    // a segment whose end does not fit in 64 bits is not
                    // file-backed: `read_va` would refuse every slot of it.
                    let length = segment
                        .vmsize
                        .min(segment.file_size)
                        .min(self.source.size.saturating_sub(segment.file_offset));
                    let (Some(end), Some(first)) = (
                        segment.vmaddr.checked_add(length),
                        segment.vmaddr.checked_next_multiple_of(8),
                    ) else {
                        continue;
                    };
                    let mut address = first;
                    while address.checked_add(8).is_some_and(|stop| stop <= end) && count < limit {
                        visit(address);
                        count += 1;
                        address += 8;
                    }
                }
            }
        }
    }

    // -- loading ----------------------------------------------------------

    fn kext_segments(&self, macho: &MachO) -> Vec<KextSegment> {
        macho
            .segments
            .iter()
            .map(|segment| KextSegment {
                name: segment.name.clone(),
                vmaddr: segment.vmaddr,
                vmsize: segment.vmsize,
                mapped_file_offset: (segment.vmsize != 0)
                    .then(|| self.file_offset(segment.vmaddr))
                    .flatten(),
                declared_file_offset: segment.file_offset,
                file_size: segment.file_size,
                executable: segment.executable(),
            })
            .collect()
    }

    /// Parse the embedded image at `file_offset`, charging its declared
    /// load-command bytes to the collection's budget first.
    fn parse_image(&mut self, file_offset: u64) -> Result<MachO> {
        self.charge_image_commands(file_offset)?;
        parse_member(&self.source, file_offset, self.top.file_type == MH_FILESET)
    }

    fn charge_image_commands(&mut self, file_offset: u64) -> Result<()> {
        let declared = file_offset
            .checked_add(20)
            .context("image header offset overflow")
            .and_then(|at| self.source.u32_at(at))?;
        let total = self.image_command_bytes + u64::from(declared.min(MAX_COMMAND_BYTES));
        if total > MAX_TOTAL_IMAGE_COMMAND_BYTES {
            if self.status == Status::Complete {
                self.status = Status::Partial;
            }
            let warning = format!(
                "embedded images declare more than {} MiB of load commands in total; the \
                 images past that are not read",
                MAX_TOTAL_IMAGE_COMMAND_BYTES >> 20
            );
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
            bail!(
                "not read: the collection's {} MiB budget for image load commands is used up",
                MAX_TOTAL_IMAGE_COMMAND_BYTES >> 20
            );
        }
        // Charged whether or not the commands parse: they are read either way.
        self.image_command_bytes = total;
        Ok(())
    }

    fn load_fileset(&mut self) {
        let entries = self.top.fileset_entries.clone();
        if entries.len() > MAX_IMAGES {
            self.warnings.push(format!(
                "fileset declares {} entries; only {MAX_IMAGES} are read",
                entries.len()
            ));
            self.status = Status::Partial;
        }
        let prelink = self.prelink_dictionary();
        for (ordinal, (id, vmaddr, file_offset)) in entries.into_iter().take(MAX_IMAGES).enumerate()
        {
            let mut image = KextImage {
                index: self.images.len(),
                kernel: id == "com.apple.kernel",
                bundle_id: id,
                evidence: Evidence::LoadCommand,
                version: None,
                load_address: Some(vmaddr),
                header_file_offset: Some(file_offset),
                fileset_ordinal: Some(ordinal),
                prelink_executable_size: None,
                kmod_info: None,
                uuid: None,
                segments: Vec::new(),
                status: Status::Complete,
                warnings: Vec::new(),
                macho: None,
            };
            match self.parse_image(file_offset) {
                Ok(macho) => {
                    image.segments = self.kext_segments(&macho);
                    image.uuid = macho.uuid.clone();
                    if let Some(version) = &macho.source_version {
                        image.version = Some(version.clone());
                    }
                    image.macho = Some(macho);
                }
                Err(error) => {
                    image.status = Status::Failed;
                    image.warnings.push(format!("{error:#}"));
                }
            }
            if let Some(info) = prelink
                .as_ref()
                .and_then(|list| list.get(image.bundle_id.as_str()))
            {
                if let Some(version) = info.get("CFBundleVersion").and_then(PlistValue::as_str) {
                    image.version = Some(version.to_owned());
                }
                image.kmod_info = info.get("_PrelinkKmodInfo").and_then(PlistValue::as_u64);
            }
            self.images.push(image);
        }
    }

    /// The `_PrelinkInfoDictionary` entries keyed by bundle identifier.
    fn prelink_dictionary(&mut self) -> Option<HashMap<String, PlistValue>> {
        let section = match self.top.section("__PRELINK_INFO", "__info").cloned() {
            Some(section) => section,
            None => {
                let segment = self.top.segment("__PRELINK_INFO")?;
                let (address, size, offset) =
                    (segment.vmaddr, segment.file_size, segment.file_offset);
                let segment = segment.name.clone();
                // A section records a 32-bit file offset. Never read the
                // plist from a truncated one.
                let Ok(file_offset) = u32::try_from(offset) else {
                    self.warnings.push(format!(
                        "prelink info segment file offset 0x{offset:x} does not fit a section"
                    ));
                    self.status = Status::Partial;
                    return None;
                };
                Section {
                    segment,
                    name: "__info".into(),
                    address,
                    size,
                    file_offset,
                    flags: 0,
                }
            }
        };
        let bytes = match self.read_section_bytes(&section, xnu_plist::MAX_PLIST_BYTES as u64) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.warnings
                    .push(format!("prelink info is unreadable: {error:#}"));
                self.status = Status::Partial;
                return None;
            }
        };
        let root = match xnu_plist::parse_with_uuid_data(&bytes, self.intel.is_some()) {
            Ok(root) => root,
            Err(error) => {
                self.warnings
                    .push(format!("prelink info plist failed to parse: {error:#}"));
                self.status = Status::Partial;
                return None;
            }
        };
        self.observe_collection_keys(&root, &section);
        let list = root.get("_PrelinkInfoDictionary")?.as_array()?;
        let mut map = HashMap::new();
        for entry in list {
            if let Some(id) = entry.get("CFBundleIdentifier").and_then(PlistValue::as_str) {
                map.entry(id.to_owned()).or_insert_with(|| entry.clone());
            }
        }
        Some(map)
    }

    fn read_section_bytes(&self, section: &Section, limit: u64) -> Result<Vec<u8>> {
        let offset = self
            .file_offset(section.address)
            .unwrap_or(u64::from(section.file_offset));
        let size = section.size.min(self.source.size.saturating_sub(offset));
        self.source.read_vec(offset, size, limit)
    }

    /// Some split caches pack kernel interfaces back to back. Only the
    /// __LINKEDIT and LC_SYMTAB commands remain in the 128-byte record.
    /// The header still counts a third command where the next kext starts.
    /// Never interpret its bytes as a command, or the interface's original
    /// symbol offsets as offsets into the collection.
    fn prelinked_image(
        &mut self,
        offset: u64,
        entry: &PlistValue,
        next: Option<&PlistValue>,
    ) -> Result<Option<MachO>> {
        self.charge_image_commands(offset)?;
        let mut bytes = [0; 128 + 32];
        if entry.get("OSKernelResource") == Some(&PlistValue::Bool(true))
            && entry.get("_PrelinkKmodInfo").and_then(PlistValue::as_u64) == Some(0)
            && matches!(
                entry.get("_PrelinkInterfaceUUID"),
                Some(PlistValue::Data(24))
            )
            && let Some(next_offset) = next
                .and_then(|item| item.get("_PrelinkExecutableSourceAddr"))
                .and_then(PlistValue::as_u64)
                .and_then(|address| self.file_offset(address))
            && offset.checked_add(128) == Some(next_offset)
            && self.source.read_at(offset, &mut bytes).is_ok()
        {
            let kext = |at| {
                le32(&bytes, at) == MH_MAGIC_64
                    && le32(&bytes, at + 4) == self.top.cpu_type
                    && le32(&bytes, at + 12) == MH_KEXT_BUNDLE
            };
            let segment = &bytes[32..104];
            let symtab = &bytes[104..128];
            if kext(0)
                && kext(128)
                && le32(&bytes, 16) == 3
                && le32(&bytes, 20) == 120
                && le32(segment, 0) == LC_SEGMENT_64
                && le32(segment, 4) == 72
                && fixed_name(&segment[8..24]) == "__LINKEDIT"
                && le32(segment, 56) == 1
                && le32(segment, 60) == 1
                && le32(segment, 64) == 0
                && le32(symtab, 0) == LC_SYMTAB
                && le32(symtab, 4) == 24
            {
                return Ok(None);
            }
        }
        parse_member(&self.source, offset, self.top.file_type == MH_FILESET).map(Some)
    }

    /// A merged table must be in its named segment and entirely file-backed.
    fn merged_section(&self, segment: &str, name: &str) -> Result<&Section> {
        let parent = self
            .top
            .segment(segment)
            .with_context(|| format!("missing {segment}"))?;
        if segment == "__TEXT_EXEC" {
            ensure!(
                parent.initial_protection & VM_PROT_EXECUTE != 0,
                "merged code segment is not executable"
            );
        }
        let section = parent
            .sections
            .iter()
            .find(|s| s.segment == segment && s.name == name)
            .with_context(|| format!("missing {segment},{name}"))?;
        let (base, offset) = self
            .single_mapping(section.address, section.size)
            .with_context(|| format!("{segment},{name} is not fully mapped"))?;
        ensure!(
            section.size > 0
                && base == parent.vmaddr
                && parent.file_offset.checked_add(section.address - base) == Some(offset)
                && offset == u64::from(section.file_offset),
            "{segment},{name} does not match its segment"
        );
        Ok(section)
    }

    fn merged_table(&self, name: &str, count: usize) -> Result<Vec<Option<u64>>> {
        let section = self.merged_section("__PRELINK_INFO", name)?;
        ensure!(
            section.size == count as u64 * 8,
            "{name} length does not match ModuleIndex entries"
        );
        // A failed fixup walk must not turn encoded offsets into raw addresses.
        ensure!(
            self.has_fixups()
                || (self.top.chained_fixups.is_none()
                    && self.top.section("__TEXT", "__thread_starts").is_none()),
            "module pointers require unavailable fixups"
        );
        Ok((0..count)
            .map(|i| {
                // The entire section was checked above.
                self.pointer_target(section.address + i as u64 * 8)
            })
            .collect())
    }

    fn merged_starts(&self, count: usize) -> Result<Vec<u64>> {
        let text = self.merged_section("__TEXT_EXEC", "__text")?;
        let starts = self
            .merged_table("__kmod_start", count + 1)?
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .context("unresolved __kmod_start pointer")?;
        ensure!(
            starts[0] >= text.address
                && starts[count] <= text.address + text.size
                && starts.windows(2).all(|pair| pair[0] < pair[1])
                && (!self.is_arm64() || starts.iter().all(|start| start % 4 == 0)),
            "invalid __kmod_start intervals in __TEXT_EXEC,__text"
        );
        Ok(starts)
    }

    fn has_merged_tables(&self) -> bool {
        ["__kmod_info", "__kmod_start"].iter().any(|name| {
            self.top
                .section("__PRELINK_INFO", name)
                .is_some_and(|s| s.size > 0)
        })
    }

    /// Never use a shortened identifier as the owner of a code interval.
    fn prelink_bundle_id(entry: &PlistValue) -> Option<&str> {
        let id = entry.get("CFBundleIdentifier")?.as_str()?;
        if entry.get("ModuleIndex").is_some()
            && (id.is_empty()
                || id.len() > MAX_MERGED_BUNDLE_ID_BYTES
                || id.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return None;
        }
        Some(id)
    }

    fn merged_modules(&mut self, dictionary: &[PlistValue]) -> MergedModules {
        let mut modules = MergedModules::default();
        let mut unnamed = 0;
        for entry in dictionary.iter().take(MAX_IMAGES) {
            if let Some(index) = entry.get("ModuleIndex") {
                if Self::prelink_bundle_id(entry).is_none() {
                    unnamed += 1;
                }
                if let Some(index) = index.as_u64() {
                    modules
                        .unique
                        .entry(index)
                        .and_modify(|unique| *unique = false)
                        .or_insert(true);
                }
            }
        }
        if unnamed != 0 {
            self.warnings.push(format!(
                "omitted {unnamed} merged modules with missing, invalid or oversized bundle \
                 identifiers (limit {MAX_MERGED_BUNDLE_ID_BYTES} bytes)"
            ));
            self.status = Status::Partial;
        }
        let count = modules.unique.len();
        if count == 0 {
            if self.has_merged_tables() {
                self.warnings
                    .push("merged module tables without usable plist indices".into());
                self.status = Status::Partial;
            }
            return modules;
        }
        match self.merged_table("__kmod_info", count) {
            Ok(info) => modules.info = info,
            Err(error) => {
                self.warnings
                    .push(format!("merged kmod_info unavailable: {error:#}"));
                self.status = Status::Partial;
            }
        }
        match self.merged_starts(count) {
            Ok(starts) => modules.starts = starts,
            Err(error) => {
                self.warnings
                    .push(format!("merged code ranges unavailable: {error:#}"));
                self.status = Status::Partial;
            }
        }
        modules
    }

    fn read_merged_module(
        &self,
        modules: &MergedModules,
        index: &PlistValue,
        image: &mut KextImage,
    ) -> Result<()> {
        let index = index.as_u64().context("invalid ModuleIndex")?;
        ensure!(
            modules.unique.get(&index) == Some(&true),
            "duplicate ModuleIndex {index}"
        );
        ensure!(
            index < modules.unique.len() as u64,
            "ModuleIndex {index} out of range"
        );
        let slot = index as usize;
        let address = modules
            .info
            .get(slot)
            .copied()
            .flatten()
            .filter(|&at| at != 0)
            .context("unresolved __kmod_info slot")?;
        // kmod_info_64_v1_t is packed to 4 bytes. Its name may be a build
        // placeholder, so the plist remains the source of the bundle ID.
        let mut record = [0; 196];
        ensure!(
            self.read_kmod_info(address, &mut record),
            "kmod_info is not in a single file-backed mapping"
        );
        ensure!(le32(&record, 8) == 1, "unrecognized kmod_info version");
        image.kmod_info = Some(address);

        let bounds = modules
            .starts
            .get(slot..=slot + 1)
            .context("no validated __kmod_start interval")?;
        let (start, end) = (bounds[0], bounds[1]);
        for at in [180, 188] {
            if le64(&record, at) != 0 {
                ensure!(
                    self.pointer_target(address + at as u64)
                        .is_some_and(|target| (start..end).contains(&target)
                            && (!self.is_arm64() || target % 4 == 0)),
                    "kmod_info entry point outside its module, unaligned or unresolved"
                );
            }
        }
        let offset = self.file_offset(start).context("unmapped module start")?;
        image.segments.push(KextSegment {
            name: "__TEXT_EXEC".into(),
            vmaddr: start,
            vmsize: end - start,
            mapped_file_offset: Some(offset),
            declared_file_offset: offset,
            file_size: end - start,
            executable: true,
        });
        Ok(())
    }

    fn load_prelinked(&mut self) {
        let kernel_macho = self.top.clone();
        let kernel_segments: Vec<_> = self
            .kext_segments(&kernel_macho)
            .into_iter()
            .filter(|segment| !prelink_segment(&segment.name))
            .collect();
        self.images.push(KextImage {
            index: 0,
            bundle_id: "com.apple.kernel".into(),
            kernel: true,
            evidence: Evidence::Convention,
            version: kernel_macho.source_version.clone(),
            load_address: kernel_macho.header_address(),
            header_file_offset: Some(0),
            fileset_ordinal: None,
            prelink_executable_size: None,
            kmod_info: None,
            uuid: kernel_macho.uuid.clone(),
            segments: kernel_segments,
            status: Status::Complete,
            warnings: Vec::new(),
            macho: Some(kernel_macho),
        });
        let has_prelink = self.top.segment("__PRELINK_INFO").is_some()
            || self.top.segment("__PRELINK_TEXT").is_some();
        if !has_prelink || self.reserved_prelink {
            return;
        }
        self.layout = Layout::Prelinked;
        let Some(dictionary) = self.prelink_list() else {
            self.scan_prelink_headers();
            return;
        };
        if dictionary.len() > MAX_IMAGES {
            self.warnings.push(format!(
                "only the first {MAX_IMAGES} prelink records are read"
            ));
            self.status = Status::Partial;
        }
        let modules = self.merged_modules(&dictionary);
        for (index, entry) in dictionary.iter().take(MAX_IMAGES).enumerate() {
            let Some(bundle_id) = Self::prelink_bundle_id(entry).map(str::to_owned) else {
                continue;
            };
            let load = entry
                .get("_PrelinkExecutableLoadAddr")
                .and_then(PlistValue::as_u64)
                .filter(|&address| address != i64::MAX as u64);
            let source_address = entry
                .get("_PrelinkExecutableSourceAddr")
                .and_then(PlistValue::as_u64)
                .filter(|&address| address != i64::MAX as u64);
            let header = source_address.or(load);
            let mut image = KextImage {
                index: self.images.len(),
                bundle_id,
                kernel: false,
                evidence: Evidence::PrelinkInfo,
                version: entry
                    .get("CFBundleVersion")
                    .and_then(PlistValue::as_str)
                    .map(str::to_owned),
                load_address: load.or(source_address),
                header_file_offset: header.and_then(|address| self.file_offset(address)),
                fileset_ordinal: None,
                prelink_executable_size: entry
                    .get("_PrelinkExecutableSize")
                    .and_then(PlistValue::as_u64),
                kmod_info: entry.get("_PrelinkKmodInfo").and_then(PlistValue::as_u64),
                uuid: None,
                segments: Vec::new(),
                status: Status::Complete,
                warnings: Vec::new(),
                macho: None,
            };
            let Some(header_address) = header else {
                let Some(module) = entry.get("ModuleIndex") else {
                    // Codeless kexts carry only a plist.
                    continue;
                };
                image.evidence = Evidence::MergedPrelink;
                image.kmod_info = None;
                if let Err(error) = self.read_merged_module(&modules, module, &mut image) {
                    image.status = Status::Partial;
                    image.warnings.push(format!("{error:#}"));
                }
                self.images.push(image);
                continue;
            };
            let next = dictionary.get(index + 1);
            match image.header_file_offset {
                None => {
                    image.status = Status::Failed;
                    image.warnings.push(format!(
                        "header address 0x{header_address:x} is not file-backed"
                    ));
                }
                Some(offset) => match self.prelinked_image(offset, entry, next) {
                    Ok(None) => {
                        image.status = Status::Partial;
                        image.warnings.push(
                            "prelinked kernel interface: the next kext occupies the third load \
                             command; metadata only, no executable segments recovered"
                                .into(),
                        );
                    }
                    Ok(Some(macho)) => {
                        image.segments = self.kext_segments(&macho);
                        image.uuid = macho.uuid.clone();
                        // A split (pre-iOS 12) cache stores the kext at its
                        // source address but runs it at its load address.
                        if let (Some(load), Some(source)) = (load, source_address)
                            && load != source
                        {
                            image.warnings.push(format!(
                                "kext loads at 0x{load:x} but is stored at 0x{source:x}"
                            ));
                        }
                        image.macho = Some(macho);
                    }
                    Err(error) => {
                        image.status = Status::Failed;
                        image.warnings.push(format!("{error:#}"));
                    }
                },
            }
            self.images.push(image);
        }
    }

    fn prelink_list(&mut self) -> Option<Vec<PlistValue>> {
        let Some(section) = self.top.section("__PRELINK_INFO", "__info").cloned() else {
            if self.has_merged_tables() {
                self.status = Status::Partial;
                self.warnings
                    .push("merged module tables without __PRELINK_INFO,__info".into());
            }
            return None;
        };
        let bytes = match self.read_section_bytes(&section, xnu_plist::MAX_PLIST_BYTES as u64) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.warnings
                    .push(format!("prelink info is unreadable: {error:#}"));
                self.status = Status::Partial;
                return None;
            }
        };
        match xnu_plist::parse(&bytes) {
            Ok(root) => root
                .get("_PrelinkInfoDictionary")
                .and_then(PlistValue::as_array)
                .map(<[PlistValue]>::to_vec)
                .or_else(|| {
                    self.warnings
                        .push("prelink plist has no _PrelinkInfoDictionary array".into());
                    self.status = Status::Partial;
                    None
                }),
            Err(error) => {
                self.warnings
                    .push(format!("prelink info plist failed to parse: {error:#}"));
                self.status = Status::Partial;
                None
            }
        }
    }

    /// Without a usable plist, find kext headers in `__PRELINK_TEXT` at 4 KiB
    /// alignment. Names are unknown and the result is inferred.
    fn scan_prelink_headers(&mut self) {
        let Some(segment) = self.top.segment("__PRELINK_TEXT").cloned() else {
            return;
        };
        self.status = Status::Partial;
        self.warnings.push(
            "kexts were located by scanning __PRELINK_TEXT for Mach-O headers; bundle \
             identifiers are unknown"
                .into(),
        );
        let mut address = segment.vmaddr;
        let end = segment
            .vmaddr
            .saturating_add(segment.vmsize.min(segment.file_size));
        // One step per 4 KiB of the file at most: the mapping is clamped to
        // the file, a read error ends the scan, and the step count is
        // bounded besides, so declared sizes cannot set the running time.
        let mut steps = self.source.size / 0x1000 + 1;
        while address.checked_add(32).is_some_and(|stop| stop <= end)
            && self.images.len() < MAX_IMAGES
            && steps != 0
        {
            steps -= 1;
            let Some(offset) = self.file_offset(address) else {
                break;
            };
            let (Ok(magic), Ok(file_type)) = (
                self.source.u32_at(offset),
                self.source.u32_at(offset.saturating_add(12)),
            ) else {
                break;
            };
            if magic == MH_MAGIC_64
                && file_type == MH_KEXT_BUNDLE
                && let Ok(macho) = self.parse_image(offset)
            {
                self.images.push(KextImage {
                    index: self.images.len(),
                    bundle_id: format!("kext@0x{address:x}"),
                    kernel: false,
                    evidence: Evidence::HeaderScan,
                    version: macho.source_version.clone(),
                    load_address: Some(address),
                    header_file_offset: Some(offset),
                    fileset_ordinal: None,
                    prelink_executable_size: None,
                    kmod_info: None,
                    uuid: macho.uuid.clone(),
                    segments: self.kext_segments(&macho),
                    status: Status::Partial,
                    warnings: vec!["identified by header scan".into()],
                    macho: Some(macho),
                });
            }
            let Some(next) = address.checked_add(0x1000) else {
                break;
            };
            address = next;
        }
    }

    fn load_fixups(&mut self) {
        let chained = if let Some(collection) = self.intel
            && (self.top.chained_fixups.is_some() || collection.level != Some(0))
        {
            Some(self.load_intel_chains(collection))
        } else {
            self.top
                .chained_fixups
                .map(|(offset, size)| self.load_chained(offset, size))
        };
        if let Some(result) = chained {
            match result {
                Ok(()) => return,
                Err(error) => {
                    self.warnings
                        .push(format!("chained fixups are unreadable: {error:#}"));
                    self.fixup_summary = FixupSummary::Unreadable;
                    self.fixups = Fixups::Unreadable;
                    self.status = Status::Partial;
                    return;
                }
            }
        }
        if let Some(section) = self.top.section("__TEXT", "__thread_starts").cloned() {
            match self.load_threaded(&section) {
                Ok(()) => {}
                Err(error) => {
                    self.warnings
                        .push(format!("threaded rebases are unreadable: {error:#}"));
                    self.fixup_summary = FixupSummary::Unreadable;
                    self.fixups = Fixups::Unreadable;
                    self.status = Status::Partial;
                }
            }
        }
    }

    fn load_chained(&mut self, offset: u32, size: u32) -> Result<()> {
        ensure!(size <= MAX_FIXUP_BLOB, "chained fixups blob is too large");
        let arm_fileset = self.layout == Layout::Fileset && self.is_arm64();
        if arm_fileset {
            // The outer collection owns its linkedit payload. Individual
            // fileset members need not have a corresponding mapping.
            let mut links = self.top.segments.iter().filter(|s| s.name == "__LINKEDIT");
            if let Some(link) = links.next() {
                let offset = u64::from(offset);
                let size = u64::from(size);
                let mapped = offset
                    .checked_sub(link.file_offset)
                    .filter(|delta| {
                        delta
                            .checked_add(size)
                            .is_some_and(|end| end <= link.file_size.min(link.vmsize))
                    })
                    .and_then(|delta| link.vmaddr.checked_add(delta))
                    .and_then(|address| self.single_mapping(address, size));
                ensure!(
                    links.next().is_none() && mapped == Some((link.vmaddr, offset)),
                    "fixup payload is not uniquely mapped in collection __LINKEDIT"
                );
            }
        }
        let blob = self.source.read_vec(
            u64::from(offset),
            u64::from(size),
            u64::from(MAX_FIXUP_BLOB),
        )?;
        let base = self
            .base_address()
            .context("kernel collection has no base segment")?;
        let (starts, walk) = if arm_fileset {
            let starts = kernel_fixups::parse_arm_fileset(&blob, self.top.segments.len())?;
            // The compact format index is keyed by displacement. Check it
            // against the directory before registering any format ranges.
            for record in &starts.segments {
                let segment = &self.top.segments[record.segment_index];
                ensure!(
                    record.pointer_format != kernel_fixups::DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
                    "unsupported ARM64 fileset pointer format {}",
                    record.pointer_format
                );
                ensure!(
                    base.checked_add(record.segment_offset) == Some(segment.vmaddr),
                    "fixup segment {} disagrees with its mapping",
                    record.segment_index
                );
            }
            let walk = kernel_fixups::walk_collection(
                &starts,
                base,
                None,
                MAX_FIXUP_SLOTS,
                |record, address| {
                    // The named segment must back all eight bytes of every
                    // slot, including terminal slots spanning two pages.
                    let segment = &self.top.segments[record.segment_index];
                    let delta = address.checked_sub(segment.vmaddr)?;
                    let offset = segment.file_offset.checked_add(delta)?;
                    if delta.checked_add(8)? > segment.vmsize.min(segment.file_size)
                        || self.single_mapping(address, 8)? != (segment.vmaddr, offset)
                    {
                        return None;
                    }
                    self.source.u64_at(offset).ok()
                },
                |record, _| {
                    kernel_fixups::fileset_tail_format(self.top.cpu_type)
                        == Some(record.pointer_format)
                },
            )?;
            (starts, walk)
        } else {
            let starts = kernel_fixups::parse(&blob)?;
            let mut walk =
                kernel_fixups::walk(&starts, base, MAX_FIXUP_SLOTS, |at| self.u64_va(at))?;
            if self.reserved_prelink && self.is_arm64() && walk.chains_cut != 0 {
                walk.check_reserved_tails(&starts, &blob, base, MAX_FIXUP_SLOTS, self);
            }
            (starts, walk)
        };
        self.store_chained(base, &starts, walk, None, true);
        Ok(())
    }

    /// Verify the directory's declared segment before considering a slot
    /// across two pages. The ordinary reader only checks read endpoints.
    pub(crate) fn reserved_fixup_segment(
        &self,
        record: &kernel_fixups::SegmentStarts,
        base: u64,
    ) -> Option<&Segment> {
        let segment = self.top.segments.get(record.segment_index)?;
        let size = segment.file_size;
        (base.checked_add(record.segment_offset) == Some(segment.vmaddr)
            && segment.vmaddr.is_multiple_of(4096)
            && segment.file_offset.is_multiple_of(4)
            && segment.vmaddr.checked_add(segment.vmsize).is_some()
            && size != 0
            && size <= segment.vmsize
            && record.page_count as u64 <= segment.vmsize.div_ceil(4096)
            && self.single_mapping(segment.vmaddr, size)? == (segment.vmaddr, segment.file_offset))
            .then_some(segment)
    }

    fn store_chained(
        &mut self,
        base: u64,
        starts: &ChainedStarts,
        walk: kernel_fixups::ChainedWalk,
        member_tables: Option<usize>,
        complete: bool,
    ) {
        let mut formats: Vec<String> = starts
            .segments
            .iter()
            .map(|segment| kernel_fixups::format_name(segment.pointer_format).to_owned())
            .collect();
        formats.sort();
        formats.dedup();
        if !walk.unsupported_formats.is_empty() {
            self.status = Status::Partial;
            self.warnings.push(format!(
                "chained pointer formats {:?} are not decoded",
                walk.unsupported_formats
            ));
        }
        if walk.chains_cut != 0 {
            self.status = Status::Partial;
        }
        self.fixup_summary = FixupSummary::Chained {
            pointer_formats: formats,
            slot_count: walk.slot_count,
            auth_count: walk.auth_count,
            external_count: walk.external_count,
            member_tables,
            inferred_local_level: self.intel.and_then(|c| c.level),
            target_base: self.intel.and_then(|c| c.level.map(|_| c.base)),
            chains_cut: walk.chains_cut,
            unsupported_formats: walk.unsupported_formats.clone(),
            warnings: walk.warnings.clone(),
        };
        self.fixups = Fixups::Chained {
            complete: complete && walk.chains_cut == 0 && walk.unsupported_formats.is_empty(),
            base,
            slots: walk.locations,
            formats: walk.formats,
        };
    }

    fn load_threaded(&mut self, section: &Section) -> Result<()> {
        let bytes = self.read_section_bytes(section, 64 * 1024 * 1024)?;
        let starts: ThreadStarts = thread_starts::parse_starts(&bytes)?;
        let header_address = self
            .base_address()
            .context("kernel has no __TEXT segment")?;
        let walk = thread_starts::walk(&starts, header_address, |address| self.u64_va(address));
        let complete = walk.is_complete();
        if !complete {
            self.status = Status::Partial;
        }
        self.fixup_summary = FixupSummary::Threaded {
            stride: starts.stride,
            chain_count: starts.starts.len(),
            slot_count: walk.slot_count,
            auth_count: walk.auth_count,
            chains_cut: walk.chains_cut,
            warnings: walk.warnings.clone(),
        };
        self.fixups = Fixups::Threaded {
            complete,
            base: header_address,
            stride: starts.stride,
            slots: walk.locations,
        };
        Ok(())
    }

    // -- symbols ----------------------------------------------------------

    /// Defined symbols of one image's `LC_SYMTAB`, bounded.
    pub fn image_symbols(&self, image: &KextImage) -> Result<Vec<(u64, String)>> {
        let Some(macho) = &image.macho else {
            return Ok(Vec::new());
        };
        let Some((symoff, nsyms, stroff, strsize)) = macho.symtab else {
            return Ok(Vec::new());
        };
        let table_bytes = u64::from(nsyms) * 16;
        ensure!(
            table_bytes <= MAX_SYMBOL_TABLE_BYTES && strsize <= MAX_STRING_TABLE_BYTES,
            "symbol table of {} is larger than the read bound",
            image.bundle_id
        );
        let table = self
            .source
            .read_vec(u64::from(symoff), table_bytes, MAX_SYMBOL_TABLE_BYTES)?;
        let strings = self.source.read_vec(
            u64::from(stroff),
            u64::from(strsize),
            u64::from(MAX_STRING_TABLE_BYTES),
        )?;
        let mut symbols = Vec::new();
        for entry in table.chunks_exact(16) {
            let name_offset = le32(entry, 0) as usize;
            let kind = entry[4];
            let value = le64(entry, 8);
            // Skip debugging entries and anything not defined in a section.
            if kind & 0xe0 != 0 || kind & 0x0e != 0x0e || value == 0 {
                continue;
            }
            let Some(rest) = strings.get(name_offset..) else {
                continue;
            };
            // A name is read from a bounded window: without one, a string
            // table with no terminator gave every row a name as long as the
            // rest of the table (up to 64 MiB a row).
            let rest = &rest[..rest.len().min(MAX_SYMBOL_NAME_BYTES)];
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            if end == 0 {
                continue;
            }
            symbols.push((value, String::from_utf8_lossy(&rest[..end]).into_owned()));
        }
        Ok(symbols)
    }

    /// Function starts of one image from `LC_FUNCTION_STARTS`.
    pub fn function_starts(&self, image: &KextImage) -> Result<Vec<u64>> {
        let Some(macho) = &image.macho else {
            return Ok(Vec::new());
        };
        let Some((offset, size)) = macho.function_starts else {
            return Ok(Vec::new());
        };
        let bytes = self.source.read_vec(
            u64::from(offset),
            u64::from(size),
            u64::from(MAX_FUNCTION_STARTS_BYTES),
        )?;
        let address = macho
            .segment("__TEXT")
            .map(|segment| segment.vmaddr)
            .or(image.load_address)
            .unwrap_or(0);
        function_start_addresses(&bytes, address)
    }
}

/// Addresses from an `LC_FUNCTION_STARTS` table: ULEB128 deltas from
/// `address`, ended by a zero delta or the end of the table.
///
/// A delta that does not fit 64 bits, or one the table ends in the middle
/// of, is an error: the old reader dropped the high bits of the first and
/// used the bytes it had of the second, so a damaged table gave wrong
/// addresses with nothing to show for it.
fn function_start_addresses(bytes: &[u8], mut address: u64) -> Result<Vec<u64>> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let first = at;
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let Some(&byte) = bytes.get(at) else {
                bail!("function starts end inside the delta at offset 0x{first:x}");
            };
            at += 1;
            let bits = u64::from(byte & 0x7f);
            ensure!(
                shift < 64 && (bits << shift) >> shift == bits,
                "function starts delta at offset 0x{first:x} does not fit 64 bits"
            );
            value |= bits << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        if value == 0 {
            break;
        }
        address = address.wrapping_add(value);
        starts.push(address);
    }
    Ok(starts)
}

fn unresolved_pointer(address: u64, raw: u64, complete: bool) -> PointerRead {
    PointerRead {
        address,
        raw,
        target: None,
        auth: None,
        external: None,
        provenance: if complete {
            PointerProvenance::NotAFixup
        } else {
            PointerProvenance::IncompleteFixups
        },
    }
}

/// True when `path` is a kernel collection (`MH_FILESET`) or a kernel
/// executable: an `MH_EXECUTE` image with a `__PRELINK_TEXT`,
/// `__PRELINK_INFO` or `__KLD` segment. Ordinary executables are not.
pub fn is_kernel_image(path: &Path) -> bool {
    checked_kernel_image(path).unwrap_or(false)
}

/// An unreadable backing is not evidence for publishing an ordinary
/// function index. Keep the existing structural and size exclusions.
pub(crate) fn checked_kernel_image(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut header = [0; 32];
    if file.metadata()?.len() < header.len() as u64 {
        return Ok(false);
    }
    file.read_exact(&mut header)?;
    if !kernel_header(&header) {
        return Ok(false);
    }
    match parse_macho(&Source::open(path)?, 0) {
        Ok(macho) => Ok(macho.is_kernel_image()),
        Err(error) if error.is::<std::io::Error>() => Err(error),
        Err(_) => Ok(false),
    }
}

/// True when the first bytes look like a kernelcache this module reads.
pub fn probe(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut header = [0; 32];
    if file.read_exact(&mut header).is_err() {
        return Ok(false);
    }
    Ok(kernel_header(&header))
}

fn kernel_header(header: &[u8; 32]) -> bool {
    le32(header, 0) == MH_MAGIC_64
        && matches!(le32(header, 4), CPU_TYPE_ARM64 | CPU_TYPE_X86_64)
        && matches!(le32(header, 12), MH_FILESET | MH_EXECUTE)
}

#[cfg(test)]
mod empty_prelink_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Second review 2-L12: the function-starts reader dropped the bits of a
    /// delta past 64 and used a delta the table ended inside of.
    #[test]
    fn function_start_deltas_are_whole_or_refused() {
        // 0x10, then 0x80 0x01 (128), then the zero terminator.
        assert_eq!(
            function_start_addresses(&[0x10, 0x80, 0x01, 0x00, 0x55], 0x1000).unwrap(),
            [0x1010, 0x1090]
        );
        // The table may end without a terminator, on a delta boundary.
        assert_eq!(function_start_addresses(&[0x10], 0).unwrap(), [0x10]);
        // The largest delta: nine 0x7f groups and the 64th bit.
        let mut max = vec![0xff; 9];
        max.push(0x01);
        assert_eq!(function_start_addresses(&max, 1).unwrap(), [0]);
        // Bits past the 64th, or an eleventh group, do not fit.
        let mut wide = vec![0xff; 9];
        wide.push(0x02);
        assert!(function_start_addresses(&wide, 0).is_err());
        let mut long = vec![0x80; 10];
        long.push(0x01);
        assert!(function_start_addresses(&long, 0).is_err());
        // A delta the table ends inside of.
        let error = function_start_addresses(&[0x10, 0x80], 0).unwrap_err();
        assert!(error.to_string().contains("end inside"), "{error}");
    }

    fn open_bytes(name: &str, bytes: &[u8]) -> Result<Kernelcache> {
        let path = std::env::temp_dir().join(format!(
            "zword-kernelcache-{name}-{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, bytes).unwrap();
        let cache = Kernelcache::open(&path);
        let _ = std::fs::remove_file(&path);
        cache
    }

    #[test]
    fn intel_command_checks_apply_to_fileset_members_only() {
        // An x86-64 kext at 0x40: one LC_UUID, then eight undeclared bytes.
        let mut bytes = vec![0u8; 0x100];
        for (at, value) in [
            (0x40, MH_MAGIC_64),
            (0x44, CPU_TYPE_X86_64),
            (0x4c, MH_KEXT_BUNDLE),
            (0x50, 1),
            (0x54, 32),
            (0x60, LC_UUID),
            (0x64, 24),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let path = std::env::temp_dir().join(format!(
            "zword-kernelcache-intel-member-{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, &bytes).unwrap();
        let source = Source::open(&path).unwrap();
        let strict = parse_member(&source, 0x40, true).map(|_| ());
        let lenient = parse_member(&source, 0x40, false).map(|macho| macho.uuid);
        drop(source);
        let _ = std::fs::remove_file(&path);
        let error = strict.unwrap_err();
        assert!(format!("{error:#}").contains("trailing Intel fileset load command bytes"));
        assert!(lenient.unwrap().is_some());
    }

    /// The candidate slots of a cache without fixups, counted with no limit.
    fn candidate_slots(cache: &Kernelcache) -> usize {
        let mut count = 0;
        cache.for_each_candidate_slot(usize::MAX, |_| count += 1);
        count
    }

    fn kernelcache_with_segment(
        name: &str,
        vmaddr: u64,
        vmsize: u64,
        file_size: u64,
        executable: bool,
    ) -> Vec<u8> {
        let mut bytes = vec![0; 128];
        bytes[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bytes[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        bytes[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&72_u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bytes[36..40].copy_from_slice(&72_u32.to_le_bytes());
        bytes[40..40 + name.len()].copy_from_slice(name.as_bytes());
        bytes[56..64].copy_from_slice(&vmaddr.to_le_bytes());
        bytes[64..72].copy_from_slice(&vmsize.to_le_bytes());
        bytes[80..88].copy_from_slice(&file_size.to_le_bytes());
        if executable {
            bytes[92..96].copy_from_slice(&VM_PROT_EXECUTE.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn fileset_summary_keeps_the_outer_cpu_fields() {
        let mut input = kernelcache_with_segment("__TEXT", 0x1000, 0x1000, 128, true);
        input[8..12].copy_from_slice(&0xc000_000c_u32.to_le_bytes());
        let kernel = open_bytes("summary-kernel", &input).unwrap();
        let summary = serde_json::to_value(kernel.summary()).unwrap();
        assert!(summary.get("cpu_type").is_none());
        assert!(summary.get("cpu_subtype").is_none());

        input[12..16].copy_from_slice(&MH_FILESET.to_le_bytes());
        let fileset = open_bytes("summary-fileset", &input).unwrap();
        let summary = serde_json::to_value(fileset.summary()).unwrap();
        assert_eq!(summary["architecture"], "arm64");
        assert_eq!(summary["cpu_type"], CPU_TYPE_ARM64);
        assert_eq!(summary["cpu_subtype"], 0xc000_000c_u32);
    }

    #[test]
    fn scan_chunks_obey_the_same_mapping_bounds_as_explicit_reads() {
        let input = kernelcache_with_segment("__TEXT", 0x1000, 0x1000, 128, true);
        let mut cache = open_bytes("scan-chunk", &input).unwrap();
        let mut bytes = [0; 8];
        assert!(cache.read_scan_chunk(0x1000, &mut bytes));
        assert_eq!(bytes, input[..8]);
        assert!(cache.read_scan_chunk(0x1078, &mut bytes));
        for (address, message) in [
            (0x107c, "read crosses the end of a mapping"),
            (0x1080, "0x1080 is not file-backed"),
        ] {
            assert!(!cache.read_scan_chunk(address, &mut bytes));
            assert_eq!(
                cache.read_va(address, &mut bytes).unwrap_err().to_string(),
                message
            );
        }
        // Both endpoints are backed but map to discontiguous file offsets.
        cache.mapping.push((0x1080, 4, 0, 4));
        assert!(!cache.read_scan_chunk(0x107c, &mut bytes));
        assert_eq!(
            cache.read_va(0x107c, &mut bytes).unwrap_err().to_string(),
            "read crosses a mapping gap"
        );
    }

    #[test]
    fn kmod_info_requires_one_contiguous_unambiguous_mapping() {
        let mut input = kernelcache_with_segment("__DATA", 0x2000, 256, 256, false);
        input.resize(256, 0);
        let mut cache = open_bytes("kmod-span", &input).unwrap();
        let mut record = [0; 196];
        assert!(cache.read_kmod_info(0x2000, &mut record));
        assert!(!cache.read_kmod_info(u64::MAX - 16, &mut record));
        // Endpoints agree on the file stride but a hole covers the name.
        cache.mapping = vec![(0x2000, 8, 0, 0), (0x20b4, 76, 180, 0x2008)];
        assert!(!cache.read_kmod_info(0x2000, &mut record));
        // A second mapping starts inside the record or already covers it.
        cache.mapping = vec![(0x2000, 256, 0, 0), (0x2010, 8, 64, 0x2100)];
        assert!(!cache.read_kmod_info(0x2000, &mut record));
        cache.mapping = vec![(0x1ff0, 32, 0, 0), (0x2000, 256, 0, 0x2010)];
        assert!(!cache.read_kmod_info(0x2000, &mut record));
    }

    #[test]
    fn merged_module_gaps_and_tail_keep_the_enclosing_kernel() {
        let mut input = kernelcache_with_segment("__TEXT_EXEC", 0x1000, 0x1000, 0x1000, true);
        input.resize(0x1000, 0);
        let mut cache = open_bytes("merged-owner", &input).unwrap();
        // Reverse plist order, more than 64 ranges, and one missing
        // interval near the end where a module could not be validated.
        for i in (0..80).rev().filter(|&i| i != 72) {
            let mut image = cache.images[0].clone();
            image.index = cache.images.len();
            image.bundle_id = format!("module{i}");
            image.kernel = false;
            image.evidence = Evidence::MergedPrelink;
            image.segments[0].vmaddr = 0x1000 + 16 * i;
            image.segments[0].vmsize = 16;
            cache.images.push(image);
        }
        cache.build_ranges();
        assert_eq!(cache.image_for(0x147f).unwrap().bundle_id, "module71");
        assert!(cache.image_for(0x1480).unwrap().kernel);
        assert_eq!(cache.image_for(0x1490).unwrap().bundle_id, "module73");
        assert_eq!(cache.image_for(0x14ff).unwrap().bundle_id, "module79");
        assert!(cache.image_for(0x1500).unwrap().kernel);
        assert!(cache.image_for(0x1fff).unwrap().kernel);
        assert!(cache.image_for(0x2000).is_none());
        assert_eq!(cache.executable_ranges(), &[(0x1000, 0x2000)]);
    }

    #[test]
    fn an_image_segment_ending_past_u64_is_clamped() {
        let start = u64::MAX - 7;
        let input = kernelcache_with_segment("__TEXT", start, 32, 128, true);
        let cache = open_bytes("overflowing-executable", &input).unwrap();
        assert_eq!(cache.images.len(), 1);
        assert_eq!(
            cache.images[0].executable_ranges().collect::<Vec<_>>(),
            [(start, u64::MAX)]
        );
        assert_eq!(cache.executable_ranges(), &[(start, u64::MAX)]);
        let mut bytes = [0; 8];
        assert!(!cache.read_scan_chunk(start, &mut bytes));
        assert_eq!(
            cache.read_va(start, &mut bytes).unwrap_err().to_string(),
            "address overflow"
        );
    }

    #[test]
    fn the_candidate_slot_scan_is_bounded_by_the_file() {
        let huge_declaration =
            kernelcache_with_segment("__DATA", 0x1000, u64::MAX, u64::MAX, false);
        let cache = open_bytes("oversized-declaration", &huge_declaration).unwrap();
        assert!(!cache.has_fixups());
        assert_eq!(candidate_slots(&cache), huge_declaration.len() / 8);

        let overflowing_address = kernelcache_with_segment("__DATA", u64::MAX - 7, 32, 128, false);
        let cache = open_bytes("overflowing-data", &overflowing_address).unwrap();
        assert!(!cache.has_fixups());
        assert_eq!(candidate_slots(&cache), 0);
    }
}
