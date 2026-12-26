//! Intel SystemKC fixups. A member's chain starts are relative to its
//! Mach-O header. Target offsets instead name a collection and use that
//! collection's base, even inside a member. Keep one compact slot index
//! and one set of work limits across the entire fileset.

use super::*;
use kernel_fixups::DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE as INTEL;

const SYSTEM: u8 = 1;

pub(super) fn serialize_base<S: serde::Serializer>(
    base: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match base {
        Some(base) => serializer.collect_str(&format_args!("0x{base:x}")),
        None => serializer.serialize_none(),
    }
}

pub(super) fn intel_collection(top: &MachO) -> Option<kernel_fixups::IntelCollection> {
    if top.cpu_type != CPU_TYPE_X86_64 || top.file_type != MH_FILESET {
        return None;
    }
    // XNU pexpert/gen/kcformat.c, PE_set_kc_header. The BootKC may
    // have a __HIB below __TEXT. The latter still anchors its starts.
    Some(kernel_fixups::IntelCollection {
        base: top.segments.iter().map(|segment| segment.vmaddr).min()?,
        // If prelink data was declared, wait for a mapped dictionary.
        // Unreadable metadata might otherwise hide a dependency.
        level: (top.segment("__PRELINK_INFO").is_none()
            && top.section("__PRELINK_INFO", "__info").is_none())
        .then_some(0),
    })
}

impl Kernelcache {
    /// XNU prelink.h and OSKext::validateKCFileSetUUID: a pageable
    /// collection references the BootKC, an Intel AuxKC also references
    /// the pageable collection. Valid UUID-sized data identifies the
    /// declared relationship. No other collection is opened or verified.
    pub(super) fn observe_collection_keys(&mut self, root: &PlistValue, section: &Section) {
        let PlistValue::Dict(items) = root else {
            return;
        };
        if self.intel.is_none() || !self.mapped_prelink(section) {
            return;
        }
        let uuid = |key: &str| {
            let mut values = items.iter().filter(|(name, _)| name == key);
            let (_, PlistValue::Data16(bytes)) = values.next()? else {
                return None;
            };
            values.next().is_none().then_some(*bytes)
        };
        let boot = root.get("_BootKCID").is_none() && root.get("_PageableKCID").is_none();
        let system = matches!((uuid("_BootKCID"), uuid("_PrelinkKCID")),
            (Some(boot), Some(own)) if boot != own)
            && root.get("_PageableKCID").is_none();
        if let Some(collection) = &mut self.intel {
            collection.level = if boot {
                Some(0)
            } else {
                system.then_some(SYSTEM)
            };
        }
    }

    fn mapped_prelink(&self, section: &Section) -> bool {
        let mut segments = self
            .top
            .segments
            .iter()
            .filter(|s| s.name == "__PRELINK_INFO");
        let Some(info) = segments.next() else {
            return false;
        };
        let Some(delta) = section.address.checked_sub(info.vmaddr) else {
            return false;
        };
        let offset = u64::from(section.file_offset);
        segments.next().is_none()
            && self
                .top
                .segments
                .iter()
                .flat_map(|s| &s.sections)
                .filter(|s| s.segment == "__PRELINK_INFO" && s.name == "__info")
                .nth(1)
                .is_none()
            && info.file_offset.checked_add(delta) == Some(offset)
            && delta
                .checked_add(section.size)
                .is_some_and(|end| end <= info.file_size.min(info.vmsize))
            && self
                .single_mapping(section.address, section.size)
                .is_some_and(|(_, file)| file == offset)
    }

    pub(super) fn prepare_intel_chains(&mut self) {
        let Some(collection) = self.intel else {
            return;
        };
        let nested = self.images.iter().any(|image| {
            image
                .macho
                .as_ref()
                .is_some_and(|m| m.chained_fixups.is_some())
        });
        let kernels = self.images.iter().filter(|image| image.kernel).count();
        let all_intel = self.images.len() == self.top.fileset_entries.len()
            && self
                .images
                .iter()
                .all(|image| self.intel_member_header(image));
        // Missing or conflicting headers can hide member tables or
        // contradict the collection level inferred from the outer image.
        if collection.level == Some(0)
            && all_intel
            && !nested
            && (kernels == 1 || (kernels == 0 && self.top.chained_fixups.is_none()))
        {
            return;
        }
        // Neither the filename, a zero base, nor the presence of an
        // embedded table alone establishes a collection's level.
        if collection.level != Some(SYSTEM) || kernels != 0 || !all_intel {
            self.intel = Some(kernel_fixups::IntelCollection {
                level: None,
                ..collection
            });
            self.status = Status::Partial;
            self.warnings.push(
                "Intel fileset level is uncertain; retaining collection levels and offsets without resolving targets".into()
            );
        }
    }

    fn intel_member_header(&self, image: &KextImage) -> bool {
        let (Some(macho), Some(address)) = (&image.macho, image.load_address) else {
            return false;
        };
        let expected = if image.kernel {
            MH_EXECUTE
        } else {
            MH_KEXT_BUNDLE
        };
        if macho.cpu_type != CPU_TYPE_X86_64 || macho.file_type != expected {
            return false;
        }
        let Ok(commands) = self.source.u32_at(macho.file_offset + 20) else {
            return false;
        };
        self.single_mapping(address, 32 + u64::from(commands))
            .is_some_and(|(_, file)| file == macho.file_offset)
    }

    pub(super) fn load_intel_chains(
        &mut self,
        collection: kernel_fixups::IntelCollection,
    ) -> Result<()> {
        let header = self.base_address().context("missing collection header")?;
        check_header(self, &self.top, header)?;
        let base = collection.base;
        let mut tables = Tables::new(self, base)?;
        if let Some(blob) = self.top.chained_fixups {
            tables
                .append(self, &self.top, header, blob)
                .context("outer table")?;
        }
        let mut member_tables = 0;
        let mut complete = self.images.len() == self.top.fileset_entries.len();
        for image in &self.images {
            let Some(macho) = image.macho.as_ref() else {
                complete = false;
                continue;
            };
            let Some(blob) = macho.chained_fixups else {
                complete &= self.intel_member_header(image);
                continue;
            };
            let address = image.load_address.context("missing member address")?;
            ensure!(
                macho.file_type == MH_KEXT_BUNDLE && macho.cpu_type == CPU_TYPE_X86_64,
                "unexpected Mach-O at fileset member {}",
                image.index
            );
            check_header(self, macho, address)?;
            tables
                .append(self, macho, address, blob)
                .with_context(|| format!("member {} table", image.index))?;
            member_tables += 1;
        }
        ensure!(
            self.top.chained_fixups.is_some() || member_tables != 0,
            "no Intel collection fixup tables found"
        );
        // The per-segment check applies to every read, including slots
        // ending on the next page. Only format 11 is admitted below.
        let walk = kernel_fixups::walk_collection(
            &tables.starts,
            base,
            self.intel,
            MAX_FIXUP_SLOTS,
            |starts, address| {
                let segment = tables.backing[starts.segment_index];
                let delta = address.checked_sub(segment.vmaddr)?;
                if delta.checked_add(8)? > segment.file_size.min(segment.vmsize) {
                    return None;
                }
                self.source
                    .u64_at(segment.file_offset.checked_add(delta)?)
                    .ok()
            },
            |_, _| true,
        )?;
        self.store_chained(
            base,
            &tables.starts,
            walk,
            (member_tables > 0).then_some(member_tables),
            complete,
        );
        Ok(())
    }
}

struct Tables<'a> {
    starts: ChainedStarts,
    backing: Vec<&'a Segment>,
    linkedit: &'a Segment,
    base: u64,
    remaining: u32,
    pages: usize,
}

impl<'a> Tables<'a> {
    fn new(cache: &'a Kernelcache, base: u64) -> Result<Self> {
        let mut links = cache.top.segments.iter().filter(|s| s.name == "__LINKEDIT");
        let linkedit = links.next().context("missing __LINKEDIT")?;
        ensure!(links.next().is_none(), "ambiguous __LINKEDIT");
        Ok(Self {
            starts: ChainedStarts {
                fixups_version: 0,
                imports_count: 0,
                segments: Vec::new(),
            },
            backing: Vec::new(),
            linkedit,
            base,
            remaining: MAX_FIXUP_BLOB,
            pages: 0,
        })
    }

    fn append(
        &mut self,
        cache: &Kernelcache,
        macho: &'a MachO,
        address: u64,
        (offset, size): (u32, u32),
    ) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(size)
            .context("combined fixup blobs are too large")?;
        // The collection owns the linkedit payloads. An individual
        // member's __LINKEDIT need not cover its own starts blob.
        let offset = u64::from(offset);
        let size = u64::from(size);
        ensure!(
            offset
                .checked_sub(self.linkedit.file_offset)
                .and_then(|delta| delta.checked_add(size))
                .is_some_and(|end| end <= self.linkedit.file_size.min(self.linkedit.vmsize)),
            "fixup payload lies outside collection __LINKEDIT"
        );
        let mapped = self
            .linkedit
            .vmaddr
            .checked_add(offset - self.linkedit.file_offset)
            .and_then(|va| cache.single_mapping(va, size));
        ensure!(
            mapped == Some((self.linkedit.vmaddr, offset)),
            "ambiguous fixup payload mapping"
        );
        let blob = cache
            .source
            .read_vec(offset, size, u64::from(MAX_FIXUP_BLOB))?;
        let parsed =
            kernel_fixups::parse_with_budget(&blob, &mut self.pages, Some(macho.segments.len()))?;
        ensure!(
            parsed.imports_count == 0,
            "Intel collection imports are unsupported"
        );
        ensure!(
            self.backing.len() + parsed.segments.len() <= kernel_fixups::MAX_SEGMENTS,
            "too many combined fixup segments"
        );
        for mut starts in parsed.segments {
            ensure!(
                starts.pointer_format == INTEL && starts.page_size == 0x1000,
                "unsupported Intel fixup format {} or page size {}",
                starts.pointer_format,
                starts.page_size
            );
            let segment = &macho.segments[starts.segment_index];
            let backed = segment.vmsize.min(segment.file_size);
            // BootKC __HIB can have a negative header-relative delta.
            // Compare the encoded displacement to a pair of known addresses
            // and normalize only after the full segment mapping agrees.
            ensure!(
                segment.vmaddr.wrapping_sub(address) == starts.segment_offset
                    && segment.vmaddr.checked_add(segment.vmsize).is_some()
                    && starts.page_count as u64 <= segment.vmsize.div_ceil(0x1000)
                    && cache
                        .single_mapping(segment.vmaddr, backed)
                        .is_some_and(|(_, file)| file == segment.file_offset),
                "fixup segment {} disagrees with its mapping",
                starts.segment_index
            );
            starts.segment_offset = segment
                .vmaddr
                .checked_sub(self.base)
                .context("fixup segment precedes the collection base")?;
            starts.segment_index = self.backing.len();
            self.backing.push(segment);
            self.starts.segments.push(starts);
        }
        Ok(())
    }
}

fn check_header(cache: &Kernelcache, macho: &MachO, address: u64) -> Result<()> {
    let mut segments = macho.segments.iter().filter(|s| s.name == "__TEXT");
    let text = segments.next().context("missing __TEXT")?;
    // The initial header was read by parse_macho, including sizeofcmds.
    let size = 32 + u64::from(cache.source.u32_at(macho.file_offset + 20)?);
    ensure!(
        segments.next().is_none()
            && text.vmaddr == address
            && text.file_offset == macho.file_offset
            && text.file_size.min(text.vmsize) >= size
            && cache
                .single_mapping(address, size)
                .is_some_and(|(_, file)| file == macho.file_offset),
        "ambiguous Intel fileset header mapping"
    );
    Ok(())
}
