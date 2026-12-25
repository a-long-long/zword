//! Objective-C and Swift metadata of a dyld shared cache image, parsed by
//! [`crate::objc`] and [`crate::swift`] over slid cache memory.
//!
//! A cache image's data pointers are slide-info encodings, not loader
//! fixups, so [`DyldPointers`] answers the parsers' pointer reads through
//! the cache's slide info (observed encodings, decoded targets at slide
//! zero, with arm64e authentication fields).
//!
//! The builder of a cache stores every selector, class name and method type
//! once, in strings that all images share, and can move class data out of an
//! image as well. [`DyldPointers`] reads those from the rest of the cache, and
//! [`outside_blocks`] tells which parts of it an image needs.

use anyhow::Result;

use crate::{
    dyld_macho::ImageLayout,
    dyld_objc::{self, CacheReads},
    dyld_reader::DyldFiles,
    dyld_slide::PointerKind,
    dyld_symbols::MAX_IMAGE_SYMBOLS,
    image::Image,
    macho_meta::{MachoMeta, PointerSource, PtrAuth, PtrRead},
    macho_meta_query::ImageMetadata,
    objc, swift,
};

/// Largest load command area read.
const MAX_COMMAND_BYTES: usize = 1 << 20;

/// Pointer reads of a cache image through the cache's slide info, and reads of
/// its strings and structures that lie elsewhere in the cache.
struct DyldPointers<'a> {
    reads: CacheReads<'a>,
}

impl PointerSource for DyldPointers<'_> {
    fn read_ptr(&self, address: u64) -> PtrRead {
        let read = match self.reads.pointer_at(address) {
            Ok(read) => read,
            Err(error) => {
                return PtrRead::Failed {
                    reason: format!("{error:#}"),
                };
            }
        };
        if let Some(issue) = &read.issue
            && read.target.is_none()
        {
            return PtrRead::Failed {
                reason: format!("slide info page is not decoded: {issue}"),
            };
        }
        let target = read.target.unwrap_or(read.raw);
        if target == 0 {
            return PtrRead::Null;
        }
        let auth = match read.kind {
            Some(PointerKind::Auth {
                key,
                diversity,
                address_diversity,
            }) => Some(PtrAuth {
                key: match key {
                    "ia" => 0,
                    "ib" => 1,
                    "da" => 2,
                    _ => 3,
                },
                diversity,
                address_diversity,
            }),
            _ => None,
        };
        PtrRead::Target {
            address: target,
            auth,
        }
    }

    fn describe(&self) -> &'static str {
        "dyld shared cache slide info"
    }

    fn in_shared_cache(&self) -> bool {
        true
    }

    fn bytes_outside(&self, address: u64, length: usize) -> Option<Vec<u8>> {
        self.reads.read_vm_vec(address, length).ok()
    }

    fn string_outside(&self, address: u64) -> Option<String> {
        self.reads.read_cstring(address).ok()?
    }
}

/// The metadata of a cache-aware dyld view, or `None` for other images.
pub fn read_image(image: &Image) -> Option<Result<Option<ImageMetadata>, String>> {
    let view = image.dyld_cache_view()?;
    Some(read(&view.files, &view.layout).map(Some))
}

/// Parse the ObjC and Swift metadata of one cache image.
pub fn read(files: &DyldFiles, layout: &ImageLayout) -> Result<ImageMetadata, String> {
    let meta = sections(files, layout)?;
    let pointers = DyldPointers {
        reads: CacheReads::new(files),
    };
    let objc = objc::parse(&meta, &pointers);
    let swift = swift::parse(&meta, &pointers);
    Ok(ImageMetadata { meta, objc, swift })
}

/// The metadata sections of one cache image.
fn sections(files: &DyldFiles, layout: &ImageLayout) -> Result<MachoMeta, String> {
    let error = |error: anyhow::Error| format!("{error:#}");
    let first = files.read_vm_vec(layout.address, 32).map_err(error)?;
    let commands = u32::from_le_bytes(first[20..24].try_into().unwrap_or([0; 4])) as usize;
    if commands > MAX_COMMAND_BYTES {
        return Err("Mach-O load commands exceed the metadata limit".into());
    }
    let header = files
        .read_vm_vec(layout.address, 32 + commands)
        .map_err(error)?;
    let mut reader = |address: u64, length: usize| files.read_vm_vec(address, length).ok();
    let mut meta = MachoMeta::parse(&header, &mut reader)?;
    if let Ok(Some(optimization)) = files.objc_optimization() {
        meta.relative_selector_base = optimization.relative_method_selector_base;
    }
    Ok(meta)
}

/// The blocks outside of the image that its Objective-C classes, categories,
/// protocols and selectors are read from: `(address, length)`, sorted. They
/// are what the parser reads, so a view that holds them has the same names.
///
/// The names of the classes that code refers to do not count: they lead to
/// most of the frameworks an image uses.
pub(crate) fn outside_blocks(files: &DyldFiles, layout: &ImageLayout) -> Result<Vec<(u64, u64)>> {
    if !layout
        .sections
        .iter()
        .any(|section| section.name.starts_with("__objc_"))
    {
        return Ok(Vec::new());
    }
    let reads = CacheReads::noting(files, layout);
    if !layout.is_64 {
        // The parser is for 64-bit images; these have their methods named.
        dyld_objc::method_names_with(&reads, layout, MAX_IMAGE_SYMBOLS)?;
        return reads.into_blocks();
    }
    let meta = sections(files, layout).map_err(anyhow::Error::msg)?;
    let pointers = DyldPointers { reads };
    objc::parse_with_limits(
        &meta,
        &pointers,
        objc::ParseLimits {
            class_references: 0,
            ..objc::ParseLimits::default()
        },
    );
    pointers.reads.into_blocks()
}
