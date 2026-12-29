//! Objective-C runtime metadata of a 64-bit Mach-O image (arm64, arm64e,
//! x86-64), read as observed data.
//!
//! Layouts are the objc4 runtime's (`objc-runtime-new.h`): `class_t`,
//! `class_ro_t`, `method_list_t` (including relative method lists),
//! `ivar_list_t`, `property_list_t`, `protocol_t`, `category_t`, the
//! `__objc_selrefs` / `__objc_classrefs` / `__objc_superrefs` tables,
//! `__objc_imageinfo` and the `objc_msgSend$sel` stubs of `__objc_stubs`.
//!
//! Every count, offset and pointer is checked against the copied sections
//! (see [`crate::macho_meta`]); superclass and metaclass chains are walked
//! with a visited set and a depth bound. A record that cannot be read whole
//! keeps what was read and lists its problems with a `partial` or `failed`
//! state. Names and method addresses here are observed; that an IMP starts
//! a function is the runtime's contract, and the function's extent stays
//! inferred by discovery.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use serde::Serialize;

use crate::dyld_code::{SelectorAt, StubKind, decode_objc_stub};
use crate::macho_meta::{MachoMeta, MetaStatus, PointerSource, PtrRead};
use crate::objc_types;

/// Classes, categories or protocols read from one list section.
pub const MAX_LIST_ENTRIES: usize = 262_144;
/// Entries of one method, ivar or property list.
pub const MAX_LIST_COUNT: u32 = 65_536;
/// Method lists of one list of lists.
pub(crate) const MAX_LISTS_PER_LIST: u32 = 4096;
/// Methods read in all.
pub const MAX_TOTAL_METHODS: usize = 2_000_000;
/// Ivar, property and protocol-list entries read across all records of one
/// image. Each list is bounded (`MAX_LIST_COUNT`) and so is the number of
/// records, but class records may share one `class_ro_t`, so 262,144
/// records x 65,536 entries were read from a few megabytes. Only methods
/// had a total. The same total as for methods: the largest Apple
/// frameworks hold tens of thousands of each. Entries past it are not
/// read and the metadata is partial with a warning.
pub const MAX_TOTAL_MEMBERS: usize = 2_000_000;

/// Totals for one [`parse_with_limits`] call.
#[derive(Debug, Clone, Copy)]
pub struct ParseLimits {
    pub total_methods: usize,
    pub total_members: usize,
    /// Class and superclass references of the code that are named.
    pub class_references: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            total_methods: MAX_TOTAL_METHODS,
            total_members: MAX_TOTAL_MEMBERS,
            class_references: usize::MAX,
        }
    }
}
/// Superclass links followed from one class.
pub const MAX_SUPERCLASS_DEPTH: usize = 64;
/// Protocol references followed in all.
pub const MAX_PROTOCOLS: usize = 65_536;
/// Selector, class and super references read.
pub const MAX_REFS: usize = 1_000_000;
/// Problems kept per record.
const MAX_PROBLEMS: usize = 8;
/// Slot size of ld64's fast standalone AArch64 selector thunks.
pub(crate) const SELECTOR_THUNK_BYTES: usize = 32;

/// `class_ro_t::flags` bits.
pub const RO_META: u32 = 1 << 0;
pub const RO_ROOT: u32 = 1 << 1;
/// `class_t::data` low bits of a Swift class (`FAST_IS_SWIFT_LEGACY`,
/// `FAST_IS_SWIFT_STABLE`).
pub const FAST_IS_SWIFT_LEGACY: u64 = 1 << 0;
pub const FAST_IS_SWIFT_STABLE: u64 = 1 << 1;
/// `class_t::data` pointer mask (objc4, 64-bit).
pub const FAST_DATA_MASK: u64 = 0x0000_7fff_ffff_fff8;
/// `method_list_t` entsize-and-flags: entries are relative offsets.
pub const METHOD_LIST_RELATIVE: u32 = 0x8000_0000;
/// `method_list_t` flag of a relative list in the shared cache: name
/// offsets are relative to the cache's selector base, not to the entry.
pub const METHOD_LIST_DIRECT_SELECTORS: u32 = 0x4000_0000;
/// `method_list_t` flag of a relative list in the shared cache: the offsets of
/// names and of types both count from the cache's selector base
/// (`methodListUsesTypeOffsets` in dyld's `ObjCVisitor.h`).
pub const METHOD_LIST_DIRECT_TYPES: u32 = 0x2000_0000;
/// `objc_image_info::flags` bit: categories carry class properties.
pub const IMAGE_HAS_CATEGORY_CLASS_PROPERTIES: u32 = 1 << 6;

/// A class an entry names: one of this image, one of another, or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClassTarget {
    /// A `class_t` in this image.
    Local {
        address: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// A `class_t` in another image of the same dyld shared cache.
    OtherImage {
        address: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// A class bound by the loader to an imported `_OBJC_CLASS_$_Name`.
    Imported {
        symbol: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    Null,
    Unresolved {
        reason: String,
    },
}

impl ClassTarget {
    pub fn name(&self) -> Option<&str> {
        match self {
            ClassTarget::Local { name, .. }
            | ClassTarget::OtherImage { name, .. }
            | ClassTarget::Imported { name, .. } => name.as_deref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjcMethod {
    pub selector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub types: Option<String>,
    /// Protocol-only extended encoding. Unlike `types`, this can include
    /// the argument and return types of an Objective-C block parameter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extended_types: Option<String>,
    /// Readable form of the type string, when it decodes unambiguously.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// The implementation address (absent for protocol requirements).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imp: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjcIvar {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub types: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_type: Option<String>,
    /// Address of the ivar offset variable (in `__objc_ivar`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_slot: Option<u64>,
    /// The byte offset stored in that variable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    pub size: u32,
    pub alignment: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjcProperty {
    pub name: String,
    pub attributes: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MethodGroup {
    pub instance: Vec<ObjcMethod>,
    pub class: Vec<ObjcMethod>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjcClass {
    pub address: u64,
    pub name: Option<String>,
    pub superclass: ClassTarget,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metaclass: Option<u64>,
    /// `class_ro_t` address and flags.
    pub ro: Option<u64>,
    pub ro_flags: u32,
    pub instance_start: u32,
    pub instance_size: u32,
    /// The class is a Swift class (`FAST_IS_SWIFT_LEGACY` / `_STABLE`).
    pub swift: bool,
    pub root: bool,
    pub methods: MethodGroup,
    pub ivars: Vec<ObjcIvar>,
    pub properties: Vec<ObjcProperty>,
    pub class_properties: Vec<ObjcProperty>,
    pub protocols: Vec<String>,
    /// Whether the method lists use relative entries.
    pub relative_methods: bool,
    /// Method lists that categories of other images add to the class. The
    /// builder of a dyld shared cache puts them beside the class's own list.
    /// Their methods are listed with the image that has the category.
    #[serde(skip_serializing_if = "is_zero")]
    pub method_lists_of_other_images: usize,
    pub status: MetaStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjcCategory {
    pub address: u64,
    pub name: Option<String>,
    pub class: ClassTarget,
    pub methods: MethodGroup,
    pub properties: Vec<ObjcProperty>,
    pub class_properties: Vec<ObjcProperty>,
    pub protocols: Vec<String>,
    pub status: MetaStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjcProtocol {
    pub address: u64,
    pub name: Option<String>,
    pub protocols: Vec<String>,
    pub required: MethodGroup,
    pub optional: MethodGroup,
    pub properties: Vec<ObjcProperty>,
    pub flags: u32,
    pub status: MetaStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ImageInfo {
    pub version: u32,
    pub flags: u32,
    /// Swift ABI version byte of a Swift image (`flags >> 8 & 0xff`).
    pub swift_unstable_version: u8,
    pub swift_stable_version: u8,
}

/// One `objc_msgSend$selector` stub.
#[derive(Debug, Clone, Serialize)]
pub struct ObjcStub {
    pub address: u64,
    pub selref: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassRef {
    pub slot: u64,
    pub target: ClassTarget,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ObjcMetadata {
    pub status: Option<MetaStatus>,
    pub architecture: String,
    pub pointers: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_info: Option<ImageInfo>,
    pub classes: Vec<ObjcClass>,
    pub categories: Vec<ObjcCategory>,
    pub protocols: Vec<ObjcProtocol>,
    /// Selector reference slot to selector.
    pub selrefs: BTreeMap<u64, String>,
    pub classrefs: Vec<ClassRef>,
    pub superrefs: Vec<ClassRef>,
    pub stubs: Vec<ObjcStub>,
    /// Entries each list section declares (observed: section size / 8).
    pub declared: BTreeMap<String, u64>,
    pub warnings: Vec<String>,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

struct Parser<'a> {
    meta: &'a MachoMeta,
    pointers: &'a dyn PointerSource,
    total_methods: usize,
    total_members: usize,
    limits: ParseLimits,
    class_names: HashMap<u64, Option<String>>,
    protocol_cache: HashMap<u64, Option<String>>,
    category_class_properties: bool,
    warnings: BTreeSet<String>,
}

struct Problems<'a> {
    list: &'a mut Vec<String>,
    status: &'a mut MetaStatus,
}

impl Problems<'_> {
    fn add(&mut self, problem: String) {
        *self.status = self.status.worst(MetaStatus::Partial);
        if self.list.len() < MAX_PROBLEMS {
            self.list.push(problem);
        }
    }
}

/// `_OBJC_CLASS_$_Name` / `_OBJC_METACLASS_$_Name` without its prefix.
pub fn class_symbol_name(symbol: &str) -> Option<&str> {
    let bare = symbol.strip_prefix('_').unwrap_or(symbol);
    bare.strip_prefix("OBJC_CLASS_$_")
        .or_else(|| bare.strip_prefix("OBJC_METACLASS_$_"))
}

/// The function name of a method: `-[Class sel]`, `+[Class sel]`, or with
/// a category `-[Class(Category) sel]`.
pub fn method_name(
    class: &str,
    category: Option<&str>,
    class_method: bool,
    selector: &str,
) -> String {
    let sign = if class_method { '+' } else { '-' };
    match category {
        Some(category) => format!("{sign}[{class}({category}) {selector}]"),
        None => format!("{sign}[{class} {selector}]"),
    }
}

impl<'a> Parser<'a> {
    fn ptr(&self, address: u64) -> PtrRead {
        // Structures are read at fixed offsets from where they start, so a
        // slot or target in the top 64 KiB cannot hold one and would wrap.
        if address.checked_add(0x1_0000).is_none() {
            return PtrRead::Failed {
                reason: format!("{address:#x} is at the top of the address space"),
            };
        }
        match self.pointers.read_ptr(address) {
            PtrRead::Target { address, .. } if address.checked_add(0x1_0000).is_none() => {
                PtrRead::Failed {
                    reason: format!("target {address:#x} is at the top of the address space"),
                }
            }
            other => other,
        }
    }

    /// The image pointer at `address`, with problems for anything else.
    fn local(&self, address: u64, what: &str, problems: &mut Problems<'_>) -> Option<u64> {
        match self.ptr(address) {
            PtrRead::Target { address, .. } => Some(address),
            PtrRead::Null => None,
            PtrRead::Bind { symbol, .. } => {
                problems.add(format!(
                    "{what} at {address:#x} is bound to {}",
                    symbol.as_deref().unwrap_or("an import")
                ));
                None
            }
            PtrRead::Failed { reason } => {
                problems.add(format!("{what} at {address:#x}: {reason}"));
                None
            }
        }
    }

    fn string_at(&self, address: u64, what: &str, problems: &mut Problems<'_>) -> Option<String> {
        let target = self.local(address, what, problems)?;
        let text = self.text(target);
        if text.is_none() {
            problems.add(format!("{what} {target:#x} is not a readable string"));
        }
        text
    }

    /// The string at `address`, in the image or in the shared cache around it.
    fn text(&self, address: u64) -> Option<String> {
        match self.meta.c_string(address) {
            Some(text) => Some(text.to_owned()),
            None => self.pointers.string_outside(address),
        }
    }

    /// `length` bytes at `address`, in the image or in the shared cache around
    /// it.
    fn bytes(&self, address: u64, length: usize) -> Option<Cow<'a, [u8]>> {
        match self.meta.bytes(address, length) {
            Some(bytes) => Some(Cow::Borrowed(bytes)),
            None => self.pointers.bytes_outside(address, length).map(Cow::Owned),
        }
    }

    fn u32(&self, address: u64) -> Option<u32> {
        let bytes = self.bytes(address, 4)?;
        Some(u32::from_le_bytes(bytes.as_ref().try_into().ok()?))
    }

    fn u64(&self, address: u64) -> Option<u64> {
        let bytes = self.bytes(address, 8)?;
        Some(u64::from_le_bytes(bytes.as_ref().try_into().ok()?))
    }

    /// The 32-bit offset stored at `address`.
    fn offset(&self, address: u64) -> Option<i64> {
        self.u32(address).map(|value| i64::from(value as i32))
    }

    fn class_target(&mut self, slot: u64) -> ClassTarget {
        match self.ptr(slot) {
            PtrRead::Null => ClassTarget::Null,
            PtrRead::Target { address, .. } => {
                let name = self.class_name(address);
                if self.pointers.in_shared_cache() && !self.in_image(address) {
                    ClassTarget::OtherImage { address, name }
                } else {
                    ClassTarget::Local { address, name }
                }
            }
            PtrRead::Bind { symbol, .. } => {
                let symbol = symbol.unwrap_or_default();
                ClassTarget::Imported {
                    name: class_symbol_name(&symbol).map(str::to_owned),
                    symbol,
                }
            }
            PtrRead::Failed { reason } => ClassTarget::Unresolved { reason },
        }
    }

    /// Whether a segment of the image covers `address`.
    fn in_image(&self, address: u64) -> bool {
        self.meta.segments.iter().any(|segment| {
            address
                .checked_sub(segment.address)
                .is_some_and(|offset| offset < segment.size)
        })
    }

    /// The name of the class at `address`, read through its `class_ro_t`.
    fn class_name(&mut self, address: u64) -> Option<String> {
        if let Some(name) = self.class_names.get(&address) {
            return name.clone();
        }
        let mut status = MetaStatus::Complete;
        let mut list = Vec::new();
        let mut problems = Problems {
            list: &mut list,
            status: &mut status,
        };
        let name = self
            .data_bits(address, &mut problems)
            .and_then(|(ro, _)| self.string_at(ro + 24, "class name", &mut problems));
        if self.class_names.len() < MAX_LIST_ENTRIES {
            self.class_names.insert(address, name.clone());
        }
        name
    }

    /// The `class_ro_t` address and Swift bits of the class at `address`.
    fn data_bits(&self, address: u64, problems: &mut Problems<'_>) -> Option<(u64, u64)> {
        let data = match self.ptr(address + 32) {
            PtrRead::Target { address, .. } => address,
            PtrRead::Null => {
                problems.add(format!("class {address:#x} has no data pointer"));
                return None;
            }
            PtrRead::Bind { .. } => {
                problems.add(format!(
                    "class {address:#x} data pointer is bound to an import"
                ));
                return None;
            }
            PtrRead::Failed { reason } => {
                problems.add(format!("class {address:#x} data pointer: {reason}"));
                return None;
            }
        };
        let ro = data & FAST_DATA_MASK;
        if self.bytes(ro, 72).is_none() {
            problems.add(format!("class_ro_t {ro:#x} is outside the copied sections"));
            return None;
        }
        Some((ro, data & (FAST_IS_SWIFT_LEGACY | FAST_IS_SWIFT_STABLE)))
    }

    /// Count one ivar, property or protocol-list entry; false, with a
    /// warning, once the image's total is reached.
    fn member_room(&mut self) -> bool {
        if self.total_members >= self.limits.total_members {
            self.warnings
                .insert("ivar, property and protocol entry limit reached".into());
            return false;
        }
        self.total_members += 1;
        true
    }

    fn method_list(
        &mut self,
        address: u64,
        with_imps: bool,
        problems: &mut Problems<'_>,
    ) -> (Vec<ObjcMethod>, bool) {
        let mut out = Vec::new();
        // Bit 0 marks a list of lists (shared cache only, `class_methods_at`).
        if address & 1 != 0 {
            problems.add(format!(
                "method list {address:#x} is a list of lists, not read"
            ));
            return (out, false);
        }
        let (Some(flags), Some(count)) = (self.u32(address), self.u32(address + 4)) else {
            problems.add(format!(
                "method list {address:#x} is outside the copied sections"
            ));
            return (out, false);
        };
        let relative = flags & METHOD_LIST_RELATIVE != 0;
        let direct_types = relative && flags & METHOD_LIST_DIRECT_TYPES != 0;
        let direct = direct_types || relative && flags & METHOD_LIST_DIRECT_SELECTORS != 0;
        if direct && self.meta.relative_selector_base.is_none() {
            // Name offsets of such a list count from the shared cache's
            // selector base, which a single image does not hold. An image
            // opened from its dyld shared cache carries that base
            // (dyld_meta) and reads the names below.
            problems.add(format!(
                "method list {address:#x} uses shared-cache selector offsets, not read"
            ));
            return (out, relative);
        }
        let entsize = u64::from(flags & 0xfffc);
        let minimum = if relative { 12 } else { 24 };
        if entsize < minimum || count > MAX_LIST_COUNT {
            problems.add(format!(
                "method list {address:#x} has entsize {entsize} and count {count}"
            ));
            return (out, relative);
        }
        if self
            .bytes(address + 8, (entsize * u64::from(count)) as usize)
            .is_none()
        {
            problems.add(format!("method list {address:#x} runs past its section"));
            return (out, relative);
        }
        for index in 0..u64::from(count) {
            if self.total_methods >= self.limits.total_methods {
                self.warnings.insert("method limit reached".into());
                break;
            }
            self.total_methods += 1;
            let entry = address + 8 + index * entsize;
            let (selector, types, imp) = if relative {
                // dyld shared cache lists with direct selectors offset the
                // name from the cache's selector base, not from the entry.
                // Otherwise the name offset points to a selector reference
                // (objc4 `method_t::getSmallNameAsSELRef`); in one image on
                // its own an offset anywhere else is not read as a name.
                let selector = if direct {
                    self.meta
                        .relative_selector_base
                        .and_then(|base| self.text(base.checked_add_signed(self.offset(entry)?)?))
                } else {
                    self.relative(entry).and_then(|target| {
                        if self.meta.in_section(target, "__objc_selrefs") {
                            match self.ptr(target) {
                                PtrRead::Target { address, .. } => self.text(address),
                                _ => None,
                            }
                        } else {
                            // Caches before direct selectors (iOS 14 and 15)
                            // reach the string itself.
                            self.pointers.string_outside(target)
                        }
                    })
                };
                let types = if direct_types {
                    // Unsigned, unlike the name above: dyld writes and reads
                    // this offset as a `uint32_t` (`ObjCVisitor.cpp`,
                    // `Method::setTypes` and `getTypes`), so no type lies
                    // below the base. A name is read as the Objective-C
                    // runtime reads it, through a signed `RelativePointer`.
                    let types = self
                        .meta
                        .relative_selector_base
                        .and_then(|base| base.checked_add(self.u32(entry + 4)?.into()))
                        .and_then(|target| self.text(target));
                    if types.is_none() {
                        problems.add(format!(
                            "method {index} of list {address:#x} has no readable type encoding"
                        ));
                    }
                    types
                } else {
                    self.relative(entry + 4)
                        .and_then(|target| self.text(target))
                };
                let imp = self
                    .offset(entry + 8)
                    .filter(|&offset| offset != 0 && with_imps)
                    .and_then(|offset| (entry + 8).checked_add_signed(offset));
                (selector, types, imp)
            } else {
                let selector = self.string_at(entry, "selector", problems);
                let types = match self.ptr(entry + 8) {
                    PtrRead::Target { address, .. } => self.text(address),
                    _ => None,
                };
                let imp = match self.ptr(entry + 16) {
                    PtrRead::Target { address, .. } if with_imps => Some(address),
                    _ => None,
                };
                (selector, types, imp)
            };
            let Some(selector) = selector else {
                problems.add(format!(
                    "method {index} of list {address:#x} has no selector"
                ));
                continue;
            };
            out.push(ObjcMethod {
                selector,
                types,
                extended_types: None,
                signature: None,
                imp,
            });
        }
        (out, relative)
    }

    fn sign_methods(methods: &mut [ObjcMethod], class_method: bool) {
        for method in methods {
            method.signature = method.types.as_deref().and_then(|types| {
                objc_types::method_signature(class_method, &method.selector, types)
            });
        }
    }

    fn methods_at(
        &mut self,
        slot: u64,
        with_imps: bool,
        class_method: bool,
        problems: &mut Problems<'_>,
    ) -> (Vec<ObjcMethod>, bool) {
        let Some(list) = self.local(slot, "method list", problems) else {
            return (Vec::new(), false);
        };
        let (mut methods, relative) = self.method_list(list, with_imps, problems);
        Self::sign_methods(&mut methods, class_method);
        (methods, relative)
    }

    /// The target of the 32-bit offset at `address` from its own address.
    fn relative(&self, address: u64) -> Option<u64> {
        address.checked_add_signed(self.offset(address)?)
    }

    /// The methods of a class. Its list can be one of lists
    /// (`relative_list_list_t`), its own and those of the categories that
    /// other images add; the latter are counted in `others`, not read.
    fn class_methods_at(
        &mut self,
        slot: u64,
        class_method: bool,
        others: &mut usize,
        problems: &mut Problems<'_>,
    ) -> (Vec<ObjcMethod>, bool) {
        let lists = match self.ptr(slot) {
            PtrRead::Target { address, .. } if address & 1 != 0 => self.lists_at(address & !1),
            _ => None,
        };
        let Some(lists) = lists else {
            return self.methods_at(slot, true, class_method, problems);
        };
        let (mut methods, mut relative) = (Vec::new(), false);
        for list in lists {
            if !self.in_image(list) {
                *others += 1;
                continue;
            }
            // An empty one carries no entry size.
            if self.u32(list + 4) == Some(0) {
                continue;
            }
            let (own, is_relative) = self.method_list(list, true, problems);
            methods.extend(own);
            relative |= is_relative;
        }
        Self::sign_methods(&mut methods, class_method);
        (methods, relative)
    }

    /// The addresses in the list of lists at `address`: its entry size and
    /// count, then for each list the number of its image in the low 16 bits
    /// and its distance from the entry in the others.
    fn lists_at(&self, address: u64) -> Option<Vec<u64>> {
        let (entsize, count) = (self.u32(address)?, self.u32(address + 4)?);
        if entsize != 8 || count > MAX_LISTS_PER_LIST {
            return None;
        }
        (0..u64::from(count))
            .map(|index| {
                let entry = address + 8 + index * 8;
                entry.checked_add_signed(self.u64(entry)? as i64 >> 16)
            })
            .collect()
    }

    fn properties_at(&mut self, slot: u64, problems: &mut Problems<'_>) -> Vec<ObjcProperty> {
        let mut out = Vec::new();
        let Some(list) = self.local(slot, "property list", problems) else {
            return out;
        };
        let (Some(flags), Some(count)) = (self.u32(list), self.u32(list + 4)) else {
            problems.add(format!(
                "property list {list:#x} is outside the copied sections"
            ));
            return out;
        };
        let entsize = u64::from(flags & 0xfffc);
        if entsize < 16 || count > MAX_LIST_COUNT {
            problems.add(format!(
                "property list {list:#x} has entsize {entsize} and count {count}"
            ));
            return out;
        }
        for index in 0..u64::from(count) {
            if !self.member_room() {
                problems.add(format!(
                    "property list {list:#x}: {index} of {count} entries read"
                ));
                break;
            }
            let entry = list + 8 + index * entsize;
            let name = self.string_at(entry, "property name", problems);
            let attributes = self.string_at(entry + 8, "property attributes", problems);
            if let Some(name) = name {
                out.push(ObjcProperty {
                    name,
                    attributes: attributes.unwrap_or_default(),
                });
            }
        }
        out
    }

    fn ivars_at(&mut self, slot: u64, problems: &mut Problems<'_>) -> Vec<ObjcIvar> {
        let mut out = Vec::new();
        let Some(list) = self.local(slot, "ivar list", problems) else {
            return out;
        };
        let (Some(flags), Some(count)) = (self.u32(list), self.u32(list + 4)) else {
            problems.add(format!(
                "ivar list {list:#x} is outside the copied sections"
            ));
            return out;
        };
        let entsize = u64::from(flags & 0xfffc);
        if entsize < 32 || count > MAX_LIST_COUNT {
            problems.add(format!(
                "ivar list {list:#x} has entsize {entsize} and count {count}"
            ));
            return out;
        }
        for index in 0..u64::from(count) {
            if !self.member_room() {
                problems.add(format!(
                    "ivar list {list:#x}: {index} of {count} entries read"
                ));
                break;
            }
            let entry = list + 8 + index * entsize;
            let offset_slot = match self.ptr(entry) {
                PtrRead::Target { address, .. } => Some(address),
                _ => None,
            };
            let name = self.string_at(entry + 8, "ivar name", problems);
            let types = match self.ptr(entry + 16) {
                PtrRead::Target { address, .. } => self.text(address),
                _ => None,
            };
            let Some(name) = name else {
                continue;
            };
            let alignment_raw = self.u32(entry + 24).unwrap_or(0);
            out.push(ObjcIvar {
                decoded_type: types.as_deref().and_then(objc_types::decode),
                types,
                offset: offset_slot.and_then(|slot| self.u32(slot)),
                offset_slot,
                size: self.u32(entry + 28).unwrap_or(0),
                alignment: if alignment_raw == u32::MAX {
                    8
                } else {
                    1_u32.checked_shl(alignment_raw).unwrap_or(0)
                },
                name,
            });
        }
        out
    }

    fn protocol_name(&mut self, address: u64) -> Option<String> {
        if let Some(name) = self.protocol_cache.get(&address) {
            return name.clone();
        }
        let name = match self.ptr(address + 8) {
            PtrRead::Target { address, .. } => self.text(address),
            _ => None,
        };
        if self.protocol_cache.len() < MAX_PROTOCOLS {
            self.protocol_cache.insert(address, name.clone());
        }
        name
    }

    fn protocol_list(&mut self, slot: u64, problems: &mut Problems<'_>) -> Vec<String> {
        let mut out = Vec::new();
        let Some(list) = self.local(slot, "protocol list", problems) else {
            return out;
        };
        let Some(count) = self.u64(list) else {
            problems.add(format!(
                "protocol list {list:#x} is outside the copied sections"
            ));
            return out;
        };
        if count > u64::from(MAX_LIST_COUNT) || self.bytes(list + 8, (count * 8) as usize).is_none()
        {
            problems.add(format!("protocol list {list:#x} declares {count} entries"));
            return out;
        }
        for index in 0..count {
            if !self.member_room() {
                problems.add(format!(
                    "protocol list {list:#x}: {index} of {count} entries read"
                ));
                break;
            }
            match self.ptr(list + 8 + index * 8) {
                PtrRead::Target { address, .. } => match self.protocol_name(address) {
                    Some(name) => out.push(name),
                    None => problems.add(format!("protocol {address:#x} has no readable name")),
                },
                PtrRead::Bind { symbol, .. } => {
                    out.push(symbol.unwrap_or_else(|| "<imported protocol>".into()))
                }
                other => problems.add(format!("protocol entry {index} of {list:#x}: {other:?}")),
            }
        }
        out
    }

    fn class(&mut self, address: u64) -> ObjcClass {
        let mut status = MetaStatus::Complete;
        let mut list = Vec::new();
        let mut class = ObjcClass {
            address,
            name: None,
            superclass: ClassTarget::Null,
            metaclass: None,
            ro: None,
            ro_flags: 0,
            instance_start: 0,
            instance_size: 0,
            swift: false,
            root: false,
            methods: MethodGroup::default(),
            ivars: Vec::new(),
            properties: Vec::new(),
            class_properties: Vec::new(),
            protocols: Vec::new(),
            relative_methods: false,
            method_lists_of_other_images: 0,
            status: MetaStatus::Complete,
            problems: Vec::new(),
        };
        {
            let mut problems = Problems {
                list: &mut list,
                status: &mut status,
            };
            if self.bytes(address, 40).is_none() {
                problems.add(format!(
                    "class_t {address:#x} is outside the copied sections"
                ));
                *problems.status = MetaStatus::Failed;
            } else if let Some((ro, swift_bits)) = self.data_bits(address, &mut problems) {
                class.ro = Some(ro);
                class.swift = swift_bits != 0;
                class.ro_flags = self.u32(ro).unwrap_or(0);
                class.instance_start = self.u32(ro + 4).unwrap_or(0);
                class.instance_size = self.u32(ro + 8).unwrap_or(0);
                class.root = class.ro_flags & RO_ROOT != 0;
                if class.ro_flags & RO_META != 0 {
                    problems.add("class list entry is a metaclass".into());
                }
                class.name = self.string_at(ro + 24, "class name", &mut problems);
                let mut others = 0;
                let (instance, relative) =
                    self.class_methods_at(ro + 32, false, &mut others, &mut problems);
                class.methods.instance = instance;
                class.relative_methods = relative;
                class.protocols = self.protocol_list(ro + 40, &mut problems);
                class.ivars = self.ivars_at(ro + 48, &mut problems);
                class.properties = self.properties_at(ro + 64, &mut problems);
                class.superclass = self.class_target(address + 8);
                if let ClassTarget::Unresolved { reason } = &class.superclass {
                    problems.add(format!("superclass: {reason}"));
                }
                // The metaclass holds the class methods.
                match self.ptr(address) {
                    PtrRead::Target { address: meta, .. } => {
                        class.metaclass = Some(meta);
                        match self.data_bits(meta, &mut problems) {
                            Some((meta_ro, _)) => {
                                let flags = self.u32(meta_ro).unwrap_or(0);
                                if flags & RO_META == 0 {
                                    problems.add(format!(
                                        "isa {meta:#x} does not point to a metaclass"
                                    ));
                                } else {
                                    let (methods, _) = self.class_methods_at(
                                        meta_ro + 32,
                                        true,
                                        &mut others,
                                        &mut problems,
                                    );
                                    class.methods.class = methods;
                                    class.class_properties =
                                        self.properties_at(meta_ro + 64, &mut problems);
                                }
                            }
                            None => {}
                        }
                    }
                    PtrRead::Null => problems.add("class has no isa".into()),
                    PtrRead::Bind { .. } => problems.add("class isa is bound to an import".into()),
                    PtrRead::Failed { reason } => problems.add(format!("isa: {reason}")),
                }
                class.method_lists_of_other_images = others;
            } else {
                *problems.status = MetaStatus::Failed;
            }
        }
        if self.class_names.len() < MAX_LIST_ENTRIES {
            self.class_names.insert(address, class.name.clone());
        }
        class.status = status;
        class.problems = list;
        class
    }

    fn category(&mut self, address: u64) -> ObjcCategory {
        let mut status = MetaStatus::Complete;
        let mut list = Vec::new();
        let mut category = ObjcCategory {
            address,
            name: None,
            class: ClassTarget::Null,
            methods: MethodGroup::default(),
            properties: Vec::new(),
            class_properties: Vec::new(),
            protocols: Vec::new(),
            status: MetaStatus::Complete,
            problems: Vec::new(),
        };
        {
            let mut problems = Problems {
                list: &mut list,
                status: &mut status,
            };
            if self.bytes(address, 48).is_none() {
                problems.add(format!(
                    "category_t {address:#x} is outside the copied sections"
                ));
                *problems.status = MetaStatus::Failed;
            } else {
                category.name = self.string_at(address, "category name", &mut problems);
                category.class = self.class_target(address + 8);
                category.methods.instance =
                    self.methods_at(address + 16, true, false, &mut problems).0;
                category.methods.class = self.methods_at(address + 24, true, true, &mut problems).0;
                category.protocols = self.protocol_list(address + 32, &mut problems);
                category.properties = self.properties_at(address + 40, &mut problems);
                if self.category_class_properties {
                    category.class_properties = self.properties_at(address + 48, &mut problems);
                }
            }
        }
        category.status = status;
        category.problems = list;
        category
    }

    fn protocol(&mut self, address: u64) -> ObjcProtocol {
        let mut status = MetaStatus::Complete;
        let mut list = Vec::new();
        let mut protocol = ObjcProtocol {
            address,
            name: None,
            protocols: Vec::new(),
            required: MethodGroup::default(),
            optional: MethodGroup::default(),
            properties: Vec::new(),
            flags: 0,
            status: MetaStatus::Complete,
            problems: Vec::new(),
        };
        {
            let mut problems = Problems {
                list: &mut list,
                status: &mut status,
            };
            if self.bytes(address, 72).is_none() {
                problems.add(format!(
                    "protocol_t {address:#x} is outside the copied sections"
                ));
                *problems.status = MetaStatus::Failed;
            } else {
                protocol.name = self.string_at(address + 8, "protocol name", &mut problems);
                protocol.protocols = self.protocol_list(address + 16, &mut problems);
                protocol.required.instance =
                    self.methods_at(address + 24, false, false, &mut problems).0;
                protocol.required.class =
                    self.methods_at(address + 32, false, true, &mut problems).0;
                protocol.optional.instance =
                    self.methods_at(address + 40, false, false, &mut problems).0;
                protocol.optional.class =
                    self.methods_at(address + 48, false, true, &mut problems).0;
                protocol.properties = self.properties_at(address + 56, &mut problems);
                protocol.flags = self.u32(address + 68).unwrap_or(0);
                // objc4 protocol_t stores a pointer to an array of type
                // string pointers after size and flags. Its order is the
                // four method lists above: required instance/class, then
                // optional instance/class. Read only when the declared
                // protocol_t size includes this field.
                if self.u32(address + 64).is_some_and(|size| size >= 80) {
                    if let Some(types) =
                        self.local(address + 72, "extended method types", &mut problems)
                    {
                        let count = protocol.required.instance.len()
                            + protocol.required.class.len()
                            + protocol.optional.instance.len()
                            + protocol.optional.class.len();
                        let declared = [24_u64, 32, 40, 48]
                            .into_iter()
                            .map(|offset| match self.ptr(address + offset) {
                                PtrRead::Null => Some(0_u64),
                                PtrRead::Target { address, .. } => {
                                    self.u32(address + 4).map(u64::from)
                                }
                                _ => None,
                            })
                            .collect::<Option<Vec<_>>>();
                        if declared
                            .as_ref()
                            .is_none_or(|lists| lists.iter().sum::<u64>() != count as u64)
                        {
                            // A malformed list may have skipped selectors.
                            // Its extended array still has one slot per
                            // declared method, so indexes would not match.
                            problems.add("extended method types do not match method lists".into());
                        } else if self.bytes(types, count.saturating_mul(8)).is_none() {
                            problems.add(format!(
                                "extended method types {types:#x} run past their section"
                            ));
                        } else {
                            for (index, method) in protocol
                                .required
                                .instance
                                .iter_mut()
                                .chain(protocol.required.class.iter_mut())
                                .chain(protocol.optional.instance.iter_mut())
                                .chain(protocol.optional.class.iter_mut())
                                .enumerate()
                            {
                                method.extended_types = self.string_at(
                                    types + index as u64 * 8,
                                    "extended method type",
                                    &mut problems,
                                );
                            }
                        }
                    }
                }
            }
        }
        protocol.status = status;
        protocol.problems = list;
        protocol
    }

    /// Slots of a pointer list section, bounded.
    fn slots(&mut self, name: &str) -> Vec<u64> {
        let mut out = Vec::new();
        for section in self.meta.sections_named(name) {
            if section.data.is_none() {
                self.warnings
                    .insert(format!("{} was not read", section.name));
                continue;
            }
            let count = section.size / 8;
            for index in 0..count {
                if out.len() >= MAX_LIST_ENTRIES.max(MAX_REFS) {
                    self.warnings.insert(format!("{name} entry limit reached"));
                    return out;
                }
                out.push(section.address + index * 8);
            }
        }
        out
    }

    fn list_entries(&mut self, name: &str) -> Vec<u64> {
        let mut out = Vec::new();
        for slot in self.slots(name) {
            if out.len() >= MAX_LIST_ENTRIES {
                self.warnings.insert(format!("{name} entry limit reached"));
                break;
            }
            match self.ptr(slot) {
                PtrRead::Target { address, .. } => out.push(address),
                PtrRead::Null => {}
                other => {
                    self.warnings.insert(format!(
                        "{name} slot {slot:#x} is not an image pointer: {other:?}"
                    ));
                }
            }
        }
        out
    }
}

/// Recognize one ld64 fast selector thunk at a verified file-backed
/// `__TEXT,__objc_stubs` entry. Returns the selector reference address.
///
/// [ld64 fast stub layouts]: https://github.com/apple-oss-distributions/ld64/blob/main/src/ld/passes/objc_stubs.cpp
pub(crate) fn recognize_selector_thunk(
    section: &Range<u64>,
    address: u64,
    bytes: &[u8],
    arm64e: bool,
) -> Option<u64> {
    const STRIDE: u64 = SELECTOR_THUNK_BYTES as u64;
    const BRK: u32 = 0xd420_0020;

    if bytes.len() != SELECTOR_THUNK_BYTES
        || !section.start.is_multiple_of(STRIDE)
        || !section
            .end
            .checked_sub(section.start)?
            .is_multiple_of(STRIDE)
        || !address.checked_sub(section.start)?.is_multiple_of(STRIDE)
        || address.checked_add(STRIDE)? > section.end
    {
        return None;
    }

    let words: [u32; SELECTOR_THUNK_BYTES / 4] = std::array::from_fn(|index| {
        let at = index * 4;
        u32::from_le_bytes(bytes[at..at + 4].try_into().expect("selector thunk word"))
    });
    // The selector load and GOT instructions use unshifted page offsets.
    // Restrict the scaled load immediates before the shared decoder adds
    // them to the corresponding 4 KiB pages.
    let page_load =
        |word: u32, opcode| word & 0xffc0_03ff == opcode && ((word >> 10) & 0xfff) < 0x200;
    if !page_load(words[1], 0xf940_0021) {
        return None;
    }
    let [_, _, got_page, got_access, word4, word5, word6, word7] = words;
    let has_exact_tail = if arm64e {
        got_page & 0x9f00_001f == 0x9000_0011
            && got_access & 0xffc0_03ff == 0x9100_0231
            && [word4, word5, word6, word7] == [0xf940_0230, 0xd71f_0a11, BRK, BRK]
    } else {
        got_page & 0x9f00_001f == 0x9000_0010
            && page_load(got_access, 0xf940_0210)
            && [word4, word5, word6, word7] == [0xd61f_0200, BRK, BRK, BRK]
    };
    if !has_exact_tail {
        return None;
    }
    match decode_objc_stub(true, address, bytes)? {
        (SelectorAt::Reference(slot), StubKind::AuthGotLoad { .. }) if arm64e => Some(slot),
        (SelectorAt::Reference(slot), StubKind::GotLoad { .. }) if !arm64e => Some(slot),
        _ => None,
    }
}

/// Decode the `objc_msgSend$sel` stubs of `__objc_stubs`: the stub loads
/// the selector from a selector reference into the selector register
/// (`adrp x1` + `ldr x1` on arm64, `mov rsi, [rip+disp]` on x86-64).
pub fn decode_stubs(meta: &MachoMeta) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for section in meta.sections_named("__objc_stubs") {
        let Some(data) = section.data.as_ref() else {
            continue;
        };
        if meta.is_arm64() {
            let words: Vec<u32> = data
                .chunks_exact(4)
                .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap_or([0; 4])))
                .collect();
            for index in 0..words.len().saturating_sub(1) {
                let (adrp, ldr) = (words[index], words[index + 1]);
                // adrp x1, page ; ldr x1, [x1, #off]
                if adrp & 0x9f00_001f != 0x9000_0001 || ldr & 0xffc0_03ff != 0xf940_0021 {
                    continue;
                }
                let pc = section.address + index as u64 * 4;
                let immlo = u64::from((adrp >> 29) & 3);
                let immhi = u64::from((adrp >> 5) & 0x7_ffff);
                let imm = ((((immhi << 2) | immlo) << 43) as i64) >> 43;
                let page = (pc & !0xfff).wrapping_add((imm << 12) as u64);
                let selref = page.wrapping_add(u64::from((ldr >> 10) & 0xfff) * 8);
                out.push((pc, selref));
            }
        } else if meta.is_x86_64() {
            let mut at = 0;
            while at + 7 <= data.len() {
                if data[at..at + 3] == [0x48, 0x8b, 0x35] {
                    let disp =
                        i32::from_le_bytes(data[at + 3..at + 7].try_into().unwrap_or([0; 4]));
                    let pc = section.address + at as u64;
                    out.push((pc, (pc + 7).wrapping_add_signed(i64::from(disp))));
                    at += 7;
                } else {
                    at += 1;
                }
            }
        }
        if out.len() > MAX_REFS {
            out.truncate(MAX_REFS);
            break;
        }
    }
    out
}

/// Read the Objective-C metadata of `meta` with `pointers`.
pub fn parse(meta: &MachoMeta, pointers: &dyn PointerSource) -> ObjcMetadata {
    parse_with_limits(meta, pointers, ParseLimits::default())
}

/// [`parse`] with the image-wide totals given.
pub fn parse_with_limits(
    meta: &MachoMeta,
    pointers: &dyn PointerSource,
    limits: ParseLimits,
) -> ObjcMetadata {
    let mut out = ObjcMetadata {
        architecture: meta.architecture().to_owned(),
        pointers: pointers.describe().to_owned(),
        ..ObjcMetadata::default()
    };
    for name in [
        "__objc_classlist",
        "__objc_nlclslist",
        "__objc_catlist",
        "__objc_nlcatlist",
        "__objc_catlist2",
        "__objc_protolist",
        "__objc_selrefs",
        "__objc_classrefs",
        "__objc_superrefs",
    ] {
        let declared: u64 = meta
            .sections_named(name)
            .map(|section| section.size / 8)
            .sum();
        if meta.section(name).is_some() {
            out.declared.insert(name.to_owned(), declared);
        }
    }
    if let Some(info) = meta.section("__objc_imageinfo")
        && let (Some(version), Some(flags)) = (meta.u32(info.address), meta.u32(info.address + 4))
    {
        out.image_info = Some(ImageInfo {
            version,
            flags,
            swift_unstable_version: (flags >> 8) as u8,
            swift_stable_version: (flags >> 16) as u8,
        });
    }
    if out.declared.is_empty() && out.image_info.is_none() && meta.section("__objc_stubs").is_none()
    {
        out.status = None;
        return out;
    }
    if pointers.describe() == crate::macho_meta::CHAINED_FIXUPS_UNSUPPORTED {
        // Only the observed section facts and stub addresses are reported.
        out.stubs = decode_stubs(meta)
            .into_iter()
            .map(|(address, selref)| ObjcStub {
                address,
                selref,
                selector: None,
            })
            .collect();
        out.warnings = vec![crate::macho_meta::CHAINED_FIXUPS_UNSUPPORTED.to_owned()];
        out.status = Some(MetaStatus::Unsupported);
        return out;
    }
    let mut parser = Parser {
        meta,
        pointers,
        total_methods: 0,
        total_members: 0,
        limits,
        class_names: HashMap::new(),
        protocol_cache: HashMap::new(),
        category_class_properties: out
            .image_info
            .is_some_and(|info| info.flags & IMAGE_HAS_CATEGORY_CLASS_PROPERTIES != 0),
        warnings: BTreeSet::new(),
    };
    let mut status = MetaStatus::Complete;
    let mut seen = BTreeSet::new();
    for list in ["__objc_classlist", "__objc_nlclslist"] {
        for address in parser.list_entries(list) {
            if seen.insert(address) {
                let class = parser.class(address);
                status = status.worst(class.status.min(MetaStatus::Partial));
                out.classes.push(class);
            }
        }
    }
    let mut seen = BTreeSet::new();
    for list in ["__objc_catlist", "__objc_nlcatlist", "__objc_catlist2"] {
        for address in parser.list_entries(list) {
            if seen.insert(address) {
                let category = parser.category(address);
                status = status.worst(category.status.min(MetaStatus::Partial));
                out.categories.push(category);
            }
        }
    }
    let mut seen = BTreeSet::new();
    for address in parser.list_entries("__objc_protolist") {
        if seen.insert(address) {
            let protocol = parser.protocol(address);
            status = status.worst(protocol.status.min(MetaStatus::Partial));
            out.protocols.push(protocol);
        }
    }
    for slot in parser.slots("__objc_selrefs") {
        match parser.ptr(slot) {
            PtrRead::Target { address, .. } => match parser.text(address) {
                Some(selector) => {
                    out.selrefs.insert(slot, selector);
                }
                None => {
                    parser
                        .warnings
                        .insert("selector reference to an unreadable string".into());
                }
            },
            PtrRead::Null => {}
            other => {
                parser
                    .warnings
                    .insert(format!("selector reference {slot:#x}: {other:?}"));
            }
        }
    }
    for (name, into) in [("__objc_classrefs", 0), ("__objc_superrefs", 1)] {
        for slot in parser.slots(name).into_iter().take(limits.class_references) {
            let target = parser.class_target(slot);
            let row = ClassRef { slot, target };
            if into == 0 {
                out.classrefs.push(row);
            } else {
                out.superrefs.push(row);
            }
        }
    }
    for (address, selref) in decode_stubs(meta) {
        let selector = out.selrefs.get(&selref).cloned().or_else(|| {
            parser
                .ptr(selref)
                .target()
                .and_then(|target| parser.text(target))
        });
        out.stubs.push(ObjcStub {
            address,
            selref,
            selector,
        });
    }
    let declared_classes = out.declared.get("__objc_classlist").copied().unwrap_or(0)
        + out.declared.get("__objc_nlclslist").copied().unwrap_or(0);
    if (out.classes.len() as u64) < declared_classes.min(MAX_LIST_ENTRIES as u64) {
        // Duplicates in nlclslist are expected; missing classes are not.
        let distinct: BTreeSet<_> = out.classes.iter().map(|class| class.address).collect();
        if (distinct.len() as u64) < out.declared.get("__objc_classlist").copied().unwrap_or(0) {
            status = status.worst(MetaStatus::Partial);
        }
    }
    if !parser.warnings.is_empty() {
        status = status.worst(MetaStatus::Partial);
    }
    if pointers.describe() == crate::macho_meta::CHAINED_FIXUPS_UNSUPPORTED {
        status = MetaStatus::Unsupported;
    }
    out.warnings = parser.warnings.into_iter().take(64).collect();
    out.warnings.extend(meta.warnings.iter().take(16).cloned());
    out.status = Some(status);
    out
}

impl ObjcMetadata {
    /// Every implementation this metadata names, as `(address, name)`.
    /// Only addresses inside an instruction section are returned.
    pub fn method_functions(&self, meta: &MachoMeta) -> Vec<(u64, String)> {
        let code = |address: u64| {
            meta.sections.iter().any(|section| {
                section.flags & 0x8000_0400 != 0
                    && address >= section.address
                    && address - section.address < section.size
            })
        };
        let mut out = Vec::new();
        for class in &self.classes {
            let Some(name) = class.name.as_deref() else {
                continue;
            };
            for (methods, is_class) in [
                (&class.methods.instance, false),
                (&class.methods.class, true),
            ] {
                for method in methods {
                    if let Some(imp) = method.imp.filter(|&imp| code(imp)) {
                        out.push((imp, method_name(name, None, is_class, &method.selector)));
                    }
                }
            }
        }
        for category in &self.categories {
            let class = category.class.name().unwrap_or("?");
            let label = category.name.as_deref();
            for (methods, is_class) in [
                (&category.methods.instance, false),
                (&category.methods.class, true),
            ] {
                for method in methods {
                    if let Some(imp) = method.imp.filter(|&imp| code(imp)) {
                        out.push((imp, method_name(class, label, is_class, &method.selector)));
                    }
                }
            }
        }
        for stub in &self.stubs {
            if let Some(selector) = &stub.selector {
                out.push((stub.address, format!("objc_msgSend${selector}")));
            }
        }
        out.sort();
        out.dedup_by_key(|row| row.0);
        out
    }

    /// The superclass chain of a local class, nearest first, bounded and
    /// cycle-checked. The second value is true when a cycle was found.
    pub fn superclass_chain(&self, address: u64) -> (Vec<String>, bool) {
        let by_address: HashMap<u64, &ObjcClass> = self
            .classes
            .iter()
            .map(|class| (class.address, class))
            .collect();
        let mut chain = Vec::new();
        let mut seen = BTreeSet::from([address]);
        let mut current = by_address.get(&address).map(|class| &class.superclass);
        while let Some(target) = current {
            if chain.len() >= MAX_SUPERCLASS_DEPTH {
                break;
            }
            match target {
                ClassTarget::Local { address, name } => {
                    chain.push(name.clone().unwrap_or_else(|| format!("class_{address:x}")));
                    if !seen.insert(*address) {
                        return (chain, true);
                    }
                    current = by_address.get(address).map(|class| &class.superclass);
                }
                ClassTarget::OtherImage { address, name } => {
                    chain.push(name.clone().unwrap_or_else(|| format!("class_{address:x}")));
                    break;
                }
                ClassTarget::Imported { symbol, name } => {
                    chain.push(name.clone().unwrap_or_else(|| symbol.clone()));
                    break;
                }
                _ => break,
            }
        }
        (chain, false)
    }
}

#[cfg(test)]
#[path = "objc_send_tests.rs"]
mod send_tests;

#[cfg(test)]
mod selector_thunks {
    use super::*;

    const ARM64E: [u32; 8] = [
        0x9000_0041,
        0xf942_dc21,
        0x9000_0031,
        0x913c_2231,
        0xf940_0230,
        0xd71f_0a11,
        0xd420_0020,
        0xd420_0020,
    ];
    const ARM64: [u32; 8] = [
        0x9000_0001,
        0xf940_0421,
        0x9000_0010,
        0xf940_0210,
        0xd61f_0200,
        0xd420_0020,
        0xd420_0020,
        0xd420_0020,
    ];

    fn encode(words: [u32; 8]) -> Vec<u8> {
        words.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    #[test]
    fn fast_selector_thunks_match_only_their_exact_platform_layout() {
        // Original iOS SafariUsageBundle arm64e stub at 0x4460.
        let bytes = encode(ARM64E);
        let section = 0x41c0..0x4be0;
        assert_eq!(
            recognize_selector_thunk(&section, 0x4460, &bytes, true),
            Some(0xc5b8)
        );
        assert_eq!(
            recognize_selector_thunk(&section, 0x4460, &bytes, false),
            None
        );
        let bytes = encode(ARM64);
        assert_eq!(
            recognize_selector_thunk(&section, 0x4460, &bytes, false),
            Some(0x4008)
        );
        assert_eq!(
            recognize_selector_thunk(&section, 0x4460, &bytes, true),
            None
        );
    }

    #[test]
    fn selector_thunk_requires_whole_aligned_slot_and_terminal_branch() {
        let section = 0x41c0..0x4be0;
        let bytes = encode(ARM64E);
        for address in [0x41bc, 0x4464, 0x4bdc, 0x4be0, u64::MAX] {
            assert_eq!(
                recognize_selector_thunk(&section, address, &bytes, true),
                None
            );
        }
        assert_eq!(
            recognize_selector_thunk(&(0x41c0..0x4bdc), 0x4460, &bytes, true),
            None
        );
        assert_eq!(
            recognize_selector_thunk(&section, 0x4460, &bytes[..31], true),
            None
        );
        for (index, word) in [
            (1, 0xf948_0021),
            (3, 0x9140_0231),
            (5, 0xd61f_0200),
            (7, 0xd503_201f),
        ] {
            let mut malformed = ARM64E;
            malformed[index] = word;
            assert_eq!(
                recognize_selector_thunk(&section, 0x4460, &encode(malformed), true),
                None
            );
        }
    }
}

#[cfg(test)]
mod real_artifact {
    //! Real-artifact measurement: `ZWORD_OBJC_REAL=<thin Mach-O>` and
    //! `ZWORD_OBJC_OUT=<json>`, run with `--ignored`. Pointers are read
    //! through the decoded loader fixups, as the product reads them.
    use super::*;

    #[test]
    #[ignore = "needs ZWORD_OBJC_REAL"]
    fn dump_real_artifact() {
        let Ok(path) = std::env::var("ZWORD_OBJC_REAL") else {
            return;
        };
        let bytes = std::fs::read(&path).unwrap();
        let meta = MachoMeta::from_file_bytes(&bytes).unwrap();
        let fixups = crate::macho_fixups::decode_bytes(&bytes);
        let pointers = crate::macho_meta::pointer_source(&meta, Some(&fixups));
        let objc = parse(&meta, pointers.as_ref());
        let functions = objc.method_functions(&meta);
        let summary = serde_json::json!({
            "status": objc.status,
            "pointers": objc.pointers,
            "declared": objc.declared,
            "classes": objc.classes.len(),
            "categories": objc.categories.len(),
            "protocols": objc.protocols.len(),
            "selrefs": objc.selrefs.len(),
            "classrefs": objc.classrefs.len(),
            "superrefs": objc.superrefs.len(),
            "stubs": objc.stubs.len(),
            "instance_methods": objc.classes.iter().map(|c| c.methods.instance.len()).sum::<usize>(),
            "class_methods": objc.classes.iter().map(|c| c.methods.class.len()).sum::<usize>(),
            "ivars": objc.classes.iter().map(|c| c.ivars.len()).sum::<usize>(),
            "properties": objc.classes.iter().map(|c| c.properties.len()).sum::<usize>(),
            "partial_classes": objc.classes.iter().filter(|c| c.status != MetaStatus::Complete).count(),
            "functions": functions.len(),
            "warnings": objc.warnings,
        });
        let full = serde_json::json!({
            "summary": summary,
            "functions": functions.iter().map(|(a, n)| format!("{a:x} {n}")).collect::<Vec<_>>(),
            "classes": objc.classes,
            "categories": objc.categories,
            "protocols": objc.protocols,
            "classrefs": objc.classrefs,
            "superrefs": objc.superrefs,
            "selrefs": objc.selrefs.iter().map(|(a, s)| format!("{a:x} {s}")).collect::<Vec<_>>(),
        });
        if let Ok(out) = std::env::var("ZWORD_OBJC_OUT") {
            std::fs::write(out, serde_json::to_vec_pretty(&full).unwrap()).unwrap();
        }
        println!("{summary}");
    }
}
