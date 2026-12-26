//! Bounded Android DEX metadata and raw Dalvik code units.
//! Format: https://source.android.com/docs/core/runtime/dex-format

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[path = "dalvik.rs"]
mod dalvik;
pub(crate) use dalvik::{
    ArrayWidthCheck, COVERAGE as INSTRUCTION_COVERAGE, visit_located_method, visit_method,
};
pub use dalvik::{
    DexIndexKind, DexInstruction, DexInstructionPage, DexInstructionRows, DexOperandIndex,
    DexPayload, DexTarget, DexTargetKind, method_instructions,
};

const HEADER_SIZE: usize = 0x70;
pub const MAX_ROWS: usize = 64;
pub const MAX_CODE_UNITS: usize = 2048;
const MAX_NAME_UNITS: usize = 256;
const MAX_REFERENCE_DESCRIPTOR_UNITS: usize = 4096;
pub(crate) const REFERENCE_BUDGET: &str = "DEX type descriptor exceeds the validation budget";
const MAX_PARAMETER_TYPES: usize = 8;
const MAX_CLASS_MEMBERS: usize = 131_072;
const MAX_INVENTORIED_METHODS: usize = 1_000_000;

const INSPECTION_LIMIT: &str = "DEX header and requested class definitions and method IDs only. Method IDs may refer to external methods. Parameter descriptors are bounded previews. Checksums, map entries, and unrequested records are unverified.";
const CLASS_LIMIT: &str = "Requested encoded methods in direct-then-virtual order. Code offsets are encoded references. Method bodies require a separate request.";
const LOOKUP_LIMIT: &str = "Exact names of encoded methods in class-definition and direct-then-virtual order. External method IDs are excluded. Parameter descriptors are bounded previews. Code offsets are encoded references; method bodies are unverified.";
const CODE_LIMIT: &str = "Raw 16-bit Dalvik code units, including any inline payload data. Instruction boundaries, debug information, exception handlers, and bytecode semantics are unverified.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DexStatus {
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DexIssue {
    pub offset: Option<usize>,
    pub message: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DexTable {
    pub count: usize,
    pub offset: usize,
    pub record_size: usize,
}

impl DexTable {
    fn entry(self, index: usize) -> Option<usize> {
        (index < self.count).then(|| self.offset + index * self.record_size)
    }

    fn end(self) -> usize {
        self.offset + self.count * self.record_size
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DexHeader {
    pub version: String,
    pub file_size: usize,
    pub header_size: usize,
    pub checksum: u32,
    /// SHA-1 signature bytes as encoded in the DEX header.
    pub signature: [u8; 20],
    pub endian_tag: u32,
    pub link_size: usize,
    pub link_offset: usize,
    pub map_offset: usize,
    pub string_ids: DexTable,
    pub type_ids: DexTable,
    pub proto_ids: DexTable,
    pub field_ids: DexTable,
    pub method_ids: DexTable,
    pub class_defs: DexTable,
    pub data_offset: usize,
    pub data_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexName {
    pub string_index: u32,
    pub string_id_offset: usize,
    pub string_data_offset: usize,
    pub utf16_size: u32,
    pub value: String,
    pub truncated: bool,
    /// Display text replaces isolated UTF-16 surrogates.
    pub lossy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexClass {
    pub index: usize,
    pub class_def_offset: usize,
    pub class_type_index: u32,
    pub descriptor: DexName,
    pub access_flags: u32,
    pub superclass_type_index: Option<u32>,
    pub interfaces_offset: usize,
    pub source_file_string_index: Option<u32>,
    pub annotations_offset: usize,
    pub class_data_offset: usize,
    pub static_values_offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexMethodId {
    pub index: u32,
    pub method_id_offset: usize,
    pub class_type_index: u32,
    pub class_descriptor: DexName,
    pub name: DexName,
    pub prototype_index: u32,
    pub prototype_id_offset: usize,
    pub shorty: DexName,
    pub return_type_index: u32,
    pub return_descriptor: DexName,
    pub parameters_offset: usize,
    pub parameter_count: usize,
    pub parameter_types: Vec<DexParameterType>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexParameterType {
    pub type_list_entry_offset: usize,
    pub type_index: u32,
    pub descriptor: DexName,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexPage<T> {
    pub start: usize,
    pub total: usize,
    pub next_start: Option<usize>,
    pub items: Vec<T>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexInspection {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub header: Option<DexHeader>,
    pub classes: Option<DexPage<DexClass>>,
    pub methods: Option<DexPage<DexMethodId>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DexMethodKind {
    Direct,
    Virtual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexDefinedMethod {
    pub ordinal: usize,
    pub kind: DexMethodKind,
    pub encoded_method_offset: usize,
    pub encoded_method_size: usize,
    pub method: DexMethodId,
    pub access_flags: u32,
    pub code_item_offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexClassMethods {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub class: Option<DexClass>,
    pub methods: Option<DexPage<DexDefinedMethod>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexDefinedMethodMatch {
    pub class_index: usize,
    pub method_index: u32,
    #[serde(flatten)]
    pub definition: DexDefinedMethod,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexDefinedMethodMatches {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub methods: Option<DexPage<DexDefinedMethodMatch>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexCodeItem {
    pub offset: usize,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub tries_size: u16,
    pub debug_info_offset: usize,
    pub instruction_bytes_offset: usize,
    pub instruction_code_units: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexCodePage {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub class_index: usize,
    pub method: Option<DexDefinedMethod>,
    pub code_item: Option<DexCodeItem>,
    pub units: Option<DexPage<u16>>,
}

type ReadResult<T> = Result<T, (DexStatus, DexIssue)>;

fn failure(offset: usize, message: &'static str) -> (DexStatus, DexIssue) {
    (
        DexStatus::Failed,
        DexIssue {
            offset: Some(offset),
            message,
        },
    )
}

fn unsupported(offset: usize, message: &'static str) -> (DexStatus, DexIssue) {
    (
        DexStatus::Unsupported,
        DexIssue {
            offset: Some(offset),
            message,
        },
    )
}

pub fn recognizes(bytes: &[u8]) -> bool {
    bytes.starts_with(b"dex\n") || bytes.starts_with(b"cdex")
}

pub fn inspect(
    bytes: &[u8],
    class_start: usize,
    class_count: usize,
    method_start: usize,
    method_count: usize,
) -> DexInspection {
    let mut result = DexInspection {
        status: DexStatus::Partial,
        issue: None,
        coverage: INSPECTION_LIMIT,
        header: None,
        classes: None,
        methods: None,
    };
    let parsed = (|| {
        let dex = Dex::parse(bytes)?;
        result.header = Some(dex.header.clone());
        result.classes = Some(page(
            class_start,
            class_count,
            dex.header.class_defs.count,
            MAX_ROWS,
            |index| dex.class(index),
        )?);
        result.methods = Some(page(
            method_start,
            method_count,
            dex.header.method_ids.count,
            MAX_ROWS,
            |index| dex.method(index as u32),
        )?);
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

pub fn class_methods(
    bytes: &[u8],
    class_index: usize,
    start: usize,
    count: usize,
) -> DexClassMethods {
    let mut result = DexClassMethods {
        status: DexStatus::Partial,
        issue: None,
        coverage: CLASS_LIMIT,
        class: None,
        methods: None,
    };
    let parsed = (|| {
        let dex = Dex::parse(bytes)?;
        let class = dex.class(class_index)?;
        result.class = Some(class.clone());
        let mut members = dex.members(&class)?;
        let end = page_end(start, count, members.total(), MAX_ROWS);
        let mut items = Vec::new();
        if start < end {
            while let Some(encoded) = members.next()? {
                if encoded.ordinal >= start {
                    items.push(dex.defined_method(encoded)?);
                }
                if encoded.ordinal + 1 == end {
                    break;
                }
            }
        }
        result.methods = Some(finish_page(start, end, members.total(), items));
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

pub fn find_defined_methods(
    bytes: &[u8],
    name: &str,
    class_descriptor: Option<&str>,
    start: usize,
    count: usize,
) -> DexDefinedMethodMatches {
    let mut result = DexDefinedMethodMatches {
        status: DexStatus::Partial,
        issue: None,
        coverage: LOOKUP_LIMIT,
        methods: None,
    };
    let parsed = (|| {
        let name_units: Vec<_> = name.encode_utf16().take(MAX_NAME_UNITS + 1).collect();
        if !(1..=MAX_NAME_UNITS).contains(&name_units.len())
            || class_descriptor.is_some_and(|descriptor| {
                !descriptor.starts_with('L')
                    || !descriptor.ends_with(';')
                    || descriptor.encode_utf16().take(MAX_NAME_UNITS + 1).count() > MAX_NAME_UNITS
            })
            || count == 0
        {
            return Err((
                DexStatus::Failed,
                DexIssue {
                    offset: None,
                    message: "Expected a method name, an optional Lpackage/Class; descriptor (each at most 256 UTF-16 units), and a positive page size",
                },
            ));
        }
        let dex = Dex::parse(bytes)?;
        if dex.header.class_defs.count > MAX_INVENTORIED_METHODS {
            return Err(unsupported(
                96,
                "DEX class inventory exceeds the scan limit",
            ));
        }
        let mut class_types = HashSet::new();
        let mut matched_ids = HashSet::new();
        let mut scanned = 0;
        let mut items = Vec::new();
        let page_end = start.saturating_add(count.min(MAX_ROWS));
        for class_index in 0..dex.header.class_defs.count {
            let class = dex.class(class_index)?;
            if !class_types.insert(class.class_type_index) {
                return Err(failure(
                    class.class_def_offset,
                    "duplicate DEX class definition",
                ));
            }
            if let Some(descriptor) = class_descriptor
                && (class.descriptor.truncated
                    || class.descriptor.lossy
                    || class.descriptor.value != descriptor)
            {
                continue;
            }
            let mut members = dex.members(&class)?;
            if members.total() > MAX_INVENTORIED_METHODS - scanned {
                return Err(unsupported(
                    class.class_data_offset,
                    "DEX method inventory exceeds the scan limit",
                ));
            }
            scanned += members.total();
            while let Some(method) = members.next()? {
                if !dex.method_name_matches(method.method_index, &name_units)? {
                    continue;
                }
                let ordinal = matched_ids.len();
                if !matched_ids.insert(method.method_index) {
                    return Err(failure(method.offset, "duplicate encoded DEX method ID"));
                }
                if (start..page_end).contains(&ordinal) {
                    items.push(DexDefinedMethodMatch {
                        class_index,
                        method_index: method.method_index,
                        definition: dex.defined_method(method)?,
                    });
                }
            }
        }
        let total = matched_ids.len();
        result.methods = Some(finish_page(start, page_end.min(total), total, items));
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

pub(crate) struct JniClassMethods {
    pub class_def_offset: usize,
    pub declaration: Option<DexDefinedMethod>,
    pub initializer: Option<DexDefinedMethod>,
    pub overloaded: bool,
    pub multiple_initializers: bool,
}

/// Disambiguate a JNI method and its class initializer without allocating
/// prototypes for every method of the declaring class.
pub(crate) fn jni_class_methods(
    bytes: &[u8],
    class_index: usize,
    method_index: u32,
) -> ReadResult<JniClassMethods> {
    const MAX_CLASSES: usize = 16_384;
    const MAX_METHODS: usize = 4096;
    let dex = Dex::parse(bytes)?;
    let class = dex.class(class_index)?;
    if dex.header.class_defs.count > MAX_CLASSES {
        return Err(unsupported(
            class.class_def_offset,
            "DEX class inventory exceeds the JNI proof limit",
        ));
    }
    let allows_spaces = dex.header.version == "040";
    for index in 0..dex.header.class_defs.count {
        let at = dex
            .header
            .class_defs
            .entry(index)
            .ok_or_else(|| failure(96, "DEX class table limits disagree"))?;
        let other = dex.descriptor(read_u32(bytes, at), at)?;
        if other.truncated {
            return Err(unsupported(
                at,
                "DEX class descriptor exceeds the JNI proof limit",
            ));
        }
        if !other.value.starts_with('L') || descriptor_shorty(&other, allows_spaces).is_err() {
            return Err(failure(at, "invalid DEX class descriptor for JNI proof"));
        }
        if index != class_index && other.value == class.descriptor.value {
            return Err(unsupported(at, "duplicate DEX declaring class"));
        }
    }
    let mut members = dex.members(&class)?;
    if members.total() > MAX_METHODS {
        return Err(unsupported(
            class.class_data_offset,
            "DEX class method inventory exceeds the JNI proof limit",
        ));
    }
    let method_name = |index| dex.method_name(index);
    let selected_name = method_name(method_index)?;
    let mut selected = JniClassMethods {
        class_def_offset: class.class_def_offset,
        declaration: None,
        initializer: None,
        overloaded: false,
        multiple_initializers: false,
    };
    let mut same_name = 0;
    let mut seen = HashSet::new();
    while let Some(encoded) = members.next()? {
        if !seen.insert(encoded.method_index) {
            return Err(failure(encoded.offset, "duplicate encoded DEX method ID"));
        }
        let name = method_name(encoded.method_index)?;
        if name.truncated || name.lossy {
            return Err(unsupported(
                encoded.offset,
                "incomplete DEX name in selected JNI class",
            ));
        }
        same_name += usize::from(name.value == selected_name.value);
        if encoded.method_index != method_index && name.value != "<clinit>" {
            continue;
        }
        let method = dex.defined_method(encoded)?;
        if method.method.class_type_index != class.class_type_index
            || method.method.class_descriptor != class.descriptor
        {
            return Err(failure(
                encoded.offset,
                "JNI method owner differs from its class",
            ));
        }
        if encoded.method_index == method_index {
            selected.declaration = Some(method);
        } else if selected.initializer.replace(method).is_some() {
            selected.multiple_initializers = true;
        }
    }
    selected.overloaded = same_name > 1;
    Ok(selected)
}

pub fn method_code(
    bytes: &[u8],
    class_index: usize,
    method_index: u32,
    unit_start: usize,
    unit_count: usize,
) -> DexCodePage {
    read_method_code(bytes, class_index, unit_start, unit_count, |dex| {
        let class = dex.class(class_index)?;
        let mut members = dex.members(&class)?;
        while let Some(encoded) = members.next()? {
            if encoded.method_index == method_index {
                return Ok(encoded);
            }
        }
        Err(failure(
            class.class_def_offset,
            "method ID is not defined in this class",
        ))
    })
}

/// A method observed in an encoded class member list. Use with the same bytes
/// supplied to `method_inventory`.
#[derive(Debug)]
pub(crate) struct DexMethodLocator {
    class_index: u32,
    encoded: EncodedMethod,
}

impl DexMethodLocator {
    pub(crate) fn selector(&self) -> (u32, u32) {
        (self.class_index, self.encoded.method_index)
    }
}

pub(crate) fn method_inventory(bytes: &[u8]) -> ReadResult<Vec<DexMethodLocator>> {
    let dex = Dex::parse(bytes)?;
    let mut inventory = Vec::new();
    let mut class_types = HashSet::new();
    for class_index in 0..dex.header.class_defs.count {
        let class = dex.class(class_index)?;
        if !class_types.insert(class.class_type_index) {
            return Err(failure(
                class.class_def_offset,
                "duplicate DEX class definition",
            ));
        }
        let mut members = dex.members(&class)?;
        if members.total() > MAX_INVENTORIED_METHODS - inventory.len() {
            return Err(unsupported(
                class.class_data_offset,
                "DEX method inventory exceeds the scan limit",
            ));
        }
        let start = inventory.len();
        while let Some(encoded) = members.next()? {
            inventory.push(DexMethodLocator {
                class_index: class_index as u32,
                encoded,
            });
        }
        let class_methods = &mut inventory[start..];
        class_methods.sort_unstable_by_key(|locator| locator.encoded.method_index);
        for pair in class_methods.windows(2) {
            if pair[0].selector() == pair[1].selector() {
                return Err(failure(
                    pair[0].encoded.offset.max(pair[1].encoded.offset),
                    "duplicate DEX encoded method in class definition",
                ));
            }
        }
    }
    Ok(inventory)
}

fn located_method_code(bytes: &[u8], locator: &DexMethodLocator) -> DexCodePage {
    read_method_code(bytes, locator.class_index as usize, 0, 0, |_| {
        Ok(locator.encoded)
    })
}

fn read_method_code(
    bytes: &[u8],
    class_index: usize,
    unit_start: usize,
    unit_count: usize,
    locate: impl FnOnce(&Dex<'_>) -> ReadResult<EncodedMethod>,
) -> DexCodePage {
    let mut result = DexCodePage {
        status: DexStatus::Partial,
        issue: None,
        coverage: CODE_LIMIT,
        class_index,
        method: None,
        code_item: None,
        units: None,
    };
    let parsed = (|| {
        let dex = Dex::parse(bytes)?;
        let encoded = locate(&dex)?;
        result.method = Some(dex.defined_method(encoded)?);
        if let Some(offset) = encoded.code_item_offset {
            let item = dex.code_item(offset)?;
            let units_start = item.instruction_bytes_offset;
            result.units = Some(page(
                unit_start,
                unit_count,
                item.instruction_code_units,
                MAX_CODE_UNITS,
                |index| Ok(read_u16(dex.bytes, units_start + index * 2)),
            )?);
            result.code_item = Some(item);
        }
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

fn page_end(start: usize, count: usize, total: usize, cap: usize) -> usize {
    start.saturating_add(count.min(cap)).min(total)
}

fn finish_page<T>(start: usize, end: usize, total: usize, items: Vec<T>) -> DexPage<T> {
    DexPage {
        start,
        total,
        next_start: (end < total).then_some(end),
        items,
    }
}

fn page<T>(
    start: usize,
    count: usize,
    total: usize,
    cap: usize,
    mut read: impl FnMut(usize) -> ReadResult<T>,
) -> ReadResult<DexPage<T>> {
    let end = page_end(start, count, total, cap);
    let items = (start..end).map(&mut read).collect::<ReadResult<_>>()?;
    Ok(finish_page(start, end, total, items))
}

struct Dex<'a> {
    bytes: &'a [u8],
    header: DexHeader,
    data_end: usize,
}

pub(crate) struct DalvikReferences<'a>(Dex<'a>);

pub(crate) struct DalvikFieldRef {
    pub class_descriptor: DexName,
    pub name: DexName,
    pub descriptor: DexName,
}

pub(crate) struct DalvikMethodRef {
    pub class_descriptor: DexName,
    pub name: DexName,
    pub parameter_kinds: Vec<DalvikValueKind>,
    pub return_kind: DalvikValueKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DalvikValueKind {
    Void,
    Scalar,
    Wide,
    Object,
}

impl<'a> DalvikReferences<'a> {
    pub(crate) fn data_bounds(&self) -> std::ops::Range<usize> {
        let header = &self.0.header;
        header.data_offset..header.data_offset + header.data_size
    }

    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        Dex::parse(bytes)
            .map(Self)
            .map_err(|(_, issue)| issue.message)
    }

    pub(crate) fn string(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DexName, &'static str> {
        self.0
            .string(index, operand_offset)
            .map_err(|(_, issue)| issue.message)
    }

    pub(crate) fn type_descriptor(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DexName, &'static str> {
        self.checked_descriptor(index, operand_offset)
            .map(|(descriptor, _)| descriptor)
    }

    fn checked_descriptor(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<(DexName, u8), &'static str> {
        let descriptor = self
            .0
            .descriptor(index, operand_offset)
            .map_err(|(_, issue)| issue.message)?;
        let allows_spaces = self.0.header.version == "040";
        let shorty = if descriptor.truncated {
            if descriptor.utf16_size as usize > MAX_REFERENCE_DESCRIPTOR_UNITS {
                return Err(REFERENCE_BUDGET);
            }
            let full = self
                .0
                .string_with_limit(
                    descriptor.string_index,
                    operand_offset,
                    MAX_REFERENCE_DESCRIPTOR_UNITS,
                )
                .map_err(|(_, issue)| issue.message)?;
            descriptor_shorty(&full, allows_spaces)?
        } else {
            descriptor_shorty(&descriptor, allows_spaces)?
        };
        Ok((descriptor, shorty))
    }

    pub(crate) fn field(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DalvikFieldRef, &'static str> {
        let dex = &self.0;
        let offset = dex
            .header
            .field_ids
            .entry(index as usize)
            .ok_or_else(|| failure(operand_offset, "DEX field index out of range"))
            .map_err(|(_, issue)| issue.message)?;
        let class_descriptor =
            self.type_descriptor(u32::from(read_u16(dex.bytes, offset)), offset)?;
        if !class_descriptor.value.starts_with('L') {
            return Err("DEX field definer is not a class descriptor");
        }
        let descriptor =
            self.type_descriptor(u32::from(read_u16(dex.bytes, offset + 2)), offset + 2)?;
        if descriptor.value == "V" {
            return Err("DEX field descriptor is void");
        }
        Ok(DalvikFieldRef {
            class_descriptor,
            name: self.string(read_u32(dex.bytes, offset + 4), offset + 4)?,
            descriptor,
        })
    }

    pub(crate) fn method(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DalvikMethodRef, &'static str> {
        let dex = &self.0;
        let offset = dex
            .header
            .method_ids
            .entry(index as usize)
            .ok_or_else(|| failure(operand_offset, "DEX method index out of range"))
            .map_err(|(_, issue)| issue.message)?;
        let class_descriptor =
            self.type_descriptor(u32::from(read_u16(dex.bytes, offset)), offset)?;
        if !class_descriptor.value.starts_with(['L', '[']) {
            return Err("DEX method definer is not a reference descriptor");
        }
        let proto_index = usize::from(read_u16(dex.bytes, offset + 2));
        let proto = dex
            .header
            .proto_ids
            .entry(proto_index)
            .ok_or("DEX prototype index out of range")?;
        let shorty = self.string(read_u32(dex.bytes, proto), proto)?;
        let (_, return_shorty) =
            self.checked_descriptor(read_u32(dex.bytes, proto + 4), proto + 4)?;
        let list = read_u32(dex.bytes, proto + 8) as usize;
        let count = dex
            .type_list_count(list)
            .map_err(|(_, issue)| issue.message)?;
        if count > usize::from(u8::MAX) {
            return Err("DEX prototype exceeds the Dalvik invoke parameter limit");
        }
        let shorty_bytes = shorty.value.as_bytes();
        if shorty.truncated
            || shorty.lossy
            || shorty_bytes.len() != count + 1
            || shorty_bytes.first() != Some(&return_shorty)
        {
            return Err("DEX prototype shorty does not match the descriptors");
        }
        let mut parameter_kinds = Vec::with_capacity(count);
        for (ordinal, &shorty_byte) in shorty_bytes[1..].iter().enumerate() {
            let entry = list + 4 + ordinal * 2;
            let (_, parameter_shorty) =
                self.checked_descriptor(u32::from(read_u16(dex.bytes, entry)), entry)?;
            if parameter_shorty == b'V' || parameter_shorty != shorty_byte {
                return Err("DEX prototype shorty does not match the parameter descriptors");
            }
            parameter_kinds.push(dalvik_value_kind(parameter_shorty));
        }
        Ok(DalvikMethodRef {
            class_descriptor,
            name: self.string(read_u32(dex.bytes, offset + 4), offset + 4)?,
            parameter_kinds,
            return_kind: dalvik_value_kind(return_shorty),
        })
    }

    pub(crate) fn method_id(&self, index: u32) -> Result<DexMethodId, &'static str> {
        self.0.method(index).map_err(|(_, issue)| issue.message)
    }
}

fn descriptor_shorty(descriptor: &DexName, allows_spaces: bool) -> Result<u8, &'static str> {
    if descriptor.truncated || descriptor.lossy {
        return Err("DEX type descriptor cannot be read in full");
    }
    let bytes = descriptor.value.as_bytes();
    let dimensions = bytes.iter().take_while(|&&byte| byte == b'[').count();
    match &bytes[dimensions..] {
        [b'V'] if dimensions == 0 => Ok(b'V'),
        [kind @ (b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D')] if dimensions == 0 => {
            Ok(*kind)
        }
        [b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D'] if dimensions <= 255 => Ok(b'L'),
        [b'L', .., b';']
            if dimensions <= 255
                && descriptor.value[dimensions + 1..bytes.len() - 1]
                    .split('/')
                    .all(|component| is_simple_name(component, allows_spaces)) =>
        {
            Ok(b'L')
        }
        _ => Err("invalid DEX type descriptor"),
    }
}

fn is_simple_name(name: &str, allows_spaces: bool) -> bool {
    !name.is_empty()
        && name.chars().all(|ch| match ch {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '$' | '-' | '_' => true,
            ' ' | '\u{00a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' => allows_spaces,
            '\u{00a1}'..='\u{1fff}'
            | '\u{2010}'..='\u{2027}'
            | '\u{2030}'..='\u{d7ff}'
            | '\u{e000}'..='\u{ffef}'
            | '\u{10000}'..='\u{10ffff}' => true,
            _ => false,
        })
}

fn dalvik_value_kind(shorty: u8) -> DalvikValueKind {
    match shorty {
        b'V' => DalvikValueKind::Void,
        b'J' | b'D' => DalvikValueKind::Wide,
        b'L' => DalvikValueKind::Object,
        _ => DalvikValueKind::Scalar,
    }
}

impl<'a> Dex<'a> {
    fn parse(bytes: &'a [u8]) -> ReadResult<Self> {
        if bytes.starts_with(b"cdex") {
            return Err(unsupported(0, "Android Compact DEX is unsupported"));
        }
        let Some(magic) = bytes.get(..8) else {
            return Err(failure(0, "truncated DEX magic"));
        };
        if !magic.starts_with(b"dex\n")
            || magic[7] != 0
            || !magic[4..7].iter().all(u8::is_ascii_digit)
        {
            return Err(failure(0, "invalid DEX magic"));
        }
        let version = match &magic[4..7] {
            b"035" => "035",
            b"037" => "037",
            b"038" => "038",
            b"039" => "039",
            b"040" => "040",
            b"041" => {
                return Err(unsupported(
                    4,
                    "DEX 041 shared-data containers are unsupported",
                ));
            }
            _ => return Err(unsupported(4, "DEX version is unsupported")),
        };
        if bytes.len() < HEADER_SIZE {
            return Err(failure(0, "truncated DEX header"));
        }
        let endian_tag = read_u32(bytes, 40);
        match endian_tag {
            0x1234_5678 => {}
            0x7856_3412 => return Err(unsupported(40, "reverse-endian DEX is unsupported")),
            _ => return Err(failure(40, "invalid DEX endian tag")),
        }
        let file_size = read_u32(bytes, 32) as usize;
        if file_size != bytes.len() {
            return Err(failure(
                32,
                "DEX file size does not match the supplied bytes",
            ));
        }
        let header_size = read_u32(bytes, 36) as usize;
        if header_size != HEADER_SIZE {
            return Err(failure(36, "invalid DEX header size"));
        }
        let table = |at, record_size| -> ReadResult<DexTable> {
            let count = read_u32(bytes, at) as usize;
            let offset = read_u32(bytes, at + 4) as usize;
            match count {
                0 if offset == 0 => {}
                0 => return Err(failure(at + 4, "empty DEX table has a nonzero offset")),
                _ if offset < HEADER_SIZE
                    || offset % 4 != 0
                    || offset > file_size
                    || count > (file_size - offset) / record_size =>
                {
                    return Err(failure(at + 4, "DEX table alignment or range is invalid"));
                }
                _ => {}
            }
            Ok(DexTable {
                count,
                offset,
                record_size,
            })
        };
        let data_size = read_u32(bytes, 104) as usize;
        let data_offset = read_u32(bytes, 108) as usize;
        if data_offset < HEADER_SIZE
            || data_offset % 4 != 0
            || data_size % 4 != 0
            || data_offset > file_size
            || data_size > file_size - data_offset
        {
            return Err(failure(108, "invalid DEX data section range"));
        }
        let data_end = data_offset + data_size;
        let map_offset = read_u32(bytes, 52) as usize;
        if map_offset < data_offset
            || map_offset % 4 != 0
            || map_offset.checked_add(4).is_none_or(|end| end > data_end)
        {
            return Err(failure(52, "invalid DEX map offset"));
        }
        let link_size = read_u32(bytes, 44) as usize;
        let link_offset = read_u32(bytes, 48) as usize;
        if (link_size == 0 && link_offset != 0)
            || (link_size != 0
                && (link_offset < HEADER_SIZE
                    || link_offset
                        .checked_add(link_size)
                        .is_none_or(|end| end > file_size)))
        {
            return Err(failure(48, "invalid DEX link section range"));
        }
        let header = DexHeader {
            version: version.into(),
            file_size,
            header_size,
            checksum: read_u32(bytes, 8),
            signature: bytes[12..32].try_into().unwrap(),
            endian_tag,
            link_size,
            link_offset,
            map_offset,
            string_ids: table(56, 4)?,
            type_ids: table(64, 4)?,
            proto_ids: table(72, 12)?,
            field_ids: table(80, 8)?,
            method_ids: table(88, 8)?,
            class_defs: table(96, 32)?,
            data_offset,
            data_size,
        };
        let mut table_end = HEADER_SIZE;
        for table in [
            header.string_ids,
            header.type_ids,
            header.proto_ids,
            header.field_ids,
            header.method_ids,
            header.class_defs,
        ] {
            if table.count != 0 {
                if table.offset < table_end || table.end() > data_offset {
                    return Err(failure(
                        table.offset,
                        "DEX identifier and class tables overlap or are out of order",
                    ));
                }
                table_end = table.end();
            }
        }
        Ok(Self {
            bytes,
            header,
            data_end,
        })
    }

    fn data(&self, offset: usize, bytes: usize, alignment: usize) -> ReadResult<&'a [u8]> {
        if offset < self.header.data_offset
            || offset % alignment != 0
            || offset > self.data_end
            || bytes > self.data_end - offset
        {
            return Err(failure(
                offset,
                "DEX data item alignment or range is invalid",
            ));
        }
        Ok(&self.bytes[offset..offset + bytes])
    }

    fn string(&self, index: u32, source: usize) -> ReadResult<DexName> {
        self.string_with_limit(index, source, MAX_NAME_UNITS)
    }

    fn string_with_limit(
        &self,
        index: u32,
        source: usize,
        max_units: usize,
    ) -> ReadResult<DexName> {
        let (id, mut reader) = self.string_data(index, source)?;
        let offset = reader.at;
        let utf16_size = reader.uleb()?;
        let truncated = utf16_size as usize > max_units;
        let limit = (utf16_size as usize).min(max_units);
        let mut units = Vec::with_capacity(limit);
        for _ in 0..limit {
            units.push(reader.mutf_unit()?);
        }
        if !truncated {
            reader.require_string_end()?;
        }
        // Preserve a trailing surrogate pair at the display boundary when it is complete.
        if truncated
            && units
                .last()
                .is_some_and(|unit| (0xd800..=0xdbff).contains(unit))
        {
            units.pop();
        }
        let mut lossy = false;
        let value = char::decode_utf16(units)
            .map(|unit| match unit {
                Ok(ch) => ch,
                Err(_) => {
                    lossy = true;
                    char::REPLACEMENT_CHARACTER
                }
            })
            .collect();
        Ok(DexName {
            string_index: index,
            string_id_offset: id,
            string_data_offset: offset,
            utf16_size,
            value,
            truncated,
            lossy,
        })
    }

    fn string_data(&self, index: u32, source: usize) -> ReadResult<(usize, Cursor<'a>)> {
        let id = self
            .header
            .string_ids
            .entry(index as usize)
            .ok_or_else(|| failure(source, "DEX string index out of range"))?;
        let offset = read_u32(self.bytes, id) as usize;
        self.data(offset, 1, 1)?;
        Ok((
            id,
            Cursor {
                bytes: &self.bytes[..self.data_end],
                at: offset,
            },
        ))
    }

    fn descriptor(&self, index: u32, source: usize) -> ReadResult<DexName> {
        let id = self
            .header
            .type_ids
            .entry(index as usize)
            .ok_or_else(|| failure(source, "DEX type index out of range"))?;
        self.string(read_u32(self.bytes, id), id)
    }

    fn class(&self, index: usize) -> ReadResult<DexClass> {
        let offset = self
            .header
            .class_defs
            .entry(index)
            .ok_or_else(|| failure(96, "DEX class index out of range"))?;
        let class_type_index = read_u32(self.bytes, offset);
        let superclass_type_index = optional_index(read_u32(self.bytes, offset + 8));
        if superclass_type_index.is_some_and(|index| index as usize >= self.header.type_ids.count) {
            return Err(failure(
                offset + 8,
                "DEX superclass type index out of range",
            ));
        }
        let source_file_string_index = optional_index(read_u32(self.bytes, offset + 16));
        if source_file_string_index
            .is_some_and(|index| index as usize >= self.header.string_ids.count)
        {
            return Err(failure(
                offset + 16,
                "DEX source file string index out of range",
            ));
        }
        let interfaces_offset = read_u32(self.bytes, offset + 12) as usize;
        self.type_list_count(interfaces_offset)?;
        let annotations_offset = read_u32(self.bytes, offset + 20) as usize;
        let class_data_offset = read_u32(self.bytes, offset + 24) as usize;
        let static_values_offset = read_u32(self.bytes, offset + 28) as usize;
        for (at, minimum, alignment) in [
            (annotations_offset, 16, 4),
            (class_data_offset, 4, 1),
            (static_values_offset, 1, 1),
        ] {
            if at != 0 {
                self.data(at, minimum, alignment)?;
            }
        }
        Ok(DexClass {
            index,
            class_def_offset: offset,
            class_type_index,
            descriptor: self.descriptor(class_type_index, offset)?,
            access_flags: read_u32(self.bytes, offset + 4),
            superclass_type_index,
            interfaces_offset,
            source_file_string_index,
            annotations_offset,
            class_data_offset,
            static_values_offset,
        })
    }

    fn type_list_count(&self, offset: usize) -> ReadResult<usize> {
        if offset == 0 {
            return Ok(0);
        }
        self.data(offset, 4, 4)?;
        let count = read_u32(self.bytes, offset) as usize;
        if count > (self.data_end - offset - 4) / 2 {
            return Err(failure(offset, "DEX type list exceeds the data section"));
        }
        Ok(count)
    }

    fn method(&self, index: u32) -> ReadResult<DexMethodId> {
        let offset = self.method_id_offset(index)?;
        let class_type_index = u32::from(read_u16(self.bytes, offset));
        let prototype_index = u32::from(read_u16(self.bytes, offset + 2));
        let name_index = read_u32(self.bytes, offset + 4);
        let prototype_id_offset = self
            .header
            .proto_ids
            .entry(prototype_index as usize)
            .ok_or_else(|| failure(offset + 2, "DEX prototype index out of range"))?;
        let shorty_index = read_u32(self.bytes, prototype_id_offset);
        let return_type_index = read_u32(self.bytes, prototype_id_offset + 4);
        let parameters_offset = read_u32(self.bytes, prototype_id_offset + 8) as usize;
        let parameter_count = self.type_list_count(parameters_offset)?;
        let mut parameter_types = Vec::with_capacity(parameter_count.min(MAX_PARAMETER_TYPES));
        for i in 0..parameter_count.min(MAX_PARAMETER_TYPES) {
            let type_list_entry_offset = parameters_offset + 4 + i * 2;
            let type_index = u32::from(read_u16(self.bytes, type_list_entry_offset));
            parameter_types.push(DexParameterType {
                type_list_entry_offset,
                type_index,
                descriptor: self.descriptor(type_index, type_list_entry_offset)?,
            });
        }
        Ok(DexMethodId {
            index,
            method_id_offset: offset,
            class_type_index,
            class_descriptor: self.descriptor(class_type_index, offset)?,
            name: self.string(name_index, offset + 4)?,
            prototype_index,
            prototype_id_offset,
            shorty: self.string(shorty_index, prototype_id_offset)?,
            return_type_index,
            return_descriptor: self.descriptor(return_type_index, prototype_id_offset + 4)?,
            parameters_offset,
            parameter_count,
            parameter_types,
        })
    }

    fn method_id_offset(&self, index: u32) -> ReadResult<usize> {
        self.header
            .method_ids
            .entry(index as usize)
            .ok_or_else(|| failure(88, "DEX method ID out of range"))
    }

    fn method_name(&self, index: u32) -> ReadResult<DexName> {
        let at = self.method_id_offset(index)? + 4;
        self.string(read_u32(self.bytes, at), at)
    }

    fn method_name_matches(&self, index: u32, expected: &[u16]) -> ReadResult<bool> {
        let at = self.method_id_offset(index)? + 4;
        let (_, mut reader) = self.string_data(read_u32(self.bytes, at), at)?;
        if reader.uleb()? as usize != expected.len() {
            return Ok(false);
        }
        let mut matched = true;
        for &unit in expected {
            matched &= reader.mutf_unit()? == unit;
        }
        reader.require_string_end()?;
        Ok(matched)
    }

    fn members(&self, class: &DexClass) -> ReadResult<Members<'a>> {
        let offset = class.class_data_offset;
        let mut members = Members {
            reader: Cursor {
                bytes: &self.bytes[..self.data_end],
                at: offset,
            },
            class_type_index: class.class_type_index,
            method_table: self.header.method_ids,
            direct: 0,
            virtual_count: 0,
            ordinal: 0,
            previous: 0,
        };
        if offset == 0 {
            return Ok(members);
        }
        let static_fields = members.reader.uleb()? as usize;
        let instance_fields = members.reader.uleb()? as usize;
        members.direct = members.reader.uleb()? as usize;
        members.virtual_count = members.reader.uleb()? as usize;
        let fields = static_fields
            .checked_add(instance_fields)
            .ok_or_else(|| failure(offset, "DEX class field count overflows"))?;
        let methods = members
            .direct
            .checked_add(members.virtual_count)
            .ok_or_else(|| failure(offset, "DEX class method count overflows"))?;
        if fields > self.header.field_ids.count || methods > self.header.method_ids.count {
            return Err(failure(
                offset,
                "DEX class member count exceeds the relevant ID table",
            ));
        }
        if fields.saturating_add(methods) > MAX_CLASS_MEMBERS {
            return Err(unsupported(
                offset,
                "DEX class exceeds the member scan limit",
            ));
        }
        if fields * 2 + methods * 3 > self.data_end - members.reader.at {
            return Err(failure(offset, "DEX class members exceed the data section"));
        }
        for field_count in [static_fields, instance_fields] {
            let mut previous = 0;
            for ordinal in 0..field_count {
                let at = members.reader.at;
                previous = delta_index(previous, members.reader.uleb()?, ordinal == 0, at)?;
                let field = self
                    .header
                    .field_ids
                    .entry(previous as usize)
                    .ok_or_else(|| failure(at, "DEX field index out of range"))?;
                if u32::from(read_u16(self.bytes, field)) != class.class_type_index {
                    return Err(failure(
                        field,
                        "DEX field owner differs from the class definition",
                    ));
                }
                members.reader.uleb()?;
            }
        }
        Ok(members)
    }

    fn defined_method(&self, encoded: EncodedMethod) -> ReadResult<DexDefinedMethod> {
        if let Some(offset) = encoded.code_item_offset {
            self.data(offset, 16, 4)?;
        }
        Ok(DexDefinedMethod {
            ordinal: encoded.ordinal,
            kind: encoded.kind,
            encoded_method_offset: encoded.offset,
            encoded_method_size: encoded.size,
            method: self.method(encoded.method_index)?,
            access_flags: encoded.access_flags,
            code_item_offset: encoded.code_item_offset,
        })
    }

    fn code_item(&self, offset: usize) -> ReadResult<DexCodeItem> {
        self.data(offset, 16, 4)?;
        let instruction_bytes_offset = offset + 16;
        let instruction_code_units = read_u32(self.bytes, offset + 12) as usize;
        if instruction_code_units > (self.data_end - instruction_bytes_offset) / 2 {
            return Err(failure(
                offset + 12,
                "DEX instruction code units exceed the data section",
            ));
        }
        let registers_size = read_u16(self.bytes, offset);
        let ins_size = read_u16(self.bytes, offset + 2);
        if ins_size > registers_size {
            return Err(failure(
                offset + 2,
                "DEX incoming registers exceed the register file",
            ));
        }
        let debug_info_offset = read_u32(self.bytes, offset + 8) as usize;
        if debug_info_offset != 0 {
            self.data(debug_info_offset, 1, 1)?;
        }
        let tries_size = read_u16(self.bytes, offset + 6);
        if tries_size != 0 {
            let code_end = instruction_bytes_offset + instruction_code_units * 2;
            let padding = (instruction_code_units % 2) * 2;
            self.data(code_end, padding + usize::from(tries_size) * 8 + 1, 2)?;
            if padding != 0 && read_u16(self.bytes, code_end) != 0 {
                return Err(failure(
                    code_end,
                    "DEX exception table alignment padding is nonzero",
                ));
            }
        }
        Ok(DexCodeItem {
            offset,
            registers_size,
            ins_size,
            outs_size: read_u16(self.bytes, offset + 4),
            tries_size,
            debug_info_offset,
            instruction_bytes_offset,
            instruction_code_units,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct EncodedMethod {
    ordinal: usize,
    kind: DexMethodKind,
    offset: usize,
    size: usize,
    method_index: u32,
    access_flags: u32,
    code_item_offset: Option<usize>,
}

struct Members<'a> {
    reader: Cursor<'a>,
    class_type_index: u32,
    method_table: DexTable,
    direct: usize,
    virtual_count: usize,
    ordinal: usize,
    previous: u32,
}

impl Members<'_> {
    fn total(&self) -> usize {
        self.direct + self.virtual_count
    }

    fn next(&mut self) -> ReadResult<Option<EncodedMethod>> {
        let ordinal = self.ordinal;
        if ordinal == self.total() {
            return Ok(None);
        }
        let first = ordinal == 0 || ordinal == self.direct;
        let offset = self.reader.at;
        let base = if first { 0 } else { self.previous };
        let method_index = delta_index(base, self.reader.uleb()?, first, offset)?;
        let method = self
            .method_table
            .entry(method_index as usize)
            .ok_or_else(|| failure(offset, "DEX class method index out of range"))?;
        if u32::from(read_u16(self.reader.bytes, method)) != self.class_type_index {
            return Err(failure(
                method,
                "DEX method owner differs from the class definition",
            ));
        }
        let access_flags = self.reader.uleb()?;
        let code_offset_field = self.reader.at;
        let code_offset = self.reader.uleb()? as usize;
        if (code_offset == 0) != (access_flags & (0x100 | 0x400) != 0) {
            return Err(failure(
                code_offset_field,
                "DEX method code offset disagrees with native or abstract flags",
            ));
        }
        let kind = if ordinal < self.direct {
            DexMethodKind::Direct
        } else {
            DexMethodKind::Virtual
        };
        self.ordinal += 1;
        self.previous = method_index;
        Ok(Some(EncodedMethod {
            ordinal,
            kind,
            offset,
            size: self.reader.at - offset,
            method_index,
            access_flags,
            code_item_offset: (code_offset != 0).then_some(code_offset),
        }))
    }
}

fn delta_index(previous: u32, delta: u32, first: bool, offset: usize) -> ReadResult<u32> {
    if !first && delta == 0 {
        return Err(failure(
            offset,
            "DEX encoded member indexes are not strictly increasing",
        ));
    }
    previous
        .checked_add(delta)
        .ok_or_else(|| failure(offset, "DEX encoded member index overflows"))
}

fn optional_index(value: u32) -> Option<u32> {
    (value != u32::MAX).then_some(value)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn byte(&mut self) -> ReadResult<u8> {
        let value = self
            .bytes
            .get(self.at)
            .copied()
            .ok_or_else(|| failure(self.at, "truncated DEX data item"))?;
        self.at += 1;
        Ok(value)
    }

    fn require_string_end(&mut self) -> ReadResult<()> {
        if self.byte()? != 0 {
            return Err(failure(
                self.at - 1,
                "DEX string size does not match its terminator",
            ));
        }
        Ok(())
    }

    fn uleb(&mut self) -> ReadResult<u32> {
        let start = self.at;
        let mut value = 0;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.byte()?;
            if shift == 28 && byte > 0x0f {
                return Err(failure(start, "DEX ULEB128 overflows 32 bits"));
            }
            value |= u32::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        unreachable!()
    }

    fn continuation(&mut self) -> ReadResult<u16> {
        let byte = self.byte()?;
        if byte & 0xc0 != 0x80 {
            return Err(failure(self.at - 1, "invalid DEX MUTF-8 continuation byte"));
        }
        Ok(u16::from(byte & 0x3f))
    }

    fn mutf_unit(&mut self) -> ReadResult<u16> {
        let at = self.at;
        let first = u16::from(self.byte()?);
        let unit = match first {
            1..=0x7f => first,
            0xc0..=0xdf => ((first & 0x1f) << 6) | self.continuation()?,
            0xe0..=0xef => {
                ((first & 0x0f) << 12) | (self.continuation()? << 6) | self.continuation()?
            }
            _ => return Err(failure(at, "invalid DEX MUTF-8 leading byte")),
        };
        if (first == 0xc0 && unit != 0)
            || (first != 0xc0 && (0xc0..=0xdf).contains(&first) && unit < 0x80)
            || (first >= 0xe0 && unit < 0x800)
        {
            return Err(failure(at, "overlong DEX MUTF-8 encoding"));
        }
        Ok(unit)
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn reference_fixture(parameter_count: u8) -> Vec<u8> {
        let mut bytes = vec![0; 1200];
        bytes[..8].copy_from_slice(b"dex\n039\0");
        for (offset, value) in [
            (32, 1200),
            (36, 112),
            (40, 0x1234_5678),
            (52, 192),
            (56, 6),
            (60, 112),
            (64, 4),
            (68, 136),
            (72, 1),
            (76, 152),
            (80, 1),
            (84, 164),
            (88, 1),
            (92, 172),
            (104, 1020),
            (108, 180),
            (112, 196),
            (116, 208),
            (120, 212),
            (124, 216),
            (128, 220),
            (132, 224),
            (136, 0),
            (140, 1),
            (144, 2),
            (148, 3),
            (152, 5),
            (156, 3),
            (160, 512),
            (168, 4),
            (176, 4),
        ] {
            write_u32(&mut bytes, offset, value);
        }
        bytes[166] = 2;
        bytes[196..206].copy_from_slice(b"\x08LWidget;\0");
        bytes[208..211].copy_from_slice(b"\x01I\0");
        bytes[212..215].copy_from_slice(b"\x01J\0");
        bytes[216..220].copy_from_slice(b"\x02[J\0");
        bytes[220..223].copy_from_slice(b"\x01a\0");
        let shorty_size = usize::from(parameter_count) + 1;
        let mut shorty_offset = 225;
        bytes[224] = shorty_size as u8;
        if shorty_size >= 128 {
            bytes[224] = (shorty_size as u8 & 0x7f) | 0x80;
            bytes[225] = (shorty_size >> 7) as u8;
            shorty_offset += 1;
        }
        bytes[shorty_offset] = b'L';
        write_u32(&mut bytes, 512, u32::from(parameter_count));
        for ordinal in 0..usize::from(parameter_count) {
            let (index, shorty) = [(1, b'I'), (2, b'J'), (3, b'L')][ordinal % 3];
            bytes[516 + 2 * ordinal] = index;
            bytes[shorty_offset + 1 + ordinal] = shorty;
        }
        bytes
    }

    #[test]
    fn dalvik_reference_metadata_preserves_provenance_and_full_parameter_list() {
        let bytes = reference_fixture(255);
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let field = refs.field(0, 1112).unwrap();
        assert_eq!(field.class_descriptor.value, "LWidget;");
        assert_eq!(field.descriptor.value, "J");
        assert_eq!(field.name.string_index, 4);
        assert_eq!(field.name.string_id_offset, 128);
        assert_eq!(field.name.string_data_offset, 220);
        let method = refs.method(0, 1112).unwrap();
        assert_eq!(method.class_descriptor.value, "LWidget;");
        assert_eq!(method.name.value, "a");
        assert_eq!(method.parameter_kinds.len(), 255);
        assert_eq!(
            method.parameter_kinds[252..],
            [
                DalvikValueKind::Scalar,
                DalvikValueKind::Wide,
                DalvikValueKind::Object
            ]
        );
        assert_eq!(method.return_kind, DalvikValueKind::Object);
    }

    #[test]
    fn dalvik_reference_metadata_rejects_bad_indexes_and_mismatched_shorty() {
        let mut bytes = reference_fixture(11);
        bytes[235] = b'D';
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert_eq!(
            refs.string(6, 1112).err(),
            Some("DEX string index out of range")
        );
        assert_eq!(
            refs.type_descriptor(4, 1112).err(),
            Some("DEX type index out of range")
        );
        assert_eq!(
            refs.field(1, 1112).err(),
            Some("DEX field index out of range")
        );
        assert_eq!(
            refs.method(1, 1112).err(),
            Some("DEX method index out of range")
        );
        assert_eq!(
            refs.method(0, 1112).err(),
            Some("DEX prototype shorty does not match the parameter descriptors")
        );
    }

    #[test]
    fn dalvik_reference_metadata_validates_long_descriptors_beyond_the_preview() {
        let mut bytes = reference_fixture(1);
        bytes.resize(1536, 0);
        write_u32(&mut bytes, 32, 1536);
        write_u32(&mut bytes, 104, 1536 - 180);
        write_u32(&mut bytes, 112, 1200);
        // 300 UTF-16 units consisting of the class prefix, name, and semicolon.
        bytes[1200..1203].copy_from_slice(b"\xac\x02L");
        bytes[1203..1501].fill(b'a');
        bytes[1501] = b';';
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let descriptor = refs.type_descriptor(0, 1112).unwrap();
        assert_eq!(descriptor.utf16_size, 300);
        assert_eq!(descriptor.string_data_offset, 1200);
        assert_eq!(descriptor.value.len(), MAX_NAME_UNITS);
        assert!(descriptor.truncated);
        assert!(refs.method(0, 1112).is_ok());

        bytes[1501] = b'!';
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert_eq!(
            refs.type_descriptor(0, 1112).err(),
            Some("invalid DEX type descriptor")
        );

        bytes[1200..1202].copy_from_slice(b"\x81\x20");
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert_eq!(refs.type_descriptor(0, 1112).err(), Some(REFERENCE_BUDGET));
    }

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 376];
        bytes[..8].copy_from_slice(b"dex\n039\0");
        for (offset, value) in [
            (32, 376),
            (36, 112),
            (40, 0x1234_5678),
            (52, 252),
            (56, 4),
            (60, 112),
            (64, 2),
            (68, 128),
            (72, 1),
            (76, 136),
            (88, 2),
            (92, 148),
            (96, 1),
            (100, 164),
            (104, 180),
            (108, 196),
            (112, 196),
            (116, 206),
            (120, 209),
            (124, 212),
            (132, 1),
            (136, 1),
            (140, 1),
            (152, 2),
            (160, 3),
            (168, 1),
            (172, u32::MAX),
            (180, u32::MAX),
            (188, 216),
            (240, 3),
            (252, 10),
        ] {
            write_u32(&mut bytes, offset, value);
        }
        bytes[196..215].copy_from_slice(b"\x08LWidget;\0\x01V\0\x01a\0\x01b\0");
        bytes[216..228].copy_from_slice(&[0, 0, 1, 1, 0, 9, 0xe4, 1, 1, 0x81, 2, 0]);
        bytes[244..250].copy_from_slice(&[0, 0, 0, 0, 0x0e, 0]);
        for (i, (kind, count, offset)) in [
            (0x0000, 1, 0),
            (0x0001, 4, 112),
            (0x0002, 2, 128),
            (0x0003, 1, 136),
            (0x0005, 2, 148),
            (0x0006, 1, 164),
            (0x2002, 4, 196),
            (0x2000, 1, 216),
            (0x2001, 1, 228),
            (0x1000, 1, 252),
        ]
        .into_iter()
        .enumerate()
        {
            let at = 256 + i * 12;
            write_u32(&mut bytes, at, kind);
            write_u32(&mut bytes, at + 4, count);
            write_u32(&mut bytes, at + 8, offset);
        }
        bytes
    }

    #[test]
    fn pages_identifiers_defined_methods_and_code_units() {
        let bytes = fixture();
        let info = inspect(&bytes, 0, 1, 0, 1);
        assert_eq!(info.status, DexStatus::Partial);
        assert_eq!(info.header.unwrap().version, "039");
        let class = &info.classes.unwrap().items[0];
        assert_eq!(class.descriptor.value, "LWidget;");
        assert_eq!(
            (class.class_def_offset, class.class_data_offset),
            (164, 216)
        );
        let ids = info.methods.unwrap();
        assert_eq!(ids.next_start, Some(1));
        assert_eq!(ids.items[0].name.value, "a");
        assert_eq!(ids.items[0].return_descriptor.value, "V");
        let defined = class_methods(&bytes, 0, 1, 1).methods.unwrap();
        assert_eq!(defined.total, 2);
        assert_eq!(defined.next_start, None);
        assert_eq!(defined.items[0].kind, DexMethodKind::Virtual);
        assert_eq!(defined.items[0].encoded_method_offset, 224);
        assert_eq!(defined.items[0].method.name.value, "b");
        let native = method_code(&bytes, 0, 1, 0, 10);
        assert_eq!(native.status, DexStatus::Partial);
        assert!(native.method.unwrap().code_item_offset.is_none());
        assert!(native.units.is_none());

        let code = method_code(&bytes, 0, 0, 1, 1);
        let header = code.code_item.unwrap();
        assert_eq!((header.offset, header.instruction_bytes_offset), (228, 244));
        let first = code.units.unwrap();
        assert_eq!(first.items, [0]);
        assert_eq!(first.next_start, Some(2));
        let last = method_code(&bytes, 0, 0, 2, usize::MAX).units.unwrap();
        assert_eq!(last.items, [0x0e]);
        assert_eq!(last.next_start, None);
    }

    #[test]
    fn exact_method_lookup_returns_defined_selectors_and_pages_same_name_matches() {
        let mut bytes = fixture();
        let lookup = |bytes: &[u8], name, class, start| {
            let result = find_defined_methods(bytes, name, class, start, 1);
            assert_eq!(result.status, DexStatus::Partial, "{:?}", result.issue);
            assert!(result.issue.is_none());
            result.methods.unwrap()
        };
        let first = lookup(&bytes, "a", Some("LWidget;"), 0);
        assert_eq!(first.total, 1);
        assert_eq!(first.next_start, None);
        assert_eq!(
            (first.items[0].class_index, first.items[0].method_index),
            (0, 0)
        );
        assert_eq!(first.items[0].definition.code_item_offset, Some(228));
        assert_eq!(
            first.items[0].definition.method.return_descriptor.value,
            "V"
        );
        assert_eq!(lookup(&bytes, "A", None, 0).total, 0);
        assert_eq!(lookup(&bytes, "a", Some("LUnrelated;"), 0).total, 0);
        assert!(
            lookup(&bytes, "b", None, 0).items[0]
                .definition
                .code_item_offset
                .is_none()
        );

        // Both observed method IDs now have the same name.
        write_u32(&mut bytes, 160, 2);
        let first = lookup(&bytes, "a", None, 0);
        assert_eq!((first.total, first.next_start), (2, Some(1)));
        let second = lookup(&bytes, "a", None, 1);
        assert_eq!((second.total, second.next_start), (2, None));
        assert_eq!(second.items[0].method_index, 1);
        assert!(lookup(&bytes, "a", None, usize::MAX).items.is_empty());

        // Remove the virtual definition; the same-named ID remains present.
        bytes[219] = 0;
        let defined = lookup(&bytes, "a", None, 0);
        assert_eq!(defined.total, 1);
        assert_eq!(defined.items[0].method_index, 0);
        assert_eq!(inspect(&bytes, 0, 0, 0, 2).methods.unwrap().total, 2);

        let mut malformed = fixture();
        malformed[211] = b'!';
        let rejected = find_defined_methods(&malformed, "a", None, 0, 1);
        assert_eq!(rejected.status, DexStatus::Failed);
        assert_eq!(rejected.issue.unwrap().offset, Some(211));
        assert!(rejected.methods.is_none());
        assert_eq!(lookup(&malformed, "aa", None, 0).total, 0);
    }

    #[test]
    fn inventories_sorted_selectors_and_preserves_targeted_instruction_diagnostics() {
        let mut sorted = fixture();
        sorted[220] = 1;
        sorted[224] = 0;
        assert_eq!(
            method_inventory(&sorted)
                .unwrap()
                .iter()
                .map(DexMethodLocator::selector)
                .collect::<Vec<_>>(),
            [(0, 0), (0, 1)]
        );

        let mut duplicate = sorted.clone();
        duplicate[224] = 1;
        assert_eq!(
            method_inventory(&duplicate).unwrap_err(),
            failure(224, "duplicate DEX encoded method in class definition")
        );

        let mut invalid_size = fixture();
        write_u32(&mut invalid_size, 240, u32::MAX);
        let mut invalid_opcode = fixture();
        invalid_opcode[246] = 0xe3;
        let mut invalid_offset = fixture();
        invalid_offset[222] = 0xe5;
        for bytes in [
            fixture(),
            sorted,
            invalid_size,
            invalid_opcode,
            invalid_offset,
        ] {
            for locator in method_inventory(&bytes).unwrap() {
                let (class_index, method_index) = locator.selector();
                for max_rows in [0, 1, 3, 10] {
                    let mut targeted_rows = Vec::new();
                    let targeted = visit_method(
                        &bytes,
                        class_index as usize,
                        method_index,
                        ArrayWidthCheck::Reference,
                        max_rows,
                        |row| {
                            targeted_rows.push(row);
                            Ok::<(), ()>(())
                        },
                    )
                    .unwrap();
                    let mut located_rows = Vec::new();
                    let located = visit_located_method(
                        &bytes,
                        &locator,
                        ArrayWidthCheck::Reference,
                        max_rows,
                        |row| {
                            located_rows.push(row);
                            Ok::<(), ()>(())
                        },
                    )
                    .unwrap();
                    assert_eq!(
                        serde_json::to_value((targeted, targeted_rows)).unwrap(),
                        serde_json::to_value((located, located_rows)).unwrap()
                    );
                }
            }
        }
    }

    #[test]
    fn differentiates_unsupported_and_invalid_inputs() {
        assert!(recognizes(b"cdex001\0"));
        for magic in [b"cdex001\0", b"dex\n041\0", b"dex\n999\0"] {
            assert_eq!(inspect(magic, 0, 1, 0, 1).status, DexStatus::Unsupported);
        }
        let mut bytes = fixture();
        write_u32(&mut bytes, 40, 0x7856_3412);
        assert_eq!(inspect(&bytes, 0, 1, 0, 1).status, DexStatus::Unsupported);

        let bytes = fixture();
        for end in 0..bytes.len() {
            assert_eq!(inspect(&bytes[..end], 0, 1, 0, 1).status, DexStatus::Failed);
        }
        let mut bytes = fixture();
        write_u32(&mut bytes, 60, u32::MAX);
        assert_eq!(inspect(&bytes, 0, 1, 0, 1).status, DexStatus::Failed);
        let mut bytes = fixture();
        write_u32(&mut bytes, 240, u32::MAX);
        let malformed = method_code(&bytes, 0, 0, 0, 10);
        assert_eq!(malformed.status, DexStatus::Failed);
        assert_eq!(malformed.issue.unwrap().offset, Some(240));
        assert!(malformed.units.is_none());
    }

    #[test]
    fn handles_modified_utf8_and_rejects_overflowing_uleb() {
        let mut reader = Cursor {
            bytes: &[0xc0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80],
            at: 0,
        };
        let units = [
            reader.mutf_unit().unwrap(),
            reader.mutf_unit().unwrap(),
            reader.mutf_unit().unwrap(),
        ];
        assert_eq!(String::from_utf16(&units).unwrap(), "\0😀");
        let mut reader = Cursor {
            bytes: &[0xff, 0xff, 0xff, 0xff, 0x10],
            at: 0,
        };
        assert_eq!(reader.uleb().unwrap_err().0, DexStatus::Failed);
    }
}
