//! What a PE x64 language handler is, from observed metadata and bounded
//! instruction checks.
//!
//! Three sources of identity are kept apart, and the text that says which
//! one applied travels with the identification to the reader of a function:
//!
//! * an import: the handler is an import thunk, or is reached through an
//!   import slot, whose name is one of the documented runtime handlers in a
//!   runtime module. The name, library and slot are observed file metadata.
//!   No claim is made about the routine's code, which is in another file;
//! * this image's own export of `__C_specific_handler`. The name is observed
//!   metadata that the loader does not check, so it is accepted only with a
//!   scan of the routine's code for the documented dispatcher's shape. The
//!   scan is not a proof that the routine implements the dispatcher;
//! * code: every path through the decoded routine returns
//!   `ExceptionContinueSearch` or fast-fails, stores nothing outside its
//!   frame, returns the nonvolatile registers unchanged, and transfers only
//!   to a checked stack-cookie comparison. Such a handler selects no
//!   continuation in its owner. A cookie wrapper is the same, except that
//!   some paths pass the four original arguments on to a named handler.
//!
//! The mismatch arm of a cookie comparison is followed: the comparison is
//! accepted only when that arm ends the process on every path, by `int 0x29`
//! or by `TerminateProcess` on the current process or `KeBugCheckEx`, named
//! as system imports or, in a module that implements them, as its own
//! exports. That those routines behave as documented is an assumption, and
//! the identification says which names it rests on.

use std::collections::BTreeMap;

use iced_x86::{Mnemonic, OpKind, Register};

use super::{
    HandlerName, ScopeEvidence, ScopeKind,
    handler_flow::{
        Exit, Exploration, Path, Target, Transfer, Value, explore, explore_with, handler_data,
    },
    handler_scan::{Scan, scan},
};
use crate::pe_metadata::{PeExport, PeImportIndex, PeImportTable, PeImportTarget};

const MAX_ALIAS_DEPTH: u8 = 3;
const MAX_ENDING_DEPTH: u8 = 3;
/// Routines followed below a leaf the dispatcher calls, and routines
/// scanned for one identification. Past either the leaf is not accepted.
const MAX_INERT_DEPTH: u8 = 3;
const MAX_INERT_ROUTINES: usize = 64;
const MAX_HELPER_BODY: u64 = 512;
const MAX_DISPATCHER_BODY: u64 = 1024;
const WITNESS_CHUNK: usize = 256;
const HOME_SPACE: i64 = 0x20;

/// Where a cookie wrapper reads its record, relative to the handler data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CookieRecord {
    None,
    /// The handler data is the record (`__GSHandlerCheck`).
    AtData,
    /// After one DWORD: the FuncInfo RVA (`__GSHandlerCheck_EH`, `_EH4`).
    AfterWord,
    /// After the C scope table (`__GSHandlerCheck_SEH`).
    AfterScopeTable,
}

#[derive(Debug)]
pub(super) struct Identified {
    pub kind: ScopeKind,
    pub cookie: CookieRecord,
    pub name: Option<HandlerName>,
    /// What the identification rests on, for a reader of the function: an
    /// import or export record (observed metadata), checks of the code, and
    /// what is assumed.
    pub provenance: String,
    pub witnesses: Vec<ScopeEvidence>,
    /// The stack-cookie routines a handler identified by its code reaches.
    pub cookie_routines: Option<CookieRoutines>,
}

/// The stack-cookie routines of a handler identified by its code, by RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CookieRoutines {
    /// The routine the handler calls with the establisher frame, the
    /// dispatcher context and the cookie record, and that jumps to
    /// `check` (`__GSHandlerCheckCommon`). `None`: the handler computes the
    /// cookie itself.
    pub helper: Option<u64>,
    /// The comparison of RCX with the cookie (`__security_check_cookie`).
    pub check: u64,
}

pub(super) struct Lookup<'e, 'data> {
    pub base: u64,
    /// Original bytes of an executable mapping that is not writable and that
    /// no loader write reaches, by RVA.
    pub read_code: &'e dyn Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    /// Original bytes of a readable, non-executable mapping, by RVA.
    pub read_data: &'e dyn Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    /// Original bytes by file offset, with the address that maps them or 0.
    pub read_file: &'e dyn Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    /// End RVA of the unwind row that starts at this RVA.
    pub unwind_end: &'e dyn Fn(u64) -> Option<u64>,
    /// Whether the range lies in a writable, non-executable mapping.
    pub writable: &'e dyn Fn(u64, u64) -> bool,
    pub imports: &'e PeImportIndex,
    /// This module's own exports named as a runtime handler or as the
    /// unwinder, by RVA, and the module name its export directory records.
    /// Empty unless that name is a runtime module.
    pub exports: &'e BTreeMap<u64, PeExport>,
    pub module: Option<&'e crate::pe_metadata::PeString>,
}

/// The documented x64 runtime handlers and the data layout each defines.
pub(super) fn kind_of_name(name: &str) -> Option<ScopeKind> {
    Some(match name {
        "__C_specific_handler" | "__C_specific_handler_noexcept" => ScopeKind::C,
        "__CxxFrameHandler" | "__CxxFrameHandler2" | "__CxxFrameHandler3" => ScopeKind::Fh3,
        "__CxxFrameHandler4" => ScopeKind::Fh4,
        _ => return None,
    })
}

/// The routine the C dispatcher unwinds through.
pub(super) fn is_unwinder_name(name: &str) -> bool {
    matches!(name, "RtlUnwindEx" | "RtlUnwind")
}

/// Modules that implement or forward the runtime handlers: the kernel and
/// its user-mode counterpart, the C runtimes, and the API-set contract the
/// system DLLs import the private CRT entry points through.
pub(super) fn is_runtime_module(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "ntdll.dll"
            | "ntoskrnl.exe"
            | "kernel32.dll"
            | "msvcrt.dll"
            | "ucrtbase.dll"
            | "ucrtbased.dll"
            | "api-ms-win-crt-private-l1-1-0.dll"
    ) {
        return true;
    }
    // vcruntime140.dll, vcruntime140_1.dll, their debug builds, and the
    // older msvcr80.dll to msvcr120.dll.
    let Some(stem) = name.strip_suffix(".dll") else {
        return false;
    };
    let stem = stem.strip_suffix("_clr0400").unwrap_or(stem);
    let stem = stem.strip_suffix('d').unwrap_or(stem);
    let stem = stem.strip_suffix("_1").unwrap_or(stem);
    ["vcruntime", "msvcr"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|digits| {
            (2..=3).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
    })
}

/// Modules whose exports a cookie-failure report or a C dispatcher calls:
/// the system's base modules and the API-set contracts in front of them.
pub(super) fn is_system_module(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "ntdll.dll" | "ntoskrnl.exe" | "kernel32.dll" | "kernelbase.dll"
    ) || (name.starts_with("api-ms-win-core-") && name.ends_with(".dll"))
}

/// What a named system routine does in a cookie-failure report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemRole {
    /// Returns to its caller and transfers control nowhere else.
    Quiet,
    /// `GetCurrentProcess`.
    CurrentProcess,
    /// `TerminateProcess`: does not return when given the current process.
    Terminate,
    /// `KeBugCheckEx`: does not return.
    BugCheck,
}

fn system_role(name: &str) -> Option<SystemRole> {
    Some(match name {
        "IsProcessorFeaturePresent"
        | "RtlCaptureContext"
        | "RtlLookupFunctionEntry"
        | "RtlVirtualUnwind"
        | "SetUnhandledExceptionFilter"
        | "UnhandledExceptionFilter"
        | "RtlUnhandledExceptionFilter"
        | "IsDebuggerPresent" => SystemRole::Quiet,
        "GetCurrentProcess" => SystemRole::CurrentProcess,
        "TerminateProcess" | "NtTerminateProcess" | "ZwTerminateProcess" => SystemRole::Terminate,
        "KeBugCheckEx" | "KeBugCheck" => SystemRole::BugCheck,
        _ => return None,
    })
}

/// Whether a failure report may call a routine of this name.
pub(super) fn is_report_name(name: &str) -> bool {
    system_role(name).is_some()
}

struct Named {
    kind: ScopeKind,
    name: HandlerName,
    /// The provenance text of this name.
    described: String,
    witnesses: Vec<ScopeEvidence>,
}

/// A checked stack-cookie comparison, or the helper in front of one.
#[derive(Debug, Clone)]
struct Cookie {
    /// RVA of the comparison.
    check: u64,
    witnesses: Vec<ScopeEvidence>,
    /// How a mismatch ends, for the provenance text.
    failure: String,
}

/// A routine that ends the process on every path.
#[derive(Debug, Clone)]
struct Ending {
    /// Some path relies on a named system import.
    imports: bool,
    /// Some path relies on this image's own export being the system routine
    /// it is named after.
    own_exports: bool,
    witnesses: Vec<ScopeEvidence>,
}

fn witness(base: u64, rva: u64, file_offset: u64, bytes: &[u8]) -> Option<ScopeEvidence> {
    Some(ScopeEvidence {
        address: base.checked_add(rva)?,
        file_offset,
        bytes: bytes.to_vec(),
    })
}

fn body_witnesses(base: u64, explored: &Exploration, bytes: &[u8]) -> Option<Vec<ScopeEvidence>> {
    bytes
        .chunks(WITNESS_CHUNK)
        .enumerate()
        .map(|(index, chunk)| {
            let delta = (index * WITNESS_CHUNK) as u64;
            witness(
                base,
                explored.extent.start.checked_add(delta)?,
                explored.file_offset.checked_add(delta)?,
                chunk,
            )
        })
        .collect()
}

struct Roles<'l, 'e, 'data> {
    lookup: &'l Lookup<'e, 'data>,
    cookie: BTreeMap<u64, Result<Option<Cookie>, String>>,
    common: BTreeMap<u64, Result<Option<Cookie>, String>>,
    endings: BTreeMap<u64, Result<Ending, String>>,
    quiet: BTreeMap<u64, bool>,
    inert: BTreeMap<u64, bool>,
}

impl<'data> Roles<'_, '_, 'data> {
    fn address(&self, rva: u64) -> u64 {
        self.lookup.base.wrapping_add(rva)
    }

    /// The original bytes of an import or export table string. The name and
    /// library of a named routine are recorded as these observed bytes.
    fn string_witness(&self, text: &crate::pe_metadata::PeString) -> Option<ScopeEvidence> {
        let length = u64::try_from(text.text.len())
            .ok()
            .filter(|length| (1..=WITNESS_CHUNK as u64).contains(length))?;
        let (address, bytes) = (self.lookup.read_file)(text.file_offset, length)?;
        (bytes == text.text.as_bytes()).then(|| ScopeEvidence {
            address,
            file_offset: text.file_offset,
            bytes: bytes.to_vec(),
        })
    }

    fn explore(&self, rva: u64) -> Result<(Exploration, &'data [u8]), &'static str> {
        let explored = explore(rva, (self.lookup.unwind_end)(rva), self.lookup.read_code)?;
        let length = explored.extent.end - explored.extent.start;
        let (_, bytes) = (self.lookup.read_code)(rva, length)
            .ok_or("the routine has no original executable bytes")?;
        Ok((explored, bytes))
    }

    fn scan(&self, rva: u64, max_body: u64) -> Result<Scan, &'static str> {
        scan(
            rva,
            (self.lookup.unwind_end)(rva),
            max_body,
            self.lookup.read_code,
        )
    }

    /// The ordinary import the slot at `slot_rva` belongs to, with the
    /// slot's original bytes.
    fn import(&self, slot_rva: u64) -> Option<(PeImportTarget, u64, &'data [u8])> {
        let lookup = self.lookup;
        let slot = lookup.base.checked_add(slot_rva)?;
        let import = lookup.imports.get(&slot)?;
        let (file_offset, bytes) = (lookup.read_data)(slot_rva, 8)?;
        (import.table == PeImportTable::Ordinary
            && import.slot_address == slot
            && import.iat_file_offset == file_offset
            && bytes.len() == 8)
            .then_some((import, file_offset, bytes))
    }

    /// Whether the slot may be an import that the readable part of the
    /// import table does not name: such a slot is not known to be a pointer
    /// in the image's data.
    fn may_be_import(&self, slot_rva: u64) -> bool {
        let lookup = self.lookup;
        lookup
            .base
            .checked_add(slot_rva)
            .is_none_or(|slot| lookup.imports.unread(slot))
    }

    /// The slot an import thunk at `rva` jumps through.
    fn thunk(&self, rva: u64) -> Option<(u64, u64, &'data [u8])> {
        [7, 6].into_iter().find_map(|length| {
            let (file_offset, bytes) = (self.lookup.read_code)(rva, length)?;
            let operand = match bytes {
                [0x48, 0xff, 0x25, ..] if length == 7 => 3,
                [0xff, 0x25, ..] if length == 6 => 2,
                _ => return None,
            };
            let slot = super::rel32_target(rva, bytes, operand)?;
            Some((slot, file_offset, bytes))
        })
    }

    /// The slot a transfer goes through: named directly, or by a thunk.
    fn slot_of(&self, target: Target) -> Option<u64> {
        match target {
            Target::Slot(slot) => Some(slot),
            Target::Direct(rva) => self.thunk(rva).map(|(slot, ..)| slot),
        }
    }

    /// The named system import at `slot_rva` and its role in a failure
    /// report, with the slot and its name and library strings as witnesses.
    fn system_import(&self, slot_rva: u64) -> Option<(SystemRole, Vec<ScopeEvidence>)> {
        let (import, file_offset, bytes) = self.import(slot_rva)?;
        let name = import.name.as_ref()?;
        if !is_system_module(&import.library.text) {
            return None;
        }
        Some((
            system_role(&name.text)?,
            vec![
                witness(self.lookup.base, slot_rva, file_offset, bytes)?,
                self.string_witness(name)?,
                self.string_witness(&import.library)?,
            ],
        ))
    }

    /// The role in a failure report of this image's own export at `rva`,
    /// when the export directory names a system module, with the entry
    /// bytes and the export's name as witnesses. A `Terminate` export must
    /// also be a system-call stub: that its number is the terminating call's
    /// is taken from the name.
    fn own_export(&self, rva: u64) -> Option<(SystemRole, Vec<ScopeEvidence>)> {
        let lookup = self.lookup;
        let module = lookup.module?;
        let export = lookup.exports.get(&rva)?;
        let name = export.name.as_ref()?;
        let role = system_role(&name.text)?;
        if !is_system_module(&module.text) || u64::from(export.target_rva) != rva {
            return None;
        }
        let (file_offset, bytes) = [24, 16, 11, 8, 4, 1]
            .into_iter()
            .find_map(|length| (lookup.read_code)(rva, length))?;
        if export.target_file_offset != Some(file_offset) {
            return None;
        }
        if role == SystemRole::Terminate {
            // mov r10,rcx; mov eax,imm32; [test byte [0x7ffe0308],1; jne +3;]
            // syscall; ret
            let stub = matches!(
                bytes,
                [0x4c, 0x8b, 0xd1, 0xb8, _, _, 0, 0, 0x0f, 0x05, 0xc3, ..]
                    | [
                        0x4c,
                        0x8b,
                        0xd1,
                        0xb8,
                        _,
                        _,
                        0,
                        0,
                        0xf6,
                        0x04,
                        0x25,
                        0x08,
                        0x03,
                        0xfe,
                        0x7f,
                        0x01,
                        0x75,
                        0x03,
                        0x0f,
                        0x05,
                        0xc3,
                        ..
                    ]
            );
            if !stub {
                return None;
            }
        }
        Some((
            role,
            vec![
                witness(lookup.base, rva, file_offset, bytes)?,
                self.string_witness(name)?,
                self.string_witness(module)?,
            ],
        ))
    }

    /// Whether the transfer reaches the unwinder by name: a system import,
    /// or this image's own export.
    fn unwinder(&self, target: Target) -> bool {
        if let Some(slot) = self.slot_of(target) {
            return self.import(slot).is_some_and(|(import, ..)| {
                is_system_module(&import.library.text)
                    && import
                        .name
                        .as_ref()
                        .is_some_and(|name| is_unwinder_name(&name.text))
            });
        }
        let Target::Direct(rva) = target else {
            return false;
        };
        self.lookup.module.is_some()
            && self.lookup.exports.get(&rva).is_some_and(|export| {
                u64::from(export.target_rva) == rva
                    && export
                        .name
                        .as_ref()
                        .is_some_and(|name| is_unwinder_name(&name.text))
            })
    }

    /// The handler named by the import slot at `slot_rva`.
    fn named_slot(&self, slot_rva: u64) -> Option<Named> {
        let (import, file_offset, bytes) = self.import(slot_rva)?;
        let name = import.name.as_ref()?;
        if !is_runtime_module(&import.library.text) {
            return None;
        }
        let slot = self.address(slot_rva);
        Some(Named {
            kind: kind_of_name(&name.text)?,
            described: format!(
                "the import {}!{}, slot 0x{slot:x} (observed metadata; its code is in that module and is not examined)",
                import.library.text, name.text
            ),
            name: HandlerName {
                source: "import",
                library: import.library.text.clone(),
                library_file_offset: import.library.file_offset,
                name: name.text.clone(),
                name_file_offset: name.file_offset,
                slot_address: Some(slot),
                slot_file_offset: Some(file_offset),
                ordinal: None,
                address_table_file_offset: None,
            },
            witnesses: vec![
                witness(self.lookup.base, slot_rva, file_offset, bytes)?,
                self.string_witness(name)?,
                self.string_witness(&import.library)?,
            ],
        })
    }

    /// A routine that transfers only to routines like itself and writes
    /// nothing outside its frame and the image's writable data: what the C
    /// dispatcher calls besides the unwinder, its callbacks and the cookie
    /// check.
    ///
    /// The routines it transfers to are followed `MAX_INERT_DEPTH` deep and
    /// `MAX_INERT_ROUTINES` in all for one identification. A routine past
    /// either bound is not accepted, so a chain of leaves of any length in
    /// the image costs a bounded number of scans and stack frames, and the
    /// handler behind it is reported as not identified.
    fn inert_leaf(&mut self, rva: u64) -> bool {
        self.inert_leaf_at(rva, 0)
    }

    fn inert_leaf_at(&mut self, rva: u64, depth: u8) -> bool {
        if let Some(known) = self.inert.get(&rva) {
            return *known;
        }
        if depth > MAX_INERT_DEPTH || self.inert.len() >= MAX_INERT_ROUTINES {
            // Not recorded: the routine was not examined.
            return false;
        }
        // A routine that reaches itself is not accepted by that.
        self.inert.insert(rva, false);
        let writable = self.lookup.writable;
        let inert = self.scan(rva, MAX_HELPER_BODY).is_ok_and(|found| {
            found.slots.is_empty()
                && found.computed_calls == 0
                && found.pointer_writes.is_empty()
                && found
                    .image_writes
                    .iter()
                    .all(|(rva, size)| writable(*rva, *size))
                && found.stack.is_some_and(|stack| {
                    stack.writes_in_frame
                        && stack.lowest_address_taken.is_none()
                        && stack
                            .shallowest_call
                            .is_none_or(|depth| depth >= HOME_SPACE)
                })
                && found
                    .direct
                    .iter()
                    .all(|(target, _)| self.inert_leaf_at(*target, depth + 1))
        });
        self.inert.insert(rva, inert);
        inert
    }

    /// Scan the exported routine at `rva` for the shape of the documented C
    /// scope-table dispatcher. Returns what was found, for the provenance.
    ///
    /// The scan establishes that the routine reaches the unwinder by name,
    /// that its other direct calls are a cookie check or leaves without
    /// transfers, that it has no computed jump, and that it writes only its
    /// own stack and one DWORD at offset 0x48 of a pointer (the dispatcher
    /// context's scope index). It does not establish where the routine's
    /// computed calls go or which rows it reads: the documented dispatcher
    /// itself calls addresses it takes from the scope table.
    fn dispatcher_shape(&mut self, rva: u64) -> Result<String, String> {
        if (self.lookup.unwind_end)(rva).is_none() {
            return Err("it has no unwind row of its own".to_owned());
        }
        let found = self
            .scan(rva, MAX_DISPATCHER_BODY)
            .map_err(|reason| reason.to_owned())?;
        let writable = self.lookup.writable;
        let mut unwinds = 0_usize;
        let mut computed = found.computed_calls as usize;
        for &(target, tail) in &found.direct {
            if self.unwinder(Target::Direct(target)) && !tail {
                unwinds += 1;
            } else if tail
                || !(self.inert_leaf(target) || matches!(self.cookie_check(target), Ok(Some(_))))
            {
                return Err(format!(
                    "it transfers to 0x{:x}, which is not the unwinder, a stack-cookie check or a routine without other transfers",
                    self.address(target)
                ));
            }
        }
        for &(slot, tail) in &found.slots {
            if self.unwinder(Target::Slot(slot)) && !tail {
                unwinds += 1;
            } else if tail
                || self.import(slot).is_some()
                || (self.lookup.read_data)(slot, 8).is_none()
            {
                return Err(format!(
                    "it transfers through the slot at 0x{:x}, which is neither the unwinder's import nor a pointer in the image's data",
                    self.address(slot)
                ));
            } else if self.may_be_import(slot) {
                return Err(format!(
                    "it transfers through the slot at 0x{:x}, which is not in the readable part of the import table",
                    self.address(slot)
                ));
            } else {
                // A call through a pointer in the image's data: the guard
                // dispatch in front of a callback.
                computed += 1;
            }
        }
        if unwinds == 0 {
            return Err("it never calls RtlUnwindEx by name".to_owned());
        }
        if !found.returns {
            return Err("it never returns".to_owned());
        }
        if let Some((displacement, size)) = found
            .pointer_writes
            .iter()
            .find(|write| **write != (0x48, 4))
        {
            return Err(format!(
                "it writes {size} bytes through a pointer at displacement 0x{displacement:x}, which is not the dispatcher context's scope index"
            ));
        }
        if found
            .image_writes
            .iter()
            .any(|(rva, size)| !writable(*rva, *size))
        {
            return Err("it writes image memory that is not writable data".to_owned());
        }
        Ok(format!(
            "calls RtlUnwindEx by name, {computed} computed call{} with unproved targets",
            if computed == 1 { "" } else { "s" }
        ))
    }

    /// The handler named at `rva`: an import thunk, or this image's own
    /// export. `Err`: the routine carries a handler's export name and is not
    /// accepted under it.
    fn named_routine(&mut self, rva: u64) -> Result<Option<Named>, String> {
        let lookup = self.lookup;
        if let Some((slot, file_offset, bytes)) = self.thunk(rva) {
            let Some(mut named) = self.named_slot(slot) else {
                return Ok(None);
            };
            let Some(thunk) = witness(lookup.base, rva, file_offset, bytes) else {
                return Ok(None);
            };
            named.witnesses.insert(0, thunk);
            return Ok(Some(named));
        }
        let (Some(export), Some(module)) = (lookup.exports.get(&rva), lookup.module) else {
            return Ok(None);
        };
        let Some(name) = export.name.as_ref() else {
            return Ok(None);
        };
        let Some(kind) = kind_of_name(&name.text) else {
            return Ok(None);
        };
        let Some((file_offset, bytes)) = [16, 8, 4, 1]
            .into_iter()
            .find_map(|length| (lookup.read_code)(rva, length))
        else {
            return Ok(None);
        };
        if export.target_file_offset != Some(file_offset) || u64::from(export.target_rva) != rva {
            return Ok(None);
        }
        let own = format!(
            "this image's own export {}!{} #{} (a name the loader does not check)",
            module.text, name.text, export.ordinal
        );
        // The export name alone is not accepted: an image can give itself
        // any module name. Only the C dispatcher has a shape a scan can
        // look for.
        if name.text != "__C_specific_handler" {
            return Err(format!(
                "it is {own}; a self-named export is accepted only for __C_specific_handler, after a scan of its code"
            ));
        }
        let shape = self.dispatcher_shape(rva).map_err(|reason| {
            format!("it is {own}, but its code does not have the documented dispatcher's shape: {reason}")
        })?;
        let (Some(entry), Some(name_bytes), Some(module_bytes)) = (
            witness(lookup.base, rva, file_offset, bytes),
            self.string_witness(name),
            self.string_witness(module),
        ) else {
            return Ok(None);
        };
        Ok(Some(Named {
            kind,
            described: format!(
                "{own}, whose code has the dispatcher's shape, which is not a proof ({shape})"
            ),
            name: HandlerName {
                source: "export",
                library: module.text.clone(),
                library_file_offset: module.file_offset,
                name: name.text.clone(),
                name_file_offset: name.file_offset,
                slot_address: None,
                slot_file_offset: None,
                ordinal: Some(export.ordinal),
                address_table_file_offset: Some(export.address_table_file_offset),
            },
            witnesses: vec![entry, name_bytes, module_bytes],
        }))
    }

    fn named(&mut self, target: Target) -> Result<Option<Named>, String> {
        match target {
            Target::Direct(rva) => self.named_routine(rva),
            Target::Slot(rva) => Ok(self.named_slot(rva)),
        }
    }

    /// A helper a failure report calls before it ends the process: it has no
    /// transfer except to quiet named system imports, writes only its own
    /// frame and the image's writable data, keeps a plain stack discipline,
    /// and hands out no pointer below its home space. So it returns to its
    /// caller or does not return at all. Its effect on registers and on the
    /// memory it is pointed at is not modeled: the caller ends the process.
    fn quiet_helper(&mut self, rva: u64) -> bool {
        if let Some(known) = self.quiet.get(&rva) {
            return *known;
        }
        let writable = self.lookup.writable;
        let quiet = self.scan(rva, MAX_HELPER_BODY).is_ok_and(|found| {
            found.direct.is_empty()
                && found.computed_calls == 0
                && found.pointer_writes.is_empty()
                && found
                    .image_writes
                    .iter()
                    .all(|(rva, size)| writable(*rva, *size))
                && found.stack.is_some_and(|stack| {
                    stack.writes_in_frame
                        && stack.lowest_address_taken.is_none_or(|at| at >= 8)
                        && stack
                            .shallowest_call
                            .is_none_or(|depth| depth >= HOME_SPACE)
                })
                && found.slots.iter().all(|(slot, _)| {
                    matches!(
                        self.system_import(*slot),
                        Some((SystemRole::Quiet | SystemRole::CurrentProcess, _))
                    )
                })
        });
        self.quiet.insert(rva, quiet);
        quiet
    }

    /// Whether the routine at `rva` ends the process on every path: by
    /// `int 0x29`, by `TerminateProcess` on the current process or
    /// `KeBugCheckEx` (named system imports), or by a local routine that
    /// does. Before that it may call quiet named system imports and
    /// [`Self::quiet_helper`]s, and store into its frame and the image's
    /// writable data. A path that returns or jumps anywhere else refuses the
    /// routine.
    fn ends_process(&mut self, rva: u64, depth: u8) -> Result<Ending, String> {
        if let Some(known) = self.endings.get(&rva) {
            return known.clone();
        }
        // A routine that reaches itself does not end the process by that.
        self.endings.insert(
            rva,
            Err(format!(
                "the routine at 0x{:x} reaches itself",
                self.address(rva)
            )),
        );
        let ending = self.ends_process_uncached(rva, depth);
        self.endings.insert(rva, ending.clone());
        ending
    }

    fn ends_process_uncached(&mut self, rva: u64, depth: u8) -> Result<Ending, String> {
        let at = self.address(rva);
        if depth > MAX_ENDING_DEPTH {
            return Err(format!("the routine at 0x{at:x} is nested too deeply"));
        }
        let explored = explore_with(
            rva,
            (self.lookup.unwind_end)(rva),
            self.lookup.read_code,
            Some(self.lookup.writable),
        )
        .map_err(|reason| format!("the routine at 0x{at:x}: {reason}"))?;
        let mut ending = Ending {
            imports: false,
            own_exports: false,
            witnesses: Vec::new(),
        };
        for path in &explored.paths {
            let mut ended = false;
            for (ordinal, transfer) in path.transfers.iter().enumerate() {
                // A pointer below the stack pointer would let the callee
                // write over its own return address.
                if transfer.arguments.iter().any(|value| match value {
                    Value::Frame(at) => *at < transfer.stack,
                    other => other.mentions_frame(),
                }) {
                    return Err(format!(
                        "the routine at 0x{at:x} passes a pointer below its stack pointer"
                    ));
                }
                if self.report_callee(
                    at,
                    transfer,
                    &path.transfers[..ordinal],
                    depth,
                    &mut ending,
                )? {
                    ended = true;
                    break;
                }
            }
            if !ended && path.exit != Exit::FastFail {
                return Err(format!(
                    "a path of the routine at 0x{at:x} returns or jumps away without ending the process"
                ));
            }
        }
        Ok(ending)
    }

    /// One transfer of a failure report. `Ok(true)`: the callee ends the
    /// process. `Ok(false)`: it returns to the report.
    fn report_callee(
        &mut self,
        at: u64,
        transfer: &Transfer,
        earlier: &[Transfer],
        depth: u8,
        ending: &mut Ending,
    ) -> Result<bool, String> {
        if let Some(slot) = self.slot_of(transfer.target) {
            let Some((role, witnesses)) = self.system_import(slot) else {
                return Err(format!(
                    "the routine at 0x{at:x} transfers through the slot at 0x{:x}, which is not a named system import of a failure report",
                    self.address(slot)
                ));
            };
            ending.imports = true;
            return self.report_role(at, role, witnesses, transfer, earlier, ending);
        }
        let Target::Direct(target) = transfer.target else {
            return Err(format!(
                "the routine at 0x{at:x} makes an unsupported transfer"
            ));
        };
        if let Some((role, witnesses)) = self.own_export(target) {
            ending.own_exports = true;
            return self.report_role(at, role, witnesses, transfer, earlier, ending);
        }
        match self.ends_process(target, depth + 1) {
            Ok(nested) => {
                ending.imports |= nested.imports;
                ending.own_exports |= nested.own_exports;
                ending.witnesses.extend(nested.witnesses);
                Ok(true)
            }
            Err(_) if !transfer.tail && self.quiet_helper(target) => Ok(false),
            Err(reason) => Err(format!(
                "the routine at 0x{at:x} transfers to 0x{:x}, which neither ends the process nor is a quiet helper ({reason})",
                self.address(target)
            )),
        }
    }

    /// What a named system routine, reached by `transfer`, does to the
    /// failure report that calls it.
    fn report_role(
        &self,
        at: u64,
        role: SystemRole,
        witnesses: Vec<ScopeEvidence>,
        transfer: &Transfer,
        earlier: &[Transfer],
        ending: &mut Ending,
    ) -> Result<bool, String> {
        match role {
            SystemRole::Quiet | SystemRole::CurrentProcess => Ok(false),
            SystemRole::BugCheck => {
                ending.witnesses.extend(witnesses);
                Ok(true)
            }
            SystemRole::Terminate => {
                let current = match &transfer.arguments[0] {
                    Value::Const(u64::MAX) => true,
                    Value::Returned(from) => earlier.get(*from as usize).is_some_and(|call| {
                        !call.tail
                            && self.slot_of(call.target).is_some_and(|slot| {
                                matches!(
                                    self.system_import(slot),
                                    Some((SystemRole::CurrentProcess, _))
                                )
                            })
                    }),
                    _ => false,
                };
                if !current {
                    return Err(format!(
                        "the routine at 0x{at:x} calls TerminateProcess on something other than the current process"
                    ));
                }
                ending.witnesses.extend(witnesses);
                Ok(true)
            }
        }
    }

    /// `__security_check_cookie`: compare RCX with a writable global and
    /// return with the nonvolatile registers unchanged, fast-fail, or jump
    /// to one local failure routine that ends the process. No call, no
    /// store. `Ok(None)`: the routine is not such a comparison. `Err`: it
    /// is one, and its failure routine is not shown to end the process.
    fn cookie_check(&mut self, rva: u64) -> Result<Option<Cookie>, String> {
        if let Some(known) = self.cookie.get(&rva) {
            return known.clone();
        }
        let checked = self.cookie_check_uncached(rva);
        self.cookie.insert(rva, checked.clone());
        checked
    }

    fn cookie_check_uncached(&mut self, rva: u64) -> Result<Option<Cookie>, String> {
        let lookup = self.lookup;
        let Ok((explored, bytes)) = self.explore(rva) else {
            return Ok(None);
        };
        let first = &explored.first;
        if first.mnemonic() != Mnemonic::Cmp
            || first.op0_kind() != OpKind::Register
            || first.op0_register() != Register::RCX
            || first.op1_kind() != OpKind::Memory
            || first.memory_base() != Register::RIP
            || first.segment_prefix() != Register::None
            || !(lookup.writable)(first.memory_displacement64(), 8)
        {
            return Ok(None);
        }
        let mut failure = None;
        let mut fast_fails = false;
        let mut returns = false;
        for path in &explored.paths {
            match (&path.exit, path.transfers.as_slice()) {
                (Exit::Return(_), []) if path.preserved => returns = true,
                (Exit::FastFail, []) => fast_fails = true,
                (Exit::Tail, [transfer]) => {
                    let Target::Direct(target) = transfer.target else {
                        return Ok(None);
                    };
                    if failure.is_some_and(|known| known != target)
                        || explored.extent.contains(&target)
                    {
                        return Ok(None);
                    }
                    failure = Some(target);
                }
                _ => return Ok(None),
            }
        }
        if !returns || (failure.is_none() && !fast_fails) {
            return Ok(None);
        }
        let Some(mut witnesses) = body_witnesses(lookup.base, &explored, bytes) else {
            return Ok(None);
        };
        let Some(failure) = failure else {
            return Ok(Some(Cookie {
                check: rva,
                witnesses,
                failure: "a cookie mismatch ends in int 0x29 on every path".to_owned(),
            }));
        };
        let at = self.address(failure);
        let ending = self.ends_process(failure, 0).map_err(|reason| {
            format!(
                "the stack-cookie check at 0x{:x} jumps on a mismatch to 0x{at:x}, which is not shown to end the process: {reason}",
                self.address(rva)
            )
        })?;
        let Some(entry) = [8, 4, 1]
            .into_iter()
            .find_map(|length| (lookup.read_code)(failure, length))
            .and_then(|(offset, bytes)| witness(lookup.base, failure, offset, bytes))
        else {
            return Ok(None);
        };
        witnesses.push(entry);
        witnesses.extend(ending.witnesses);
        Ok(Some(Cookie {
            check: rva,
            witnesses,
            failure: match (ending.imports, ending.own_exports) {
                (false, false) => {
                    format!(
                        "a cookie mismatch goes to 0x{at:x}, which ends in int 0x29 on every path"
                    )
                }
                (_, false) => format!(
                    "a cookie mismatch goes to 0x{at:x}, which ends the process on every path, assuming the named system imports it calls behave as documented"
                ),
                (_, true) => format!(
                    "a cookie mismatch goes to 0x{at:x}, which ends the process on every path, assuming the own exports it calls are the system routines they are named after"
                ),
            },
        }))
    }

    /// `__GSHandlerCheckCommon`: reads only, then exactly one transfer, to
    /// the cookie comparison, and the nonvolatile registers unchanged.
    fn cookie_helper(&mut self, rva: u64) -> Result<Option<Cookie>, String> {
        if let Some(known) = self.common.get(&rva) {
            return known.clone();
        }
        // A routine that is its own helper is not one.
        self.common.insert(rva, Ok(None));
        let checked = self.cookie_helper_uncached(rva);
        self.common.insert(rva, checked.clone());
        checked
    }

    fn cookie_helper_uncached(&mut self, rva: u64) -> Result<Option<Cookie>, String> {
        let Ok((explored, bytes)) = self.explore(rva) else {
            return Ok(None);
        };
        let Some(mut witnesses) = body_witnesses(self.lookup.base, &explored, bytes) else {
            return Ok(None);
        };
        let mut check = None;
        for path in &explored.paths {
            let [transfer] = path.transfers.as_slice() else {
                return Ok(None);
            };
            let Target::Direct(target) = transfer.target else {
                return Ok(None);
            };
            let balanced = match &path.exit {
                Exit::Return(_) => !transfer.tail,
                Exit::Tail => transfer.tail,
                Exit::FastFail | Exit::Trap => false,
            };
            if !balanced || !path.preserved || check.is_some_and(|known| known != target) {
                return Ok(None);
            }
            check = Some(target);
        }
        let Some(check) = check else {
            return Ok(None);
        };
        let Some(cookie) = self.cookie_check(check)? else {
            return Ok(None);
        };
        witnesses.extend(cookie.witnesses);
        Ok(Some(Cookie {
            check: cookie.check,
            witnesses,
            failure: cookie.failure,
        }))
    }

    fn handler(&mut self, rva: u64, depth: u8) -> Result<Identified, String> {
        if let Some(named) = self.named_routine(rva)? {
            return Ok(Identified {
                kind: named.kind,
                cookie: CookieRecord::None,
                provenance: format!("named by {}", named.described),
                name: Some(named.name),
                witnesses: named.witnesses,
                cookie_routines: None,
            });
        }
        let base = self.lookup.base;
        let (explored, bytes) = self.explore(rva).map_err(str::to_owned)?;
        let original = [0, 1, 2, 3].map(Value::Arg);
        let data = handler_data();
        let after_word = data.clone().offset(4);
        let after_scope = data
            .clone()
            .plus(Value::load(data.clone(), 32, false, 0).shifted(4))
            .offset(4);

        let mut witnesses = body_witnesses(base, &explored, bytes)
            .ok_or("the handler has no addressable original bytes")?;
        let mut cookie: Option<Cookie> = None;
        let mut helper = None;
        let mut record = None;
        let mut inner: Option<(Target, Named)> = None;
        for path in &explored.paths {
            let Path {
                transfers,
                exit,
                preserved,
            } = path;
            if !*preserved && *exit != Exit::FastFail {
                return Err("a path does not return the nonvolatile registers unchanged".to_owned());
            }
            let mut helper_seen = false;
            let mut delegated = false;
            for (ordinal, transfer) in transfers.iter().enumerate() {
                let last = ordinal + 1 == transfers.len();
                if delegated {
                    return Err("the handler transfers again after its delegate".to_owned());
                }
                if let (Target::Direct(target), false) = (transfer.target, transfer.tail) {
                    if let Some(proof) = self.cookie_helper(target)? {
                        if helper_seen
                            || transfer.arguments[0] != original[1]
                            || transfer.arguments[1] != original[3]
                        {
                            return Err(
                                "the cookie helper is not given the establisher frame and dispatcher context"
                                    .to_owned(),
                            );
                        }
                        let place = if transfer.arguments[2] == data {
                            CookieRecord::AtData
                        } else if transfer.arguments[2] == after_word {
                            CookieRecord::AfterWord
                        } else if transfer.arguments[2] == after_scope {
                            CookieRecord::AfterScopeTable
                        } else {
                            return Err(
                                "the cookie record address is not a known offset in the handler data"
                                    .to_owned(),
                            );
                        };
                        if record.is_some_and(|known| known != place) {
                            return Err("paths disagree on the cookie record address".to_owned());
                        }
                        record = Some(place);
                        helper_seen = true;
                        if cookie.is_none() {
                            helper = Some(target);
                        }
                        cookie.get_or_insert(proof);
                        continue;
                    }
                    if let Some(proof) = self.cookie_check(target)? {
                        // The cookie computation is inlined in the handler.
                        cookie.get_or_insert(proof);
                        continue;
                    }
                }
                let Some(named) = self.named(transfer.target)? else {
                    // A bare jump to another local routine: the handler is
                    // that routine.
                    if let (Target::Direct(target), true, true) =
                        (transfer.target, transfer.tail, transfers.len() == 1)
                        && explored.paths.len() == 1
                        && transfer.arguments == original
                        && depth < MAX_ALIAS_DEPTH
                    {
                        let mut aliased = self.handler(target, depth + 1)?;
                        witnesses.append(&mut aliased.witnesses);
                        aliased.witnesses = witnesses;
                        aliased.provenance = format!(
                            "a jump to 0x{:x}, which is {}",
                            base.wrapping_add(target),
                            aliased.provenance
                        );
                        return Ok(aliased);
                    }
                    return Err(match transfer.target {
                        Target::Direct(target) => format!(
                            "it transfers to 0x{:x}, which is neither a named runtime handler nor a stack-cookie check",
                            base.wrapping_add(target)
                        ),
                        Target::Slot(slot) => format!(
                            "it transfers through the slot at 0x{:x}, which is not a named runtime handler import",
                            base.wrapping_add(slot)
                        ),
                    });
                };
                let returns_result = match exit {
                    Exit::Tail => transfer.tail,
                    Exit::Return(Value::Returned(from)) => {
                        !transfer.tail && *from as usize == ordinal
                    }
                    _ => false,
                };
                if !last || transfer.arguments != original || !returns_result {
                    return Err(
                        "the named handler is not given the original arguments or its result is not returned"
                            .to_owned(),
                    );
                }
                if inner
                    .as_ref()
                    .is_some_and(|(known, _)| *known != transfer.target)
                {
                    return Err("paths delegate to different handlers".to_owned());
                }
                inner.get_or_insert((transfer.target, named));
                delegated = true;
            }
            let settled = delegated
                || matches!(exit, Exit::FastFail)
                || matches!(exit, Exit::Return(Value::Const(1)));
            if !settled {
                return Err(
                    "a path returns something other than ExceptionContinueSearch".to_owned(),
                );
            }
        }
        let checked = cookie.is_some();
        let cookie_routines = cookie.as_ref().map(|cookie| CookieRoutines {
            helper,
            check: cookie.check,
        });
        let mut checks = String::new();
        if let Some(cookie) = cookie {
            checks = format!("; {}", cookie.failure);
            witnesses.extend(cookie.witnesses);
        }
        let Some((_, named)) = inner else {
            return Ok(Identified {
                kind: if checked {
                    ScopeKind::GsCheck
                } else {
                    ScopeKind::ContinueSearch
                },
                cookie: match (checked, record) {
                    (false, _) => CookieRecord::None,
                    (true, None | Some(CookieRecord::AtData)) => CookieRecord::AtData,
                    (true, Some(_)) => {
                        return Err(
                            "a cookie-only handler reads its record past the handler data"
                                .to_owned(),
                        );
                    }
                },
                name: None,
                provenance: format!(
                    "identified by its code: every path returns ExceptionContinueSearch or ends in int 0x29 and stores nothing outside its frame{checks}"
                ),
                witnesses,
                cookie_routines,
            });
        };
        // A wrapper must tell where its cookie record is. A routine that only
        // forwards has none.
        let cookie = match (record, named.kind) {
            (None, _) if !checked => CookieRecord::None,
            (Some(CookieRecord::AfterScopeTable), ScopeKind::C) => CookieRecord::AfterScopeTable,
            (Some(CookieRecord::AfterWord), ScopeKind::Fh3 | ScopeKind::Fh4) => {
                CookieRecord::AfterWord
            }
            _ => {
                return Err(
                    "the cookie record address does not fit the delegate's handler data".to_owned(),
                );
            }
        };
        witnesses.extend(named.witnesses);
        Ok(Identified {
            kind: named.kind,
            cookie,
            provenance: format!(
                "a cookie wrapper, by its code, in front of {}{checks}",
                named.described
            ),
            name: Some(named.name),
            witnesses,
            cookie_routines,
        })
    }
}

/// Identify the language handler at `rva`, or say why it is not identified.
pub(super) fn identify(rva: u64, lookup: &Lookup<'_, '_>) -> Result<Identified, String> {
    Roles {
        lookup,
        cookie: BTreeMap::new(),
        common: BTreeMap::new(),
        endings: BTreeMap::new(),
        quiet: BTreeMap::new(),
        inert: BTreeMap::new(),
    }
    .handler(rva, 0)
}

#[cfg(test)]
mod tests {
    use super::super::handler_fixtures::*;
    use super::*;
    use crate::pe_metadata::PeString;

    /// A fixture's original bytes behind the readers `identify` uses.
    struct Loaded {
        base: u64,
        code: Vec<(u64, u64, Vec<u8>)>,
        data: Vec<(u64, u64, Vec<u8>)>,
        strings: BTreeMap<u64, Vec<u8>>,
        rows: BTreeMap<u64, u64>,
        writable: Vec<(u64, u64)>,
        imports: PeImportIndex,
        exports: BTreeMap<u64, PeExport>,
        module: Option<PeString>,
    }

    fn load(fixture: &Fixture) -> Loaded {
        let chunks = |rows: &[Bytes]| {
            rows.iter()
                .map(|row| (row.rva, row.file_offset, row.bytes.clone()))
                .collect()
        };
        let mut strings = BTreeMap::new();
        let mut imports = PeImportIndex::new();
        for row in &fixture.imports {
            strings.insert(row.name_file_offset, row.name.as_bytes().to_vec());
            strings.insert(row.library_file_offset, row.library.as_bytes().to_vec());
            let slot = fixture.image_base + row.slot_rva;
            imports.insert(
                slot,
                PeImportTarget {
                    slot_address: slot,
                    iat_file_offset: row.slot_file_offset,
                    descriptor_file_offset: row.descriptor_file_offset,
                    lookup_file_offset: row.lookup_file_offset,
                    library: PeString {
                        text: row.library.to_owned(),
                        file_offset: row.library_file_offset,
                    },
                    name: Some(PeString {
                        text: row.name.to_owned(),
                        file_offset: row.name_file_offset,
                    }),
                    ordinal: None,
                    table: PeImportTable::Ordinary,
                },
            );
        }
        let mut exports = BTreeMap::new();
        for row in &fixture.exports {
            strings.insert(row.name_file_offset, row.name.as_bytes().to_vec());
            exports.insert(
                row.rva,
                PeExport {
                    directory_file_offset: row.directory_file_offset,
                    ordinal: row.ordinal,
                    address_table_file_offset: row.address_table_file_offset,
                    name_pointer_file_offset: Some(row.name_pointer_file_offset),
                    name_ordinal_file_offset: Some(row.name_ordinal_file_offset),
                    name: Some(PeString {
                        text: row.name.to_owned(),
                        file_offset: row.name_file_offset,
                    }),
                    name_error: None,
                    target_rva: row.rva as u32,
                    target_address: None,
                    target_file_offset: Some(row.target_file_offset),
                    forwarder: None,
                },
            );
        }
        let module = fixture.module.map(|(text, file_offset)| {
            strings.insert(file_offset, text.as_bytes().to_vec());
            PeString {
                text: text.to_owned(),
                file_offset,
            }
        });
        Loaded {
            base: fixture.image_base,
            code: chunks(&fixture.code),
            data: chunks(&fixture.data),
            strings,
            rows: fixture.unwind_rows.iter().copied().collect(),
            writable: fixture.writable.to_vec(),
            imports,
            exports,
            module,
        }
    }

    /// Code written for a test: one executable chunk at RVA 0x1000, with
    /// writable data at 0x3000.
    fn written(code: &[(u64, &[u8])]) -> Loaded {
        let mut bytes = vec![0xcc_u8; 0x400];
        for (rva, body) in code {
            let at = (*rva - 0x1000) as usize;
            bytes[at..at + body.len()].copy_from_slice(body);
        }
        Loaded {
            base: 0x1_4000_0000,
            code: vec![(0x1000, 0x400, bytes)],
            data: Vec::new(),
            strings: BTreeMap::new(),
            rows: BTreeMap::new(),
            writable: vec![(0x3000, 0x1000)],
            imports: PeImportIndex::new(),
            exports: BTreeMap::new(),
            module: None,
        }
    }

    fn slice(chunks: &[(u64, u64, Vec<u8>)], rva: u64, length: u64) -> Option<(u64, &[u8])> {
        chunks.iter().find_map(|(start, offset, bytes)| {
            let from = rva.checked_sub(*start)?;
            let to = from.checked_add(length)?;
            Some((offset + from, bytes.get(from as usize..to as usize)?))
        })
    }

    fn identify_in(image: &Loaded, rva: u64) -> Result<Identified, String> {
        let read_code = |rva, length| slice(&image.code, rva, length);
        let read_data = |rva, length| slice(&image.data, rva, length);
        let read_file = |offset: u64, length: u64| {
            let bytes = image.strings.get(&offset)?;
            Some((0, bytes.get(..length as usize)?))
        };
        let unwind_end = |rva: u64| image.rows.get(&rva).copied();
        let writable = |rva: u64, size: u64| {
            image
                .writable
                .iter()
                .any(|(start, length)| rva >= *start && rva + size <= start + length)
        };
        identify(
            rva,
            &Lookup {
                base: image.base,
                read_code: &read_code,
                read_data: &read_data,
                read_file: &read_file,
                unwind_end: &unwind_end,
                writable: &writable,
                imports: &image.imports,
                exports: &image.exports,
                module: image.module.as_ref(),
            },
        )
    }

    fn patch(image: &mut Loaded, rva: u64, bytes: &[u8]) {
        let (start, _, code) = image
            .code
            .iter_mut()
            .find(|(start, _, code)| (*start..*start + code.len() as u64).contains(&rva))
            .unwrap();
        let at = (rva - *start) as usize;
        code[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn patched(fixture: &Fixture, rva: u64, bytes: &[u8]) -> Loaded {
        let mut image = load(fixture);
        patch(&mut image, rva, bytes);
        image
    }

    fn summary(found: &Identified) -> (ScopeKind, CookieRecord, Option<(&str, &str, &str)>) {
        (
            found.kind,
            found.cookie,
            found
                .name
                .as_ref()
                .map(|name| (name.source, name.library.as_str(), name.name.as_str())),
        )
    }

    const BY_CODE: &str = "identified by its code: every path returns ExceptionContinueSearch or ends in int 0x29 and stores nothing outside its frame";
    const IMPORTS_ASSUMED: &str = "which ends the process on every path, assuming the named system imports it calls behave as documented";

    #[test]
    fn cookie_handler_with_import_report_selects_no_continuation() {
        let mut image = load(&import_handlers());
        let found = identify_in(&image, COOKIE_HANDLER).unwrap();
        assert_eq!(
            summary(&found),
            (ScopeKind::GsCheck, CookieRecord::AtData, None)
        );
        // What the identification rests on goes with it.
        assert_eq!(
            found.provenance,
            format!(
                "{BY_CODE}; a cookie mismatch goes to 0x{:x}, {IMPORTS_ASSUMED}",
                IMAGE_BASE + IMPORT_FAILURE
            )
        );
        // The handler, __GSHandlerCheckCommon, __security_check_cookie and
        // the entry of the failure routine, each at its original offset.
        let places: Vec<_> = found
            .witnesses
            .iter()
            .map(|row| (row.address, row.file_offset, row.bytes.len()))
            .collect();
        let fixture = import_handlers();
        for (place, rva) in
            places[..4]
                .iter()
                .zip([COOKIE_HANDLER, COMMON, COOKIE_COMPARE, IMPORT_FAILURE])
        {
            let source = fixture.code.iter().find(|chunk| chunk.rva == rva).unwrap();
            assert_eq!(place.0, IMAGE_BASE + rva);
            assert_eq!(place.1, source.file_offset);
            assert_eq!(
                place.2,
                if rva == IMPORT_FAILURE {
                    8
                } else {
                    source.bytes.len()
                }
            );
        }
        // Then the import the failure routine ends the process through: its
        // slot, its name and its library, as original bytes.
        assert_eq!(found.witnesses.len(), 7);
        assert_eq!(found.witnesses[4].bytes.len(), 8);
        assert_eq!(found.witnesses[5].bytes, b"TerminateProcess");
        assert!(is_system_module(
            std::str::from_utf8(&found.witnesses[6].bytes).unwrap()
        ));

        // mov eax,1 -> mov eax,0: the handler would continue execution.
        patch(&mut image, COOKIE_HANDLER + 19, &[0xb8, 0, 0, 0, 0]);
        assert_eq!(
            identify_in(&image, COOKIE_HANDLER).unwrap_err(),
            "a path returns something other than ExceptionContinueSearch"
        );
        // A cookie that is not in writable data is not the security cookie.
        let mut image = load(&import_handlers());
        image.writable.clear();
        assert!(
            identify_in(&image, COOKIE_HANDLER)
                .unwrap_err()
                .starts_with(&format!(
                    "it transfers to 0x{:x}, which is neither",
                    IMAGE_BASE + COMMON
                ))
        );
        // The helper must be handed the handler data itself: mov r8,[r9+0x38]
        // -> mov r8,[r9+0x30].
        let image = patched(&import_handlers(), COOKIE_HANDLER + 6, &[0x30]);
        assert_eq!(
            identify_in(&image, COOKIE_HANDLER).unwrap_err(),
            "the cookie record address is not a known offset in the handler data"
        );
    }

    /// Finding 3 of the batch 9 review: any `cmp rcx,[rip+writable]; jne X;
    /// ret` counted as a cookie check and X was never looked at.
    #[test]
    fn a_cookie_failure_routine_must_end_the_process_on_every_path() {
        // handler: sub rsp,0x28; call check; mov eax,1; add rsp,0x28; ret
        // check:   cmp rcx,[rip+0x3000]; jne +1; ret; jmp X
        let handler: &[u8] = &[
            0x48, 0x83, 0xec, 0x28, 0xe8, 0x17, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00,
            0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        let check: &[u8] = &[
            0x48, 0x3b, 0x0d, 0xd9, 0x1f, 0x00, 0x00, 0x75, 0x01, 0xc3, 0xe9, 0x11, 0x00, 0x00,
            0x00,
        ];
        // X returns to the check's caller: xor eax,eax; ret. It could as well
        // unwind into the owner first.
        let image = written(&[
            (0x1000, handler),
            (0x1020, check),
            (0x1040, &[0x33, 0xc0, 0xc3]),
        ]);
        assert_eq!(
            identify_in(&image, 0x1000).unwrap_err(),
            "the stack-cookie check at 0x140001020 jumps on a mismatch to 0x140001040, which is not shown to end the process: a path of the routine at 0x140001040 returns or jumps away without ending the process"
        );
        // X calls something unknown and then fast-fails.
        // sub rsp,0x28; call 0x1080; mov ecx,2; int 0x29
        let caller: &[u8] = &[
            0x48, 0x83, 0xec, 0x28, 0xe8, 0x37, 0x00, 0x00, 0x00, 0xb9, 0x02, 0x00, 0x00, 0x00,
            0xcd, 0x29,
        ];
        // 0x1080: mov [rcx],rdx; ret writes through a pointer.
        let image = written(&[
            (0x1000, handler),
            (0x1020, check),
            (0x1040, caller),
            (0x1080, &[0x48, 0x89, 0x11, 0xc3]),
        ]);
        assert!(identify_in(&image, 0x1000).unwrap_err().contains(
            "transfers to 0x140001080, which neither ends the process nor is a quiet helper"
        ),);
        // X fast-fails: mov ecx,2; int 0x29. Nothing is assumed.
        let image = written(&[
            (0x1000, handler),
            (0x1020, check),
            (0x1040, &[0xb9, 0x02, 0x00, 0x00, 0x00, 0xcd, 0x29]),
        ]);
        let found = identify_in(&image, 0x1000).unwrap();
        assert_eq!(
            summary(&found),
            (ScopeKind::GsCheck, CookieRecord::AtData, None)
        );
        assert_eq!(
            found.provenance,
            format!(
                "{BY_CODE}; a cookie mismatch goes to 0x140001040, which ends in int 0x29 on every path"
            )
        );

        // Removing the terminating import lets the report return.
        let image = patched(&import_handlers(), IMPORT_FAILURE + 16, &[0x90; 6]);
        assert!(identify_in(&image, COOKIE_HANDLER).unwrap_err().ends_with(
            &format!("a path of the routine at 0x{:x} returns or jumps away without ending the process", IMAGE_BASE + IMPORT_FAILURE)
        ),);
        // Give the report an invalid placeholder instead of its synthetic
        // current-process handle.
        let image = patched(
            &import_handlers(),
            IMPORT_FAILURE + 9,
            &[0x31, 0xc9, 0x90, 0x90, 0x90, 0x90, 0x90],
        );
        assert!(
            identify_in(&image, COOKIE_HANDLER)
                .unwrap_err()
                .contains("calls TerminateProcess on something other than the current process"),
        );
        // Turn the quiet frame store into a pointer store.
        let image = patched(&import_handlers(), QUIET + 4, &[0x89, 0x41, 8, 0x90]);
        assert!(
            identify_in(&image, COOKIE_HANDLER)
                .unwrap_err()
                .contains(&format!(
                    "transfers to 0x{:x}, which neither ends the process nor is a quiet helper",
                    IMAGE_BASE + QUIET
                )),
        );
        // TerminateProcess imported from a library that is not a system
        // module is any routine.
        let mut image = load(&import_handlers());
        image.imports.update_all(|import| {
            if import
                .name
                .as_ref()
                .is_some_and(|name| name.text == "TerminateProcess")
            {
                import.library.text = "arbitrary.dll".to_owned();
            }
        });
        assert!(
            identify_in(&image, COOKIE_HANDLER)
                .unwrap_err()
                .contains("which is not a named system import of a failure report"),
        );
    }

    /// Finding 6 of the batch 9 review: a cookie routine that changes a
    /// nonvolatile register changes what the wrapper hands to its delegate.
    #[test]
    fn cookie_routines_must_return_the_nonvolatile_registers_unchanged() {
        // Replace the helper's volatile register with a nonvolatile one.
        let image = patched(&import_handlers(), COMMON, &[0x48, 0x8b, 0xfa]);
        assert!(
            identify_in(&image, C_WRAPPER)
                .unwrap_err()
                .starts_with(&format!(
                    "it transfers to 0x{:x}, which is neither",
                    IMAGE_BASE + COMMON
                ))
        );
        let image = patched(&import_handlers(), COOKIE_COMPARE + 14, &[0x48, 0x8b, 0xd9]);
        assert!(
            identify_in(&image, C_WRAPPER)
                .unwrap_err()
                .starts_with(&format!(
                    "it transfers to 0x{:x}, which is neither",
                    IMAGE_BASE + COMMON
                ))
        );
        // A handler that leaves RBX changed itself.
        // xor ebx,ebx; mov eax,1; ret
        let image = written(&[(0x1000, &[0x33, 0xdb, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3])]);
        assert_eq!(
            identify_in(&image, 0x1000).unwrap_err(),
            "a path does not return the nonvolatile registers unchanged"
        );
    }

    #[test]
    fn cookie_wrappers_name_their_delegate_and_the_cookie_record() {
        let mut image = load(&import_handlers());
        let wrapper = identify_in(&image, FH4_WRAPPER).unwrap();
        assert_eq!(
            summary(&wrapper),
            (
                ScopeKind::Fh4,
                CookieRecord::AfterWord,
                Some((
                    "import",
                    "api-ms-win-crt-private-l1-1-0.dll",
                    "__CxxFrameHandler4"
                ))
            )
        );
        let name = wrapper.name.as_ref().unwrap();
        let fixture = import_handlers();
        let row = fixture
            .imports
            .iter()
            .find(|row| row.name == "__CxxFrameHandler4")
            .unwrap();
        assert_eq!(name.slot_address, Some(0x180000000 + row.slot_rva));
        assert_eq!(name.slot_file_offset, Some(row.slot_file_offset));
        assert_eq!(name.name_file_offset, row.name_file_offset);
        assert_eq!(name.library_file_offset, row.library_file_offset);
        assert_eq!(
            wrapper.provenance,
            format!(
                "a cookie wrapper, by its code, in front of the import {RUNTIME}!__CxxFrameHandler4, slot 0x{:x} (observed metadata; its code is in that module and is not examined); a cookie mismatch goes to 0x{:x}, {IMPORTS_ASSUMED}",
                IMAGE_BASE + row.slot_rva,
                IMAGE_BASE + IMPORT_FAILURE
            )
        );
        // The delegate's name and library are witnesses with their original
        // bytes.
        let texts: Vec<&[u8]> = wrapper
            .witnesses
            .iter()
            .map(|row| row.bytes.as_slice())
            .collect();
        assert!(texts.contains(&b"__CxxFrameHandler4".as_slice()));
        assert!(texts.contains(&b"api-ms-win-crt-private-l1-1-0.dll".as_slice()));

        // The C wrapper derives its record position from the scope table.
        assert_eq!(
            summary(&identify_in(&image, C_WRAPPER).unwrap()),
            (
                ScopeKind::C,
                CookieRecord::AfterScopeTable,
                Some((
                    "import",
                    "api-ms-win-crt-private-l1-1-0.dll",
                    "__C_specific_handler"
                ))
            )
        );

        // Change the cookie record offset from 4 to 8.
        patch(&mut image, FH4_WRAPPER + 37, &[0x08]);
        assert_eq!(
            identify_in(&image, FH4_WRAPPER).unwrap_err(),
            "the cookie record address is not a known offset in the handler data"
        );
        // Restore the original second argument in the fourth position.
        let image = patched(&import_handlers(), FH4_WRAPPER + 62, &[0x30]);
        assert_eq!(
            identify_in(&image, FH4_WRAPPER).unwrap_err(),
            "the named handler is not given the original arguments or its result is not returned"
        );
        // The same thunk into a library that is not a runtime module.
        let mut image = load(&import_handlers());
        image.imports.update_all(|import| {
            if import.library.text.starts_with("api-ms-win-crt-private") {
                import.library.text = "arbitrary.dll".to_owned();
            }
        });
        assert!(
            identify_in(&image, FH4_WRAPPER)
                .unwrap_err()
                .starts_with(&format!(
                    "it transfers to 0x{:x}, which is neither",
                    IMAGE_BASE + FH4_THUNK
                ))
        );
    }

    #[test]
    fn import_thunks_are_identified_by_their_import_record() {
        let image = load(&import_handlers());
        for (rva, kind, name) in [
            (FH4_THUNK, ScopeKind::Fh4, "__CxxFrameHandler4"),
            (C_THUNK, ScopeKind::C, "__C_specific_handler"),
            (FH3_THUNK, ScopeKind::Fh3, "__CxxFrameHandler3"),
        ] {
            let found = identify_in(&image, rva).unwrap();
            assert_eq!(
                summary(&found),
                (
                    kind,
                    CookieRecord::None,
                    Some(("import", "api-ms-win-crt-private-l1-1-0.dll", name))
                )
            );
            // Thunk, slot, name, library.
            assert_eq!(found.witnesses.len(), 4);
            assert_eq!(found.witnesses[0].bytes[..2], [0xff, 0x25]);
            assert_eq!(found.witnesses[1].bytes.len(), 8);
            // The text says it is a name from the import table and no more.
            assert!(found.provenance.starts_with(&format!(
                "named by the import api-ms-win-crt-private-l1-1-0.dll!{name}, slot 0x"
            )));
            assert!(
                found.provenance.ends_with(
                    "(observed metadata; its code is in that module and is not examined)"
                )
            );
        }
    }

    #[test]
    fn routines_with_synthetic_export_metadata_are_classified_by_their_shape() {
        let fixture = export_handlers();
        let image = load(&fixture);
        let check = identify_in(&image, EXPORT_CHECK_HANDLER).unwrap();
        assert_eq!(
            summary(&check),
            (ScopeKind::GsCheck, CookieRecord::AtData, None)
        );
        assert_eq!(
            check.provenance,
            format!(
                "{BY_CODE}; a cookie mismatch goes to 0x{:x}, which ends the process on every path, assuming the own exports it calls are the system routines they are named after",
                IMAGE_BASE + EXPORT_FAILURE
            )
        );
        let export = identify_in(&image, DISPATCHER).unwrap();
        assert_eq!(
            summary(&export),
            (
                ScopeKind::C,
                CookieRecord::None,
                Some(("export", "ntdll.dll", "__C_specific_handler"))
            )
        );
        let name = export.name.as_ref().unwrap();
        let row = &fixture.exports[0];
        assert_eq!(name.ordinal, Some(row.ordinal));
        assert_eq!(
            name.address_table_file_offset,
            Some(row.address_table_file_offset)
        );
        assert_eq!(
            summary(&identify_in(&image, EXPORT_WRAPPER).unwrap()),
            (
                ScopeKind::C,
                CookieRecord::AfterScopeTable,
                Some(("export", "ntdll.dll", "__C_specific_handler"))
            )
        );
        for rva in [CONTINUE_SEARCH, FAST_FAIL] {
            let image = if rva == FAST_FAIL {
                load(&import_handlers())
            } else {
                load(&fixture)
            };
            let found = identify_in(&image, rva).unwrap();
            assert_eq!(
                summary(&found),
                (ScopeKind::ContinueSearch, CookieRecord::None, None)
            );
            assert_eq!(found.provenance, BY_CODE);
        }
        assert_eq!(
            identify_in(&image, INVALID_STORE).unwrap_err(),
            "the routine writes memory outside its own frame"
        );

        let mut without_module = image;
        without_module.module = None;
        assert!(identify_in(&without_module, DISPATCHER).is_err());
        assert!(identify_in(&without_module, EXPORT_WRAPPER).is_err());
        assert!(
            identify_in(&without_module, EXPORT_CHECK_HANDLER)
                .unwrap_err()
                .contains("which is not shown to end the process")
        );
        let wrong_register = patched(&fixture, TERMINATE_EXPORT, &[0x4c, 0x8b, 0xd9]);
        assert!(
            identify_in(&wrong_register, EXPORT_CHECK_HANDLER)
                .unwrap_err()
                .contains("which is not shown to end the process")
        );
    }

    #[test]
    fn a_self_named_export_is_accepted_only_with_the_dispatchers_shape() {
        let fixture = export_handlers();
        let image = load(&fixture);
        let export = identify_in(&image, DISPATCHER).unwrap();
        assert_eq!(
            export.provenance,
            format!(
                "named by this image's own export ntdll.dll!__C_specific_handler #{} (a name the loader does not check), whose code has the dispatcher's shape, which is not a proof (calls RtlUnwindEx by name, 2 computed calls with unproved targets)",
                fixture.exports[0].ordinal
            )
        );

        let returns = patched(&fixture, DISPATCHER, &[0xb8, 1, 0, 0, 0, 0xc3]);
        assert!(
            identify_in(&returns, DISPATCHER)
                .unwrap_err()
                .ends_with("it never calls RtlUnwindEx by name")
        );
        let no_unwinder = patched(
            &fixture,
            DISPATCHER + 9,
            &relative(DISPATCHER + 9, &[0xe8], INERT),
        );
        assert!(
            identify_in(&no_unwinder, DISPATCHER)
                .unwrap_err()
                .ends_with("it never calls RtlUnwindEx by name")
        );
        let wrong_store = patched(&fixture, DISPATCHER + 21, &[0x40]);
        assert!(
            identify_in(&wrong_store, DISPATCHER)
                .unwrap_err()
                .ends_with("it writes 4 bytes through a pointer at displacement 0x40, which is not the dispatcher context's scope index")
        );
        let noisy = patched(
            &fixture,
            DISPATCHER + 4,
            &relative(DISPATCHER + 4, &[0xe8], NOISY),
        );
        assert!(
            identify_in(&noisy, DISPATCHER)
                .unwrap_err()
                .ends_with(&format!("it transfers to 0x{:x}, which is not the unwinder, a stack-cookie check or a routine without other transfers", IMAGE_BASE + NOISY))
        );
        assert!(identify_in(&noisy, EXPORT_WRAPPER).is_err());

        let mut image = image;
        image.module.as_mut().unwrap().text = "msvcrt.dll".to_owned();
        image
            .exports
            .get_mut(&DISPATCHER)
            .unwrap()
            .name
            .as_mut()
            .unwrap()
            .text = "__CxxFrameHandler3".to_owned();
        assert_eq!(
            identify_in(&image, DISPATCHER).unwrap_err(),
            format!(
                "it is this image's own export msvcrt.dll!__CxxFrameHandler3 #{} (a name the loader does not check); a self-named export is accepted only for __C_specific_handler, after a scan of its code",
                fixture.exports[0].ordinal
            )
        );
    }

    /// PR #65: a slot that the import table does not list is a pointer in
    /// the image's data only when all of the table was read.
    #[test]
    fn a_dispatcher_that_calls_through_an_unread_import_slot_is_refused() {
        const POINTER: u64 = 0x91_0000;
        // `call rax; call rdx; mov [r9+0x48], eax` becomes a call through
        // the slot; the function's end stays.
        let call = DISPATCHER + 16;
        let mut bytes = vec![0x66, 0x90];
        bytes.extend(relative(call, &[0xff, 0x15], POINTER));
        bytes.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]);
        let mut image = patched(&export_handlers(), call - 2, &bytes);
        image.data.push((POINTER, POINTER, vec![0; 8]));
        identify_in(&image, DISPATCHER).unwrap();
        image.imports.mark_incomplete("a reason");
        assert!(
            identify_in(&image, DISPATCHER)
                .unwrap_err()
                .ends_with("which is not in the readable part of the import table")
        );
    }

    /// Security review 2-H1: the leaves the dispatcher calls may each jump
    /// to another leaf. A chain of them is followed a few routines deep and
    /// then refused, so a long one cannot use up the stack.
    #[test]
    fn a_long_chain_of_leaves_behind_a_self_named_export_is_refused() {
        const CHAIN: u64 = 0x90_0000;
        let fixture = export_handlers();
        let chained = |links: u64| {
            let mut image = patched(
                &fixture,
                DISPATCHER + 4,
                &relative(DISPATCHER + 4, &[0xe8], CHAIN),
            );
            // `jmp $+5` repeated, each a leaf of its own without an unwind
            // row, and a last jump to the leaf the fixture's dispatcher
            // calls.
            let mut bytes = Vec::with_capacity(5 * links as usize);
            for _ in 1..links {
                bytes.extend([0xe9, 0, 0, 0, 0]);
            }
            let last = CHAIN + 5 * (links - 1);
            bytes.extend(relative(last, &[0xe9], INERT));
            // Room for the reader's shortest look at a leaf.
            bytes.extend([0xcc; 16]);
            image.code.push((CHAIN, CHAIN, bytes));
            image
        };
        // A short chain is accepted as before.
        for links in [1, 2, u64::from(MAX_INERT_DEPTH)] {
            identify_in(&chained(links), DISPATCHER)
                .unwrap_or_else(|reason| panic!("{links} links: {reason}"));
        }
        let refused = format!(
            "it transfers to 0x{:x}, which is not the unwinder, a stack-cookie check or a routine without other transfers",
            IMAGE_BASE + CHAIN
        );
        for links in [u64::from(MAX_INERT_DEPTH) + 1, 64, 200_000] {
            let reason = identify_in(&chained(links), DISPATCHER).unwrap_err();
            assert!(reason.ends_with(&refused), "{links} links: {reason}");
        }
    }

    /// A handler identified by its code says which routines its cookie
    /// check goes through: the helper it calls with the establisher frame,
    /// the dispatcher context and its record, and the comparison. A
    /// handler that is not identified, or is named by an import, names
    /// none.
    #[test]
    fn identified_cookie_handlers_name_their_helper_and_comparison() {
        let image = load(&import_handlers());
        let routines = |rva| identify_in(&image, rva).unwrap().cookie_routines;
        let common = Some(CookieRoutines {
            helper: Some(COMMON),
            check: COOKIE_COMPARE,
        });
        assert_eq!(routines(COOKIE_HANDLER), common);
        // The wrappers in front of the FH4, C and FH3 handlers hand their
        // record to the same helper.
        assert_eq!(routines(FH4_WRAPPER), common);
        assert_eq!(routines(C_WRAPPER), common);
        assert_eq!(routines(FH3_WRAPPER), common);
        // A handler with its own helper, and one that computes the cookie
        // itself and has none.
        assert_eq!(
            routines(CALL_HELPER_HANDLER),
            Some(CookieRoutines {
                helper: Some(CALL_HELPER),
                check: FAST_FAIL_COMPARE,
            })
        );
        assert_eq!(
            routines(INLINE_HANDLER),
            Some(CookieRoutines {
                helper: None,
                check: FAST_FAIL_COMPARE,
            })
        );
        // The comparison's global must be writable data: without that the
        // handler is not identified and nothing is named after it.
        let mut refused = load(&import_handlers());
        refused.writable.clear();
        assert!(identify_in(&refused, COOKIE_HANDLER).is_err());
        // A helper that is not handed the handler data is no helper.
        let refused = patched(&import_handlers(), COOKIE_HANDLER + 6, &[0x30]);
        assert!(identify_in(&refused, COOKIE_HANDLER).is_err());
    }

    #[test]
    fn balanced_call_tail_and_inline_shapes_are_accepted() {
        let image = load(&import_handlers());
        for rva in [CALL_HELPER_HANDLER, INLINE_HANDLER] {
            let found = identify_in(&image, rva).unwrap();
            assert_eq!(
                summary(&found),
                (ScopeKind::GsCheck, CookieRecord::AtData, None)
            );
            assert_eq!(
                found.provenance,
                format!(
                    "{BY_CODE}; a cookie mismatch goes to 0x{:x}, which ends in int 0x29 on every path",
                    IMAGE_BASE + FAST_FAIL
                )
            );
        }
        for (rva, kind, record, name) in [
            (
                FH4_WRAPPER,
                ScopeKind::Fh4,
                CookieRecord::AfterWord,
                "__CxxFrameHandler4",
            ),
            (
                C_WRAPPER,
                ScopeKind::C,
                CookieRecord::AfterScopeTable,
                "__C_specific_handler",
            ),
            (
                FH3_WRAPPER,
                ScopeKind::Fh3,
                CookieRecord::AfterWord,
                "__CxxFrameHandler3",
            ),
        ] {
            let found = identify_in(&image, rva).unwrap();
            assert_eq!(
                summary(&found),
                (kind, record, Some(("import", RUNTIME, name)))
            );
        }
    }

    /// A stored graph warning holds at most 512 bytes, and the text is one.
    #[test]
    fn each_synthetic_handler_provenance_fits_a_stored_warning() {
        for (fixture, handlers) in [
            (
                import_handlers(),
                &[
                    COOKIE_HANDLER,
                    FH4_WRAPPER,
                    C_WRAPPER,
                    FH3_WRAPPER,
                    FH4_THUNK,
                    INLINE_HANDLER,
                    CALL_HELPER_HANDLER,
                ][..],
            ),
            (
                export_handlers(),
                &[
                    EXPORT_CHECK_HANDLER,
                    DISPATCHER,
                    EXPORT_WRAPPER,
                    CONTINUE_SEARCH,
                ],
            ),
        ] {
            let image = load(&fixture);
            for &rva in handlers {
                let found = identify_in(&image, rva).unwrap();
                assert!(found.provenance.len() <= 440, "{}", found.provenance);
                for witness in found.witnesses {
                    if let Some(rva) = witness.address.checked_sub(image.base) {
                        let size = witness.bytes.len() as u64;
                        let (offset, original) = slice(&image.code, rva, size)
                            .or_else(|| slice(&image.data, rva, size))
                            .expect("witness maps to original synthetic bytes");
                        assert_eq!(witness.file_offset, offset);
                        assert_eq!(witness.bytes, original);
                    } else {
                        assert_eq!(witness.address, 0);
                        assert_eq!(witness.bytes, image.strings[&witness.file_offset]);
                    }
                }
            }
        }
    }

    #[test]
    fn runtime_and_system_modules_are_explicit_lists() {
        for name in [
            "ntdll.dll",
            "NTDLL.DLL",
            "ntoskrnl.exe",
            "KERNEL32.dll",
            "msvcrt.dll",
            "ucrtbase.dll",
            "api-ms-win-crt-private-l1-1-0.dll",
            "VCRUNTIME140.dll",
            "VCRUNTIME140_1.dll",
            "vcruntime140d.dll",
            "vcruntime140_1d.dll",
            "msvcr120.dll",
            "msvcr90.dll",
            "msvcr120_clr0400.dll",
        ] {
            assert!(is_runtime_module(name), "{name}");
        }
        for name in [
            "arbitrary.dll",
            "vcruntime.dll",
            "vcruntime140_2.dll",
            "msvcrx.dll",
            "msvcr.dll",
            "msvcp140.dll",
            "ntdll.dll.mui",
            "api-ms-win-crt-runtime-l1-1-0.dll",
        ] {
            assert!(!is_runtime_module(name), "{name}");
        }
        for name in [
            "ntdll.dll",
            "KERNEL32.dll",
            "kernelbase.dll",
            "ntoskrnl.exe",
            "api-ms-win-core-processthreads-l1-1-0.dll",
            "API-MS-Win-Core-Errorhandling-L1-1-0.dll",
        ] {
            assert!(is_system_module(name), "{name}");
        }
        for name in [
            "arbitrary.dll",
            "msvcrt.dll",
            "api-ms-win-crt-private-l1-1-0.dll",
            "api-ms-win-core-x",
            "xapi-ms-win-core-processthreads-l1-1-0.dll",
        ] {
            assert!(!is_system_module(name), "{name}");
        }
        assert_eq!(kind_of_name("__C_specific_handler"), Some(ScopeKind::C));
        assert_eq!(kind_of_name("__CxxFrameHandler3"), Some(ScopeKind::Fh3));
        assert_eq!(kind_of_name("__CxxFrameHandler4"), Some(ScopeKind::Fh4));
        assert_eq!(kind_of_name("__GSHandlerCheck"), None);
        assert_eq!(kind_of_name("_except_handler3"), None);
        assert!(is_unwinder_name("RtlUnwindEx") && !is_unwinder_name("RtlUnwindExx"));
        assert!(is_report_name("TerminateProcess") && !is_report_name("ExitProcess"));
    }
}
