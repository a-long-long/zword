//! What `inspect` says of a Vita file: its headers, and for an unencrypted
//! module its information, libraries and a page of its imports and exports.

use std::path::Path;

use anyhow::Result;
use serde::Serialize;

use super::container::{ElfHeader, Headers, ProgramHeader, SelfHeader};
use super::layout::{Module, undeclared_float_convention};
use super::module::{Direction, Library, Linked, LinkedKind, ModuleInfo};
use super::relocations::TypeCount;
use super::{Kind, MAX_INPUT_BYTES};

#[derive(Debug, Clone, Serialize)]
pub struct Page {
    pub container: &'static str,
    /// `laid_out_on_analysis`: zword analyzes the module's derived image
    /// from a store. `partial`: so it does, but not every relocation or
    /// table row could be used (see `gaps`). `unsupported`: recognized and
    /// not loaded (an encrypted SELF). `malformed`: the headers or segments
    /// contradict the file.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_header: Option<SelfHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf: Option<ElfHeader>,
    pub program_headers: Vec<ProgramHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<ModuleSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<ModuleInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_start: Option<CodeEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_stop: Option<CodeEntry>,
    /// The segments were moved: the addresses here are not the ones of the
    /// program headers.
    pub rebased: bool,
    pub relocations: Relocations,
    pub total_libraries: usize,
    pub total_imports: usize,
    pub total_exports: usize,
    /// The page applies to `libraries` and `symbols` alike; symbols are the
    /// imports, then the exports, in table order.
    pub offset: usize,
    pub libraries: Vec<Library>,
    pub symbols: Vec<Symbol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    /// How functions pass floating-point values: `declared`, or
    /// `assumed_vfp_registers` when the ELF flags do not say, as in every
    /// module of the usual toolchain.
    pub float_convention: &'static str,
    pub gaps: Vec<String>,
}

/// A function address and its instruction set, `arm` or `thumb`.
#[derive(Debug, Clone, Serialize)]
pub struct CodeEntry {
    pub address: u32,
    pub mode: &'static str,
}

fn code_entry(pointer: u32) -> CodeEntry {
    CodeEntry {
        address: pointer & !1,
        mode: mode(pointer),
    }
}

fn mode(pointer: u32) -> &'static str {
    if pointer & 1 == 1 { "thumb" } else { "arm" }
}

#[derive(Debug, Clone, Serialize)]
pub struct Relocations {
    pub tables: usize,
    pub short_entries: u64,
    pub long_entries: u64,
    pub applied: u64,
    pub unapplied: u64,
    /// Relocations whose site in the file already holds the value they give
    /// at the addresses of the program headers.
    pub sites_already_linked: u64,
    /// Relocations refused because the file holds another value there.
    pub contradicted: u64,
    pub types: Vec<TypeCount>,
}

/// An imported or exported function or variable.
#[derive(Debug, Clone, Serialize)]
pub struct Symbol {
    pub direction: Direction,
    pub kind: LinkedKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    pub library_nid: String,
    pub nid: String,
    /// The name zword gives it: library and NID, or the format's own name
    /// of a main export.
    pub name: String,
    /// The function, variable or import stub. For an imported variable the
    /// address zword gives it, which the module does not have; none when it
    /// could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<u32>,
    /// The laid-out image does not have it at that address (see `gaps`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub left_out: bool,
    /// For an imported variable, the address of the module's list of the
    /// places that use it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_list: Option<String>,
    /// `arm` or `thumb`, from bit 0 of the table entry; functions only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
}

fn symbol(libraries: &[Library], linked: &Linked) -> Symbol {
    let library = &libraries[linked.library];
    let function = linked.kind == LinkedKind::Function;
    let imported = !function && library.direction == Direction::Import;
    Symbol {
        direction: library.direction,
        kind: linked.kind,
        library: library.name.clone(),
        library_nid: format!("0x{:08X}", library.nid),
        nid: format!("0x{:08X}", linked.nid),
        name: library.symbol_name(linked.nid),
        address: if imported {
            linked.placed
        } else {
            Some(linked.address & !u32::from(function))
        },
        left_out: linked.placed.is_none(),
        use_list: imported.then(|| format!("0x{:x}", linked.address)),
        mode: function.then_some(mode(linked.address)),
    }
}

fn summary(module: &Module, offset: usize, limit: usize) -> ModuleSummary {
    let tables = &module.tables;
    let all = tables.imports.iter().chain(&tables.exports);
    let total = tables.imports.len() + tables.exports.len();
    let end = offset.saturating_add(limit);
    let longest = total.max(tables.libraries.len());
    let relocations = &module.relocations;
    let entry = |which: fn(&ModuleInfo) -> Option<u32>| {
        tables.info.as_ref().and_then(which).map(code_entry)
    };
    ModuleSummary {
        module_start: entry(|info| info.module_start),
        module_stop: entry(|info| info.module_stop),
        info: tables.info.clone(),
        rebased: module.rebased,
        relocations: Relocations {
            tables: relocations.tables,
            short_entries: relocations.short_entries,
            long_entries: relocations.long_entries,
            applied: relocations.applied,
            unapplied: relocations.unapplied,
            sites_already_linked: relocations.already_linked,
            contradicted: relocations.contradicted,
            types: relocations.types(),
        },
        total_libraries: tables.libraries.len(),
        total_imports: tables.imports.len(),
        total_exports: tables.exports.len(),
        offset,
        libraries: tables
            .libraries
            .iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect(),
        symbols: all
            .skip(offset)
            .take(limit)
            .map(|linked| symbol(&tables.libraries, linked))
            .collect(),
        next_offset: (limit != 0 && end < longest).then_some(end),
        float_convention: if undeclared_float_convention(module.headers.elf.flags) {
            "assumed_vfp_registers"
        } else {
            "declared"
        },
        gaps: relocations
            .broken
            .iter()
            .chain(&relocations.examples)
            .chain(&tables.gaps)
            .chain(&module.notes)
            .cloned()
            .collect(),
    }
}

/// Inspect the Vita file at `path`; `None` when it is not one.
pub fn inspect(path: &Path, offset: usize, limit: usize) -> Result<Option<Page>> {
    let Some(kind) = super::probe_file(path)? else {
        return Ok(None);
    };
    let mut page = Page {
        container: match kind {
            Kind::SelfFile => "self",
            Kind::Elf => "sce_elf",
        },
        status: "unsupported",
        reason: None,
        encrypted: false,
        self_header: None,
        elf: None,
        program_headers: Vec::new(),
        module: None,
    };
    let length = std::fs::metadata(path)?.len();
    if length > MAX_INPUT_BYTES {
        page.reason = Some(format!(
            "the file is {length} bytes; zword reads PlayStation Vita modules of at most {} MiB",
            MAX_INPUT_BYTES >> 20
        ));
        return Ok(Some(page));
    }
    let bytes = std::fs::read(path)?;
    let headers = match Headers::read(&bytes) {
        Ok(headers) => headers,
        Err(error) => {
            page.status = "malformed";
            page.reason = Some(format!("{error:#}"));
            return Ok(Some(page));
        }
    };
    page.encrypted = headers.encrypted();
    page.reason = headers.unsupported_reason();
    page.elf = Some(headers.elf);
    page.program_headers = headers.programs.clone();
    page.self_header = headers.self_header.clone();
    if page.reason.is_some() {
        return Ok(Some(page));
    }
    match Module::load(&bytes) {
        Ok(module) => {
            page.status = if module.complete() {
                "laid_out_on_analysis"
            } else {
                "partial"
            };
            page.module = Some(summary(&module, offset, limit));
        }
        Err(error) => {
            page.status = "malformed";
            page.reason = Some(format!("{error:#}"));
        }
    }
    Ok(Some(page))
}
