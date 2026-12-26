//! The CLI commands `interop-import` and `interop-export`, and the export
//! entry point both front ends share.

use std::{fs, path::PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::{
    ImportOptions, Input,
    export::{self, Header},
    model::{Format, parse_hex},
};
use crate::{
    annotations::{self, Source, tools::Writer},
    onecall::{Session, hex},
};

/// Bytes of exported text one MCP page holds.
pub const MAX_EXPORT_PAGE_BYTES: usize = 1024 * 1024;

#[derive(clap::Args, Debug, Clone)]
pub struct ImportArgs {
    /// The file: an IDA .idc or .map, a Ghidra XML export, an nm-style
    /// symbol list, or CSV.
    pub file: PathBuf,
    /// idc, map, ghidra_xml, symbols or csv (default: detected).
    #[arg(long)]
    pub format: Option<String>,
    /// Report what would change and write nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// The image base the file's addresses assume (hex), when the file does
    /// not say or says wrongly.
    #[arg(long)]
    pub image_base: Option<String>,
    /// keep (default): an address that already has another annotated name
    /// or comment keeps it. overwrite: the file's replaces it.
    #[arg(long, default_value = "keep", value_parser = ["keep", "overwrite"])]
    pub on_conflict: String,
    /// Import even when the file does not look like it belongs to this
    /// binary.
    #[arg(long)]
    pub allow_other_binary: bool,
    /// Also keep names equal to the image's own name for the address.
    #[arg(long)]
    pub keep_observed: bool,
    /// apply (default): a function prototype whose every type is known is
    /// also saved as a type with source imported, so decompile shows it.
    /// text: prototypes are kept as text only.
    #[arg(long, default_value = "apply", value_parser = ["apply", "text"])]
    pub types: String,
    /// user (default for the CLI) or agent.
    #[arg(long, default_value = "user", value_parser = ["user", "agent"])]
    pub by: String,
    /// Apply only if the annotations are still at this revision.
    #[arg(long)]
    pub expected_revision: Option<u64>,
}

impl ImportArgs {
    pub fn options(&self) -> Result<ImportOptions> {
        Ok(ImportOptions {
            types: self.types.parse()?,
            format: self.format.as_deref().map(Format::parse).transpose()?,
            dry_run: self.dry_run,
            image_base: parse_base(self.image_base.as_deref())?,
            overwrite: self.on_conflict == "overwrite",
            allow_other_binary: self.allow_other_binary,
            keep_observed: self.keep_observed,
            writer: Writer {
                by: self.by.parse::<Source>()?,
                author: None,
                expected_revision: self.expected_revision,
            },
        })
    }
}

pub fn parse_base(text: Option<&str>) -> Result<Option<u64>> {
    text.map(|text| {
        parse_hex(text).with_context(|| {
            format!("image_base must be hexadecimal, as 0x140000000, not {text:?}")
        })
    })
    .transpose()
}

pub fn import(session: &Session<'_>, args: &ImportArgs) -> Result<Value> {
    super::import(session, &Input::File(&args.file), &args.options()?)
}

#[derive(clap::Args, Debug, Clone)]
pub struct ExportArgs {
    /// idapython, ghidra_script, map, symbols or csv.
    #[arg(long)]
    pub format: String,
    /// Write the text to this file (for ghidra_script, the file stem is the
    /// Java class name). Without it the text is in the reply.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Render a binary's annotations. Returns the reply without the text, and
/// the text.
pub fn render(session: &Session<'_>, format: Format, class: &str) -> Result<(Value, String)> {
    if format.importable() && matches!(format, Format::Idc | Format::GhidraXml) {
        bail!(
            "{} is read, not written: export writes idapython, ghidra_script, map, symbols or csv",
            format.id()
        );
    }
    let set = annotations::load(session.root, session.binary_id)?;
    let facts = super::image_facts(session.root, session.binary_id)?;
    let (facts, layout_note) = match facts {
        Ok(facts) => (Some(facts), None),
        Err(message) => (None, Some(message)),
    };
    let image_base = facts.as_ref().map_or(0, |facts| facts.base);
    let header = Header {
        binary_id: session.binary_id,
        revision: set.revision(),
        image_base,
        facts: facts.as_ref(),
    };
    let (text, counts) = export::render(&set, format, &header, class);
    let mut reply = json!({
        "status": "complete",
        "binary_id": session.binary_id,
        "format": format.id(),
        "revision": set.revision(),
        "entry_count": set.len(),
        "image_base": hex(image_base),
        "written": counts["written"],
        "not_exported": counts["not_exported"],
        "not_exported_why": counts["not_exported_why"],
        "bytes": text.len(),
    });
    if format == Format::GhidraScript {
        reply["java_class"] = json!(class);
        reply["save_as"] = json!(format!("{class}.java"));
    }
    if let Some(note) = layout_note {
        reply["status"] = json!("partial");
        reply["partial"] = json!(["no_image_layout"]);
        reply["message"] = json!(format!(
            "{note}; the image base is written as 0 and map segments are empty"
        ));
    }
    if set.is_empty() {
        reply["message"] =
            json!("The binary has no saved annotations: the file holds a header only.");
    }
    set.note_left_out(&mut reply);
    Ok((reply, text))
}

/// One page of exported text: at most `max_bytes`, cut at a line end.
pub fn page(text: &str, offset: usize, max_bytes: usize) -> Result<(&str, Option<usize>)> {
    if offset > text.len() || !text.is_char_boundary(offset) {
        bail!(
            "offset {offset} is not a page start of this export (length {})",
            text.len()
        );
    }
    let rest = &text[offset..];
    if rest.len() <= max_bytes {
        return Ok((rest, None));
    }
    let mut end = max_bytes;
    while !rest.is_char_boundary(end) {
        end -= 1;
    }
    let cut = rest[..end].rfind('\n').map_or(end, |at| at + 1);
    Ok((&rest[..cut], Some(offset + cut)))
}

/// The MCP export: one page, `revision` pinning the state between pages.
pub fn export_page(
    session: &Session<'_>,
    format: Format,
    offset: usize,
    revision: Option<u64>,
) -> Result<Value> {
    let class = export::java_class(None);
    let (mut reply, text) = render(session, format, &class)?;
    if let Some(expected) = revision
        && reply["revision"] != json!(expected)
    {
        return Ok(json!({
            "status": "conflict",
            "binary_id": session.binary_id,
            "revision": reply["revision"],
            "expected_revision": expected,
            "message": "The annotations changed between pages. Start again at offset 0.",
        }));
    }
    let (page, next) = page(&text, offset, MAX_EXPORT_PAGE_BYTES)?;
    reply["offset"] = json!(offset);
    reply["next_offset"] = json!(next);
    reply["text"] = json!(page);
    if next.is_some() {
        reply["note"] = json!(
            "One page of the text. Repeat with offset set to next_offset and revision set to this revision, and join the pages' text."
        );
    }
    Ok(reply)
}

pub fn export_command(session: &Session<'_>, args: &ExportArgs) -> Result<Value> {
    let format = Format::parse(&args.format)?;
    let class = export::java_class(
        args.out
            .as_ref()
            .and_then(|path| path.file_stem())
            .and_then(|stem| stem.to_str()),
    );
    let (mut reply, text) = render(session, format, &class)?;
    match &args.out {
        Some(path) => {
            // A script a person runs in another tool: not into a directory
            // where another user can put a different file under its name.
            #[cfg(target_os = "macos")]
            let _directory =
                crate::macos_path_trust::admit_output_parent(path, "interop export directory")?;
            fs::write(path, text.as_bytes())
                .with_context(|| format!("writing {}", path.display()))?;
            reply["path"] = json!(path);
        }
        None => reply["text"] = json!(text),
    }
    Ok(reply)
}
