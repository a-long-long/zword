//! Arguments and handlers of the CLI's type commands: `types-define`,
//! `types`, `types-apply`, `types-load` and `types-remove`. The target
//! (binary ID or path, store) is the CLI's one-call target.

use std::{fs, path::PathBuf};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::{c, debug, tools};
use crate::{
    annotations::{Source, cli::WriterArgs, tools::Writer},
    onecall::{Detail, Session},
};

fn writer(args: &WriterArgs) -> Result<Writer> {
    Ok(Writer {
        by: args.by.parse::<Source>()?,
        author: args.author.clone(),
        expected_revision: args.expected_revision,
    })
}

#[derive(clap::Args, Debug, Clone)]
pub struct DefineArgs {
    /// C declarations: struct, union, enum, typedef (pointers, arrays,
    /// bitfields, function pointers), #pragma pack.
    #[arg(long, conflicts_with = "file")]
    pub c: Option<String>,
    /// Read the declarations from this file.
    #[arg(long)]
    pub file: Option<PathBuf>,
    /// Default packing, as #pragma pack(N) before the text.
    #[arg(long)]
    pub pack: Option<u32>,
    /// Replace stored definitions of the same names.
    #[arg(long)]
    pub replace: bool,
    /// Parse and lay out only; store nothing.
    #[arg(long)]
    pub check: bool,
    #[command(flatten)]
    pub writer: WriterArgs,
}

pub fn define(session: &Session<'_>, args: &DefineArgs) -> Result<Value> {
    let text = match (&args.c, &args.file) {
        (Some(text), _) => text.clone(),
        (None, Some(path)) => {
            let length = fs::metadata(path)
                .with_context(|| format!("reading {}", path.display()))?
                .len();
            ensure!(
                length <= c::MAX_INPUT_BYTES as u64,
                "{} exceeds {} bytes",
                path.display(),
                c::MAX_INPUT_BYTES
            );
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
        }
        (None, None) => anyhow::bail!("give --c TEXT or --file FILE"),
    };
    tools::define(
        session,
        &tools::Define {
            c: text,
            pack: args.pack,
            replace: args.replace,
            check: args.check,
        },
        &writer(&args.writer)?,
    )
}

#[derive(clap::Args, Debug, Clone)]
pub struct ListArgs {
    /// One definition, signature or global by name.
    #[arg(long)]
    pub name: Option<String>,
    /// struct, union, enum, typedef, signature, variable, global or
    /// debug_file.
    #[arg(long)]
    pub kind: Option<String>,
    /// Text the name must contain, in any case.
    #[arg(long)]
    pub query: Option<String>,
    /// The signature, variable types and global type of this address (hex).
    #[arg(long)]
    pub address: Option<String>,
    /// List the built-in library (Windows SDK or POSIX basics).
    #[arg(long)]
    pub builtin: bool,
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Rows per page, from 1 to 256.
    #[arg(long, default_value_t = tools::DEFAULT_LIST)]
    pub limit: usize,
    /// Field layouts and signature details.
    #[arg(long)]
    pub full: bool,
}

pub fn list(session: &Session<'_>, args: &ListArgs) -> Result<Value> {
    tools::list(
        session.root,
        session.binary_id,
        &tools::Listing {
            name: args.name.clone(),
            kind: args.kind.clone(),
            query: args.query.clone(),
            address: args.address.clone(),
            builtin: args.builtin,
            offset: args.offset,
            limit: args.limit,
            detail: if args.full {
                Detail::Full
            } else {
                Detail::Brief
            },
        },
    )
}

#[derive(clap::Args, Debug, Clone)]
pub struct ApplyArgs {
    /// The function (for a signature or a variable) or the data address.
    #[arg(long)]
    pub address: String,
    /// A C prototype for the function: "int parse(struct conn *c, int n)".
    #[arg(long, conflicts_with_all = ["variable", "global"])]
    pub signature: Option<String>,
    /// A parameter or local as the pseudocode prints it (rdi, v3), or a
    /// stack slot (rsp-0x20).
    #[arg(long, conflicts_with = "global")]
    pub variable: Option<String>,
    /// The address is a global or data object.
    #[arg(long)]
    pub global: bool,
    /// The type of the variable or global: "struct conn *".
    #[arg(long = "type")]
    pub type_text: Option<String>,
    /// A name for the variable or global.
    #[arg(long)]
    pub name: Option<String>,
    #[command(flatten)]
    pub writer: WriterArgs,
}

pub fn apply(session: &Session<'_>, args: &ApplyArgs) -> Result<Value> {
    tools::apply(
        session,
        &tools::Apply {
            address: args.address.clone(),
            signature: args.signature.clone(),
            variable: args.variable.clone(),
            type_text: args.type_text.clone(),
            global: args.global,
            name: args.name.clone(),
        },
        &writer(&args.writer)?,
    )
}

#[derive(clap::Args, Debug, Clone)]
pub struct LoadArgs {
    /// The debug file: a PDB for a PE, or an ELF with DWARF (a separate
    /// .debug file). Without it, the DWARF of the binary itself is read.
    pub path: Option<PathBuf>,
    /// Import even when the build ID or PDB GUID and age do not match.
    #[arg(long)]
    pub force: bool,
    /// Overwrite types a user or an agent declared.
    #[arg(long)]
    pub replace: bool,
    /// Read and report only; store nothing.
    #[arg(long)]
    pub dry_run: bool,
    #[command(flatten)]
    pub writer: WriterArgs,
}

pub fn load(session: &Session<'_>, args: &LoadArgs) -> Result<Value> {
    debug::load_debug_info(
        session,
        &debug::Load {
            path: args.path.clone(),
            force: args.force,
            replace: args.replace,
            dry_run: args.dry_run,
            again: None,
        },
        &writer(&args.writer)?,
    )
}

#[derive(clap::Args, Debug, Clone)]
pub struct RemoveArgs {
    /// struct, union, enum, typedef (with --name); signature, global (with
    /// --address); variable (with --address and --variable).
    #[arg(long)]
    pub kind: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub address: Option<String>,
    #[arg(long)]
    pub variable: Option<String>,
    /// Remove everything imported from this debug file (its SHA-256).
    #[arg(long)]
    pub debug_file: Option<String>,
    /// Remove everything imported from any debug file.
    #[arg(long)]
    pub all_debug_info: bool,
    #[command(flatten)]
    pub writer: WriterArgs,
}

pub fn remove(session: &Session<'_>, args: &RemoveArgs) -> Result<Value> {
    tools::remove(
        session,
        &tools::Remove {
            kind: args.kind.clone(),
            name: args.name.clone(),
            address: args.address.clone(),
            variable: args.variable.clone(),
            debug_file: args.debug_file.clone(),
            all_debug_info: args.all_debug_info,
        },
        &writer(&args.writer)?,
    )
}
