//! One-call firmware operations shared by the CLI (`zword firmware ...`)
//! and the MCP `apple_firmware` tool.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    build_manifest::{self, FirmwareTree, IdentityFilter},
    devicetree,
    firmware_base::RawArch,
    im4m,
    raw_firmware::{self, CodeRange, InspectOptions, LoadOutcome, SelectOptions, SymbolKind},
    secret::SecretText,
    sep, trustcache,
};

/// Arguments of every firmware operation. Unused fields are ignored.
/// `iv_key` is cleared on drop and never shown by `Debug`.
#[derive(Clone, Default, Serialize, Deserialize, Args)]
pub struct FirmwareArgs {
    /// Load base (0x...) overriding inference for raw images. For a GBA ROM,
    /// 0x2000000 maps a multiboot program where the BIOS puts it. An Intel HEX,
    /// S-record or UF2 file states its addresses: there it is the address of
    /// the Cortex-M vector table to start from.
    #[arg(long)]
    #[serde(default)]
    pub base: Option<String>,
    /// aarch64 or arm to override the instruction guess; cortex-m with --base for raw
    /// flash; m68k or m68020 with --base for a raw 68000-family image; gba for a Game
    /// Boy Advance ROM whose header is not recognized; com for a DOS .COM program.
    #[arg(long)]
    #[serde(default)]
    pub arch: Option<String>,
    /// m68k/m68020/gba: an address of code (0x...); repeat for several. For a GBA ROM
    /// bit 0 selects Thumb, or write ADDRESS:thumb or ADDRESS:arm.
    #[arg(long)]
    #[serde(default)]
    pub entry: Vec<String>,
    /// GBA ROM: a range the program copies to work RAM and runs there, as
    /// ROM_ADDRESS:RAM_ADDRESS:SIZE; repeat for several.
    #[arg(long, value_name = "ROM:RAM:SIZE")]
    #[serde(default)]
    pub map: Vec<String>,
    /// select, arm/aarch64 raw images: addresses that hold code, the end not included,
    /// as 0xSTART:0xEND; repeat for several. Everything outside them is data. Without
    /// it the code ranges are inferred.
    #[arg(long, value_name = "START:END")]
    #[serde(default)]
    pub code: Vec<String>,
    /// m68k/m68020: the image starts with the exception vector table (initial
    /// stack pointer, reset PC and the vectors that follow).
    #[arg(long)]
    #[serde(default)]
    pub vectors: bool,
    /// m68k/m68020: the calling convention calls and returns are read
    /// under: none (the default: a call may change anything, a function may
    /// return in any register) or gcc (stack arguments, result in D0,
    /// D2-D7 and A2-A6 preserved).
    #[arg(long)]
    #[serde(default)]
    pub abi: Option<String>,
    /// Unwrapped AES IV followed by the key, hex. Keys are never searched for.
    #[arg(long)]
    #[serde(default)]
    pub iv_key: Option<String>,
    /// SEP child index (from sep-apps) to select instead of the whole image, or
    /// the image of a UF2 file that holds several.
    #[arg(long)]
    #[serde(default)]
    pub child: Option<usize>,
    /// iboot-symbols kind: commands, env, tasks, functions, source_paths.
    #[arg(long)]
    #[serde(default)]
    pub symbol_kind: Option<String>,
    /// DeviceTree node path, such as /arm-io/uart0. Omit to page node paths.
    #[arg(long)]
    #[serde(default)]
    pub node_path: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub product_type: Option<String>,
    /// Board config such as j42dap (the ap suffix is optional).
    #[arg(long)]
    #[serde(default)]
    pub board: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub chip_id: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub board_id: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub variant: Option<String>,
    /// Restrict identities to one manifest component (iBoot, SEP, KernelCache, ...).
    #[arg(long)]
    #[serde(default)]
    pub component: Option<String>,
    /// Hash each referenced member and compare with the manifest digest.
    #[arg(long)]
    #[serde(default)]
    pub verify_digests: bool,
    #[arg(long)]
    #[serde(default)]
    pub max_digest_bytes: Option<u64>,
    #[arg(long, default_value_t = 0)]
    #[serde(default)]
    pub offset: usize,
    #[arg(long, default_value_t = 50)]
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    50
}

impl Drop for FirmwareArgs {
    fn drop(&mut self) {
        if let Some(text) = &mut self.iv_key {
            crate::secret::wipe_string(text);
        }
    }
}

impl std::fmt::Debug for FirmwareArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FirmwareArgs")
            .field("base", &self.base)
            .field("arch", &self.arch)
            .field("entry", &self.entry)
            .field("map", &self.map)
            .field("code", &self.code)
            .field("vectors", &self.vectors)
            .field("abi", &self.abi)
            .field("iv_key", &self.iv_key.as_ref().map(|_| "[redacted]"))
            .field("child", &self.child)
            .field("symbol_kind", &self.symbol_kind)
            .field("node_path", &self.node_path)
            .field("product_type", &self.product_type)
            .field("board", &self.board)
            .field("chip_id", &self.chip_id)
            .field("board_id", &self.board_id)
            .field("variant", &self.variant)
            .field("component", &self.component)
            .field("verify_digests", &self.verify_digests)
            .field("max_digest_bytes", &self.max_digest_bytes)
            .field("offset", &self.offset)
            .field("limit", &self.limit)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Version, base and evidence, layout, children and encryption state.
    Inspect,
    /// Identities of an IPSW or firmware directory and their component paths.
    Components,
    /// SEP firmware children (kernel, apps, shared libraries) and cross calls.
    SepApps,
    /// iBoot console commands, env defaults, tasks, labels or source paths.
    IbootSymbols,
    /// DeviceTree node paths, or one node's decoded properties.
    Devicetree,
    /// Trust cache entries.
    Trustcache,
    /// IM4M manifest properties and component digests.
    Im4m,
    /// Decrypt an IM4P with a user-supplied IV+key into a new store object.
    Decrypt,
    /// Pin a firmware image or SEP child for find/decompile/xrefs/callers/sweep.
    Select,
}

/// One firmware operation on a file path (or a binary ID for select).
#[derive(Debug, Args)]
pub struct FirmwareCommand {
    operation: Operation,
    /// Input file or directory. For select, a binary ID or a path to import.
    input: String,
    /// For im4m: an IPSW or firmware directory to match digests against.
    #[arg(long)]
    against: Option<PathBuf>,
    #[arg(long, default_value = ".zword")]
    store: PathBuf,
    #[command(flatten)]
    args: FirmwareArgs,
}

fn parse_u64(text: &Option<String>, what: &str) -> Result<Option<u64>> {
    text.as_deref()
        .map(|text| {
            let text = text.trim();
            match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(&hex.replace('_', ""), 16),
                None => text.replace('_', "").parse(),
            }
            .with_context(|| format!("invalid {what} {text:?}"))
        })
        .transpose()
}

fn parse_arch(text: &Option<String>) -> Result<Option<RawArch>> {
    Ok(match text.as_deref() {
        None => None,
        Some("aarch64" | "arm64") => Some(RawArch::Aarch64),
        Some("arm" | "arm32" | "armv7") => Some(RawArch::Arm32),
        Some(other) => {
            bail!(
                "unknown architecture {other:?}; use aarch64, arm, cortex-m (raw flash), m68k, \
                 m68020, gba or com"
            )
        }
    })
}

/// The ranges of `--code`. Hexadecimal is written as such: `--base` reads a
/// number without `0x` as a decimal one.
fn parse_code(ranges: &[String]) -> Result<Vec<CodeRange>> {
    let address = |text: &str| {
        let text = text.trim();
        text.strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .and_then(|digits| u64::from_str_radix(&digits.replace('_', ""), 16).ok())
    };
    ranges
        .iter()
        .map(|text| {
            text.split_once(':')
                .and_then(|(start, end)| {
                    Some(CodeRange {
                        start: address(start)?,
                        end: address(end)?,
                    })
                })
                .with_context(|| {
                    format!(
                        "invalid --code {text:?}: write two hexadecimal addresses as \
                         0xSTART:0xEND, the end not included"
                    )
                })
        })
        .collect()
}

fn inspect_options(args: &FirmwareArgs) -> Result<InspectOptions> {
    Ok(InspectOptions {
        base: parse_u64(&args.base, "base")?,
        arch: parse_arch(&args.arch)?,
        iv_key: args.iv_key.clone().map(SecretText::from),
        offset: args.offset,
        limit: args.limit,
    })
}

/// Run an operation on an input path. `store` is needed by decrypt and
/// select (`input_id` names the input's snapshot for select), `against` by
/// im4m digest matching.
pub fn run_operation(
    operation: Operation,
    input: &Path,
    input_id: Option<&str>,
    against: Option<&Path>,
    store: &Path,
    args: &FirmwareArgs,
) -> Result<Value> {
    let no_code = || {
        ensure!(
            args.code.is_empty(),
            "--code is for select on a raw image with --arch arm or aarch64"
        );
        Ok(())
    };
    if operation != Operation::Select {
        no_code()?;
    }
    if matches!(operation, Operation::Inspect | Operation::Select)
        && crate::firmware_records::sniff_file(input)?.is_some()
    {
        return firmware_records(operation, input, input_id, store, args);
    }
    if args.arch.as_deref() == Some("cortex-m") {
        no_code()?;
        let selection = match operation {
            Operation::Inspect => None,
            Operation::Select if args.child.is_none() => Some((
                store,
                input_id.context("select needs the input's binary ID")?,
            )),
            _ => bail!("--arch cortex-m is for inspect or select on a whole raw flash dump"),
        };
        ensure!(
            args.map.is_empty(),
            "--map is for a Game Boy Advance ROM: --arch cortex-m maps the whole dump at --base"
        );
        let base = parse_u64(&args.base, "base")?.context("--arch cortex-m needs --base")?;
        return raw_firmware::cortex_m(&raw_firmware::read_input(input)?, base, selection);
    }
    let whole = matches!(operation, Operation::Inspect | Operation::Select) && args.child.is_none();
    if args.arch.as_deref() == Some(crate::dos_view::ARCH) {
        no_code()?;
        ensure!(whole, "--arch com is for inspect or select on a whole file");
        ensure!(
            args.base.is_none()
                && args.map.is_empty()
                && args.entry.is_empty()
                && !args.vectors
                && args.abi.is_none(),
            "--arch com takes no --base, --entry, --map, --vectors or --abi: DOS loads every .COM \
             program at offset 0x100 of its segment and starts it there"
        );
        let selection = match operation {
            Operation::Select => Some((
                store,
                input_id.context("select needs the input's binary ID")?,
            )),
            _ => None,
        };
        return crate::dos_view::firmware(input, selection);
    }
    let gba = args.arch.as_deref() == Some(crate::gba::FORMAT);
    if gba || args.arch.is_none() && whole && crate::gba_view::file_is_rom(input) {
        no_code()?;
        ensure!(whole, "--arch gba is for inspect or select on a whole ROM");
        ensure!(
            !args.vectors && args.abi.is_none(),
            "--vectors and --abi do not apply to a GBA ROM"
        );
        let base = parse_u64(&args.base, "base")?;
        let selection = match operation {
            Operation::Select => Some((
                store,
                input_id.context("select needs the input's binary ID")?,
            )),
            _ => None,
        };
        return crate::gba_view::firmware(input, base, &args.map, &args.entry, selection);
    }
    ensure!(
        args.map.is_empty(),
        "--map is for a Game Boy Advance ROM (--arch gba when its header is not recognized)"
    );
    // A raw 68000-family image the user describes, or a Sega Mega Drive ROM
    // (its header says what it is; --arch and --base are then optional).
    let m68k = args.arch.as_deref().and_then(|name| match name {
        crate::m68k::M68000_ARCHITECTURE => Some(crate::m68k::Cpu::M68000),
        crate::m68k::M68020_ARCHITECTURE => Some(crate::m68k::Cpu::M68020),
        _ => None,
    });
    let abi = match args.abi.as_deref() {
        None => crate::m68k::Abi::None,
        Some(name) => crate::m68k::Abi::for_name(name)
            .with_context(|| format!("unknown --abi {name}: none or gcc"))?,
    };
    if m68k.is_some() || (args.arch.is_none() && whole && raw_firmware::file_is_mega_drive(input)) {
        no_code()?;
        let selection = match operation {
            Operation::Inspect => None,
            Operation::Select if args.child.is_none() => Some((
                store,
                input_id.context("select needs the input's binary ID")?,
            )),
            _ => bail!("--arch m68k is for inspect or select on a whole raw image"),
        };
        let bytes = raw_firmware::read_input(input)?;
        let entries = args
            .entry
            .iter()
            .map(|text| parse_u64(&Some(text.clone()), "entry").map(Option::unwrap_or_default))
            .collect::<Result<Vec<_>>>()?;
        let options = match m68k {
            Some(cpu) => Some(raw_firmware::M68kOptions {
                cpu,
                base: match parse_u64(&args.base, "base")? {
                    Some(base) => base,
                    None if crate::m68k::is_mega_drive(&bytes) => 0,
                    None => {
                        bail!("--arch m68k needs --base (the address of the file's first byte)")
                    }
                },
                entries: &entries,
                vectors: args.vectors,
                others: &[],
            }),
            None => None,
        };
        return raw_firmware::m68k(&bytes, options.as_ref(), abi, selection);
    }
    if args.abi.is_some() {
        bail!(
            "--abi is for a raw 68000-family image (--arch m68k or m68020) or a Sega Mega Drive ROM"
        );
    }
    let options = inspect_options(args)?;
    match operation {
        Operation::Inspect => raw_firmware::inspect(raw_firmware::read_input(input)?, &options),
        Operation::Components => {
            let filter = IdentityFilter {
                product_type: args.product_type.clone(),
                board: args.board.clone(),
                chip_id: parse_u64(&args.chip_id, "chip ID")?,
                board_id: parse_u64(&args.board_id, "board ID")?,
                variant: args.variant.clone(),
                component: args.component.clone(),
            };
            let report = build_manifest::components(
                &FirmwareTree::open(input)?,
                &filter,
                args.verify_digests,
                args.max_digest_bytes
                    .unwrap_or(build_manifest::DEFAULT_MAX_DIGEST_BYTES),
                args.offset,
                args.limit.min(build_manifest::MAX_PAGE),
            )?;
            Ok(serde_json::to_value(report)?)
        }
        Operation::SepApps => {
            match raw_firmware::load(raw_firmware::read_input(input)?, args.iv_key.as_deref())? {
                LoadOutcome::Unavailable(state) => Ok(state),
                LoadOutcome::Loaded(loaded) => {
                    let mut report = sep::inspect(&loaded.bytes);
                    let total = report.children.len();
                    let end = args
                        .offset
                        .saturating_add(args.limit.min(sep::MAX_PAGE))
                        .min(total);
                    report.children = report.children.drain(args.offset.min(end)..end).collect();
                    let calls = report.cross_image_calls.len();
                    report.cross_image_calls.truncate(256);
                    let mut value = serde_json::to_value(report)?;
                    value["children_total"] = json!(total);
                    value["cross_image_calls_total"] = json!(calls);
                    value["next_offset"] = json!((end < total).then_some(end));
                    value["origin"] = loaded.origin;
                    Ok(value)
                }
            }
        }
        Operation::IbootSymbols => {
            let kind = match args.symbol_kind.as_deref().unwrap_or("commands") {
                "commands" => SymbolKind::Commands,
                "env" | "env_defaults" => SymbolKind::Env,
                "tasks" => SymbolKind::Tasks,
                "functions" | "labels" => SymbolKind::Functions,
                "source_paths" | "strings" => SymbolKind::SourcePaths,
                other => bail!(
                    "unknown symbol kind {other:?}: use commands, env, tasks, functions or source_paths"
                ),
            };
            raw_firmware::iboot_symbol_page(raw_firmware::read_input(input)?, kind, &options)
        }
        Operation::Devicetree => {
            match raw_firmware::load(raw_firmware::read_input(input)?, args.iv_key.as_deref())? {
                LoadOutcome::Unavailable(state) => Ok(state),
                LoadOutcome::Loaded(loaded) => {
                    let limit = args.limit.min(devicetree::MAX_PAGE);
                    Ok(match &args.node_path {
                        Some(path) => serde_json::to_value(devicetree::node(
                            &loaded.bytes,
                            path,
                            args.offset,
                            limit,
                        )?)?,
                        None => serde_json::to_value(devicetree::nodes(
                            &loaded.bytes,
                            args.offset,
                            limit,
                        )?)?,
                    })
                }
            }
        }
        Operation::Trustcache => {
            match raw_firmware::load(raw_firmware::read_input(input)?, args.iv_key.as_deref())? {
                LoadOutcome::Unavailable(state) => Ok(state),
                LoadOutcome::Loaded(loaded) => Ok(serde_json::to_value(trustcache::page(
                    &loaded.bytes,
                    args.offset,
                    args.limit.min(trustcache::MAX_PAGE),
                )?)?),
            }
        }
        Operation::Im4m => {
            let mut report = im4m::decode(&raw_firmware::read_input(input)?)?;
            if let Some(against) = against {
                im4m::match_payloads(&mut report, &FirmwareTree::open(against)?)?;
            }
            let total = report.components.len();
            let end = args.offset.saturating_add(args.limit.min(500)).min(total);
            report.components = report.components.drain(args.offset.min(end)..end).collect();
            let mut value = serde_json::to_value(report)?;
            value["components_total"] = json!(total);
            value["next_offset"] = json!((end < total).then_some(end));
            Ok(value)
        }
        Operation::Decrypt => {
            let key = args
                .iv_key
                .as_deref()
                .context("decrypt needs --iv-key: the unwrapped IV followed by the key, in hex")?;
            match raw_firmware::load(raw_firmware::read_input(input)?, Some(key))? {
                LoadOutcome::Unavailable(state) => Ok(state),
                LoadOutcome::Loaded(mut loaded) => {
                    let snapshot = loaded.publish_derived(store, input_id)?;
                    Ok(json!({
                        "status": "complete",
                        "binary_id": snapshot.binary_id,
                        "size": snapshot.size,
                        "payload_kind": raw_firmware::payload_kind(&loaded.bytes),
                        "observation": "derived",
                        "origin": loaded.origin,
                        "provenance": loaded.provenance,
                    }))
                }
            }
        }
        Operation::Select => {
            let id = input_id.context("select needs the input's binary ID")?;
            let select = SelectOptions {
                base: options.base,
                arch: options.arch,
                child: args.child,
                iv_key: args.iv_key.clone().map(SecretText::from),
                code: parse_code(&args.code)?,
            };
            Ok(raw_firmware::select(store, input, id, &select)?.2)
        }
    }
}

/// Inspect or select on an Intel HEX, S-record or UF2 file.
fn firmware_records(
    operation: Operation,
    input: &Path,
    input_id: Option<&str>,
    store: &Path,
    args: &FirmwareArgs,
) -> Result<Value> {
    ensure!(
        args.map.is_empty() && args.iv_key.is_none(),
        "--map and --iv-key do not apply to an Intel HEX, S-record or UF2 file"
    );
    let entries = args
        .entry
        .iter()
        .map(|text| parse_u64(&Some(text.clone()), "entry").map(Option::unwrap_or_default))
        .collect::<Result<Vec<_>>>()?;
    let choice = crate::firmware_records::view::Choice {
        arch: args.arch.as_deref(),
        base: parse_u64(&args.base, "base")?,
        child: args.child,
        code: &parse_code(&args.code)?,
        entries: &entries,
        vectors: args.vectors,
        abi: match args.abi.as_deref() {
            None => crate::m68k::Abi::None,
            Some(name) => crate::m68k::Abi::for_name(name)
                .with_context(|| format!("unknown --abi {name}: none or gcc"))?,
        },
    };
    let store = (operation == Operation::Select).then_some(store);
    crate::firmware_records::view::operation(input, input_id, &choice, store)
}

/// CLI entry point: prints the JSON result.
pub fn run(command: FirmwareCommand) -> Result<()> {
    let FirmwareCommand {
        operation,
        input,
        against,
        store,
        args,
    } = command;
    let result = if operation == Operation::Select {
        // The file itself: the user says here how it is mapped.
        let target = crate::onecall::resolve_cli_input(
            &store,
            &input,
            crate::store::default_max_input_bytes(),
        )?;
        let snapshot = crate::store::open_snapshot(&store, &target.binary_id)?;
        let mut value = run_operation(
            operation,
            &snapshot,
            Some(&target.binary_id),
            None,
            &store,
            &args,
        )?;
        value["input_binary_id"] = json!(target.binary_id);
        value
    } else {
        if operation == Operation::Decrypt {
            std::fs::create_dir_all(&store)?;
        }
        run_operation(
            operation,
            Path::new(&input),
            None,
            against.as_deref(),
            &store,
            &args,
        )?
    };
    println!("{result}");
    Ok(())
}
