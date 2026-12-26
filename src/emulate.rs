//! A bounded emulator of one function, over zword's own lifted IR.
//!
//! No byte of the image is executed on the host: the instructions are
//! interpreted from the effects `crate::ir` lifts for the decompiler, the
//! image's segments are mapped from the stored input, and everything else
//! the code may touch is an emulator region of exact size. Calls into the
//! image are emulated within a depth; calls to imports or unknown targets
//! stop the run unless a stub answers them. See
//! `benchmarks/results/emu-batch10/NOTES.md` for the design.
//!
//! Everything this module reports about values is inferred: it is the
//! result of running zword's model of the code, not the code.

pub(crate) mod eval;
pub(crate) mod memory;
mod stubs;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use anyhow::{Result, bail, ensure};
use serde_json::{Map, Value, json};

use crate::image::Image;
use crate::ir::{Effect, InstructionIr};

use eval::{Control, Exec, Machine, Stop, X86Flags};
use memory::{
    Access, BUFFER_BASE, BUFFER_SPACING, IMPORT_BASE, IMPORT_STRIDE, Loader, MAX_IMPORTS, Memory,
    MemoryError, PEB_BASE, PEB_BYTES, RETURN_SENTINEL, Region, RegionKind, STACK_TOP, THREAD_BASE,
    THREAD_BYTES,
};
use stubs::{Builtin, BuiltinError, Heap};

pub use stubs::normalize as normalize_name;

pub const DEFAULT_MAX_INSTRUCTIONS: u64 = 1_000_000;
pub const MAX_INSTRUCTIONS: u64 = 50_000_000;
pub const DEFAULT_MAX_DEPTH: u32 = 16;
pub const MAX_DEPTH: u32 = 64;
pub const DEFAULT_MAX_WRITTEN: u64 = 4 << 20;
pub const MAX_WRITTEN: u64 = 64 << 20;
/// Host memory one run's emulator pages may hold (4608 bytes a page: 4096 of
/// data and a bitmap of the bytes written). The default keeps the default
/// 4 MiB of written bytes several times over when they are spread thin; the
/// ceiling holds MAX_WRITTEN contiguous bytes (72 MiB of pages) and leaves
/// room for image pages. Six concurrent runs at the default hold under
/// 200 MiB, at the ceiling under 800 MiB.
pub const DEFAULT_MAX_RESIDENT: u64 = 32 << 20;
/// Initial contents (argument buffers, patches, the entry stack: under
/// 6.5 MiB of pages at their own limits) always fit.
pub const MIN_RESIDENT: u64 = 8 << 20;
pub const MAX_RESIDENT: u64 = 128 << 20;
/// Wall-clock time one run may take when the request names none: this, or
/// two microseconds an instruction of max_instructions when that is longer.
pub const DEFAULT_WALL_MS: u64 = 10_000;
pub const MAX_WALL_MS: u64 = 120_000;
/// Instructions between two looks at the clock in the run loop.
const WALL_CHECK_STEPS: u32 = 1024;
pub const DEFAULT_HEAP: u64 = 16 << 20;
pub const MAX_HEAP: u64 = 256 << 20;
pub const DEFAULT_STACK: u64 = 1 << 20;
pub const MAX_STACK: u64 = 16 << 20;
pub const MAX_TRACE: usize = 256;
pub const MAX_ARGS: usize = 16;
pub const MAX_BUFFER: usize = 1 << 20;
pub const MAX_BUFFERS_TOTAL: usize = 4 << 20;
pub const MAX_REGISTERS: usize = 64;
pub const MAX_PATCHES: usize = 64;
pub const MAX_PATCH_BYTES: usize = 1 << 20;
pub const MAX_STUBS: usize = 256;
pub const MAX_STUB_WRITES: usize = 16;
pub const MAX_VIEWS: usize = 16;
pub const MAX_VIEW_BYTES: usize = 4096;
pub const MAX_HITS: u32 = 1_000_000;
pub const DEFAULT_RANGES_PAGE: usize = 16;
pub const MAX_RANGES_PAGE: usize = 64;
/// Integer arguments a call row lists: the argument registers, then stack slots.
const CALL_ARGUMENTS: usize = 8;
/// Call rows one result keeps.
const MAX_CALL_ROWS: usize = 256;
/// Graphs the analyzer builds for one run, and instructions kept.
const MAX_FRAGMENTS: usize = 4_096;
const MAX_CACHED_INSTRUCTIONS: usize = 2_000_000;
const FRAGMENT_LIMITS: crate::analysis::Limits = crate::analysis::Limits {
    max_instructions: 20_000,
    max_blocks: 4_096,
};
/// Bytes of a string preview.
const PREVIEW_BYTES: usize = 64;
/// ELF relative relocations applied.
const MAX_RELOCATIONS: usize = 1 << 22;

pub const INFERRED: &str = "Every value here is the result of emulating zword's lifted model of \
    the code (its decoder and IR semantics), not of running the code. The model may be wrong where \
    the lifter is; unmodeled instructions stop the run instead of being guessed.";
pub const OBSERVED: &str = "The image bytes mapped (read from the stored input at the image's \
    preferred addresses), the names of imports and functions from the image's tables, and the \
    instruction addresses are observed.";

/// The calling convention arguments are placed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Convention {
    SysV,
    Windows,
    Aapcs64,
}

impl Convention {
    pub fn for_image(format: &str, architecture: &str) -> Option<Self> {
        match (format, architecture) {
            ("pe", "x86_64") => Some(Self::Windows),
            ("elf" | "macho", "x86_64") => Some(Self::SysV),
            ("elf" | "macho" | "pe", "aarch64") => Some(Self::Aapcs64),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::SysV => "sysv_amd64",
            Self::Windows => "microsoft_x64",
            Self::Aapcs64 => "aapcs64",
        }
    }

    fn x86(self) -> bool {
        self != Self::Aapcs64
    }

    fn registers(self) -> &'static [&'static str] {
        match self {
            Self::SysV => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            Self::Windows => &["rcx", "rdx", "r8", "r9"],
            Self::Aapcs64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        }
    }

    /// Offset from the stack pointer at entry of the first stack argument.
    fn stack_arguments(self) -> u64 {
        match self {
            Self::SysV => 8,
            Self::Windows => 0x28,
            Self::Aapcs64 => 0,
        }
    }

    fn stack_pointer(self) -> &'static str {
        if self.x86() { "rsp" } else { "sp" }
    }

    fn return_register(self) -> &'static str {
        if self.x86() { "rax" } else { "x0" }
    }
}

/// One argument of the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgSpec {
    Int(u64),
    /// Bytes placed in their own region; the argument is their address.
    Buffer {
        bytes: Vec<u8>,
        kind: &'static str,
    },
}

fn parse_integer(text: &str) -> Result<u64> {
    let text = text.trim();
    ensure!(
        !text.is_empty() && text.len() <= 40,
        "an integer is 1 to 40 characters"
    );
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let value = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        ensure!(
            (1..=16).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "{text}: a hexadecimal integer has 1 to 16 digits"
        );
        u64::from_str_radix(hex, 16)?
    } else {
        ensure!(
            digits.bytes().all(|b| b.is_ascii_digit()) && !digits.is_empty(),
            "{text}: not an integer (write decimal, or hexadecimal with 0x)"
        );
        digits
            .parse::<u64>()
            .map_err(|_| anyhow::anyhow!("{text}: does not fit 64 bits"))?
    };
    if negative {
        ensure!(
            value <= 1 << 63,
            "{text}: a negative integer must fit 64 signed bits"
        );
        Ok(value.wrapping_neg())
    } else {
        Ok(value)
    }
}

fn parse_hex_bytes(text: &str) -> Result<Vec<u8>> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    ensure!(
        text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit()),
        "hex bytes are pairs of hexadecimal digits"
    );
    ensure!(text.len() / 2 <= MAX_BUFFER, "at most {MAX_BUFFER} bytes");
    Ok((0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap_or(0))
        .collect())
}

/// Bytes written as `str:TEXT`, `wstr:TEXT`, `hex:..` or `buf:N`.
fn parse_bytes(text: &str) -> Result<Option<(Vec<u8>, &'static str)>> {
    if let Some(rest) = text.strip_prefix("str:") {
        let mut bytes = rest.as_bytes().to_vec();
        bytes.push(0);
        ensure!(bytes.len() <= MAX_BUFFER, "at most {MAX_BUFFER} bytes");
        return Ok(Some((bytes, "str")));
    }
    if let Some(rest) = text.strip_prefix("wstr:") {
        let mut bytes: Vec<u8> = rest.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&[0, 0]);
        ensure!(bytes.len() <= MAX_BUFFER, "at most {MAX_BUFFER} bytes");
        return Ok(Some((bytes, "wstr")));
    }
    if let Some(rest) = text.strip_prefix("hex:") {
        let bytes = parse_hex_bytes(rest)?;
        ensure!(!bytes.is_empty(), "hex: needs at least one byte");
        return Ok(Some((bytes, "hex")));
    }
    if let Some(rest) = text.strip_prefix("buf:") {
        let size = parse_integer(rest)?;
        ensure!(
            (1..=MAX_BUFFER as u64).contains(&size),
            "buf:N takes 1 to {MAX_BUFFER} bytes"
        );
        return Ok(Some((vec![0; size as usize], "buf")));
    }
    Ok(None)
}

impl ArgSpec {
    /// `42`, `-1`, `0x7f`, `str:TEXT`, `wstr:TEXT`, `hex:0011ff`, `buf:N`.
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= 2 * MAX_BUFFER + 8, "argument too long");
        if let Some((bytes, kind)) = parse_bytes(text)? {
            return Ok(Self::Buffer { bytes, kind });
        }
        Ok(Self::Int(parse_integer(text)?))
    }
}

/// An address a stub write or a view names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrSpec {
    Absolute(u64),
    /// Argument N of the call (1 is the first) plus an offset.
    Arg {
        index: u32,
        offset: i64,
    },
    /// A register's value (views only).
    Register(String),
}

impl AddrSpec {
    /// `0xADDR`, `arg:N`, `arg:N+0xOFF`, `arg:N-0xOFF`, `reg:NAME`.
    pub fn parse(text: &str) -> Result<Self> {
        if let Some(rest) = text.strip_prefix("arg:") {
            let (number, offset) = match rest.find(['+', '-']) {
                Some(at) => {
                    let magnitude = parse_integer(&rest[at + 1..])?;
                    let offset = i64::try_from(magnitude)?;
                    (
                        &rest[..at],
                        if rest.as_bytes()[at] == b'-' {
                            -offset
                        } else {
                            offset
                        },
                    )
                }
                None => (rest, 0),
            };
            let index: u32 = number
                .parse()
                .map_err(|_| anyhow::anyhow!("arg:N needs a number from 1"))?;
            ensure!(
                (1..=MAX_ARGS as u32).contains(&index),
                "arg:N takes 1 to {MAX_ARGS}"
            );
            return Ok(Self::Arg { index, offset });
        }
        if let Some(name) = text.strip_prefix("reg:") {
            ensure!(
                !name.is_empty()
                    && name.len() <= 16
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "reg:NAME takes a register name"
            );
            return Ok(Self::Register(name.to_ascii_lowercase()));
        }
        ensure!(
            text.starts_with("0x") || text.starts_with("0X"),
            "an address is written 0xADDR, arg:N[+0xOFF] or reg:NAME"
        );
        Ok(Self::Absolute(parse_integer(text)?))
    }
}

/// What a stub returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubValue {
    Int(u64),
    Arg(u32),
    /// Leave the return register as it is (a check that returns nothing).
    Keep,
    /// Stop the run there, as at a call that does not return.
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubTarget {
    Address(u64),
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    pub target: StubTarget,
    pub value: StubValue,
    pub writes: Vec<(AddrSpec, Vec<u8>)>,
}

impl Stub {
    /// `NAME=VALUE[,write:ADDR:BYTES]...`; NAME is a name or `0x` address,
    /// VALUE an integer, `arg:N`, `keep` (the return register unchanged) or
    /// `stop` (the run stops there), BYTES hex or `str:TEXT`.
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= 64 * 1024, "stub too long");
        let (target, rest) = text
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("a stub is NAME=VALUE[,write:ADDR:BYTES]..."))?;
        let mut parts = rest.split(',');
        let value = parts.next().unwrap_or_default();
        let mut writes = Vec::new();
        for part in parts {
            let rest = part.strip_prefix("write:").ok_or_else(|| {
                anyhow::anyhow!("stub parts after the value are write:ADDR:BYTES")
            })?;
            // The address may itself contain a colon (arg:N).
            let (address, bytes) = match rest.strip_prefix("arg:") {
                Some(after) => {
                    let (number, bytes) = after
                        .split_once(':')
                        .ok_or_else(|| anyhow::anyhow!("write:ADDR:BYTES"))?;
                    (format!("arg:{number}"), bytes)
                }
                None => {
                    let (address, bytes) = rest
                        .split_once(':')
                        .ok_or_else(|| anyhow::anyhow!("write:ADDR:BYTES"))?;
                    (address.to_owned(), bytes)
                }
            };
            writes.push((AddrSpec::parse(&address)?, Self::write_bytes(bytes)?));
        }
        Self::new(target, value, writes)
    }

    pub fn write_bytes(text: &str) -> Result<Vec<u8>> {
        let bytes = match text.strip_prefix("str:") {
            Some(rest) => {
                let mut bytes = rest.as_bytes().to_vec();
                bytes.push(0);
                bytes
            }
            None => parse_hex_bytes(text)?,
        };
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_VIEW_BYTES,
            "a stub write is 1 to {MAX_VIEW_BYTES} bytes"
        );
        Ok(bytes)
    }

    pub fn new(target: &str, value: &str, writes: Vec<(AddrSpec, Vec<u8>)>) -> Result<Self> {
        ensure!(
            !target.is_empty() && target.len() <= 512,
            "a stub names a function (1 to 512 bytes)"
        );
        ensure!(
            writes.len() <= MAX_STUB_WRITES,
            "at most {MAX_STUB_WRITES} writes per stub"
        );
        ensure!(
            writes
                .iter()
                .all(|(address, _)| !matches!(address, AddrSpec::Register(_))),
            "a stub write is at 0xADDR or arg:N[+0xOFF]"
        );
        let target = if target.starts_with("0x") || target.starts_with("0X") {
            StubTarget::Address(parse_integer(target)?)
        } else {
            StubTarget::Name(target.to_owned())
        };
        let value = match value.strip_prefix("arg:") {
            None if value == "keep" => StubValue::Keep,
            None if value == "stop" => StubValue::Stop,
            Some(number) => {
                let index: u32 = number
                    .parse()
                    .map_err(|_| anyhow::anyhow!("a stub value arg:N needs a number"))?;
                ensure!(
                    (1..=MAX_ARGS as u32).contains(&index),
                    "arg:N takes 1 to {MAX_ARGS}"
                );
                StubValue::Arg(index)
            }
            None => StubValue::Int(parse_integer(value)?),
        };
        Ok(Self {
            target,
            value,
            writes,
        })
    }
}

/// What happens at a call the run does not emulate or stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownCalls {
    Stop,
    Return(u64),
}

impl UnknownCalls {
    pub fn parse(text: &str) -> Result<Self> {
        if text == "stop" {
            return Ok(Self::Stop);
        }
        match text.strip_prefix("return:") {
            Some(value) => Ok(Self::Return(parse_integer(value)?)),
            None => bail!("unknown_calls is stop or return:VALUE"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_instructions: u64,
    pub max_depth: u32,
    pub max_written: u64,
    pub heap: u64,
    pub stack: u64,
    pub trace: usize,
    /// Host bytes of emulator pages the run may keep. A write that needs
    /// more stops the run with `resident_memory_limit`.
    pub max_resident: u64,
    /// Wall-clock milliseconds the run may take; 0 takes them from
    /// max_instructions (see [`Limits::wall_ms`]). Past it the run stops
    /// with `wall_clock_limit`, which is not a property of the code.
    pub max_wall_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
            max_depth: DEFAULT_MAX_DEPTH,
            max_written: DEFAULT_MAX_WRITTEN,
            heap: DEFAULT_HEAP,
            stack: DEFAULT_STACK,
            trace: 0,
            max_resident: DEFAULT_MAX_RESIDENT,
            max_wall_ms: 0,
        }
    }
}

impl Limits {
    pub fn check(&self) -> Result<()> {
        ensure!(
            (1..=MAX_INSTRUCTIONS).contains(&self.max_instructions),
            "max_instructions is 1 to {MAX_INSTRUCTIONS}"
        );
        ensure!(self.max_depth <= MAX_DEPTH, "max_depth is 0 to {MAX_DEPTH}");
        ensure!(
            (1..=MAX_WRITTEN).contains(&self.max_written),
            "max_written is 1 to {MAX_WRITTEN} bytes"
        );
        ensure!(self.heap <= MAX_HEAP, "heap is 0 to {MAX_HEAP} bytes");
        ensure!(
            (4096..=MAX_STACK).contains(&self.stack),
            "stack is 4096 to {MAX_STACK} bytes"
        );
        ensure!(self.trace <= MAX_TRACE, "trace is 0 to {MAX_TRACE}");
        ensure!(
            (MIN_RESIDENT..=MAX_RESIDENT).contains(&self.max_resident),
            "max_resident is {MIN_RESIDENT} to {MAX_RESIDENT} bytes"
        );
        ensure!(
            self.max_wall_ms <= MAX_WALL_MS,
            "max_wall_ms is 1 to {MAX_WALL_MS}, or 0 for the default"
        );
        Ok(())
    }

    /// The run's wall-clock bound in milliseconds: max_wall_ms when given,
    /// else DEFAULT_WALL_MS or two microseconds an instruction of
    /// max_instructions when that is longer, never over MAX_WALL_MS.
    pub fn wall_ms(&self) -> u64 {
        if self.max_wall_ms != 0 {
            return self.max_wall_ms.min(MAX_WALL_MS);
        }
        (self.max_instructions / 500).clamp(DEFAULT_WALL_MS, MAX_WALL_MS)
    }
}

/// A memory view an `emulate_until` answer shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub at: AddrSpec,
    pub length: usize,
}

impl View {
    /// `ADDR:LEN` with ADDR as [`AddrSpec::parse`] reads it.
    pub fn parse(text: &str) -> Result<Self> {
        let (at, length) = text.rsplit_once(':').ok_or_else(|| {
            anyhow::anyhow!("a view is ADDR:LEN (0x1000:64, arg:1:32, reg:rdi:16)")
        })?;
        let length = parse_integer(length)?;
        ensure!(
            (1..=MAX_VIEW_BYTES as u64).contains(&length),
            "a view is 1 to {MAX_VIEW_BYTES} bytes"
        );
        Ok(Self {
            at: AddrSpec::parse(at)?,
            length: length as usize,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub entry: u64,
    pub args: Vec<ArgSpec>,
    pub registers: Vec<(String, u64)>,
    pub patches: Vec<(u64, Vec<u8>)>,
    pub stubs: Vec<Stub>,
    pub builtin_stubs: bool,
    pub unknown_calls: Option<UnknownCalls>,
    pub limits: Limits,
    /// Stop at the `hit`th arrival at this address.
    pub until: Option<(u64, u32)>,
    pub views: Vec<View>,
}

impl Request {
    pub fn check(&self) -> Result<()> {
        self.limits.check()?;
        ensure!(self.args.len() <= MAX_ARGS, "at most {MAX_ARGS} arguments");
        let buffers: usize = self
            .args
            .iter()
            .map(|arg| match arg {
                ArgSpec::Buffer { bytes, .. } => bytes.len(),
                ArgSpec::Int(_) => 0,
            })
            .sum();
        ensure!(
            buffers <= MAX_BUFFERS_TOTAL,
            "argument buffers hold at most {MAX_BUFFERS_TOTAL} bytes together"
        );
        ensure!(
            self.registers.len() <= MAX_REGISTERS,
            "at most {MAX_REGISTERS} registers"
        );
        for (name, _) in &self.registers {
            ensure!(
                !name.is_empty()
                    && name.len() <= 16
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "register names are letters, digits and _"
            );
        }
        ensure!(
            self.patches.len() <= MAX_PATCHES,
            "at most {MAX_PATCHES} patches"
        );
        let patched: usize = self.patches.iter().map(|(_, bytes)| bytes.len()).sum();
        ensure!(
            patched <= MAX_PATCH_BYTES,
            "patches hold at most {MAX_PATCH_BYTES} bytes together"
        );
        ensure!(
            self.patches.iter().all(|(_, bytes)| !bytes.is_empty()),
            "a patch writes at least one byte"
        );
        ensure!(self.stubs.len() <= MAX_STUBS, "at most {MAX_STUBS} stubs");
        ensure!(self.views.len() <= MAX_VIEWS, "at most {MAX_VIEWS} views");
        if let Some((_, hit)) = self.until {
            ensure!((1..=MAX_HITS).contains(&hit), "hit is 1 to {MAX_HITS}");
        }
        Ok(())
    }
}

/// A patch `0xADDR=HEX` or `0xADDR=str:TEXT`.
pub fn parse_patch(text: &str) -> Result<(u64, Vec<u8>)> {
    let (address, bytes) = text
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("a patch is 0xADDR=HEX or 0xADDR=str:TEXT"))?;
    ensure!(
        address.starts_with("0x"),
        "a patch address is written 0xADDR"
    );
    let bytes = match bytes.strip_prefix("str:") {
        Some(text) => {
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0);
            bytes
        }
        None => parse_hex_bytes(bytes)?,
    };
    ensure!(!bytes.is_empty(), "a patch writes at least one byte");
    Ok((parse_integer(address)?, bytes))
}

/// A register assignment `NAME=VALUE`.
pub fn parse_register(text: &str) -> Result<(String, u64)> {
    let (name, value) = text
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("a register is NAME=VALUE"))?;
    Ok((name.trim().to_ascii_lowercase(), parse_integer(value)?))
}

/// What the run may ask of the image's tables.
pub struct Environment<'a> {
    pub image: &'a Image,
    /// The name of a function, stub or thunk that starts at an address.
    pub callee_name: &'a dyn Fn(u64) -> Option<String>,
    /// Whether an address is a function start the index lists.
    pub function_start: &'a dyn Fn(u64) -> bool,
    /// The import a pointer slot is bound to (PE IAT, ELF GOT).
    pub slot_name: &'a dyn Fn(u64) -> Option<String>,
    /// Whether an address starts a linker stub that jumps to an import
    /// (ELF PLT entry, Mach-O stub, PE thunk).
    pub import_stub: &'a dyn Fn(u64) -> bool,
    /// The address of a function the image defines under this name.
    pub defined: &'a dyn Fn(&str) -> Option<u64>,
}

/// The instructions of the image, lifted graph by graph as the run reaches them.
struct Code<'a> {
    image: &'a Image,
    schema: u32,
    instructions: eval::AddressMap<u64, Arc<InstructionIr>>,
    /// The decoder's text of each instruction, for answers.
    texts: HashMap<u64, String>,
    fragments: usize,
    failed: HashMap<u64, String>,
    /// Estimated host bytes of `instructions` and `texts`.
    cache_bytes: u64,
    /// The run's `max_resident`: past it the cache is dropped and code is
    /// lifted again where the run next reaches it (P2-M2). Each lift counts
    /// toward MAX_FRAGMENTS, so a run that keeps dropping it still ends.
    cache_limit: u64,
    evictions: usize,
}

/// Host bytes an entry of the code cache holds beyond its effects.
const CACHED_INSTRUCTION_BYTES: u64 = 128;

enum Miss {
    Missing(String),
    Limit,
}

impl<'a> Code<'a> {
    fn fetch(&mut self, address: u64) -> Result<Arc<InstructionIr>, Miss> {
        if let Some(found) = self.instructions.get(&address) {
            return Ok(found.clone());
        }
        if let Some(message) = self.failed.get(&address) {
            return Err(Miss::Missing(message.clone()));
        }
        if self.fragments >= MAX_FRAGMENTS || self.instructions.len() >= MAX_CACHED_INSTRUCTIONS {
            return Err(Miss::Limit);
        }
        if self.cache_bytes > self.cache_limit {
            // Lifted code is the run's own copy and can be lifted again.
            self.instructions.clear();
            self.texts.clear();
            self.cache_bytes = 0;
            self.evictions += 1;
        }
        self.fragments += 1;
        let graph = match crate::analysis::analyze_function(self.image, address, FRAGMENT_LIMITS) {
            Ok(graph) => graph,
            Err(error) => {
                let message = format!("the analyzer could not decode code here: {error:#}");
                self.failed.insert(address, message.clone());
                return Err(Miss::Missing(message));
            }
        };
        for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
            if let std::collections::hash_map::Entry::Vacant(entry) =
                self.texts.entry(record.address)
            {
                let text: String = record.text.chars().take(80).collect();
                self.cache_bytes += text.len() as u64 + 48;
                entry.insert(text);
            }
        }
        let ir = crate::ir::lift_function_for_schema(&graph, self.schema);
        for block in ir.blocks {
            for instruction in block.instructions {
                let address = instruction.address;
                if self.instructions.contains_key(&address) {
                    continue;
                }
                // Widths are checked once here; an instruction the
                // evaluator cannot take as lifted stops as unmodeled.
                let (bytes, checked) = eval::check_widths(&instruction.effects);
                let instruction = match checked {
                    Ok(()) => instruction,
                    Err(reason) => InstructionIr {
                        effects: vec![Effect::Opaque { reason }],
                        ..instruction
                    },
                };
                self.cache_bytes += bytes as u64 + CACHED_INSTRUCTION_BYTES;
                self.instructions.insert(address, Arc::new(instruction));
            }
        }
        match self.instructions.get(&address) {
            Some(found) => Ok(found.clone()),
            None => {
                let message =
                    "the analyzer recorded no instruction that starts at this address".to_owned();
                self.failed.insert(address, message.clone());
                Err(Miss::Missing(message))
            }
        }
    }
}

struct Frame {
    entry: u64,
}

#[derive(Debug, Clone, Copy)]
enum Arrival {
    Jump { from: u64 },
    Call { site: u64 },
    Return,
}

struct CallRow {
    site: u64,
    target: u64,
    name: Option<String>,
    depth: usize,
    kind: &'static str,
    tail: bool,
    arguments: Vec<u64>,
    result: Option<u64>,
    note: Option<String>,
}

struct StopInfo {
    reason: &'static str,
    at: Option<u64>,
    details: Map<String, Value>,
}

impl StopInfo {
    fn new(reason: &'static str, at: Option<u64>) -> Self {
        Self {
            reason,
            at,
            details: Map::new(),
        }
    }

    fn with(mut self, key: &str, value: Value) -> Self {
        self.details.insert(key.to_owned(), value);
        self
    }
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn hex128(value: u128) -> String {
    format!("0x{value:x}")
}

/// Options for the reply.
#[derive(Debug, Clone, Copy)]
pub struct Render {
    pub full: bool,
    pub offset: usize,
    pub limit: usize,
    pub include_stack: bool,
}

impl Default for Render {
    fn default() -> Self {
        Self {
            full: false,
            offset: 0,
            limit: DEFAULT_RANGES_PAGE,
            include_stack: false,
        }
    }
}

/// The run's answer. `body` holds every field but the envelope's.
pub struct Report {
    pub status: &'static str,
    pub body: Map<String, Value>,
}

/// Why a run cannot start: the reply is `unsupported` with this message.
pub struct Unsupported(pub String);

struct Run<'e, 'a> {
    env: &'e Environment<'a>,
    request: &'e Request,
    convention: Convention,
    machine: Machine,
    memory: Memory<'a>,
    code: Code<'a>,
    heap: Heap,
    frames: Vec<Frame>,
    calls: Vec<CallRow>,
    calls_total: u64,
    executed: u64,
    hits: u32,
    trace: VecDeque<(u64, Vec<(String, u128)>)>,
    partial: Vec<String>,
    assumptions: Vec<String>,
    stale: Vec<u64>,
    stub_uses: Vec<u64>,
    builtin_uses: BTreeMap<&'static str, u64>,
    pointer_auth: bool,
    exclusive: bool,
    bit_scan_zero: bool,
    float: bool,
    arguments: Vec<Value>,
    stub_names: Vec<Option<String>>,
    stub_imports: HashMap<u64, bool>,
}

/// Run the request. `Err(Unsupported)` when the image cannot be emulated.
pub fn run(
    env: &Environment<'_>,
    request: &Request,
    render: Render,
) -> Result<std::result::Result<Report, Unsupported>> {
    request.check()?;
    let image = env.image;
    let Some(convention) = Convention::for_image(&image.info.format, &image.info.architecture)
    else {
        return Ok(Err(Unsupported(format!(
            "The emulator runs x86-64 (ELF, PE, Mach-O) and AArch64 (ELF, Mach-O, PE) code; this \
             image is {} {}. Its other lifted architectures have control effects (delay slots, \
             condition codes, modes) the evaluator does not implement yet.",
            image.info.format, image.info.architecture
        ))));
    };
    let mut run = match Run::new(env, request, convention)? {
        Ok(run) => run,
        Err(message) => return Ok(Err(Unsupported(message))),
    };
    let stop = run.execute();
    Ok(Ok(run.report(stop, render)))
}

impl<'e, 'a> Run<'e, 'a> {
    fn new(
        env: &'e Environment<'a>,
        request: &'e Request,
        convention: Convention,
    ) -> Result<std::result::Result<Self, String>> {
        let image = env.image;
        let mut loader = Loader::new(Some(image)).with_slot_names(env.slot_name);
        let mut memory_notes = Vec::new();
        // Loader effects, applied when a page is first read.
        let mut fixups: Vec<(u64, u64, u8)> = Vec::new();
        let mut imports = memory::Imports::default();
        if image.info.format == "elf" {
            match image.elf_relative_relocations(MAX_RELOCATIONS) {
                Ok(found) => {
                    fixups.extend(found.rows.into_iter().map(|(slot, value)| (slot, value, 8)));
                    match found.incomplete {
                        None => {}
                        Some(crate::elf_relr::LIMIT) => memory_notes.push(format!(
                            "only the first {MAX_RELOCATIONS} relative relocations are applied"
                        )),
                        Some(reason) => memory_notes.push(format!(
                            "not all relative relocations are applied: {reason}"
                        )),
                    }
                }
                Err(error) => {
                    memory_notes.push(format!("relative relocations could not be read: {error:#}"))
                }
            }
        }
        if image.info.format == "macho"
            && let Some(table) = image.macho_fixups()
        {
            for fixup in &table.fixups {
                match fixup.target {
                    crate::macho_fixups::FixupTarget::Bind { import, addend } => {
                        let name = table
                            .import(import)
                            .and_then(|row| row.name.clone())
                            .unwrap_or_else(|| format!("import#{import}"));
                        if let Some(address) = imports.address_for(&name) {
                            fixups.push((
                                fixup.location,
                                address.wrapping_add(addend as u64),
                                fixup.width,
                            ));
                        }
                    }
                    _ => {
                        if let Some(value) = fixup.static_value() {
                            fixups.push((fixup.location, value, fixup.width));
                        }
                    }
                }
            }
            if !table.is_exhaustive() {
                memory_notes.push("the Mach-O fixup table is not exhaustive".to_owned());
            }
        }
        let mut self_bound = 0usize;
        for (slot, row) in image.import_slots() {
            let Some((name, _)) = &row.name else {
                continue;
            };
            // ELF binds a symbol the image defines to its own definition
            // unless another object interposes one: the emulator has no
            // other object.
            if image.info.format == "elf"
                && let Some(address) = (env.defined)(name)
                && image.is_executable_address(address)
            {
                fixups.push((*slot, address, 8));
                self_bound += 1;
            } else if let Some(address) = imports.address_for(name) {
                fixups.push((*slot, address, 8));
            }
        }
        if self_bound > 0 {
            memory_notes.push(format!(
                "{self_bound} import slots name functions the image defines itself: they point \
                 at those functions (no other object interposes a definition)."
            ));
        }
        for (slot, value, width) in fixups {
            loader.add_fixup(slot, value, width);
        }
        let limits = request.limits;
        let mut memory = Memory::new(loader, limits.max_written, limits.max_resident);
        memory.imports = imports;
        memory.map_image();
        let own = [
            Region {
                start: STACK_TOP - limits.stack,
                end: STACK_TOP,
                writable: true,
                kind: RegionKind::Stack,
                freed: false,
            },
            Region {
                start: IMPORT_BASE,
                end: IMPORT_BASE + MAX_IMPORTS * IMPORT_STRIDE,
                writable: true,
                kind: RegionKind::Imports,
                freed: false,
            },
            Region {
                start: THREAD_BASE,
                end: THREAD_BASE + THREAD_BYTES,
                writable: true,
                kind: RegionKind::Thread,
                freed: false,
            },
            Region {
                start: PEB_BASE,
                end: PEB_BASE + PEB_BYTES,
                writable: true,
                kind: RegionKind::Peb,
                freed: false,
            },
        ];
        for region in own {
            if let Err(message) = memory.map(region) {
                return Ok(Err(format!(
                    "The emulator's fixed regions overlap the image: {message}"
                )));
            }
        }
        for (index, arg) in request.args.iter().enumerate() {
            if let ArgSpec::Buffer { bytes, .. } = arg {
                let start = BUFFER_BASE + index as u64 * BUFFER_SPACING;
                if let Err(message) = memory.map(Region {
                    start,
                    end: start + bytes.len().max(1) as u64,
                    writable: true,
                    kind: RegionKind::Buffer {
                        argument: index + 1,
                    },
                    freed: false,
                }) {
                    return Ok(Err(format!(
                        "An argument buffer overlaps the image: {message}"
                    )));
                }
                memory.init(start, bytes);
            }
        }
        for (address, bytes) in &request.patches {
            let end = address
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("patch at {} wraps", hex(*address)))?;
            let mapped = (*address..end).all(|at| memory.region_at(at).is_some());
            if !mapped {
                if (*address..end).any(|at| memory.region_at(at).is_some()) {
                    bail!(
                        "patch at {} is partly inside mapped memory; patch inside one region or \
                         outside all of them",
                        hex(*address)
                    );
                }
                memory
                    .map(Region {
                        start: *address,
                        end,
                        writable: true,
                        kind: RegionKind::Patch,
                        freed: false,
                    })
                    .map_err(|message| anyhow::anyhow!("patch: {message}"))?;
            }
            memory.init(*address, bytes);
        }
        let mut machine = Machine {
            flags: X86Flags::clear(),
            nzcv: eval::Nzcv {
                n: Some(false),
                z: Some(false),
                c: Some(false),
                v: Some(false),
            },
            ..Machine::default()
        };
        // Thread blocks: Linux TCB (self pointer at 0), Windows TEB (self
        // at 0x30, PEB at 0x60, stack bounds at 0x8 and 0x10).
        memory.init(THREAD_BASE, &THREAD_BASE.to_le_bytes());
        if image.info.format == "pe" {
            memory.init(THREAD_BASE + 0x8, &STACK_TOP.to_le_bytes());
            memory.init(
                THREAD_BASE + 0x10,
                &(STACK_TOP - limits.stack).to_le_bytes(),
            );
            memory.init(THREAD_BASE + 0x30, &THREAD_BASE.to_le_bytes());
            memory.init(THREAD_BASE + 0x60, &PEB_BASE.to_le_bytes());
        }
        if convention.x86() {
            machine.fs_base = THREAD_BASE;
            machine.gs_base = THREAD_BASE;
            machine.set("mxcsr", 0x1f80);
        } else {
            machine.set("tpidr_el0", u128::from(THREAD_BASE));
            machine.set("tpidrro_el0", u128::from(THREAD_BASE));
            if image.info.format == "pe" {
                machine.set("x18", u128::from(THREAD_BASE));
            }
        }
        let mut arguments = Vec::new();
        let mut values = Vec::new();
        for (index, arg) in request.args.iter().enumerate() {
            let value = match arg {
                ArgSpec::Int(value) => *value,
                ArgSpec::Buffer { .. } => BUFFER_BASE + index as u64 * BUFFER_SPACING,
            };
            values.push(value);
            let mut row = json!({ "index": index + 1, "value": hex(value) });
            if let ArgSpec::Buffer { bytes, kind } = arg {
                row["buffer"] = json!({ "kind": kind, "size": bytes.len() });
            }
            arguments.push(row);
        }
        // The stack at entry: the caller's area above, the return address
        // (x86-64) at the stack pointer.
        let call_sp = STACK_TOP - 0x1000;
        let registers = convention.registers();
        for (index, value) in values.iter().enumerate() {
            if let Some(register) = registers.get(index) {
                machine.set(register, u128::from(*value));
                arguments[index]["place"] = json!(register);
            } else {
                let slot = (index - registers.len()) as u64;
                let entry_sp = if convention.x86() {
                    call_sp - 8
                } else {
                    call_sp
                };
                let at = entry_sp + convention.stack_arguments() + 8 * slot;
                memory.init(at, &value.to_le_bytes());
                arguments[index]["place"] = json!(format!("stack+0x{:x}", at - entry_sp));
            }
        }
        if convention.x86() {
            let entry_sp = call_sp - 8;
            memory.init(entry_sp, &RETURN_SENTINEL.to_le_bytes());
            machine.set("rsp", u128::from(entry_sp));
        } else {
            machine.set("sp", u128::from(call_sp));
            machine.set("x30", u128::from(RETURN_SENTINEL));
        }
        for (name, value) in &request.registers {
            let bit = |index: u32| Some(*value >> index & 1 == 1);
            match name.as_str() {
                "fs_base" => machine.fs_base = *value,
                "gs_base" => machine.gs_base = *value,
                // RFLAGS bits: CF 0, PF 2, AF 4, ZF 6, SF 7, DF 10, OF 11.
                "rflags" | "eflags" => {
                    machine.flags = X86Flags {
                        cf: bit(0),
                        pf: bit(2),
                        af: bit(4),
                        zf: bit(6),
                        sf: bit(7),
                        df: bit(10),
                        of: bit(11),
                    }
                }
                // NZCV as MRS reads it: N 31, Z 30, C 29, V 28.
                "nzcv" => {
                    machine.nzcv = eval::Nzcv {
                        n: bit(31),
                        z: bit(30),
                        c: bit(29),
                        v: bit(28),
                    }
                }
                _ => machine.set(name, u128::from(*value)),
            }
        }
        let mut assumptions = vec![
            "Registers not given start at zero (vector registers too); x86 flags and NZCV start \
             clear, MXCSR and FPCR at their defaults."
                .to_owned(),
            format!(
                "Arguments are placed by the {} convention, integer and pointer classes only.",
                convention.name()
            ),
            "The image runs at its preferred addresses; bytes past a segment's file size are \
             zero; loader relocations, rebases and import binds are applied as pages are first \
             read, and every import slot points at a synthetic import (16 zero bytes)."
                .to_owned(),
            "The thread pointer (fs, gs, tpidr_el0) points at a zeroed thread block whose first \
             word points to itself (on PE a TEB with its self and PEB pointers)."
                .to_owned(),
        ];
        assumptions.extend(memory_notes);
        let stub_names = request
            .stubs
            .iter()
            .map(|stub| match &stub.target {
                StubTarget::Name(name) => Some(normalize_name(name).to_owned()),
                StubTarget::Address(_) => None,
            })
            .collect();
        Ok(Ok(Self {
            env,
            request,
            convention,
            machine,
            memory,
            code: Code {
                image,
                // AArch64 code lifts with the newest A64 schema (system
                // instructions, IR schema 47); x86-64 with the newest x86
                // one (packed conversions, IR schema 48).
                schema: if convention.x86() {
                    crate::ir::X86_PACKED_CONVERT_IR_SCHEMA_VERSION
                } else {
                    // Interleaved structures and signed register-offset
                    // loads (IR schema 60) over the system schema 47.
                    crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION
                },
                instructions: eval::AddressMap::default(),
                texts: HashMap::new(),
                fragments: 0,
                failed: HashMap::new(),
                cache_bytes: 0,
                cache_limit: limits.max_resident,
                evictions: 0,
            },
            heap: Heap::new(limits.heap),
            frames: vec![Frame {
                entry: request.entry,
            }],
            calls: Vec::new(),
            calls_total: 0,
            executed: 0,
            hits: 0,
            trace: VecDeque::new(),
            partial: Vec::new(),
            assumptions,
            stale: Vec::new(),
            stub_uses: vec![0; request.stubs.len()],
            builtin_uses: BTreeMap::new(),
            pointer_auth: false,
            exclusive: false,
            bit_scan_zero: false,
            float: false,
            arguments,
            stub_names,
            stub_imports: HashMap::new(),
        }))
    }

    fn sp(&self) -> u64 {
        self.machine.register(self.convention.stack_pointer()) as u64
    }

    /// The integer arguments of a call at its target: registers, then the
    /// stack above the return address.
    fn call_arguments(&mut self, count: usize) -> Vec<u64> {
        let registers = self.convention.registers();
        let sp = self.sp();
        (0..count)
            .map(|index| match registers.get(index) {
                Some(register) => self.machine.register(register) as u64,
                None => {
                    let slot = (index - registers.len()) as u64;
                    let at = sp + self.convention.stack_arguments() + 8 * slot;
                    self.memory.read_u64(at).unwrap_or(0)
                }
            })
            .collect()
    }

    /// Leave a function that a stub answered: back to its caller.
    fn stub_return(&mut self, value: u64) -> Result<u64, StopInfo> {
        let register = self.convention.return_register();
        self.machine.set(register, u128::from(value));
        if self.convention.x86() {
            let rsp = self.sp();
            let target = self.memory.read_u64(rsp).map_err(|error| {
                self.memory_stop(error, rsp)
                    .with("during", json!("return from a stub"))
            })?;
            self.machine.set("rsp", u128::from(rsp.wrapping_add(8)));
            Ok(target)
        } else {
            Ok(self.machine.register("x30") as u64)
        }
    }

    fn memory_stop(&self, error: MemoryError, at: u64) -> StopInfo {
        match error {
            MemoryError::Fault {
                address,
                access,
                why,
            } => StopInfo::new("memory_fault", Some(at))
                .with("address", json!(hex(address)))
                .with("access", json!(access.name()))
                .with("why", json!(why))
                .with(
                    "region",
                    json!(
                        self.memory
                            .region_at(address)
                            .map(|region| region.kind.label())
                    ),
                ),
            MemoryError::WriteLimit => StopInfo::new("memory_limit", Some(at)).with(
                "why",
                json!(format!(
                    "more than max_written ({} bytes) distinct bytes were written",
                    self.memory.written_limit
                )),
            ),
            MemoryError::ResidentLimit => StopInfo::new("resident_memory_limit", Some(at))
                .with(
                    "why",
                    json!(format!(
                        "the run keeps {} changed pages of 4096 bytes and a write needs one more \
                         than max_resident ({} bytes of host memory) allows",
                        self.memory.resident_pages(),
                        self.memory.resident_limit_bytes()
                    )),
                )
                .with("pages", json!(self.memory.resident_pages()))
                .with("bytes_written", json!(self.memory.written_bytes)),
            MemoryError::Deadline => self.wall_clock_stop(Some(at)),
            MemoryError::ImageRead { address, message } => StopInfo::new("memory_fault", Some(at))
                .with("address", json!(hex(address)))
                .with("access", json!("read"))
                .with(
                    "why",
                    json!(format!("the image bytes could not be read: {message}")),
                ),
        }
    }

    fn callee_name(&self, target: u64) -> Option<String> {
        self.memory
            .imports
            .name_at(target)
            .map(str::to_owned)
            .or_else(|| (self.env.callee_name)(target))
    }

    fn is_import(&self, target: u64) -> bool {
        (IMPORT_BASE..IMPORT_BASE + MAX_IMPORTS * IMPORT_STRIDE).contains(&target)
    }

    fn record(&mut self, row: CallRow) {
        self.calls_total += 1;
        if self.calls.len() < MAX_CALL_ROWS {
            self.calls.push(row);
        }
    }

    fn stub_for(&self, target: u64, name: Option<&str>) -> Option<usize> {
        self.request
            .stubs
            .iter()
            .enumerate()
            .find(|(index, stub)| match &stub.target {
                StubTarget::Address(address) => *address == target,
                StubTarget::Name(raw) => name.is_some_and(|name| {
                    let wanted = [
                        raw.as_str(),
                        self.stub_names[*index].as_deref().unwrap_or(""),
                    ];
                    wanted.contains(&name) || wanted.contains(&normalize_name(name))
                }),
            })
            .map(|(index, _)| index)
    }

    fn argument_rows(&mut self, values: &[u64]) -> Value {
        let rows: Vec<Value> = values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let mut row = json!({ "index": index + 1, "value": hex(*value) });
                if let Some(preview) = self.preview(*value) {
                    row["points_to"] = preview;
                }
                row
            })
            .collect();
        json!(rows)
    }

    /// What a pointer value points at: the region and, for text, the text.
    fn preview(&mut self, value: u64) -> Option<Value> {
        let region = self.memory.region_at(value)?.kind.label();
        let bytes = self.memory.peek(value, PREVIEW_BYTES);
        let mut row = json!({ "region": region });
        if let Some(text) = text_of(&bytes) {
            row["text"] = json!(text);
        } else if !bytes.is_empty() {
            row["bytes"] = json!(hex_bytes(&bytes[..bytes.len().min(16)]));
        }
        Some(row)
    }

    /// A call, or a tail jump into another function: stub, stop, or emulate.
    fn arrive_at_function(
        &mut self,
        target: u64,
        site: u64,
        tail: bool,
    ) -> Result<(u64, Option<Arrival>), StopInfo> {
        let name = self.callee_name(target);
        let depth = self.frames.len() - 1;
        if let Some(index) = self.stub_for(target, name.as_deref()) {
            self.stub_uses[index] += 1;
            let stub = self.request.stubs[index].clone();
            let arguments = self.call_arguments(CALL_ARGUMENTS);
            let argument = |number: u32| arguments.get(number as usize - 1).copied().unwrap_or(0);
            let value = match stub.value {
                StubValue::Int(value) => value,
                StubValue::Arg(number) => argument(number),
                StubValue::Keep => self.machine.register(self.convention.return_register()) as u64,
                StubValue::Stop => {
                    let rows = self.argument_rows(&arguments);
                    self.record(CallRow {
                        site,
                        target,
                        name: name.clone(),
                        depth,
                        kind: "stub_stop",
                        tail,
                        arguments,
                        result: None,
                        note: Some(format!("stub {index} stops the run")),
                    });
                    return Err(StopInfo::new("stopped_at_call", Some(site))
                        .with("target", json!(hex(target)))
                        .with("name", json!(name))
                        .with("tail_call", json!(tail))
                        .with("arguments", rows)
                        .with("why", json!(format!("stub {index} says stop here"))));
                }
            };
            for (at, bytes) in &stub.writes {
                let address = match at {
                    AddrSpec::Absolute(address) => *address,
                    AddrSpec::Arg { index, offset } => {
                        argument(*index).wrapping_add(*offset as u64)
                    }
                    AddrSpec::Register(_) => 0,
                };
                if let Err(error) = self.memory.write(address, bytes) {
                    let reason = match error {
                        MemoryError::Fault { why, .. } => why.to_owned(),
                        error @ (MemoryError::ResidentLimit | MemoryError::Deadline) => {
                            return Err(self.memory_stop(error, site).with("stub", json!(index)));
                        }
                        other => format!("{other:?}"),
                    };
                    return Err(StopInfo::new("bad_stub", Some(site))
                        .with("stub", json!(index))
                        .with("target", json!(hex(target)))
                        .with("name", json!(name))
                        .with(
                            "why",
                            json!(format!(
                                "the stub's write of {} bytes at {} failed: {reason}",
                                bytes.len(),
                                hex(address)
                            )),
                        ));
                }
            }
            self.record(CallRow {
                site,
                target,
                name,
                depth,
                kind: "stub",
                tail,
                arguments: arguments.clone(),
                result: Some(value),
                note: Some(format!("stub {index}")),
            });
            let back = self.stub_return(value)?;
            return Ok((back, tail.then_some(Arrival::Return)));
        }
        if self.request.builtin_stubs
            && let Some(builtin) = name.as_deref().and_then(Builtin::for_name)
        {
            let arguments = self.call_arguments(builtin.arguments());
            let budget = self.steps_left();
            let result = stubs::run(
                builtin,
                &arguments,
                &mut self.memory,
                &mut self.heap,
                budget,
            );
            let value = match result {
                Ok(value) => value,
                Err(BuiltinError::Budget) => {
                    return Err(StopInfo::new("instruction_limit", Some(site))
                        .with("in_builtin", json!(builtin.name()))
                        .with("builtin_steps", json!(self.memory.charged_steps))
                        .with(
                            "why",
                            json!(format!(
                                "the built-in's work (one step for {} bytes read or written) \
                                 needed more steps than max_instructions ({}) left",
                                stubs::BYTES_PER_STEP,
                                self.request.limits.max_instructions
                            )),
                        ));
                }
                Err(BuiltinError::Memory(error)) => {
                    return Err(self
                        .memory_stop(error, site)
                        .with("in_builtin", json!(builtin.name())));
                }
                Err(BuiltinError::BadFree(pointer)) => {
                    return Err(StopInfo::new("bad_stub", Some(site))
                        .with("builtin", json!("free"))
                        .with(
                            "why",
                            json!(format!(
                                "free({}) of a pointer the emulator heap did not hand out \
                                 (or freed twice)",
                                hex(pointer)
                            )),
                        ));
                }
                Err(BuiltinError::Unterminated(address)) => {
                    return Err(StopInfo::new("bad_stub", Some(site))
                        .with("builtin", json!(builtin.name()))
                        .with(
                            "why",
                            json!(format!(
                                "no terminating zero within 64 MiB of {}",
                                hex(address)
                            )),
                        ));
                }
            };
            *self.builtin_uses.entry(builtin.name()).or_default() += 1;
            let note = (builtin == Builtin::Malloc || builtin == Builtin::Calloc)
                .then(|| value == 0)
                .filter(|empty| *empty)
                .map(|_| "the emulator heap is exhausted: returned NULL".to_owned());
            self.record(CallRow {
                site,
                target,
                name,
                depth,
                kind: "builtin",
                tail,
                arguments,
                result: Some(value),
                note,
            });
            let back = self.stub_return(value)?;
            return Ok((back, tail.then_some(Arrival::Return)));
        }
        // A linker stub for an import the image does not define is the
        // import: the call is reported at its own site, not at the stub's jump.
        let stub_import = match self.stub_imports.get(&target) {
            Some(known) => *known,
            None => {
                let known = (self.env.import_stub)(target)
                    && name
                        .as_deref()
                        .is_none_or(|name| (self.env.defined)(name).is_none());
                self.stub_imports.insert(target, known);
                known
            }
        };
        let import = self.is_import(target) || stub_import;
        let code = !import && self.env.image.is_executable_address(target);
        let beyond = if tail {
            self.request.limits.max_depth == 0
        } else {
            depth + 1 > self.request.limits.max_depth as usize
        };
        if !code || beyond {
            let why = if import {
                "a call to an import: its code is not in this image"
            } else if !code {
                "the target is not code in the image"
            } else {
                "the call is deeper than max_depth"
            };
            let arguments = self.call_arguments(CALL_ARGUMENTS);
            if let Some(UnknownCalls::Return(value)) = self.request.unknown_calls {
                self.record(CallRow {
                    site,
                    target,
                    name,
                    depth,
                    kind: "unknown_return",
                    tail,
                    arguments,
                    result: Some(value),
                    note: Some(why.to_owned()),
                });
                let back = self.stub_return(value)?;
                return Ok((back, tail.then_some(Arrival::Return)));
            }
            let rows = self.argument_rows(&arguments);
            let reason = if code {
                "call_depth_limit"
            } else {
                "stopped_at_call"
            };
            self.record(CallRow {
                site,
                target,
                name: name.clone(),
                depth,
                kind: "stopped",
                tail,
                arguments,
                result: None,
                note: Some(why.to_owned()),
            });
            return Err(StopInfo::new(reason, Some(site))
                .with("target", json!(hex(target)))
                .with("name", json!(name))
                .with("tail_call", json!(tail))
                .with("arguments", rows)
                .with("why", json!(why))
                .with(
                    "next",
                    json!(
                        "Give a stub for this function (a return value and memory writes) to \
                         continue past it, or unknown_calls return:VALUE."
                    ),
                ));
        }
        let arguments = self.call_arguments(CALL_ARGUMENTS);
        self.record(CallRow {
            site,
            target,
            name,
            depth: if tail { depth } else { depth + 1 },
            kind: "emulated",
            tail,
            arguments,
            result: None,
            note: None,
        });
        if tail {
            if let Some(frame) = self.frames.last_mut() {
                frame.entry = target;
            }
        } else {
            self.frames.push(Frame { entry: target });
        }
        Ok((target, None))
    }

    /// Steps of max_instructions not yet used: by instructions (repeat
    /// iterations too) or by the work of built-ins.
    fn steps_left(&self) -> u64 {
        self.request
            .limits
            .max_instructions
            .saturating_sub(self.executed.saturating_add(self.memory.charged_steps))
    }

    /// The stop for a passed deadline. Where it falls depends on the host,
    /// so nothing about it describes the code.
    fn wall_clock_stop(&self, at: Option<u64>) -> StopInfo {
        let wall_ms = self.request.limits.wall_ms();
        StopInfo::new("wall_clock_limit", at)
            .with(
                "why",
                json!(format!(
                    "the run took longer than its wall-clock bound ({wall_ms} ms); where it \
                     stopped depends on this host's speed and load, not on the code"
                )),
            )
            .with("max_wall_ms", json!(wall_ms))
            .with("deterministic", json!(false))
    }

    /// Run to a stop. The wall-clock deadline is armed only here: reads for
    /// the report afterwards never time out.
    fn execute(&mut self) -> StopInfo {
        let wall = std::time::Duration::from_millis(self.request.limits.wall_ms());
        self.memory
            .set_deadline(std::time::Instant::now().checked_add(wall));
        let stop = self.execute_to_stop();
        self.memory.set_deadline(None);
        stop
    }

    fn execute_to_stop(&mut self) -> StopInfo {
        let mut pc = self.request.entry;
        let mut arrival: Option<Arrival> = None;
        let x86 = self.convention.x86();
        let mut writes = eval::Writes::default();
        let mut since_clock = 0u32;
        let mut fragments = self.code.fragments;
        loop {
            if let Some(kind) = arrival.take() {
                if pc == RETURN_SENTINEL {
                    let mut stop = StopInfo::new("returned", None);
                    if self.frames.len() > 1 {
                        stop = stop.with(
                            "note",
                            json!(format!(
                                "returned to the entry's caller from call depth {}",
                                self.frames.len() - 1
                            )),
                        );
                    }
                    return stop;
                }
                let site = match kind {
                    Arrival::Call { site } => Some((site, false)),
                    Arrival::Jump { from } => {
                        let entry = self.frames.last().map_or(0, |frame| frame.entry);
                        let tail = self.is_import(pc)
                            || (pc != entry
                                && ((self.env.function_start)(pc)
                                    || (!self.request.stubs.is_empty()
                                        && self
                                            .stub_for(pc, self.callee_name(pc).as_deref())
                                            .is_some())));
                        tail.then_some((from, true))
                    }
                    Arrival::Return => {
                        if self.frames.len() > 1 {
                            self.frames.pop();
                        }
                        None
                    }
                };
                if let Some((site, tail)) = site {
                    match self.arrive_at_function(pc, site, tail) {
                        Ok((next, again)) => {
                            // A stub answered: back at the caller (a tail
                            // jump also leaves the frame). Emulated: at the
                            // callee's first instruction.
                            pc = next;
                            arrival = again;
                            if arrival.is_some() {
                                continue;
                            }
                        }
                        Err(stop) => return stop,
                    }
                }
            }
            if let Some((address, hit)) = self.request.until
                && pc == address
            {
                self.hits += 1;
                if self.hits >= hit {
                    return StopInfo::new("reached", Some(pc)).with("hit", json!(self.hits));
                }
            }
            let budget = self.steps_left();
            if budget == 0 {
                let stop = StopInfo::new("instruction_limit", Some(pc));
                if self.memory.charged_steps == 0 {
                    return stop.with(
                        "why",
                        json!(format!(
                            "max_instructions ({}) were executed",
                            self.request.limits.max_instructions
                        )),
                    );
                }
                return stop
                    .with("builtin_steps", json!(self.memory.charged_steps))
                    .with(
                        "why",
                        json!(format!(
                            "max_instructions ({}) were used: {} instructions executed and {} \
                             steps of built-in work (one for {} bytes read or written)",
                            self.request.limits.max_instructions,
                            self.executed,
                            self.memory.charged_steps,
                            stubs::BYTES_PER_STEP
                        )),
                    );
            }
            // The clock is read every WALL_CHECK_STEPS instructions and after
            // every code analysis (the slow step of a run).
            since_clock += 1;
            if since_clock >= WALL_CHECK_STEPS || fragments != self.code.fragments {
                since_clock = 0;
                fragments = self.code.fragments;
                if self.memory.deadline_passed() {
                    return self.wall_clock_stop(Some(pc));
                }
            }
            if let Err(error) = self.memory.check(pc, 1, Access::Execute) {
                let mut stop = self.memory_stop(error, pc);
                stop.reason = "memory_fault";
                return stop;
            }
            let instruction = match self.code.fetch(pc) {
                Ok(instruction) => instruction,
                Err(Miss::Missing(message)) => {
                    return StopInfo::new("code_not_found", Some(pc)).with("why", json!(message));
                }
                Err(Miss::Limit) => {
                    return StopInfo::new("instruction_limit", Some(pc)).with(
                        "why",
                        json!("the run analysed more code fragments than one run may"),
                    );
                }
            };
            let next = pc.wrapping_add(u64::from(instruction.size));
            if self.memory.was_written(pc, u64::from(instruction.size)) {
                if self.stale.len() < 16 && !self.stale.contains(&pc) {
                    self.stale.push(pc);
                }
            }
            let mut exec = Exec::new(
                &self.machine,
                &mut self.memory,
                next,
                x86,
                budget,
                std::mem::take(&mut writes),
            );
            let evaluated = exec.run(&instruction.effects);
            let (control, notes, extra, finished) = exec.finish();
            writes = finished;
            self.pointer_auth |= notes.pointer_auth;
            self.exclusive |= notes.exclusive_store;
            self.bit_scan_zero |= notes.bit_scan_zero;
            self.float |= notes.float;
            let written = match evaluated {
                Ok(()) => eval::commit(
                    &mut writes,
                    &mut self.machine,
                    &mut self.memory,
                    self.request.limits.trace > 0,
                ),
                Err(stop) => Err(stop),
            };
            let written = match written {
                Ok(written) => written,
                Err(stop) => return self.evaluation_stop(stop, &instruction),
            };
            self.executed += 1 + extra;
            if self.request.limits.trace > 0 {
                if self.trace.len() == self.request.limits.trace {
                    self.trace.pop_front();
                }
                self.trace.push_back((
                    pc,
                    written
                        .into_iter()
                        .map(|(root, value)| (root.as_str().to_owned(), value))
                        .collect(),
                ));
            }
            match control {
                Control::Next => pc = next,
                Control::Jump(target) => {
                    // Even a jump to the next instruction may enter another
                    // function (a tail call laid out just before its callee).
                    arrival = Some(Arrival::Jump { from: pc });
                    pc = target;
                }
                Control::Call { target, .. } => {
                    arrival = Some(Arrival::Call { site: pc });
                    pc = target;
                }
                Control::Return(target) => {
                    arrival = Some(Arrival::Return);
                    pc = target;
                }
            }
        }
    }

    fn evaluation_stop(&self, stop: Stop, instruction: &InstructionIr) -> StopInfo {
        let at = Some(instruction.address);
        let text = self.code.texts.get(&instruction.address).cloned();
        let described = |info: StopInfo| {
            info.with("bytes", json!(instruction.bytes.as_str()))
                .with("instruction", json!(text))
                .with("lift_status", json!(instruction.status))
        };
        match stop {
            Stop::Memory(error) => described(self.memory_stop(error, instruction.address)),
            Stop::Undefined(what) => described(StopInfo::new("undefined_value", at).with(
                "why",
                json!(format!(
                    "the instruction reads {what}, which zword's model leaves undefined at this \
                     point"
                )),
            )),
            Stop::Unmodeled(reason) => {
                described(StopInfo::new("unmodeled_instruction", at).with("why", json!(reason)))
            }
            Stop::Trap(what) => described(StopInfo::new("trap", at).with("why", json!(what))),
            Stop::SystemCall(what) => described(StopInfo::new("system_call", at).with(
                "why",
                json!(format!(
                    "{what}: no operating system exists inside the emulator"
                )),
            )),
            Stop::Budget => StopInfo::new("instruction_limit", at).with(
                "why",
                json!("a repeated string instruction needed more iterations than were left"),
            ),
        }
    }

    fn register_dump(&self) -> Value {
        let mut registers = Map::new();
        let names: Vec<String> = if self.convention.x86() {
            [
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
                "r12", "r13", "r14", "r15",
            ]
            .iter()
            .map(|name| (*name).to_owned())
            .collect()
        } else {
            (0..=30)
                .map(|index| format!("x{index}"))
                .chain(std::iter::once("sp".to_owned()))
                .collect()
        };
        for name in &names {
            registers.insert(name.clone(), json!(hex128(self.machine.register(name))));
        }
        let vectors: Vec<String> = if self.convention.x86() {
            (0..16).map(|index| format!("xmm{index}")).collect()
        } else {
            (0..32).map(|index| format!("v{index}")).collect()
        };
        for name in vectors {
            let value = self.machine.register(&name);
            if value != 0 {
                registers.insert(name, json!(hex128(value)));
            }
        }
        let flag = |flag: Option<bool>| match flag {
            Some(true) => json!(1),
            Some(false) => json!(0),
            None => json!("undefined"),
        };
        if self.convention.x86() {
            let flags = self.machine.flags;
            registers.insert(
                "flags".to_owned(),
                json!({
                    "cf": flag(flags.cf), "pf": flag(flags.pf), "af": flag(flags.af),
                    "zf": flag(flags.zf), "sf": flag(flags.sf), "of": flag(flags.of),
                    "df": flag(flags.df),
                }),
            );
        } else {
            let nzcv = self.machine.nzcv;
            registers.insert(
                "nzcv".to_owned(),
                json!({ "n": flag(nzcv.n), "z": flag(nzcv.z), "c": flag(nzcv.c), "v": flag(nzcv.v) }),
            );
        }
        Value::Object(registers)
    }

    fn report(mut self, stop: StopInfo, render: Render) -> Report {
        let mut body = Map::new();
        let reached = matches!(stop.reason, "returned" | "reached");
        if self.request.until.is_some() && stop.reason == "returned" {
            self.partial
                .push("the function returned before the until address was reached".to_owned());
        }
        if stop.reason != "returned" && stop.reason != "reached" {
            self.partial
                .push(format!("the run stopped: {}", stop.reason));
        }
        if !self.stale.is_empty() {
            self.partial.push(
                "stale_code_executed: instructions whose bytes the run overwrote were executed \
                 as originally lifted"
                    .to_owned(),
            );
        }
        if self.heap.exhausted {
            self.partial
                .push("heap_exhausted: an allocation over the heap bound returned NULL".to_owned());
        }
        let mut stop_row = json!({ "reason": stop.reason });
        if let Some(at) = stop.at {
            stop_row["at"] = json!(hex(at));
        }
        for (key, value) in stop.details {
            stop_row[key] = value;
        }
        body.insert("stop".to_owned(), stop_row);
        body.insert("instructions".to_owned(), json!(self.executed));
        body.insert(
            "entry".to_owned(),
            json!({
                "address": hex(self.request.entry),
                "convention": self.convention.name(),
                "arguments": self.arguments,
            }),
        );
        if stop.reason == "returned" {
            let (first, second, vector) = if self.convention.x86() {
                ("rax", "rdx", "xmm0")
            } else {
                ("x0", "x1", "v0")
            };
            let value = self.machine.register(first) as u64;
            let mut row = json!({
                first: hex(value),
                "signed": value as i64,
                "low32": format!("0x{:x}", value as u32),
                second: hex(self.machine.register(second) as u64),
                format!("{vector}_low64"): hex(self.machine.register(vector) as u64),
            });
            if let Some(preview) = self.preview(value) {
                row["points_to"] = preview;
            }
            body.insert("return".to_owned(), row);
        }
        let rows: Vec<Value> = self
            .calls
            .iter()
            .map(|call| {
                let mut row = json!({
                    "at": hex(call.site),
                    "target": hex(call.target),
                    "kind": call.kind,
                    "depth": call.depth,
                    "arguments": call.arguments.iter().map(|value| hex(*value)).collect::<Vec<_>>(),
                });
                if let Some(name) = &call.name {
                    row["name"] = json!(name);
                }
                if call.tail {
                    row["tail_call"] = json!(true);
                }
                if let Some(result) = call.result {
                    row["returned"] = json!(hex(result));
                }
                if let Some(note) = &call.note {
                    row["note"] = json!(note);
                }
                row
            })
            .collect();
        body.insert(
            "calls".to_owned(),
            json!({ "total": self.calls_total, "rows": rows, "truncated": self.calls_total > self.calls.len() as u64 }),
        );
        // Memory written, by region, stack counted apart.
        let ranges = self.memory.written_ranges();
        let mut stack_bytes = 0u64;
        let mut code_written = Vec::new();
        let mut listed = Vec::new();
        for (address, length) in ranges {
            let kind = self
                .memory
                .region_at(address)
                .map(|region| region.kind.clone());
            if matches!(
                kind,
                Some(RegionKind::Image {
                    executable: true,
                    ..
                })
            ) {
                code_written.push(json!({ "address": hex(address), "length": length }));
            }
            if kind == Some(RegionKind::Stack) && !render.include_stack {
                stack_bytes += length;
                continue;
            }
            listed.push((address, length, kind));
        }
        let total = listed.len();
        let per_range = if render.full { MAX_VIEW_BYTES } else { 256 };
        let page: Vec<Value> = listed
            .iter()
            .skip(render.offset)
            .take(render.limit)
            .map(|(address, length, kind)| {
                let shown = (*length as usize).min(per_range);
                let bytes = self.memory.final_bytes(*address, shown);
                let mut row = json!({
                    "address": hex(*address),
                    "length": length,
                    "region": kind.as_ref().map(RegionKind::label),
                    "bytes": hex_bytes(&bytes),
                });
                if shown < *length as usize {
                    row["truncated"] = json!(true);
                }
                if let Some(text) = text_of(&bytes) {
                    row["text"] = json!(text);
                }
                row
            })
            .collect();
        let next_offset =
            (render.offset + render.limit < total).then_some(render.offset + render.limit);
        body.insert(
            "memory_written".to_owned(),
            json!({
                "ranges": page,
                "total_ranges": total,
                "offset": render.offset,
                "next_offset": next_offset,
                "bytes_written": self.memory.written_bytes,
                "stack_bytes_written": stack_bytes,
                "stack_listed": render.include_stack,
            }),
        );
        if !code_written.is_empty() {
            body.insert(
                "code_written".to_owned(),
                json!({
                    "ranges": code_written.iter().take(32).collect::<Vec<_>>(),
                    "note": "The run wrote to the image's code. Emulator memory holds the new \
                             bytes, but the lifted code does not change: zword executes the \
                             instructions as originally lifted.",
                    "stale_instructions_executed": self.stale.iter().map(|at| hex(*at)).collect::<Vec<_>>(),
                }),
            );
        }
        if self.request.until.is_some() || render.full {
            body.insert("registers".to_owned(), self.register_dump());
        }
        if !self.request.views.is_empty() {
            let views: Vec<Value> = self
                .request
                .views
                .clone()
                .iter()
                .map(|view| {
                    let address = match &view.at {
                        AddrSpec::Absolute(address) => Some(*address),
                        AddrSpec::Register(name) => Some(self.machine.register(name) as u64),
                        AddrSpec::Arg { index, offset } => self
                            .arguments
                            .get(*index as usize - 1)
                            .and_then(|row| row["value"].as_str())
                            .and_then(|text| u64::from_str_radix(&text[2..], 16).ok())
                            .map(|value| value.wrapping_add(*offset as u64)),
                    };
                    let Some(address) = address else {
                        return json!({ "at": format!("{:?}", view.at), "status": "not_found",
                            "message": "no such argument" });
                    };
                    let bytes = self.memory.peek(address, view.length);
                    let mut row = json!({
                        "address": hex(address),
                        "requested": view.length,
                        "length": bytes.len(),
                        "region": self.memory.region_at(address).map(|region| region.kind.label()),
                        "bytes": hex_bytes(&bytes),
                    });
                    if bytes.len() < view.length {
                        row["note"] = json!("the view stops at the first unmapped byte");
                    }
                    if let Some(text) = text_of(&bytes) {
                        row["text"] = json!(text);
                    }
                    row
                })
                .collect();
            body.insert("memory".to_owned(), json!(views));
        }
        if !self.trace.is_empty() {
            let rows: Vec<Value> = self
                .trace
                .iter()
                .map(|(address, written)| {
                    let mut registers = Map::new();
                    for (root, value) in written.iter().take(8) {
                        registers.insert(root.clone(), json!(hex128(*value)));
                    }
                    json!({
                        "at": hex(*address),
                        "instruction": self.code.texts.get(address),
                        "wrote": registers,
                    })
                })
                .collect();
            body.insert("trace".to_owned(), json!(rows));
        }
        let mut stubs = Vec::new();
        for (index, uses) in self.stub_uses.iter().enumerate() {
            let stub = &self.request.stubs[index];
            stubs.push(json!({
                "stub": index,
                "target": match &stub.target {
                    StubTarget::Address(address) => hex(*address),
                    StubTarget::Name(name) => name.clone(),
                },
                "uses": uses,
            }));
        }
        if !stubs.is_empty() {
            body.insert("stubs_used".to_owned(), json!(stubs));
        }
        if !self.builtin_uses.is_empty() {
            body.insert("builtin_stubs_used".to_owned(), json!(self.builtin_uses));
            self.assumptions.push(
                "Built-in stubs (memcpy, strlen, malloc, ...) stand for the library: they act on \
                 emulator memory and change only the return register; malloc returns zeroed \
                 16-byte-aligned blocks of the emulator heap."
                    .to_owned(),
            );
        }
        if self.stub_uses.iter().any(|uses| *uses > 0)
            || self.calls.iter().any(|call| call.kind == "unknown_return")
        {
            self.assumptions.push(
                "A stubbed call changes only the return register, the stack pointer as a return \
                 does, and the memory its writes name."
                    .to_owned(),
            );
        }
        if self.pointer_auth {
            self.assumptions.push(
                "Pointer authentication (sign, authenticate, strip) is the identity: the \
                 emulator's pointers carry no codes."
                    .to_owned(),
            );
        }
        if self.exclusive {
            self.assumptions
                .push("Every exclusive store succeeds (one thread, no interference).".to_owned());
        }
        if self.bit_scan_zero {
            self.assumptions.push(
                "BSF/BSR of zero leave the destination unchanged, as Intel and AMD processors do \
                 (the IR leaves it undefined)."
                    .to_owned(),
            );
        }
        if self.float {
            self.assumptions.push(
                "Floating-point results are computed on the host's IEEE arithmetic with \
                 round-to-nearest; NaN payloads may differ from the processor's."
                    .to_owned(),
            );
        }
        body.insert("assumptions".to_owned(), json!(self.assumptions));
        body.insert("partial_reasons".to_owned(), json!(self.partial));
        body.insert("inferred".to_owned(), json!(INFERRED));
        if render.full {
            body.insert("observed".to_owned(), json!(OBSERVED));
            body.insert(
                "code".to_owned(),
                json!({
                    "graphs_analysed": self.code.fragments,
                    "instructions_lifted": self.code.instructions.len(),
                    "cache_evictions": self.code.evictions,
                    "ir_schema": self.code.schema,
                }),
            );
        }
        let status = if reached && self.partial.is_empty() {
            "complete"
        } else {
            "partial"
        };
        Report { status, body }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes as text when they read as text: ASCII up to a NUL (at least
/// two characters), or UTF-16LE likewise.
fn text_of(bytes: &[u8]) -> Option<String> {
    let printable =
        |byte: u8| byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n' | b'\r');
    let narrow: Vec<u8> = bytes
        .iter()
        .copied()
        .take_while(|byte| *byte != 0)
        .collect();
    if narrow.len() >= 2 && narrow.iter().all(|byte| printable(*byte)) {
        return Some(String::from_utf8_lossy(&narrow).into_owned());
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    if units.len() >= 2
        && units
            .iter()
            .all(|unit| *unit < 0x80 && printable(*unit as u8))
    {
        return Some(String::from_utf16_lossy(&units));
    }
    None
}
