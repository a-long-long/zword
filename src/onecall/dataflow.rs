//! Data-flow questions about one function, and about the call sites of one
//! function, answered from the decompiler's own SSA values.
//!
//! Three questions (see `benchmarks/results/dataflow-batch10/NOTES.md`):
//!
//! * [`value_origin`]: where a call argument, a returned value, a stored
//!   value or a register at an instruction comes from, as a bounded list of
//!   sources (the backward slice).
//! * [`value_uses`]: where a parameter or a call's result goes (the forward
//!   slice): call arguments, stores, comparisons, returns.
//! * [`caller_args`]: for each direct call site of a function, the origin of
//!   one argument in the caller. One level; nothing is propagated further.
//!
//! Nothing here is stored and no stored format is read differently: the
//! function's graph is the one `decompile` pins (loaded, or analysed and
//! saved as that tool does), and the decompiler pipeline runs on it in
//! memory for the SSA values, which no stored document holds.
//!
//! Every source and use is inferred. Instruction addresses, string bytes
//! and names from the image's tables are the observed anchors.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Result, bail, ensure};
use serde_json::{Map, Value, json};

use super::{
    Detail, Resolution, Session, Subject, brief, check_reference_subject, functions_complete, hex,
    page_bounds, refs_complete, resolve, rows_to, subject_json,
};
use crate::arm32::ArmMode;
use crate::decompile::{
    callees,
    calls::{self, ArgPlace, CallTable, CalleeKind, CalleeSource, RecoveredCall},
    hir::{self, ArgLoc, Class, IntrinsicDef, Op, RetLoc, Target, Terminator, ValueId, VarId},
    origin::InsnIx,
    pipeline::{self, SsaDocument},
    ssa_build::{self, BuildOptions, Reach},
};
use crate::function_index::{Containing, Function, FunctionIndex, NameKind};
use crate::ir::{BinaryOp, CallConvention, FunctionIr};
use crate::lookup::{self, QuickOutcome};
use crate::quick_refs::{PartialRows, RefKind};
use crate::ssa::Variable;
use crate::store;

/// Most sources one backward answer lists.
pub const MAX_SOURCES: usize = 64;
/// Most values one walk visits.
const MAX_VISITED: usize = 512;
/// Longest chain of operations a backward walk follows.
const MAX_DEPTH: u32 = 48;
/// Most defining instruction addresses one answer lists.
const MAX_DEFINING: usize = 32;
/// Store-chain steps one load may cost.
const MAX_STORE_WALK: usize = 256;
/// Most loads of one function whose stored values the forward walk resolves.
const MAX_FORWARD_LOADS: usize = 8_192;
/// Most uses one forward answer keeps before paging.
const MAX_USES: usize = 512;
/// Default and largest page of uses.
pub const DEFAULT_USES_PAGE: usize = 32;
pub const MAX_USES_PAGE: usize = 256;
/// Default and largest page of call sites of `caller_args`.
pub const DEFAULT_SITES_PAGE: usize = 8;
pub const MAX_SITES_PAGE: usize = 32;
/// Largest argument or parameter number.
pub const MAX_ARGUMENT: u32 = 32;
/// Longest register name accepted.
const MAX_REGISTER_BYTES: usize = 16;
/// Graph bounds of the semantic pipeline, as `lookup` loads them.
const MAX_GRAPH_INSTRUCTIONS: usize = 65_536;
const MAX_GRAPH_BLOCKS: usize = 4_096;
/// Analysed functions one process keeps.
const MAX_CACHED_FUNCTIONS: usize = 16;
/// A function with more values than this is not kept.
const MAX_CACHED_VALUES: usize = 60_000;
const MAX_TEXT: usize = 200;

const A_FRAME: &str = "a frame slot whose address this function never takes is not written by \
                       callees or through unrelated pointers";
const A_BELOW: &str = "a lower stack address is handed out: writes through it are assumed to \
                       stay inside its own object";

const LIMITS: &str = "One function at a time, from its inferred graph and lifted semantics. \
    Memory is followed only from a load back to a store the same chain proves (same base and \
    offset, nothing overlapping between); frame slots are also followed across calls under the \
    listed assumptions. No aliasing analysis, no values through callee side effects or \
    out-parameters, no indirect-call targets, no floating-point or vector arguments, no \
    whole-program propagation. An unknown source or a partial status means the list may be \
    incomplete.";

const INFERRED: &str = "The function boundary, graph, lifted semantics, calling convention, \
    argument counts, and every source and use are inferred.";
const OBSERVED: &str = "Instruction addresses, string bytes, and names from the image's symbol \
    and import tables are observed.";

/// What a backward question asks about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginWhat {
    /// Argument N of the call at the address; 1 is the first.
    Arg(u32),
    /// The destination of the indirect call at the address.
    Target,
    /// The integer return value at the return at the address, or at every
    /// return of the function.
    Return,
    /// The value the instruction at the address stores.
    Store,
    /// The address the instruction at the address stores to.
    StoreAddress,
    /// A register as the instruction at the address reads it.
    Register(String),
}

impl OriginWhat {
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= 64, "what must be at most 64 bytes");
        Ok(match text {
            "target" => Self::Target,
            "return" => Self::Return,
            "store" => Self::Store,
            "store-address" | "store_address" => Self::StoreAddress,
            _ => {
                if let Some(number) = text.strip_prefix("arg:") {
                    Self::Arg(argument_number(number)?)
                } else if let Some(name) = text.strip_prefix("reg:") {
                    ensure!(
                        !name.is_empty()
                            && name.len() <= MAX_REGISTER_BYTES
                            && name.bytes().all(|byte| byte.is_ascii_alphanumeric()),
                        "a register name is 1 to {MAX_REGISTER_BYTES} letters and digits"
                    );
                    Self::Register(name.to_ascii_lowercase())
                } else {
                    bail!("what must be arg:N, target, return, store, store-address or reg:NAME");
                }
            }
        })
    }

    fn text(&self) -> String {
        match self {
            Self::Arg(number) => format!("arg:{number}"),
            Self::Target => "target".to_owned(),
            Self::Return => "return".to_owned(),
            Self::Store => "store".to_owned(),
            Self::StoreAddress => "store-address".to_owned(),
            Self::Register(name) => format!("reg:{name}"),
        }
    }
}

/// What a forward question starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsesWhat {
    /// Parameter N of the function; 1 is the first.
    Param(u32),
    /// The integer result of the call at the address.
    Result,
}

impl UsesWhat {
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= 64, "what must be at most 64 bytes");
        if text == "result" {
            return Ok(Self::Result);
        }
        match text.strip_prefix("param:") {
            Some(number) => Ok(Self::Param(argument_number(number)?)),
            None => bail!("what must be param:N or result"),
        }
    }

    fn text(self) -> String {
        match self {
            Self::Param(number) => format!("param:{number}"),
            Self::Result => "result".to_owned(),
        }
    }
}

fn argument_number(text: &str) -> Result<u32> {
    ensure!(
        !text.is_empty() && text.len() <= 3 && text.bytes().all(|byte| byte.is_ascii_digit()),
        "an argument number is 1 to {MAX_ARGUMENT}"
    );
    let number: u32 = text.parse()?;
    ensure!(
        (1..=MAX_ARGUMENT).contains(&number),
        "an argument number is 1 to {MAX_ARGUMENT}; 1 is the first argument"
    );
    Ok(number)
}

/// Most extensions and low-bit extractions looked through to print one
/// operand. Each link costs one bounded constant fold. Compiled code nests a
/// handful (a `movzx` of a `movsx` of a truncation); past this the operand
/// is printed as elided ("…").
const MAX_EXTENSION_LINKS: usize = 1024;

fn clip(text: &str) -> String {
    if text.len() <= MAX_TEXT {
        return text.to_owned();
    }
    let mut end = MAX_TEXT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn signed_hex(value: i64) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("0x{value:x}")
    }
}

/// How a call is named in an answer.
#[derive(Debug, Clone)]
struct CallLabel {
    name: Option<String>,
    target: Option<u64>,
    kind: CalleeKind,
    tail: bool,
    inferred: Option<String>,
}

impl CallLabel {
    fn json(&self) -> Value {
        let mut row = json!({ "kind": self.kind });
        if let Some(name) = &self.name {
            row["name"] = json!(clip(name));
        }
        if let Some(target) = self.target {
            row["address"] = json!(hex(target));
        }
        if self.tail {
            row["tail_call"] = json!(true);
        }
        if let Some(basis) = &self.inferred {
            row["name_inferred_from"] = json!(basis);
        }
        row
    }

    fn short(&self) -> String {
        match (&self.name, self.target) {
            (Some(name), _) => clip(name),
            (None, Some(target)) => hex(target),
            (None, None) => "indirect".to_owned(),
        }
    }
}

/// One function prepared for questions.
struct Analysed {
    entry: u64,
    function: hir::Function,
    ir: FunctionIr,
    calls: CallTable,
    labels: HashMap<u64, CallLabel>,
    convention: Option<CallConvention>,
    graph_id: String,
    decompilation_id: String,
    graph_complete: bool,
    graph_cached: bool,
    graph_warnings: Vec<String>,
    fallback: Option<String>,
    analysis_ms: u64,
}

// A definition edit can change the mode without changing the canonical address.
type CacheKey = (PathBuf, String, u64, Option<ArmMode>);

fn cache() -> &'static Mutex<Vec<(CacheKey, Arc<Analysed>)>> {
    static CACHE: OnceLock<Mutex<Vec<(CacheKey, Arc<Analysed>)>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn cached(key: &CacheKey) -> Option<Arc<Analysed>> {
    let mut cache = cache().lock().unwrap_or_else(|error| error.into_inner());
    let position = cache.iter().position(|(known, _)| known == key)?;
    let hit = cache.remove(position);
    let analysed = hit.1.clone();
    cache.push(hit);
    Some(analysed)
}

fn remember(key: CacheKey, analysed: &Arc<Analysed>) {
    if analysed.function.values.len() > MAX_CACHED_VALUES {
        return;
    }
    let mut cache = cache().lock().unwrap_or_else(|error| error.into_inner());
    if cache.iter().any(|(known, _)| *known == key) {
        return;
    }
    if cache.len() >= MAX_CACHED_FUNCTIONS {
        cache.remove(0);
    }
    cache.push((key, analysed.clone()));
}

/// A prepared function, or the response to return instead.
type Prepared = std::result::Result<Arc<Analysed>, Value>;

fn names_of(session: &Session<'_>) -> Arc<callees::CalleeNames> {
    let image = match session.opened.get() {
        Some(Ok((_, image))) => Some(image.as_ref()),
        _ => None,
    };
    callees::for_binary(session.root, session.binary_id, image)
}

/// Load or analyse the indexed function and run the decompiler pipeline
/// on its graph for the SSA values.
fn analyse(session: &Session<'_>, function: &Function) -> Result<Prepared> {
    let entry = function.address;
    let mode = function.arm_mode();
    let key = (
        session.root.to_path_buf(),
        session.binary_id.to_owned(),
        entry,
        mode,
    );
    if let Some(hit) = cached(&key) {
        return Ok(Ok(hit));
    }
    let started = Instant::now();
    // The image is opened once per call and shared by every function it
    // analyses; the pipeline output of a fresh decompilation is kept.
    let outcome = lookup::decompile_at_keeping_in_mode(
        session.root,
        session.binary_id,
        entry,
        1,
        mode,
        false,
        || {
            Ok(match session.image()? {
                Ok((_, image)) => Ok(image.clone()),
                Err(message) => Err(message.clone()),
            })
        },
    );
    let (quick, kept) = match outcome {
        Ok((QuickOutcome::Decompiled(quick), kept)) => (*quick, kept),
        Ok((QuickOutcome::Unsupported { message, .. }, _)) => {
            return Ok(Err(session.unsupported(&message)));
        }
        Err(error) => return Ok(Err(failed(session, entry, &format!("{error:#}")))),
    };
    let address = quick.address;
    let graph = match store::load_function_graph(
        session.root,
        session.binary_id,
        address,
        Some(&quick.graph.artifact_id),
        MAX_GRAPH_INSTRUCTIONS,
        MAX_GRAPH_BLOCKS,
    ) {
        Ok((graph, _)) => graph,
        Err(error) => return Ok(Err(failed(session, address, &format!("{error:#}")))),
    };
    let graph_complete = graph.status == crate::analysis::AnalysisStatus::Complete;
    let graph_warnings: Vec<String> = graph
        .warnings
        .iter()
        .take(4)
        .map(|warning| clip(warning))
        .collect();
    let names = names_of(session);
    let output = match kept {
        Some(output) => {
            drop(graph);
            output
        }
        None => {
            let context = pipeline::Context::current();
            let output = pipeline::run_owned_with(graph, &context, names.as_ref());
            if context.is_cancelled() {
                bail!("the analysis was cancelled before it finished");
            }
            output
        }
    };
    let convention = calls::function_convention(&output.ir, output.side.as_ref(), output.profile);
    let fallback = output.fallback.map(|fallback| format!("{fallback:?}"));
    let function = match output.ssa {
        SsaDocument::Pruned(ssa) => ssa.function,
        SsaDocument::Legacy(_) => {
            return Ok(Err(json!({
                "status": "unsupported",
                "binary_id": session.binary_id,
                "function": { "address": hex(address) },
                "message": format!(
                    "The decompiler has no SSA value graph for this function ({}), so no \
                     data-flow answer exists. decompile still returns its listing.",
                    fallback.as_deref().unwrap_or("legacy profile")
                ),
            })));
        }
    };
    if function.blocks.is_empty() {
        return Ok(Err(failed(
            session,
            address,
            "the function has no recovered block",
        )));
    }
    let calls = match output.emitted {
        Some(emitted) => emitted.calls,
        None => calls::recover(&function, names.as_ref()),
    };
    let mut labels = HashMap::new();
    for call in &calls.calls {
        if let Some(insn) = function.insns.get(call.instruction as usize) {
            labels.insert(
                insn.address,
                CallLabel {
                    name: call.name.clone(),
                    target: call.target,
                    kind: call.kind,
                    tail: call.tail,
                    inferred: call.inferred.clone(),
                },
            );
        }
    }
    let analysed = Arc::new(Analysed {
        entry: address,
        function,
        ir: output.ir,
        calls,
        labels,
        convention,
        graph_id: quick.graph.artifact_id,
        decompilation_id: quick.decompilation.artifact.artifact_id.clone(),
        graph_complete,
        graph_cached: quick.graph.cached,
        graph_warnings,
        fallback,
        analysis_ms: started.elapsed().as_millis() as u64,
    });
    remember(key, &analysed);
    Ok(Ok(analysed))
}

fn failed(session: &Session<'_>, address: u64, message: &str) -> Value {
    json!({
        "status": "failed",
        "binary_id": session.binary_id,
        "function": { "address": hex(address) },
        "message": clip(message),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Base {
    /// The stack pointer at function entry.
    EntrySp,
    /// No base: the offset is the address.
    Absolute,
    Value(ValueId),
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    base: Base,
    offset: i64,
    bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Source {
    Constant {
        value: u128,
        bits: u16,
    },
    Parameter {
        index: u32,
        place: String,
    },
    EntryRegister {
        register: String,
    },
    CallResult {
        call: u64,
        register: String,
    },
    Load {
        address: String,
        absolute: Option<u64>,
        frame: bool,
        why: String,
    },
    StackAddress {
        offset: Option<i64>,
    },
    Unknown {
        reason: String,
    },
}

impl Source {
    fn kind(&self) -> &'static str {
        match self {
            Self::Constant { .. } => "constant",
            Self::Parameter { .. } => "parameter",
            Self::EntryRegister { .. } => "entry_register",
            Self::CallResult { .. } => "call_result",
            Self::Load { .. } => "load",
            Self::StackAddress { .. } => "stack_address",
            Self::Unknown { .. } => "unknown",
        }
    }
}

#[derive(Debug, Default)]
struct SourceRow {
    via: BTreeSet<&'static str>,
    at: BTreeSet<u64>,
    /// Why a load was not followed, once per distinct reason (at most 4).
    why: Vec<String>,
}

/// The result of a backward walk.
#[derive(Debug, Default)]
struct Slice {
    order: Vec<Source>,
    rows: HashMap<Source, SourceRow>,
    defined: BTreeSet<u64>,
    assumptions: BTreeSet<&'static str>,
    truncated: BTreeSet<&'static str>,
    visited: usize,
}

impl Slice {
    fn add(&mut self, mut source: Source, via: &[&'static str], at: impl Iterator<Item = u64>) {
        // One row per load: the reasons it was not followed (one per path
        // that reached it) are listed in that row.
        let why = match &mut source {
            Source::Load { why, .. } => Some(std::mem::take(why)),
            _ => None,
        };
        if !self.rows.contains_key(&source) {
            if self.order.len() >= MAX_SOURCES {
                self.truncated
                    .insert("more sources than one answer lists (64)");
                return;
            }
            self.order.push(source.clone());
        }
        let row = self.rows.entry(source).or_default();
        if let Some(why) = why
            && row.why.len() < 4
            && !row.why.contains(&why)
        {
            row.why.push(why);
        }
        row.via.extend(via.iter().copied());
        for address in at.take(4) {
            if row.at.len() < 4 {
                row.at.insert(address);
            }
        }
    }

    fn has_unknown(&self) -> usize {
        self.order
            .iter()
            .filter(|source| matches!(source, Source::Unknown { .. }))
            .count()
    }

    fn has_frame_load(&self) -> bool {
        self.order
            .iter()
            .any(|source| matches!(source, Source::Load { frame: true, .. }))
    }
}

enum Step {
    Source(Source),
    Through(&'static str, Vec<ValueId>),
    Memory {
        mem: ValueId,
        slot: Slot,
        address: String,
    },
}

enum MemEnd {
    /// The stored value and the storing instruction.
    Value(ValueId, Option<u64>),
    Source(Source),
}

fn mask(bits: u16) -> u128 {
    if bits == 0 || bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

fn bin_name(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Add => "add",
        BinaryOp::Subtract => "subtract",
        BinaryOp::Multiply => "multiply",
        BinaryOp::Xor => "xor",
        BinaryOp::And => "and",
        BinaryOp::Or => "or",
        BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft => "shift_left",
        BinaryOp::ShiftRight | BinaryOp::X86ShiftRight => "shift_right",
        BinaryOp::ShiftArithmeticRight | BinaryOp::X86ShiftArithmeticRight => "shift_right_signed",
        BinaryOp::RotateRight | BinaryOp::RotateLeft => "rotate",
        BinaryOp::X86BitFieldExtract
        | BinaryOp::X86ZeroHighBits
        | BinaryOp::BitDeposit
        | BinaryOp::BitExtract => "bit_field",
    }
}

fn bin_symbol(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Add => "+",
        BinaryOp::Subtract => "-",
        BinaryOp::Multiply => "*",
        BinaryOp::Xor => "^",
        BinaryOp::And => "&",
        BinaryOp::Or => "|",
        BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft => "<<",
        BinaryOp::ShiftRight
        | BinaryOp::X86ShiftRight
        | BinaryOp::ShiftArithmeticRight
        | BinaryOp::X86ShiftArithmeticRight => ">>",
        _ => "?",
    }
}

/// A function's values with what the walks need to read them.
struct View<'a> {
    f: &'a hir::Function,
    names: &'a dyn CalleeSource,
    labels: &'a HashMap<u64, CallLabel>,
    sp: Option<VarId>,
    arg_vars: Vec<Option<VarId>>,
    incoming_base: Option<i64>,
    slot_bytes: i64,
    call_insns: HashSet<InsnIx>,
    escaped: BTreeSet<i64>,
}

fn register(function: &hir::Function, root: &str) -> Option<VarId> {
    function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root: name } if name == root))
        .map(|index| index as VarId)
}

impl<'a> View<'a> {
    fn new(
        f: &'a hir::Function,
        convention: Option<CallConvention>,
        names: &'a dyn CalleeSource,
        labels: &'a HashMap<u64, CallLabel>,
    ) -> Self {
        let sp = convention
            .and_then(calls::stack_pointer)
            .and_then(|root| register(f, root));
        let arg_vars = convention
            .map(calls::argument_registers)
            .unwrap_or_default()
            .iter()
            .map(|root| register(f, root))
            .collect();
        let mut call_insns = HashSet::new();
        for value in &f.values {
            if matches!(value.op, Op::Call(_))
                && let Some(&instruction) = f.origins.members(value.origin).first()
            {
                call_insns.insert(instruction);
            }
        }
        let mut view = Self {
            f,
            names,
            labels,
            sp,
            arg_vars,
            incoming_base: convention.and_then(calls::incoming_stack_base),
            slot_bytes: convention.map_or(8, calls::stack_argument_slot_bytes),
            call_insns,
            escaped: BTreeSet::new(),
        };
        view.escaped = view.escapes();
        view
    }

    fn op(&self, id: ValueId) -> Option<&'a Op> {
        self.f.values.get(id as usize).map(|value| &value.op)
    }

    fn bits(&self, id: ValueId) -> u16 {
        self.f.values.get(id as usize).map_or(0, |value| value.bits)
    }

    fn class(&self, id: ValueId) -> Option<Class> {
        self.f.values.get(id as usize).map(|value| value.class)
    }

    fn insn_address(&self, instruction: InsnIx) -> Option<u64> {
        self.f
            .insns
            .get(instruction as usize)
            .map(|insn| insn.address)
    }

    /// Addresses of the instructions a value was computed by.
    fn anchors(&self, id: ValueId) -> impl Iterator<Item = u64> + '_ {
        let origin = self.f.values.get(id as usize).map(|value| value.origin);
        origin
            .map(|origin| self.f.origins.members(origin))
            .unwrap_or_default()
            .iter()
            .filter_map(|&instruction| self.insn_address(instruction))
    }

    fn first_anchor(&self, id: ValueId) -> Option<u64> {
        self.anchors(id).next()
    }

    /// The constant a value folds to, through at most `depth` operations.
    fn const_of(&self, id: ValueId, depth: u32) -> Option<u128> {
        let value = self.f.values.get(id as usize)?;
        if value.class != Class::Int || value.bits == 0 || value.bits > 128 {
            return None;
        }
        let m = mask(value.bits);
        match &value.op {
            Op::Const(constant) => Some(constant.get() & m),
            _ if depth == 0 => None,
            Op::Bin(op, a, b) => {
                if a == b && matches!(op, BinaryOp::Xor | BinaryOp::Subtract) {
                    return Some(0);
                }
                let x = self.const_of(*a, depth - 1)?;
                let y = self.const_of(*b, depth - 1)?;
                let bits = u128::from(value.bits);
                let folded = match op {
                    BinaryOp::Add => x.wrapping_add(y),
                    BinaryOp::Subtract => x.wrapping_sub(y),
                    BinaryOp::Multiply => x.wrapping_mul(y),
                    BinaryOp::Xor => x ^ y,
                    BinaryOp::And => x & y,
                    BinaryOp::Or => x | y,
                    BinaryOp::ShiftLeft if y < bits => x << y,
                    BinaryOp::ShiftRight if y < bits => x >> y,
                    _ => return None,
                };
                Some(folded & m)
            }
            Op::Ext { signed: false, v } => self.const_of(*v, depth - 1),
            Op::Ext { signed: true, v } => {
                let inner = self.bits(*v);
                if inner == 0 || inner >= 128 {
                    return None;
                }
                let x = self.const_of(*v, depth - 1)?;
                Some(if x >> (inner - 1) & 1 == 1 {
                    (x | !mask(inner)) & m
                } else {
                    x
                })
            }
            Op::Extract { lo, v } => Some((self.const_of(*v, depth - 1)? >> lo) & m),
            Op::Not(v) => Some(!self.const_of(*v, depth - 1)? & m),
            Op::Neg(v) => Some(self.const_of(*v, depth - 1)?.wrapping_neg() & m),
            _ => None,
        }
    }

    fn signed(&self, constant: u128, id: ValueId) -> i64 {
        match self.bits(id) {
            32 => i64::from(constant as u32 as i32),
            16 => i64::from(constant as u16 as i16),
            8 => i64::from(constant as u8 as i8),
            _ => constant as u64 as i64,
        }
    }

    /// A value as a base and a constant offset.
    fn addr_parts(&self, mut id: ValueId) -> (Base, i64) {
        let mut offset = 0i64;
        for _ in 0..64 {
            if let Some(constant) = self.const_of(id, 8) {
                return (
                    Base::Absolute,
                    offset.wrapping_add(self.signed(constant, id)),
                );
            }
            match self.op(id) {
                Some(Op::LiveIn(var)) if Some(*var) == self.sp => {
                    return (Base::EntrySp, offset);
                }
                Some(Op::Bin(BinaryOp::Add, a, b)) => {
                    if let Some(constant) = self.const_of(*b, 8) {
                        offset = offset.wrapping_add(self.signed(constant, *b));
                        id = *a;
                    } else if let Some(constant) = self.const_of(*a, 8) {
                        offset = offset.wrapping_add(self.signed(constant, *a));
                        id = *b;
                    } else {
                        break;
                    }
                }
                Some(Op::Bin(BinaryOp::Subtract, a, b)) => {
                    let Some(constant) = self.const_of(*b, 8) else {
                        break;
                    };
                    offset = offset.wrapping_sub(self.signed(constant, *b));
                    id = *a;
                }
                _ => break,
            }
        }
        (Base::Value(id), offset)
    }

    /// Entry-relative offsets of frame addresses the function uses as
    /// values: stored, passed to a call, or computed with.
    fn escapes(&self) -> BTreeSet<i64> {
        let mut escaped = BTreeSet::new();
        if self.sp.is_none() {
            return escaped;
        }
        let mut escape = |id: ValueId| {
            if matches!(self.op(id), Some(Op::LiveIn(_)) | None) {
                return;
            }
            if let (Base::EntrySp, offset) = self.addr_parts(id) {
                escaped.insert(offset);
            }
        };
        for value in &self.f.values {
            match &value.op {
                Op::Load { .. } => {}
                Op::Store { v, .. } => escape(*v),
                Op::Call(site) => {
                    for arg in &site.args {
                        let ArgLoc::Register(var) = arg.loc;
                        if Some(var) != self.sp {
                            escape(arg.value);
                        }
                    }
                }
                Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b)
                    if self.const_of(*a, 8).is_some() || self.const_of(*b, 8).is_some() => {}
                // A join of stack pointers is the stack pointer again.
                Op::Phi { var, .. } if Some(*var) == self.sp => {}
                op => op.for_each_operand(&mut escape),
            }
        }
        escaped
    }

    /// Whether the address of any byte of a frame slot is used as a value.
    fn slot_exposed(&self, slot: &Slot) -> bool {
        self.escaped
            .range(slot.offset..slot.offset.saturating_add(slot.bytes))
            .next()
            .is_some()
    }

    fn frame_assumption(&self, slot: &Slot) -> &'static str {
        if self.escaped.range(..slot.offset).next().is_some() {
            A_BELOW
        } else {
            A_FRAME
        }
    }

    fn param_of_var(&self, var: VarId) -> Option<u32> {
        self.arg_vars
            .iter()
            .position(|known| *known == Some(var))
            .map(|position| position as u32 + 1)
    }

    fn call_label(&self, address: u64) -> Option<&CallLabel> {
        self.labels.get(&address)
    }

    /// A short text for a value, for addresses and compared operands.
    fn expr(&self, mut id: ValueId, depth: u32) -> String {
        #[cfg(test)]
        let _probe = crate::recursion_probe::enter("dataflow::expr");
        // An extension, or the low bits of a wider value, is printed as its
        // operand and spends no depth. Such links are followed here in a
        // loop: followed by a call each, a chain of them (thousands of
        // `movsx eax, al` left raw when simplification ran out of budget)
        // took one stack frame per link.
        let mut links = 0;
        let value = loop {
            let Some(value) = self.f.values.get(id as usize) else {
                return "?".to_owned();
            };
            if let Some(constant) = self.const_of(id, 8) {
                return format!("0x{constant:x}");
            }
            if depth == 0 {
                return "…".to_owned();
            }
            let (Op::Ext { v, .. } | Op::Extract { lo: 0, v }) = &value.op else {
                break value;
            };
            links += 1;
            if links > MAX_EXTENSION_LINKS {
                // Elided, as an expression nested too deep is.
                return "…".to_owned();
            }
            id = *v;
        };
        match &value.op {
            Op::LiveIn(var) => {
                let name = self.f.var_name(*var);
                if Some(*var) == self.sp {
                    "entry_sp".to_owned()
                } else if let Some(index) = self.param_of_var(*var) {
                    format!("param{index}({name})")
                } else {
                    format!("entry({name})")
                }
            }
            Op::Unknown { var, .. } => format!("unknown({})", self.f.var_name(*var)),
            Op::Phi { inputs, .. } => {
                let mut parts: Vec<String> = Vec::new();
                for &(_, input) in inputs.iter().take(3) {
                    let text = if input == id {
                        "self".to_owned()
                    } else {
                        self.expr(input, depth - 1)
                    };
                    if !parts.contains(&text) {
                        parts.push(text);
                    }
                }
                if inputs.len() > 3 {
                    parts.push("…".to_owned());
                }
                format!("phi({})", parts.join(", "))
            }
            Op::Bin(op, a, b) => match self.addr_parts(id) {
                (Base::EntrySp, 0) => "entry_sp".to_owned(),
                (Base::EntrySp, offset) if offset < 0 => {
                    format!("entry_sp-0x{:x}", offset.unsigned_abs())
                }
                (Base::EntrySp, offset) => format!("entry_sp+0x{offset:x}"),
                (Base::Value(base), offset) if base != id && offset != 0 => {
                    let base = self.expr(base, depth - 1);
                    if offset < 0 {
                        format!("{base}-0x{:x}", offset.unsigned_abs())
                    } else {
                        format!("{base}+0x{offset:x}")
                    }
                }
                _ => format!(
                    "({} {} {})",
                    self.expr(*a, depth - 1),
                    bin_symbol(*op),
                    self.expr(*b, depth - 1)
                ),
            },
            // Followed by the loop above.
            Op::Ext { .. } | Op::Extract { lo: 0, .. } => "…".to_owned(),
            Op::Extract { lo, v } => format!("bits{lo}({})", self.expr(*v, depth - 1)),
            Op::Not(v) => format!("~{}", self.expr(*v, depth - 1)),
            Op::Neg(v) => format!("-{}", self.expr(*v, depth - 1)),
            Op::Load { addr, .. } => format!("[{}]", self.expr(*addr, depth - 1)),
            Op::CallResult { call, .. } => match self.first_anchor(*call) {
                Some(address) => match self.call_label(address) {
                    Some(label) => format!("result@{}({})", hex(address), label.short()),
                    None => format!("result@{}", hex(address)),
                },
                None => "call_result".to_owned(),
            },
            Op::Select { t, f, .. } => format!(
                "select({}, {})",
                self.expr(*t, depth - 1),
                self.expr(*f, depth - 1)
            ),
            Op::SlotAddr(_) => "stack_slot_address".to_owned(),
            _ => "value".to_owned(),
        }
    }

    fn text(&self, id: ValueId) -> String {
        clip(&self.expr(id, 5))
    }

    fn unknown_reason(&self, var: VarId, cause: InsnIx) -> String {
        let name = self.f.var_name(var);
        let at = self
            .insn_address(cause)
            .map_or_else(|| "an instruction".to_owned(), hex);
        if self.call_insns.contains(&cause) {
            format!(
                "{name} is not preserved across the call at {at}, and what the callee leaves \
                 there is not modelled"
            )
        } else {
            format!("{name} was changed at {at} in a way the lifted semantics do not model")
        }
    }

    /// What a value is, or what it is computed from.
    fn step(&self, id: ValueId) -> Step {
        let Some(value) = self.f.values.get(id as usize) else {
            return Step::Source(Source::Unknown {
                reason: "a value outside the function's value table".to_owned(),
            });
        };
        if value.class == Class::Int
            && let Some(constant) = self.const_of(id, 8)
        {
            return Step::Source(Source::Constant {
                value: constant,
                bits: value.bits,
            });
        }
        match &value.op {
            Op::Const(constant) => Step::Source(Source::Constant {
                value: constant.get(),
                bits: value.bits,
            }),
            Op::LiveIn(var) => {
                let name = self.f.var_name(*var);
                if Some(*var) == self.sp {
                    Step::Source(Source::StackAddress { offset: Some(0) })
                } else if let Some(index) = self.param_of_var(*var) {
                    Step::Source(Source::Parameter { index, place: name })
                } else {
                    Step::Source(Source::EntryRegister { register: name })
                }
            }
            Op::Unknown { var, cause } => Step::Source(Source::Unknown {
                reason: self.unknown_reason(*var, *cause),
            }),
            Op::Phi { inputs, .. } => Step::Through(
                "phi",
                inputs
                    .iter()
                    .map(|&(_, input)| input)
                    .filter(|&input| input != id)
                    .collect(),
            ),
            Op::Bin(op, a, b) => match self.addr_parts(id) {
                (Base::EntrySp, offset) => Step::Source(Source::StackAddress {
                    offset: Some(offset),
                }),
                _ => Step::Through(bin_name(*op), vec![*a, *b]),
            },
            Op::Not(v) => Step::Through("not", vec![*v]),
            Op::Neg(v) => Step::Through("negate", vec![*v]),
            Op::Ext { signed, v } => Step::Through(
                if *signed {
                    "sign_extend"
                } else {
                    "zero_extend"
                },
                vec![*v],
            ),
            Op::Extract { lo, v } => {
                Step::Through(if *lo == 0 { "truncate" } else { "extract_bits" }, vec![*v])
            }
            Op::Insert { into, v, .. } => Step::Through("insert_bits", vec![*into, *v]),
            Op::Select { t, f, .. } => Step::Through("select", vec![*t, *f]),
            Op::Load { mem, addr } => {
                let (base, offset) = self.addr_parts(*addr);
                Step::Memory {
                    mem: *mem,
                    slot: Slot {
                        base,
                        offset,
                        bytes: i64::from(value.bits.div_ceil(8).max(1)),
                    },
                    address: self.text(*addr),
                }
            }
            Op::CallResult { call, loc } => match self.first_anchor(*call) {
                Some(address) => Step::Source(Source::CallResult {
                    call: address,
                    register: self.f.var_name(loc.var()),
                }),
                None => Step::Source(Source::Unknown {
                    reason: "the result of a call whose instruction is not recorded".to_owned(),
                }),
            },
            Op::Result { of, .. } => match self.op(*of) {
                Some(Op::Intrinsic { name, args }) => {
                    let label = match self.f.intrinsics.get(*name as usize) {
                        Some(IntrinsicDef::Value { .. }) => "operation",
                        _ => "instruction",
                    };
                    Step::Through(label, args.to_vec())
                }
                _ => Step::Source(Source::Unknown {
                    reason: "a result of an operation this walk does not read".to_owned(),
                }),
            },
            Op::Cmp { a, b, .. } => Step::Through("compare", vec![*a, *b]),
            Op::Flags { a, b, .. } => Step::Through("flags", vec![*a, *b]),
            Op::FlagBit { flags, .. } | Op::Cond { flags, .. } => {
                Step::Through("condition", vec![*flags])
            }
            Op::FloatCmp { compare, .. } => Step::Through("compare", vec![*compare]),
            Op::SlotAddr(_) => Step::Source(Source::StackAddress { offset: None }),
            Op::Intrinsic { args, .. } => Step::Through("instruction", args.to_vec()),
            Op::Store { .. }
            | Op::Call(_)
            | Op::OpaqueEffect { .. }
            | Op::Aarch64DitWrite { .. } => Step::Source(Source::Unknown {
                reason: match self.first_anchor(id) {
                    Some(address) => format!(
                        "the state after the instruction at {} is not a value this walk reads",
                        hex(address)
                    ),
                    None => "a state this walk does not read".to_owned(),
                },
            }),
        }
    }

    fn load_source(&self, slot: &Slot, address: &str, why: String) -> Source {
        Source::Load {
            address: address.to_owned(),
            absolute: (slot.base == Base::Absolute).then_some(slot.offset as u64),
            frame: slot.base == Base::EntrySp && slot.offset < 0,
            why,
        }
    }

    /// Follow the memory state `mem` back to what `slot` holds.
    fn resolve_memory(
        &self,
        mut mem: ValueId,
        slot: &Slot,
        address: &str,
        budget: &mut usize,
        seen: &mut HashSet<ValueId>,
        ends: &mut Vec<MemEnd>,
        assumptions: &mut BTreeSet<&'static str>,
    ) {
        let frame = slot.base == Base::EntrySp;
        loop {
            if !seen.insert(mem) {
                return;
            }
            if *budget == 0 {
                ends.push(MemEnd::Source(self.load_source(
                    slot,
                    address,
                    "the chain of earlier stores is longer than this walk follows".to_owned(),
                )));
                return;
            }
            *budget -= 1;
            let at = || {
                self.first_anchor(mem)
                    .map_or_else(|| "an instruction".to_owned(), hex)
            };
            match self.op(mem) {
                Some(Op::Store { mem_in, addr, v }) => {
                    let (base, offset) = self.addr_parts(*addr);
                    let bytes = i64::from(self.bits(*v).div_ceil(8).max(1));
                    if base == slot.base {
                        if offset == slot.offset && bytes >= slot.bytes {
                            ends.push(MemEnd::Value(*v, self.first_anchor(mem)));
                            return;
                        }
                        if offset < slot.offset.saturating_add(slot.bytes)
                            && slot.offset < offset.saturating_add(bytes)
                        {
                            ends.push(MemEnd::Source(self.load_source(
                                slot,
                                address,
                                format!(
                                    "the store at {} overlaps the loaded bytes with another \
                                     width or offset",
                                    at()
                                ),
                            )));
                            return;
                        }
                    } else {
                        match (slot.base, base) {
                            (Base::EntrySp, Base::Absolute) | (Base::Absolute, Base::EntrySp) => {}
                            (Base::EntrySp, Base::Value(_)) if !self.slot_exposed(slot) => {
                                assumptions.insert(self.frame_assumption(slot));
                            }
                            _ => {
                                ends.push(MemEnd::Source(self.load_source(
                                    slot,
                                    address,
                                    format!(
                                        "the store at {} goes through another pointer that \
                                         may alias the loaded address",
                                        at()
                                    ),
                                )));
                                return;
                            }
                        }
                    }
                    mem = *mem_in;
                }
                Some(Op::CallResult { call, .. }) => {
                    let before = match self.op(*call) {
                        Some(Op::Call(site)) => Some(site.mem),
                        _ => None,
                    };
                    match before {
                        Some(before) if frame && !self.slot_exposed(slot) => {
                            assumptions.insert(self.frame_assumption(slot));
                            mem = before;
                        }
                        _ => {
                            let call_at = self
                                .first_anchor(*call)
                                .map_or_else(|| "an instruction".to_owned(), hex);
                            ends.push(MemEnd::Source(self.load_source(
                                slot,
                                address,
                                format!("the call at {call_at} may have written the memory"),
                            )));
                            return;
                        }
                    }
                }
                Some(Op::Phi { inputs, .. }) => {
                    for &(_, input) in inputs.iter() {
                        self.resolve_memory(input, slot, address, budget, seen, ends, assumptions);
                    }
                    return;
                }
                Some(Op::LiveIn(_)) => {
                    let source = if frame {
                        match self.incoming_base {
                            Some(base)
                                if slot.offset >= base
                                    && (slot.offset - base) % self.slot_bytes == 0 =>
                            {
                                Source::Parameter {
                                    index: self.arg_vars.len() as u32
                                        + ((slot.offset - base) / self.slot_bytes) as u32
                                        + 1,
                                    place: format!("stack+0x{:x}", slot.offset),
                                }
                            }
                            _ if slot.offset >= 0 => self.load_source(
                                slot,
                                address,
                                "the slot is at or above the entry stack pointer (return \
                                 address or the caller's area) and this function does not \
                                 store it first"
                                    .to_owned(),
                            ),
                            _ => Source::Unknown {
                                reason: format!(
                                    "the frame slot at {address} is read on a path with no \
                                     store this walk can prove (uninitialised, or written \
                                     through a pointer)"
                                ),
                            },
                        }
                    } else {
                        self.load_source(
                            slot,
                            address,
                            "no store in this function precedes the load: the memory is as \
                             the function found it"
                                .to_owned(),
                        )
                    };
                    ends.push(MemEnd::Source(source));
                    return;
                }
                Some(Op::Result { of, .. }) => {
                    let before = match self.op(*of) {
                        Some(Op::Intrinsic { args, .. }) => args
                            .iter()
                            .copied()
                            .find(|&arg| self.class(arg) == Some(Class::Mem)),
                        _ => None,
                    };
                    match before {
                        Some(before) if frame && !self.slot_exposed(slot) => {
                            assumptions.insert(self.frame_assumption(slot));
                            mem = before;
                        }
                        _ => {
                            ends.push(MemEnd::Source(self.load_source(
                                slot,
                                address,
                                format!(
                                    "the instruction at {} writes memory in a way this walk \
                                     does not follow",
                                    at()
                                ),
                            )));
                            return;
                        }
                    }
                }
                Some(Op::Unknown { .. }) => {
                    ends.push(MemEnd::Source(self.load_source(
                        slot,
                        address,
                        format!("memory is unknown after the instruction at {}", at()),
                    )));
                    return;
                }
                _ => {
                    ends.push(MemEnd::Source(
                        self.load_source(
                            slot,
                            address,
                            "the memory state comes from an operation this walk does not follow"
                                .to_owned(),
                        ),
                    ));
                    return;
                }
            }
        }
    }

    fn memory_ends(
        &self,
        mem: ValueId,
        slot: &Slot,
        address: &str,
        assumptions: &mut BTreeSet<&'static str>,
    ) -> Vec<MemEnd> {
        let mut ends = Vec::new();
        let mut budget = MAX_STORE_WALK;
        let mut seen = HashSet::new();
        self.resolve_memory(
            mem,
            slot,
            address,
            &mut budget,
            &mut seen,
            &mut ends,
            assumptions,
        );
        ends
    }

    /// The backward slice of `starts`, plus memory slots to resolve first.
    fn slice(&self, starts: &[ValueId], memory: &[(ValueId, Slot, String)]) -> Slice {
        let mut slice = Slice::default();
        let mut seen: HashSet<ValueId> = HashSet::new();
        let mut work: Vec<(ValueId, Vec<&'static str>, u32)> = Vec::new();
        for &start in starts.iter().rev() {
            if seen.insert(start) {
                work.push((start, Vec::new(), 0));
            }
        }
        let mut assumptions = BTreeSet::new();
        for (mem, slot, address) in memory {
            for end in self.memory_ends(*mem, slot, address, &mut assumptions) {
                match end {
                    MemEnd::Value(value, store) => {
                        slice.defined.extend(store);
                        if seen.insert(value) {
                            work.push((value, vec!["memory"], 1));
                        }
                    }
                    MemEnd::Source(source) => slice.add(source, &["memory"], std::iter::empty()),
                }
            }
        }
        while let Some((id, via, depth)) = work.pop() {
            slice.visited += 1;
            if slice.visited > MAX_VISITED {
                slice
                    .truncated
                    .insert("more values than one walk visits (512)");
                break;
            }
            for address in self.anchors(id).take(4) {
                if slice.defined.len() < MAX_DEFINING * 4 {
                    slice.defined.insert(address);
                }
            }
            let mut push =
                |next: ValueId,
                 name: &'static str,
                 work: &mut Vec<(ValueId, Vec<&'static str>, u32)>| {
                    if seen.insert(next) {
                        let mut via = via.clone();
                        if !via.contains(&name) {
                            via.push(name);
                        }
                        work.push((next, via, depth + 1));
                    }
                };
            match self.step(id) {
                Step::Source(source) => slice.add(source, &via, self.anchors(id)),
                Step::Through(name, operands) => {
                    if depth >= MAX_DEPTH {
                        slice
                            .truncated
                            .insert("a chain of operations longer than one walk follows (48)");
                        slice.add(
                            Source::Unknown {
                                reason: "the walk stopped at its depth limit".to_owned(),
                            },
                            &via,
                            self.anchors(id),
                        );
                        continue;
                    }
                    let mut reads_memory = false;
                    for operand in operands.into_iter().rev() {
                        match self.class(operand) {
                            Some(Class::Mem) => reads_memory = true,
                            _ => push(operand, name, &mut work),
                        }
                    }
                    if reads_memory {
                        slice.add(
                            Source::Unknown {
                                reason: match self.first_anchor(id) {
                                    Some(address) => format!(
                                        "the instruction at {} also reads memory, which this \
                                         walk does not follow",
                                        hex(address)
                                    ),
                                    None => "an instruction that reads memory".to_owned(),
                                },
                            },
                            &via,
                            self.anchors(id),
                        );
                    }
                }
                Step::Memory { mem, slot, address } => {
                    for end in self.memory_ends(mem, &slot, &address, &mut assumptions) {
                        match end {
                            MemEnd::Value(value, store) => {
                                slice.defined.extend(store);
                                push(value, "memory", &mut work);
                            }
                            MemEnd::Source(source) => {
                                let mut via = via.clone();
                                if matches!(source, Source::Parameter { .. })
                                    && !via.contains(&"memory")
                                {
                                    via.push("memory");
                                }
                                slice.add(source, &via, self.anchors(id));
                            }
                        }
                    }
                }
            }
        }
        slice.assumptions = assumptions;
        slice
    }

    fn source_json(&self, source: &Source, row: &SourceRow, detail: Detail) -> Value {
        let mut value = json!({ "kind": source.kind() });
        match source {
            Source::Constant {
                value: constant,
                bits,
            } => {
                value["value"] = json!(format!("0x{constant:x}"));
                value["bits"] = json!(bits);
                if *bits >= 32
                    && let Ok(address) = u64::try_from(*constant)
                    && address >= 0x1000
                {
                    if let Some((text, wide)) = self.names.string_at(address) {
                        value["string"] = json!(clip(&text));
                        if wide {
                            value["string_encoding"] = json!("utf16");
                        }
                    } else if let Some(name) = self.names.data_name(address) {
                        value["symbol"] = json!(clip(&name));
                    } else if let Some(name) = self.names.name(address) {
                        value["function"] = json!(clip(&name));
                    }
                }
            }
            Source::Parameter { index, place } => {
                value["index"] = json!(index);
                value["place"] = json!(place);
            }
            Source::EntryRegister { register } => {
                value["register"] = json!(register);
            }
            Source::CallResult { call, register } => {
                value["call_site"] = json!(hex(*call));
                value["register"] = json!(register);
                if let Some(label) = self.call_label(*call) {
                    value["callee"] = label.json();
                }
            }
            Source::Load {
                address,
                absolute,
                frame,
                why: _,
            } => {
                value["address"] = json!(address);
                if let Some(absolute) = absolute {
                    if let Some(name) = self
                        .names
                        .data_name(*absolute)
                        .or_else(|| self.names.data_slot_name(*absolute))
                        .or_else(|| self.names.slot_name(*absolute))
                    {
                        value["symbol"] = json!(clip(&name));
                    }
                }
                if *frame {
                    value["frame_slot"] = json!(true);
                }
                value["not_followed_because"] = match row.why.as_slice() {
                    [one] => json!(one),
                    many => json!(many.join("; ")),
                };
            }
            Source::StackAddress { offset } => {
                if let Some(offset) = offset {
                    value["offset_from_entry_sp"] = json!(signed_hex(*offset));
                }
            }
            Source::Unknown { reason } => {
                value["reason"] = json!(reason);
            }
        }
        if !row.via.is_empty() {
            value["via"] = json!(row.via.iter().collect::<Vec<_>>());
        }
        if detail == Detail::Full && !row.at.is_empty() {
            value["at"] = json!(
                row.at
                    .iter()
                    .map(|&address| hex(address))
                    .collect::<Vec<_>>()
            );
        }
        value
    }
}

/// Where a backward walk starts, with what the answer says about it.
struct Starts {
    values: Vec<ValueId>,
    memory: Vec<(ValueId, Slot, String)>,
    /// Sources known without a walk.
    fixed: Vec<Source>,
    about: Map<String, Value>,
    notes: Vec<String>,
}

impl Starts {
    fn new() -> Self {
        Self {
            values: Vec::new(),
            memory: Vec::new(),
            fixed: Vec::new(),
            about: Map::new(),
            notes: Vec::new(),
        }
    }
}

/// A call of the simplified function, by its instruction address.
struct CallAt<'a> {
    site: &'a hir::CallSite,
    recovered: Option<&'a RecoveredCall>,
}

fn call_at<'a>(analysed: &'a Analysed, at: u64) -> Option<CallAt<'a>> {
    let function = &analysed.function;
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in &block.body {
            let value = function.value(id);
            let Op::Call(site) = &value.op else {
                continue;
            };
            let address = function
                .origins
                .members(value.origin)
                .first()
                .and_then(|&instruction| function.insns.get(instruction as usize))
                .map(|insn| insn.address);
            if address == Some(at) {
                return Some(CallAt {
                    site,
                    recovered: analysed.calls.of_value(id),
                });
            }
        }
        if let Terminator::TailCall { site, .. } = &block.term {
            let recovered = analysed.calls.of_block(index as u32);
            let address = match recovered {
                Some(call) => function
                    .insns
                    .get(call.instruction as usize)
                    .map(|insn| insn.address),
                None => last_address(function, block),
            };
            if address == Some(at) {
                return Some(CallAt { site, recovered });
            }
        }
    }
    None
}

fn last_address(function: &hir::Function, block: &hir::Block) -> Option<u64> {
    if block.insn_count == 0 {
        return None;
    }
    function
        .insns
        .get((block.first_insn + block.insn_count - 1) as usize)
        .map(|insn| insn.address)
}

fn not_found(session: &Session<'_>, analysed: &Analysed, at: u64, message: String) -> Value {
    json!({
        "status": "not_found",
        "binary_id": session.binary_id,
        "function": { "address": hex(analysed.entry) },
        "at": hex(at),
        "message": message,
    })
}

/// The answer for an address that is not a call of the analysed function:
/// either the instruction is outside the recovered graph (code the index
/// gives this function but the graph never reaches, such as a part split
/// off and entered by a jump from elsewhere), or it is not a call.
fn outside_or_not_a_call(session: &Session<'_>, analysed: &Analysed, at: u64) -> Value {
    if !analysed
        .function
        .insns
        .iter()
        .any(|insn| insn.address == at)
    {
        let mut answer = not_found(
            session,
            analysed,
            at,
            format!(
                "{} lies in the indexed range of the function at {} but outside its recovered \
                 graph: the graph never reaches it from that entry (often a part of another \
                 function split off and entered by a jump). Its values cannot be traced here, \
                 which is not evidence about them. function_at reports this ownership as \
                 unresolved.",
                hex(at),
                hex(analysed.entry)
            ),
        );
        answer["reason"] = json!("outside_recovered_graph");
        return answer;
    }
    not_found(
        session,
        analysed,
        at,
        format!(
            "No call instruction at {} in the function at {}. Pass the address of the call \
             instruction itself (callers and xrefs list call sites).",
            hex(at),
            hex(analysed.entry)
        ),
    )
}

/// The start of the backward walk for argument `number` of the call at `at`.
fn argument_start(
    session: &Session<'_>,
    analysed: &Analysed,
    view: &View<'_>,
    at: u64,
    number: u32,
) -> std::result::Result<Starts, Value> {
    let Some(call) = call_at(analysed, at) else {
        return Err(outside_or_not_a_call(session, analysed, at));
    };
    let mut starts = Starts::new();
    let convention = call
        .recovered
        .and_then(|recovered| recovered.convention)
        .or(call.site.convention)
        .or(analysed.convention);
    if let Some(label) = analysed.labels.get(&at) {
        starts.about.insert("callee".to_owned(), label.json());
    }
    if let Some(convention) = convention {
        starts
            .about
            .insert("convention".to_owned(), json!(convention));
    }
    let registers = convention
        .map(calls::argument_registers)
        .unwrap_or_default();
    let recovered_args = call.recovered.map_or(&[][..], |recovered| &recovered.args);
    if let Some(recovered) = call.recovered {
        starts.about.insert(
            "recovered_arguments".to_owned(),
            json!(recovered.args.len()),
        );
        starts
            .about
            .insert("argument_count_from".to_owned(), json!(recovered.arity));
    }
    let index = number as usize - 1;
    if let Some(arg) = recovered_args.get(index) {
        let place = match arg.place {
            ArgPlace::Register(var) => view.f.var_name(var),
            ArgPlace::Stack { offset } => format!("stack+0x{offset:x}"),
        };
        starts.about.insert("place".to_owned(), json!(place));
        starts
            .about
            .insert("confidence".to_owned(), json!(arg.confidence));
        starts.values.push(arg.value);
        return Ok(starts);
    }
    if let Some(root) = registers.get(index) {
        // The recovered call shows fewer arguments: answer for what the
        // register holds at the call, and say so.
        let held = register(view.f, root).and_then(|var| {
            call.site
                .args
                .iter()
                .find(|arg| arg.loc == ArgLoc::Register(var))
        });
        starts.about.insert("place".to_owned(), json!(root));
        starts.about.insert("confidence".to_owned(), json!("low"));
        starts.notes.push(format!(
            "The recovered call shows {} argument(s), so argument {number} may not exist. The \
             answer is what {root} holds at the call.",
            recovered_args.len()
        ));
        match held {
            Some(arg) => starts.values.push(arg.value),
            None => starts.fixed.push(Source::Unknown {
                reason: format!("the state of {root} at the call is not recorded"),
            }),
        }
        return Ok(starts);
    }
    // A stack argument the recovered call does not show.
    let stack_index = (index - registers.len().min(index)) as i64;
    // The stack pointer at the call, as a base and an offset: the entry
    // stack pointer, or, after a frame of run-time size (`call __chkstk;
    // sub rsp, rax`, `alloca`), the value the stack pointer holds there.
    // Stores of the outgoing arguments address the same value, so the
    // walk matches them by base and offset either way.
    let sp_at_call = view.sp.and_then(|sp| {
        call.site
            .args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(sp))
            .and_then(|arg| match view.addr_parts(arg.value) {
                (Base::Absolute, _) => None,
                (base, offset) => Some((base, offset)),
            })
    });
    let base = convention.and_then(calls::outgoing_stack_base);
    match (sp_at_call, base, registers.is_empty()) {
        (Some((sp_base, sp_at_call)), Some(base), false) => {
            let offset = base + view.slot_bytes * stack_index;
            starts
                .about
                .insert("place".to_owned(), json!(format!("stack+0x{offset:x}")));
            starts.about.insert("confidence".to_owned(), json!("low"));
            starts.notes.push(format!(
                "The recovered call shows {} argument(s), so argument {number} may not exist. \
                 The answer is what the outgoing stack slot holds at the call.",
                recovered_args.len()
            ));
            // An int argument in a 64-bit slot is often stored as 32 bits
            // (`mov dword [rsp+0x20], 3`): a store of at least the low four
            // bytes answers, and its source says how many bits it wrote.
            let slot = Slot {
                base: sp_base,
                offset: sp_at_call.wrapping_add(offset),
                bytes: view.slot_bytes.min(4),
            };
            let text = match sp_base {
                Base::EntrySp if slot.offset < 0 => {
                    format!("entry_sp-0x{:x}", slot.offset.unsigned_abs())
                }
                Base::EntrySp => format!("entry_sp+0x{:x}", slot.offset),
                // The stack pointer at the call has no constant offset from
                // the entry one: name the slot from the call's stack pointer.
                _ => format!("sp+0x{offset:x} at the call"),
            };
            starts.memory.push((call.site.mem, slot, text));
        }
        _ => {
            starts.fixed.push(Source::Unknown {
                reason: format!(
                    "argument {number} is not among the {} recovered argument(s) and its \
                     place under the assumed convention cannot be read here",
                    recovered_args.len()
                ),
            });
        }
    }
    Ok(starts)
}

fn register_root(name: &str) -> String {
    const X86: [(&str, [&str; 4]); 8] = [
        ("rax", ["eax", "ax", "al", "ah"]),
        ("rbx", ["ebx", "bx", "bl", "bh"]),
        ("rcx", ["ecx", "cx", "cl", "ch"]),
        ("rdx", ["edx", "dx", "dl", "dh"]),
        ("rsi", ["esi", "si", "sil", "sil"]),
        ("rdi", ["edi", "di", "dil", "dil"]),
        ("rbp", ["ebp", "bp", "bpl", "bpl"]),
        ("rsp", ["esp", "sp", "spl", "spl"]),
    ];
    for (root, parts) in X86 {
        if parts.contains(&name) {
            return root.to_owned();
        }
    }
    if let Some(rest) = name.strip_prefix('r')
        && let Some(number) = rest.strip_suffix(['d', 'w', 'b'])
        && number.parse::<u8>().is_ok_and(|n| (8..=15).contains(&n))
    {
        return format!("r{number}");
    }
    if let Some(number) = name.strip_prefix('w')
        && number.parse::<u8>().is_ok_and(|n| n <= 30)
    {
        return format!("x{number}");
    }
    name.to_owned()
}

fn function_reasons(analysed: &Analysed) -> Vec<String> {
    let mut reasons = Vec::new();
    if analysed.function.status != hir::Status::Complete {
        let mut kinds: Vec<String> = analysed
            .function
            .issues
            .iter()
            .map(|issue| {
                serde_json::to_value(issue.kind)
                    .ok()
                    .and_then(|kind| kind.as_str().map(str::to_owned))
                    .unwrap_or_default()
            })
            .collect();
        kinds.sort();
        kinds.dedup();
        kinds.truncate(6);
        let because = if !kinds.is_empty() {
            format!(" ({})", kinds.join(", "))
        } else if let Some(warning) = analysed.graph_warnings.first() {
            format!(" ({warning})")
        } else {
            String::new()
        };
        reasons.push(format!(
            "the function's decompiled form is partial{because}: paths through its missing or \
             unmodelled parts are not in this answer"
        ));
    }
    if let Some(fallback) = &analysed.fallback {
        reasons.push(format!("the decompiler fell back ({fallback})"));
    }
    reasons
}

fn function_row(index: Option<&FunctionIndex>, analysed: &Analysed) -> Value {
    match index.and_then(|index| index.at_entry(analysed.entry).map(|f| brief(index, &f))) {
        Some(row) => row,
        None => json!({ "address": hex(analysed.entry) }),
    }
}

fn analysis_row(analysed: &Analysed) -> Value {
    json!({
        "graph_artifact_id": analysed.graph_id,
        "decompilation_artifact_id": analysed.decompilation_id,
        "graph_status": if analysed.graph_complete { "complete" } else { "partial" },
        "graph_cached": analysed.graph_cached,
        "graph_warnings": analysed.graph_warnings,
        "ssa_status": analysed.function.status,
        "convention": analysed.convention,
        "values": analysed.function.values.len(),
        "instructions": analysed.function.insns.len(),
        "analysis_ms": analysed.analysis_ms,
    })
}

/// The answer to a backward question, without the envelope.
struct OriginAnswer {
    status: &'static str,
    body: Map<String, Value>,
    kinds: BTreeMap<&'static str, usize>,
    constants: Vec<String>,
}

fn origin_answer(
    analysed: &Analysed,
    view: &View<'_>,
    starts: Starts,
    detail: Detail,
) -> OriginAnswer {
    let mut slice = view.slice(&starts.values, &starts.memory);
    for source in starts.fixed {
        slice.add(source, &[], std::iter::empty());
    }
    let mut reasons = function_reasons(analysed);
    let unknown = slice.has_unknown();
    if unknown > 0 {
        reasons.push(format!("{unknown} source(s) are unknown"));
    }
    if slice.has_frame_load() {
        reasons.push(
            "a value read from the function's own frame could not be followed to its store"
                .to_owned(),
        );
    }
    for cut in &slice.truncated {
        reasons.push(format!("the walk was cut: {cut}"));
    }
    if slice.order.is_empty() {
        reasons.push("the walk found no source".to_owned());
    }
    let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut constants = Vec::new();
    let mut sources = Vec::new();
    for source in &slice.order {
        *kinds.entry(source.kind()).or_default() += 1;
        let row = &slice.rows[source];
        let value = view.source_json(source, row, detail);
        if let Source::Constant {
            value: constant, ..
        } = source
            && row.via.is_empty()
        {
            constants.push(match value.get("string").and_then(Value::as_str) {
                Some(text) => format!("0x{constant:x} {text:?}"),
                None => format!("0x{constant:x}"),
            });
        }
        sources.push(value);
    }
    let mut body = starts.about;
    if let [single] = starts.values.as_slice()
        && starts.memory.is_empty()
    {
        body.insert("expression".to_owned(), json!(view.text(*single)));
    }
    body.insert("sources".to_owned(), json!(sources));
    body.insert(
        "source_kinds".to_owned(),
        json!(
            kinds
                .iter()
                .map(|(kind, count)| ((*kind).to_owned(), json!(count)))
                .collect::<Map<_, _>>()
        ),
    );
    if !slice.assumptions.is_empty() {
        body.insert(
            "assumptions".to_owned(),
            json!(slice.assumptions.iter().collect::<Vec<_>>()),
        );
    }
    if !starts.notes.is_empty() {
        body.insert("notes".to_owned(), json!(starts.notes));
    }
    if !reasons.is_empty() {
        body.insert("partial_reasons".to_owned(), json!(reasons));
    }
    if detail == Detail::Full {
        let total = slice.defined.len();
        body.insert(
            "defined_at".to_owned(),
            json!(
                slice
                    .defined
                    .iter()
                    .take(MAX_DEFINING)
                    .map(|&address| hex(address))
                    .collect::<Vec<_>>()
            ),
        );
        if total > MAX_DEFINING {
            body.insert("defined_at_omitted".to_owned(), json!(total - MAX_DEFINING));
        }
        body.insert("values_visited".to_owned(), json!(slice.visited));
    }
    OriginAnswer {
        status: if reasons.is_empty() {
            "complete"
        } else {
            "partial"
        },
        body,
        kinds,
        constants,
    }
}

fn envelope(
    session: &Session<'_>,
    status: &str,
    question: Value,
    function: Value,
    body: Map<String, Value>,
    analysed: Option<&Analysed>,
    detail: Detail,
) -> Value {
    let mut result = json!({
        "status": status,
        "binary_id": session.binary_id,
        "question": question,
        "function": function,
    });
    for (key, value) in body {
        result[key] = value;
    }
    result["inferred"] = json!(INFERRED);
    result["limits"] = json!(LIMITS);
    if detail == Detail::Full {
        result["observed"] = json!(OBSERVED);
        if let Some(analysed) = analysed {
            result["analysis"] = analysis_row(analysed);
        }
    } else {
        result["detail"] = json!("brief");
    }
    result
}

/// The function that contains `at`, prepared, with the function index.
fn containing(
    session: &Session<'_>,
    at: u64,
) -> Result<std::result::Result<(Arc<FunctionIndex>, Arc<Analysed>), Value>> {
    let index = match session.functions(0, 1)? {
        Ok(index) => index,
        Err(response) => return Ok(Err(response)),
    };
    let function = match index.containing(at) {
        Containing::Inside(function) => function,
        _ => {
            return Ok(Err(json!({
                "status": "not_found",
                "binary_id": session.binary_id,
                "at": hex(at),
                "message": "No indexed function contains this address. Use function_at to find \
                            the nearest function, or decompile with assume_entry for code the \
                            index does not know.",
            })));
        }
    };
    if session.out_of_budget() {
        return Ok(Err(session.preparing("dataflow", 0.0, 1, 2, Value::Null)));
    }
    let analysed = match analyse(session, &function)? {
        Ok(analysed) => analysed,
        Err(response) => return Ok(Err(response)),
    };
    if !analysed
        .function
        .insns
        .iter()
        .any(|insn| insn.address == at)
    {
        let mut answer = not_found(
            session,
            &analysed,
            at,
            format!(
                "The function at {} has no instruction at {} in its recovered graph: either the \
                 address is not the start of an instruction (decompile with_evidence lists \
                 them), or the graph never reaches it from that entry (often a part of another \
                 function split off and entered by a jump; function_at then reports the \
                 ownership as unresolved). Nothing is traced, which is not evidence about the \
                 values there.",
                hex(analysed.entry),
                hex(at)
            ),
        );
        answer["reason"] = json!("not_in_recovered_graph");
        return Ok(Err(answer));
    }
    Ok(Ok((index, analysed)))
}

/// Where a value comes from, inside the function that contains `at`.
pub fn value_origin(
    session: &Session<'_>,
    at: u64,
    what: &OriginWhat,
    detail: Detail,
) -> Result<Value> {
    let (index, analysed) = match containing(session, at)? {
        Ok(found) => found,
        Err(response) => return Ok(response),
    };
    let names = names_of(session);
    let question = json!({ "at": hex(at), "what": what.text(), "direction": "backward" });
    let function = function_row(Some(&index), &analysed);
    if let OriginWhat::Register(name) = what {
        return register_origin(
            session, &analysed, &names, at, name, question, function, detail,
        );
    }
    let view = View::new(
        &analysed.function,
        analysed.convention,
        names.as_ref(),
        &analysed.labels,
    );
    let starts = match what {
        OriginWhat::Arg(number) => match argument_start(session, &analysed, &view, at, *number) {
            Ok(starts) => starts,
            Err(response) => return Ok(response),
        },
        OriginWhat::Target => {
            let Some(call) = call_at(&analysed, at) else {
                return Ok(not_found(
                    session,
                    &analysed,
                    at,
                    format!("No call instruction at {}.", hex(at)),
                ));
            };
            let mut starts = Starts::new();
            if let Some(label) = analysed.labels.get(&at) {
                starts.about.insert("callee".to_owned(), label.json());
            }
            match call.site.target {
                Target::Direct { address } => {
                    starts.fixed.push(Source::Constant {
                        value: u128::from(address),
                        bits: 64,
                    });
                    starts
                        .notes
                        .push("The call is direct: its target is encoded.".to_owned());
                }
                Target::Indirect { value } => starts.values.push(value),
            }
            starts
        }
        OriginWhat::Return => match return_start(session, &analysed, &view, at) {
            Ok(starts) => starts,
            Err(response) => return Ok(response),
        },
        OriginWhat::Store | OriginWhat::StoreAddress => {
            let wants_address = *what == OriginWhat::StoreAddress;
            let mut starts = Starts::new();
            let mut exact = Vec::new();
            let mut loose = Vec::new();
            for value in &analysed.function.values {
                let Op::Store { addr, v, .. } = &value.op else {
                    continue;
                };
                let members = analysed.function.origins.members(value.origin);
                let here = |&instruction: &InsnIx| view.insn_address(instruction) == Some(at);
                if !members.iter().any(here) {
                    continue;
                }
                let row = (*addr, *v);
                if members.len() == 1 {
                    exact.push(row);
                } else {
                    loose.push(row);
                }
            }
            let stores = if exact.is_empty() { loose } else { exact };
            if stores.is_empty() {
                return Ok(not_found(
                    session,
                    &analysed,
                    at,
                    format!(
                        "The instruction at {} stores nothing this model sees as a store (a \
                         bulk or unmodelled memory write is not one).",
                        hex(at)
                    ),
                ));
            }
            let mut rows = Vec::new();
            for (addr, v) in stores.iter().take(4) {
                rows.push(json!({
                    "address": view.text(*addr),
                    "bits": view.bits(*v),
                    "value": view.text(*v),
                }));
                starts.values.push(if wants_address { *addr } else { *v });
            }
            starts.about.insert("stores".to_owned(), json!(rows));
            starts
        }
        OriginWhat::Register(_) => unreachable!("handled above"),
    };
    let answer = origin_answer(&analysed, &view, starts, detail);
    Ok(envelope(
        session,
        answer.status,
        question,
        function,
        answer.body,
        Some(&analysed),
        detail,
    ))
}

fn return_start(
    session: &Session<'_>,
    analysed: &Analysed,
    view: &View<'_>,
    at: u64,
) -> std::result::Result<Starts, Value> {
    let function = &analysed.function;
    let mut starts = Starts::new();
    let mut exits: Vec<(u64, Option<ValueId>, Option<u64>)> = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        let address = last_address(function, block).unwrap_or(block.start);
        match &block.term {
            Terminator::Return { values, .. } => {
                let value = values.iter().find_map(|(loc, value)| match loc {
                    RetLoc::Integer(_) => Some(*value),
                    _ => None,
                });
                exits.push((address, value, None));
            }
            Terminator::TailCall { .. } => {
                let call = analysed
                    .calls
                    .of_block(index as u32)
                    .and_then(|call| function.insns.get(call.instruction as usize))
                    .map_or(address, |insn| insn.address);
                exits.push((address, None, Some(call)));
            }
            _ => {}
        }
    }
    if exits.is_empty() {
        return Err(not_found(
            session,
            analysed,
            at,
            "The function has no return in its recovered graph.".to_owned(),
        ));
    }
    let chosen: Vec<_> = if exits.iter().any(|(address, _, _)| *address == at) {
        exits
            .into_iter()
            .filter(|(address, _, _)| *address == at)
            .collect()
    } else {
        exits
    };
    let register = analysed
        .convention
        .and_then(ssa_build::integer_return_register);
    if let Some(register) = register {
        starts.about.insert("place".to_owned(), json!(register));
    }
    starts.about.insert(
        "returns".to_owned(),
        json!(
            chosen
                .iter()
                .take(16)
                .map(|(address, _, _)| hex(*address))
                .collect::<Vec<_>>()
        ),
    );
    for (address, value, tail) in chosen {
        match (value, tail) {
            (Some(value), _) => starts.values.push(value),
            (None, Some(call)) => starts.fixed.push(Source::CallResult {
                call,
                register: register.unwrap_or("return register").to_owned(),
            }),
            (None, None) => starts.fixed.push(Source::Unknown {
                reason: format!(
                    "the return at {} observes no integer return register under the assumed \
                     convention",
                    hex(address)
                ),
            }),
        }
    }
    let _ = view;
    Ok(starts)
}

/// A register as one instruction reads it: answered from the unsimplified
/// SSA of the same IR, which records what every read resolved to.
#[allow(clippy::too_many_arguments)]
fn register_origin(
    session: &Session<'_>,
    analysed: &Analysed,
    names: &Arc<callees::CalleeNames>,
    at: u64,
    name: &str,
    question: Value,
    function: Value,
    detail: Detail,
) -> Result<Value> {
    let options = BuildOptions {
        record_bindings: true,
        call_results: true,
        ..BuildOptions::default()
    };
    let build = match ssa_build::build(&analysed.ir, &options) {
        Ok(build) => build,
        Err(error) => {
            return Ok(json!({
                "status": "unsupported",
                "binary_id": session.binary_id,
                "question": question,
                "function": function,
                "message": format!(
                    "The SSA with per-instruction register states could not be built \
                     ({error:?}). Ask about a call argument, a store or a return instead."
                ),
            }));
        }
    };
    let raw = build.function;
    let bindings = build.bindings.unwrap_or_default();
    let root = register_root(name);
    let Some(var) = register(&raw, &root) else {
        return Ok(not_found(
            session,
            analysed,
            at,
            format!(
                "The function does not track a register named {root}. Use the full register \
                 name of the architecture (rdi, r8, x0)."
            ),
        ));
    };
    let Some(instruction) = raw.insns.iter().position(|insn| insn.address == at) else {
        return Ok(not_found(
            session,
            analysed,
            at,
            format!("No instruction at {} in the lifted function.", hex(at)),
        ));
    };
    let instruction = instruction as InsnIx;
    let Some(&(_, _, reach)) = bindings
        .reads
        .iter()
        .find(|(known, read, _)| *known == instruction && *read == var)
    else {
        return Ok(not_found(
            session,
            analysed,
            at,
            format!(
                "The instruction at {} does not read {root}, and the state of a register is \
                 recorded only where an instruction reads it. Ask at an instruction that \
                 reads the register (for an argument register, the call).",
                hex(at)
            ),
        ));
    };
    let view = View::new(&raw, analysed.convention, names.as_ref(), &analysed.labels);
    let mut starts = Starts::new();
    starts.about.insert("register".to_owned(), json!(root));
    starts.notes.push(
        "Answered from the unsimplified SSA: constants are folded by this walk only, so \
         expressions are less tidy than for arg:N."
            .to_owned(),
    );
    match reach {
        Reach::Value(value) => starts.values.push(value),
        Reach::Lazy { cause, var } => starts.fixed.push(Source::Unknown {
            reason: view.unknown_reason(var, cause),
        }),
        Reach::Dropped(index) => {
            let reason = match bindings.dropped.get(index as usize) {
                Some((var, causes)) => match causes.first() {
                    Some(&cause) => view.unknown_reason(*var, cause),
                    None => format!("{root} is unknown on every path here"),
                },
                None => format!("{root} is unknown on every path here"),
            };
            starts.fixed.push(Source::Unknown { reason });
        }
    }
    let answer = origin_answer(analysed, &view, starts, detail);
    Ok(envelope(
        session,
        answer.status,
        question,
        function,
        answer.body,
        Some(analysed),
        detail,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Use {
    /// Sort key: the instruction address of the use.
    at: u64,
    kind: &'static str,
    argument: u32,
    detail: String,
    recovered: bool,
    derived: bool,
}

/// Where a parameter or a call result goes, inside its function.
pub fn value_uses(
    session: &Session<'_>,
    at: u64,
    what: UsesWhat,
    offset: usize,
    limit: usize,
    detail: Detail,
) -> Result<Value> {
    ensure!(
        (1..=MAX_USES_PAGE).contains(&limit),
        "limit must be between 1 and {MAX_USES_PAGE}"
    );
    let (index, analysed) = match containing(session, at)? {
        Ok(found) => found,
        Err(response) => return Ok(response),
    };
    let names = names_of(session);
    let view = View::new(
        &analysed.function,
        analysed.convention,
        names.as_ref(),
        &analysed.labels,
    );
    let function = &analysed.function;
    let question = json!({ "at": hex(at), "what": what.text(), "direction": "forward" });
    let mut body = Map::new();
    let mut notes: Vec<String> = Vec::new();
    let mut reasons = function_reasons(&analysed);

    // Loads whose stored value the store chain proves, by store value.
    let mut assumptions = BTreeSet::new();
    let mut reloads: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
    let mut parameter_loads: HashMap<u32, Vec<ValueId>> = HashMap::new();
    let loads: Vec<ValueId> = function
        .values
        .iter()
        .enumerate()
        .filter(|(_, value)| matches!(value.op, Op::Load { .. }))
        .map(|(id, _)| id as ValueId)
        .collect();
    if loads.len() > MAX_FORWARD_LOADS {
        reasons.push(format!(
            "the function has {} loads, more than the {MAX_FORWARD_LOADS} this walk resolves: \
             values are not followed through memory",
            loads.len()
        ));
    } else {
        for &load in &loads {
            let Step::Memory { mem, slot, address } = view.step(load) else {
                continue;
            };
            let mut local = BTreeSet::new();
            for end in view.memory_ends(mem, &slot, &address, &mut local) {
                match end {
                    MemEnd::Value(stored, _) => {
                        reloads.entry(stored).or_default().push(load);
                    }
                    MemEnd::Source(Source::Parameter { index, .. }) => {
                        parameter_loads.entry(index).or_default().push(load);
                    }
                    MemEnd::Source(_) => {}
                }
            }
            if reloads.values().any(|loads| loads.last() == Some(&load)) {
                assumptions.extend(local);
            }
        }
    }

    let mut starts: Vec<ValueId> = Vec::new();
    match what {
        UsesWhat::Param(number) => {
            let place = view
                .arg_vars
                .get(number as usize - 1)
                .copied()
                .flatten()
                .map(|var| (var, function.var_name(var)));
            match place {
                Some((var, name)) => {
                    body.insert("place".to_owned(), json!(name));
                    let live_in = function
                        .values
                        .iter()
                        .position(|value| matches!(value.op, Op::LiveIn(known) if known == var));
                    match live_in {
                        Some(id) => starts.push(id as ValueId),
                        None => notes.push(format!(
                            "The function never reads the entry value of {name}."
                        )),
                    }
                }
                None if number as usize > view.arg_vars.len() && view.incoming_base.is_some() => {
                    let offset = view.incoming_base.unwrap_or(0)
                        + view.slot_bytes * (number as i64 - 1 - view.arg_vars.len() as i64);
                    body.insert("place".to_owned(), json!(format!("stack+0x{offset:x}")));
                    match parameter_loads.get(&number) {
                        Some(loads) => starts.extend(loads),
                        None => notes
                            .push("The function never loads this incoming stack slot.".to_owned()),
                    }
                }
                None => {
                    return Ok(not_found(
                        session,
                        &analysed,
                        at,
                        format!(
                            "Parameter {number} has no place this model knows: the function's \
                             convention is {} and its register is not tracked.",
                            analysed.convention.map_or_else(
                                || "not known".to_owned(),
                                |convention| format!("{convention:?}")
                            )
                        ),
                    ));
                }
            }
            if let Some(convention) = analysed.convention {
                body.insert("convention".to_owned(), json!(convention));
            }
        }
        UsesWhat::Result => {
            let Some(call) = call_at(&analysed, at) else {
                return Ok(not_found(
                    session,
                    &analysed,
                    at,
                    format!(
                        "No call instruction at {} in the function at {}.",
                        hex(at),
                        hex(analysed.entry)
                    ),
                ));
            };
            if let Some(label) = analysed.labels.get(&at) {
                body.insert("callee".to_owned(), label.json());
            }
            if call.recovered.is_some_and(|recovered| recovered.tail) {
                notes.push(
                    "This is a tail call: its result is returned to this function's caller."
                        .to_owned(),
                );
            }
            let mut found = call.recovered.and_then(|recovered| recovered.result);
            if found.is_none() {
                found = function
                    .values
                    .iter()
                    .position(|value| match &value.op {
                        Op::CallResult {
                            call: of,
                            loc: RetLoc::Integer(_),
                        } => view.first_anchor(*of) == Some(at),
                        _ => false,
                    })
                    .map(|id| id as ValueId);
            }
            match found {
                Some(id) => {
                    body.insert(
                        "place".to_owned(),
                        json!(match function.value(id).op {
                            Op::CallResult { loc, .. } => function.var_name(loc.var()),
                            _ => "return register".to_owned(),
                        }),
                    );
                    starts.push(id);
                }
                None => notes.push(
                    "Nothing in the function reads the integer result of this call.".to_owned(),
                ),
            }
        }
    }

    // Users of every value.
    let mut users: Vec<Vec<ValueId>> = vec![Vec::new(); function.values.len()];
    for (id, value) in function.values.iter().enumerate() {
        value.op.for_each_operand(|operand| {
            if let Some(list) = users.get_mut(operand as usize)
                && list.last() != Some(&(id as ValueId))
            {
                list.push(id as ValueId);
            }
        });
    }
    // Recovered arguments by value.
    let mut argument_of: HashMap<ValueId, Vec<(u64, u32, bool)>> = HashMap::new();
    for call in &analysed.calls.calls {
        let Some(address) = view.insn_address(call.instruction) else {
            continue;
        };
        for (position, arg) in call.args.iter().enumerate() {
            argument_of.entry(arg.value).or_default().push((
                address,
                position as u32 + 1,
                call.tail,
            ));
        }
    }

    let mut uses: BTreeSet<Use> = BTreeSet::new();
    let mut cut = false;
    let mut seen: HashSet<ValueId> = starts.iter().copied().collect();
    let mut work: Vec<(ValueId, bool)> = starts.iter().map(|&id| (id, false)).collect();
    let mut visited = 0usize;
    let callee_text = |address: u64| {
        analysed
            .labels
            .get(&address)
            .map_or_else(String::new, CallLabel::short)
    };
    while let Some((id, derived)) = work.pop() {
        visited += 1;
        if visited > MAX_VISITED * 4 || uses.len() >= MAX_USES {
            cut = true;
            break;
        }
        let mut add =
            |at: Option<u64>, kind: &'static str, argument: u32, text: String, recovered: bool| {
                uses.insert(Use {
                    at: at.unwrap_or(0),
                    kind,
                    argument,
                    detail: text,
                    recovered,
                    derived,
                });
            };
        if let Some(arguments) = argument_of.get(&id) {
            for &(address, number, _) in arguments {
                add(
                    Some(address),
                    "call_argument",
                    number,
                    callee_text(address),
                    true,
                );
            }
        }
        for &user in &users[id as usize] {
            let mut follow = |next: ValueId, derived: bool, work: &mut Vec<(ValueId, bool)>| {
                if matches!(view.class(next), Some(Class::Int | Class::Tuple)) && seen.insert(next)
                {
                    work.push((next, derived));
                }
            };
            let anchor = view.first_anchor(user);
            match &function.value(user).op {
                Op::Phi { .. }
                | Op::Ext { .. }
                | Op::Extract { .. }
                | Op::Insert { .. }
                | Op::Not(_)
                | Op::Neg(_) => follow(user, derived, &mut work),
                Op::Bin(..) => follow(user, true, &mut work),
                Op::Select { c, .. } => {
                    if *c == id {
                        add(anchor, "condition", 0, String::new(), true);
                    } else {
                        follow(user, derived, &mut work);
                    }
                }
                Op::Cmp { pred, a, b } => {
                    let other = if *a == id { *b } else { *a };
                    let pred = serde_json::to_value(pred)
                        .ok()
                        .and_then(|pred| pred.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    add(
                        anchor,
                        "compare",
                        0,
                        format!("{pred} {}", view.text(other)),
                        true,
                    );
                }
                Op::Flags { op, a, b, .. } => {
                    let other = if *a == id { *b } else { *a };
                    add(
                        anchor,
                        "compare",
                        0,
                        format!("{} {}", bin_name(*op), view.text(other)),
                        true,
                    );
                }
                Op::Load { addr, .. } => {
                    if *addr == id {
                        add(anchor, "load_address", 0, String::new(), true);
                    }
                }
                Op::Store { addr, v, .. } => {
                    if *v == id {
                        let followed = reloads.contains_key(&id);
                        add(
                            anchor,
                            "store_value",
                            0,
                            format!(
                                "to [{}]{}",
                                view.text(*addr),
                                if followed { ", reloaded later" } else { "" }
                            ),
                            true,
                        );
                    }
                    if *addr == id {
                        add(anchor, "store_address", 0, String::new(), true);
                    }
                }
                Op::Call(site) => {
                    let Some(address) = anchor else { continue };
                    if site.target == (Target::Indirect { value: id }) {
                        add(Some(address), "call_target", 0, callee_text(address), true);
                    }
                    let recovered = analysed.calls.of_value(user);
                    for arg in &site.args {
                        if arg.value != id {
                            continue;
                        }
                        let ArgLoc::Register(var) = arg.loc;
                        let shown = recovered.is_some_and(|recovered| {
                            recovered
                                .args
                                .iter()
                                .any(|shown| shown.place == ArgPlace::Register(var))
                        });
                        if shown {
                            // Listed through the recovered arguments, or
                            // narrowed to a part of this value.
                            if let Some(recovered) = recovered
                                && let Some(position) = recovered
                                    .args
                                    .iter()
                                    .position(|shown| shown.place == ArgPlace::Register(var))
                            {
                                add(
                                    Some(address),
                                    "call_argument",
                                    position as u32 + 1,
                                    callee_text(address),
                                    true,
                                );
                            }
                            continue;
                        }
                        let convention = site.convention.or(analysed.convention);
                        let position = convention
                            .map(calls::argument_registers)
                            .unwrap_or_default()
                            .iter()
                            .position(|root| register(function, root) == Some(var));
                        if let Some(position) = position {
                            add(
                                Some(address),
                                "call_argument",
                                position as u32 + 1,
                                callee_text(address),
                                false,
                            );
                        }
                    }
                }
                Op::Intrinsic { name, .. } => {
                    let pure = matches!(
                        function.intrinsics.get(*name as usize),
                        Some(IntrinsicDef::Value { .. })
                    );
                    if !pure {
                        add(anchor, "instruction_operand", 0, String::new(), true);
                    }
                    follow(user, true, &mut work);
                }
                Op::Result { .. } => follow(user, derived, &mut work),
                _ => {}
            }
        }
        // Stored values the store chain proves a later load reads.
        for &user in &users[id as usize] {
            if let Op::Store { v, .. } = &function.value(user).op
                && *v == id
                && let Some(loads) = reloads.get(&id)
            {
                for &load in loads {
                    if seen.insert(load) {
                        work.push((load, derived));
                    }
                }
            }
        }
        for (block_index, block) in function.blocks.iter().enumerate() {
            let address = last_address(function, block);
            match &block.term {
                Terminator::Return { values, .. } => {
                    if values
                        .iter()
                        .any(|(loc, value)| *value == id && matches!(loc, RetLoc::Integer(_)))
                    {
                        add(address, "return", 0, String::new(), true);
                    }
                }
                Terminator::Branch { cond, .. } if *cond == id => {
                    add(address, "branch_condition", 0, String::new(), true);
                }
                Terminator::Switch { sel, .. } if *sel == id => {
                    add(address, "switch_selector", 0, String::new(), true);
                }
                Terminator::IndirectJump { target, .. } if *target == id => {
                    add(address, "jump_target", 0, String::new(), true);
                }
                Terminator::TailCall { site, .. } => {
                    let recovered = analysed.calls.of_block(block_index as u32);
                    let call_address = recovered
                        .and_then(|call| view.insn_address(call.instruction))
                        .or(address);
                    if site.target == (Target::Indirect { value: id }) {
                        add(call_address, "call_target", 0, String::new(), true);
                    }
                    for arg in &site.args {
                        if arg.value != id {
                            continue;
                        }
                        let ArgLoc::Register(var) = arg.loc;
                        let position = site
                            .convention
                            .or(analysed.convention)
                            .map(calls::argument_registers)
                            .unwrap_or_default()
                            .iter()
                            .position(|root| register(function, root) == Some(var));
                        let shown = recovered.is_some_and(|recovered| {
                            recovered
                                .args
                                .iter()
                                .any(|shown| shown.place == ArgPlace::Register(var))
                        });
                        if let Some(position) = position {
                            add(
                                call_address,
                                "call_argument",
                                position as u32 + 1,
                                call_address.map(&callee_text).unwrap_or_default(),
                                shown,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if cut {
        reasons.push(format!(
            "the walk was cut at {MAX_USES} uses or {} values",
            MAX_VISITED * 4
        ));
    }
    // One row per use: a recovered row replaces its candidate twin.
    let mut rows: Vec<Use> = Vec::new();
    for entry in uses {
        if let Some(last) = rows.last_mut()
            && last.at == entry.at
            && last.kind == entry.kind
            && last.argument == entry.argument
        {
            last.recovered |= entry.recovered;
            last.derived &= entry.derived;
            continue;
        }
        rows.push(entry);
    }
    let total = rows.len();
    let end = page_bounds(offset, limit, total, MAX_USES_PAGE)?;
    let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
    for row in &rows {
        *by_kind.entry(row.kind).or_default() += 1;
    }
    let listed: Vec<Value> = rows[offset..end]
        .iter()
        .map(|row| {
            let mut value = json!({ "kind": row.kind, "at": hex(row.at) });
            if row.kind == "call_argument" {
                value["argument"] = json!(row.argument);
                if !row.recovered {
                    value["recovered"] = json!(false);
                }
            }
            if row.kind == "call_argument" || row.kind == "call_target" {
                if let Some(label) = analysed.labels.get(&row.at) {
                    value["callee"] = if detail == Detail::Full {
                        label.json()
                    } else {
                        json!(label.short())
                    };
                }
            } else if !row.detail.is_empty() {
                value[if row.kind == "compare" {
                    "against"
                } else {
                    "note"
                }] = json!(row.detail);
            }
            if row.derived {
                value["derived"] = json!(true);
            }
            value
        })
        .collect();
    body.insert("offset".to_owned(), json!(offset));
    body.insert("total".to_owned(), json!(total));
    body.insert(
        "next_offset".to_owned(),
        json!((end < total).then_some(end)),
    );
    body.insert(
        "use_kinds".to_owned(),
        json!(
            by_kind
                .iter()
                .map(|(kind, count)| ((*kind).to_owned(), json!(count)))
                .collect::<Map<_, _>>()
        ),
    );
    body.insert("uses".to_owned(), json!(listed));
    if !assumptions.is_empty() {
        body.insert(
            "assumptions".to_owned(),
            json!(assumptions.iter().collect::<Vec<_>>()),
        );
    }
    notes.push(
        "derived marks a use of a value computed from the one asked about. recovered false \
         marks a register that holds the value at a call whose recovered argument list does \
         not include it. A stored value is followed only to loads the store chain proves."
            .to_owned(),
    );
    body.insert("notes".to_owned(), json!(notes));
    if !reasons.is_empty() {
        body.insert("partial_reasons".to_owned(), json!(reasons));
    }
    let status = if reasons.is_empty() {
        "complete"
    } else {
        "partial"
    };
    Ok(envelope(
        session,
        status,
        question,
        function_row(Some(&index), &analysed),
        body,
        Some(&analysed),
        detail,
    ))
}

/// What each direct call site of a function passes as one argument.
pub fn caller_args(
    session: &Session<'_>,
    subject: &Subject,
    number: u32,
    offset: usize,
    limit: usize,
    detail: Detail,
) -> Result<Value> {
    ensure!(
        (1..=MAX_SITES_PAGE).contains(&limit),
        "limit must be between 1 and {MAX_SITES_PAGE}"
    );
    ensure!(
        (1..=MAX_ARGUMENT).contains(&number),
        "arg must be between 1 and {MAX_ARGUMENT}; 1 is the first argument"
    );
    let index = match session.functions(0, 2)? {
        Ok(index) => index,
        Err(response) => return Ok(response),
    };
    let mut resolved = match resolve(session, &index, subject) {
        Resolution::Found(resolved) => resolved,
        Resolution::Response(response) => return Ok(response),
    };
    check_reference_subject(session, &mut resolved)?;
    let known = |_: Option<&PartialRows>| json!({ "subject": subject_json(&index, &resolved) });
    let refs = match session.references(&index, 1, 2, &known)? {
        Ok(refs) => refs,
        Err(response) => return Ok(response),
    };
    let targets = match (subject, resolved.function) {
        (Subject::Address(_), Some(function)) => vec![(function.address, NameKind::Function)],
        _ => resolved.targets.clone(),
    };
    let own = resolved.function.map(|function| function.ordinal);
    let sites: Vec<(u64, Option<u32>, &'static str)> = rows_to(refs.as_ref(), &targets)
        .into_iter()
        .filter_map(|row| {
            let via = match row.kind {
                RefKind::Call => "call",
                RefKind::Jump => "tail_jump",
                RefKind::IndirectCallSlot => "call_through_slot",
                RefKind::IndirectJumpSlot => "jump_through_slot",
                _ => return None,
            };
            // The thunk that jumps through an import slot is the import
            // under another address, not a caller.
            if row.kind != RefKind::Call
                && row.function.map(|ordinal| ordinal as usize) == own
                && own.is_some()
            {
                return None;
            }
            Some((row.source, row.function, via))
        })
        .collect();
    let total = sites.len();
    let end = page_bounds(offset, limit, total, MAX_SITES_PAGE)?;
    let names = names_of(session);
    let mut rows: Vec<Value> = Vec::new();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut constants: BTreeMap<String, usize> = BTreeMap::new();
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    // This page uses one index. Each ordinal identifies both start and mode.
    let mut prepared: HashMap<usize, Prepared> = HashMap::new();
    let mut next = (end < total).then_some(end);
    let mut out_of_budget = false;
    let mut all_complete = true;
    // A library function that declares this parameter as a GUID passed in
    // (CoCreateInstance's REFCLSID): constant pointers are read as GUIDs.
    let callee_name = match resolved.function {
        Some(function) => brief(&index, &function)["name"].as_str().map(str::to_owned),
        None => resolved.label.clone(),
    };
    let guid_read_as = callee_name
        .as_deref()
        .and_then(|name| guid_parameter(&index.header.format, name, number));
    let guid_image = guid_read_as.as_ref().and_then(|_| {
        session
            .image()
            .ok()
            .and_then(|opened| opened.as_ref().ok())
            .map(|(_, image)| image.clone())
    });
    let mut guids: HashMap<u64, Option<Value>> = HashMap::new();
    for (position, &(site, holder, via)) in sites[offset..end].iter().enumerate() {
        let mut row = json!({ "call_site": hex(site), "via": via });
        let Some(holder) = holder.map(|ordinal| index.function(ordinal as usize)) else {
            row["status"] = json!("not_found");
            row["message"] = json!("The call site is not inside an indexed function.");
            *statuses.entry("not_found".to_owned()).or_default() += 1;
            all_complete = false;
            rows.push(row);
            continue;
        };
        row["caller"] = brief(&index, &holder);
        if !prepared.contains_key(&holder.ordinal) {
            if position > 0 && session.budget.spent() {
                next = Some(offset + position);
                out_of_budget = true;
                break;
            }
            let analysed = analyse(session, &holder)?;
            prepared.insert(holder.ordinal, analysed);
        }
        let answer = match &prepared[&holder.ordinal] {
            Ok(analysed) => {
                let view = View::new(
                    &analysed.function,
                    analysed.convention,
                    names.as_ref(),
                    &analysed.labels,
                );
                match argument_start(session, analysed, &view, site, number) {
                    Ok(starts) => Ok(origin_answer(analysed, &view, starts, detail)),
                    Err(response) => Err(response),
                }
            }
            Err(response) => Err(response.clone()),
        };
        match answer {
            Ok(answer) => {
                row["status"] = json!(answer.status);
                if answer.status != "complete" {
                    all_complete = false;
                }
                *statuses.entry(answer.status.to_owned()).or_default() += 1;
                for (kind, _) in &answer.kinds {
                    *kinds.entry((*kind).to_owned()).or_default() += 1;
                }
                if answer.kinds.len() == 1 {
                    for constant in &answer.constants {
                        *constants.entry(constant.clone()).or_default() += 1;
                    }
                }
                for (key, value) in answer.body {
                    if detail == Detail::Brief
                        && matches!(
                            key.as_str(),
                            "callee" | "convention" | "recovered_arguments" | "argument_count_from"
                        )
                    {
                        continue;
                    }
                    row[key] = value;
                }
                if let (Some(read_as), Some(image), Some(name), Some(address)) = (
                    guid_read_as.as_deref(),
                    guid_image.as_deref(),
                    callee_name.as_deref(),
                    single_constant(&row),
                ) && let Some(guid) = guids
                    .entry(address)
                    .or_insert_with(|| guid_at(image, address, read_as, name))
                {
                    row["guid"] = guid.clone();
                }
            }
            Err(response) => {
                all_complete = false;
                let status = response["status"].as_str().unwrap_or("failed").to_owned();
                row["status"] = json!(status);
                row["message"] = response["message"].clone();
                if let Some(reason) = response.get("reason") {
                    row["reason"] = reason.clone();
                }
                *statuses.entry(status).or_default() += 1;
            }
        }
        rows.push(row);
    }
    let index_complete = resolved.address_match != Some("unresolved")
        && functions_complete(&index)
        && refs_complete(&refs);
    let mut reasons: Vec<String> = Vec::new();
    if !index_complete {
        reasons.push(
            "the function or reference index is partial: call sites may be missing".to_owned(),
        );
    }
    if !all_complete {
        reasons.push("some listed call sites have a partial or missing answer".to_owned());
    }
    if out_of_budget {
        reasons.push(
            "the call's budget ended before every call site of this page was analysed: \
             continue at next_offset"
                .to_owned(),
        );
    }
    let mut constant_rows: Vec<(String, usize)> = constants.into_iter().collect();
    constant_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    constant_rows.truncate(16);
    let mut result = json!({
        "status": if reasons.is_empty() { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "question": { "argument": number, "direction": "callers" },
        "subject": if detail == Detail::Full {
            subject_json(&index, &resolved)
        } else {
            match resolved.function {
                Some(function) => brief(&index, &function),
                None => json!({
                    "name": resolved.label,
                    "targets": resolved
                        .targets
                        .iter()
                        .map(|(address, _)| hex(*address))
                        .collect::<Vec<_>>(),
                }),
            }
        },
        "offset": offset,
        "total": total,
        "next_offset": next,
        "call_sites": rows,
        "summary": {
            "sites_by_status": statuses,
            "sites_by_source_kind": kinds,
            "constant_values": constant_rows
                .into_iter()
                .map(|(value, count)| {
                    let mut row = json!({ "value": value, "sites": count });
                    if let Some(Some(guid)) = value
                        .strip_prefix("0x")
                        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                        .and_then(|address| guids.get(&address))
                    {
                        row["guid"] = guid["text"].clone();
                    }
                    row
                })
                .collect::<Vec<_>>(),
        },
    });
    if !reasons.is_empty() {
        result["partial_reasons"] = json!(reasons);
    }
    result["note"] = json!(if total == 0 {
        "No statically encoded call of this function was found. Calls through registers, \
         virtual tables and jump tables are not call sites here, so this is not evidence that \
         nothing calls it."
    } else {
        "One row per direct call site (calls, tail jumps, calls through a named import slot). \
         Calls through registers and tables are not listed. A parameter source names the \
         caller's own parameter: ask caller_args about the caller to go one level up. \
         constant_values counts sites whose only sources are constants."
    });
    result["inferred"] = json!(INFERRED);
    result["limits"] = json!(LIMITS);
    if detail == Detail::Full {
        result["observed"] = json!(OBSERVED);
    } else {
        result["detail"] = json!("brief");
    }
    Ok(result)
}

/// Type names whose `const` pointer is a GUID passed in: `REFCLSID` is
/// `const IID *`, `REFIID` `const IID *`, and so on.
const GUID_TYPES: [&str; 7] = [
    "GUID",
    "_GUID",
    "IID",
    "CLSID",
    "FMTID",
    "KNOWNFOLDERID",
    "UUID",
];

/// When parameter `number` of the library function `callee` is declared as
/// a pointer to a constant GUID (`REFCLSID`, `REFIID`, `const GUID *`), its
/// declared type and name, as `REFCLSID rclsid`. Out-parameters (`LPCLSID`,
/// a pointer to a non-const GUID) are not: their bytes are written by the
/// callee, not read.
pub(crate) fn guid_parameter(format: &str, callee: &str, number: u32) -> Option<String> {
    use crate::decompile::protos::{self, Family, TypeKind};
    let family = Family::for_format(format)?;
    let found = protos::lookup(family, None, callee)?;
    let param = found
        .prototype
        .params()
        .nth(usize::try_from(number).ok()?.checked_sub(1)?)?;
    let pointee = match param.ty.resolved().kind() {
        TypeKind::Pointer {
            pointee,
            const_pointee: true,
        } => pointee,
        _ => return None,
    };
    let mut current = pointee;
    let mut is_guid = false;
    for _ in 0..16 {
        match current.kind() {
            TypeKind::Typedef { name, target } => {
                is_guid |= GUID_TYPES.contains(&name);
                current = target;
            }
            TypeKind::Struct(name) => {
                is_guid |= GUID_TYPES.contains(&name);
                break;
            }
            _ => break,
        }
    }
    if !is_guid {
        return None;
    }
    let spelled = param
        .ty
        .typedef_name()
        .map_or_else(|| param.ty.render(), str::to_owned);
    Some(match param.name {
        Some(name) => format!("{spelled} {name}"),
        None => spelled,
    })
}

/// The registry spelling of 16 GUID bytes in memory order: Data1, Data2
/// and Data3 little-endian, Data4 as stored.
pub(crate) fn guid_text(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    let d4: String = bytes[8..10].iter().map(|b| format!("{b:02x}")).collect();
    let d5: String = bytes[10..].iter().map(|b| format!("{b:02x}")).collect();
    format!("{{{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}}}")
}

/// The GUID a constant argument points at: 16 observed bytes read from a
/// file-backed, non-executable mapping at `address`, spelled as a GUID
/// because the callee declares the parameter as one (`read_as`). `None`
/// when the bytes cannot be read there.
fn guid_at(
    image: &crate::image::Image,
    address: u64,
    read_as: &str,
    callee: &str,
) -> Option<Value> {
    if image.is_executable_address(address) {
        return None;
    }
    let read = image.read_mapped_bytes(address, 16).ok()?;
    let bytes: [u8; 16] = read.bytes.as_slice().try_into().ok()?;
    Some(json!({
        "text": guid_text(&bytes),
        "observed_bytes": bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "read_as": format!("{read_as} (declared parameter of {callee}): inferred"),
    }))
}

/// The constant an answer row's only source holds, as an address.
fn single_constant(row: &Value) -> Option<u64> {
    match row["sources"].as_array()?.as_slice() {
        [source] if source["kind"] == "constant" => {
            let text = source["value"].as_str()?;
            u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "dataflow_tests.rs"]
mod tests;
