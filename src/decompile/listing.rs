//! Flat listing of HIR as bounded pseudocode lines.
//!
//! The output of the stage before the C-like emitter, and what a native
//! profile falls back to when the emitter stops at a resource limit: one
//! line per placed value and one per terminator, in block order, with the
//! instruction each line came from. It adds no structure and hides nothing:
//! unknown values, opaque effects and unrecovered edges print as such.

use std::fmt::Write as _;

use crate::ir::{Effect, FunctionIr, LiftStatus};

use super::hir::{
    ArgLoc, BlockKind, Class, CondCode, Function, IntrinsicDef, IssueKind, Op, RetLoc, Status,
    Target, Terminator, ValueId,
};
use super::origin::{Basis, OriginId};
use super::profile::SemanticProfile;
use super::tokens::{EntityRef, Token, TokenKind};
use super::{
    CallSiteEvidence, Coverage, Decompilation, DecompilationStatus, MAX_LINES, MAX_TEXT_BYTES,
    SourceLine, SourceSpan,
};

struct Listing<'a> {
    ir: &'a FunctionIr,
    function: &'a Function,
    result: Decompilation,
    bytes: usize,
    call_site_evidence: bool,
    explicit_call_arguments: bool,
    aarch64_ldg: bool,
}

impl Listing<'_> {
    fn span(&self, origin: OriginId) -> Option<SourceSpan> {
        let instruction = *self.function.origins.members(origin).first()?;
        let source = super::original_instruction(self.ir, self.function, instruction)?;
        Some(SourceSpan {
            address: source.address,
            size: source.size,
            bytes: source.bytes.as_str().to_owned(),
        })
    }

    fn call_site(&self, origin: OriginId, target: Target, tail: bool) -> Option<CallSiteEvidence> {
        if !self.call_site_evidence {
            return None;
        }
        let instruction = *self.function.origins.members(origin).first()?;
        super::call_site_evidence(self.ir, self.function, instruction, target, tail)
    }

    /// Append a line. Returns false once the output limit is reached.
    fn push(
        &mut self,
        text: String,
        origin: OriginId,
        basis: Basis,
        kind: TokenKind,
        entity: Option<EntityRef>,
        call_site: Option<CallSiteEvidence>,
    ) -> bool {
        self.bytes += text.len()
            + 1
            + call_site
                .as_ref()
                .map_or(0, CallSiteEvidence::encoded_size_hint);
        if self.bytes > MAX_TEXT_BYTES - 64 || self.result.lines.len() >= MAX_LINES - 1 {
            self.result.coverage.output_limited = true;
            return false;
        }
        let source = self.span(origin);
        let indent = text.len() - text.trim_start().len();
        let tokens = if source.is_some() || entity.is_some() {
            vec![Token {
                start: indent as u32,
                len: (text.len() - indent).min(usize::from(u16::MAX)) as u16,
                kind,
                origin,
                basis,
                origin_truncated: self.function.origins.truncated(origin),
                entity,
                assumption: None,
            }]
        } else {
            Vec::new()
        };
        self.result.lines.push(SourceLine {
            text,
            source,
            call_sites: call_site.into_iter().collect(),
            stack_accesses: Vec::new(),
            tokens,
        });
        true
    }

    fn plain(&mut self, text: String) -> bool {
        self.push(text, 0, Basis::Derived, TokenKind::Punct, None, None)
    }

    fn name(&self, id: ValueId) -> String {
        let Some(value) = self.function.values.get(id as usize) else {
            return format!("invalid_{id}");
        };
        match &value.op {
            Op::Const(constant) => format!("0x{constant:x}"),
            Op::LiveIn(var) => format!("in_{}", self.function.var_name(*var)),
            Op::Unknown { var, cause } => {
                let address = self
                    .function
                    .insns
                    .get(*cause as usize)
                    .map_or(0, |insn| insn.address);
                let name = self.function.var_name(*var);
                let whole = self
                    .function
                    .vars
                    .get(usize::from(*var))
                    .is_none_or(|var| var.class == value.class);
                if whole {
                    let first = format!("unknown_{name}_{address:x}");
                    super::dos_results::with_other_causes(
                        first,
                        self.function,
                        value.origin,
                        *cause,
                    )
                } else {
                    // One undefined bit of the tuple. Two such bits are
                    // different values, so each carries its own number.
                    format!("undefined_{name}_bit_{address:x}_v{id}")
                }
            }
            _ => format!("v{id}"),
        }
    }

    fn list(&self, values: impl IntoIterator<Item = ValueId>) -> String {
        values
            .into_iter()
            .map(|value| self.name(value))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn label(&self, block: u32) -> String {
        match self.function.blocks.get(block as usize) {
            Some(target) => match target.kind {
                BlockKind::Code => format!("L_{:x}", target.start),
                BlockKind::EntryStub => "L_entry".to_owned(),
                BlockKind::Leave => format!("L_leave_{block}_{:x}", target.start),
            },
            None => format!("L_invalid_{block}"),
        }
    }

    fn observed(&self, values: &[(RetLoc, ValueId)]) -> String {
        if values.is_empty() {
            return String::new();
        }
        let mut text = " /*".to_owned();
        for (loc, value) in values {
            let _ = write!(
                text,
                " {} = {}",
                self.function.var_name(loc.var()),
                self.name(*value)
            );
        }
        text.push_str(" */");
        text
    }

    fn expression(&self, id: ValueId) -> String {
        let function = self.function;
        let value = function.value(id);
        let bits = value.bits;
        match &value.op {
            Op::Const(_) | Op::LiveIn(_) | Op::Unknown { .. } => self.name(id),
            Op::Phi { var, inputs } => {
                let inputs = inputs
                    .iter()
                    .map(|(block, value)| format!("{}: {}", self.label(*block), self.name(*value)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("phi({inputs}) /* {} */", function.var_name(*var))
            }
            Op::Bin(op, a, b) => {
                let op = format!("{op:?}").to_ascii_lowercase();
                format!("{op}{bits}({})", self.list([*a, *b]))
            }
            Op::Not(v) => format!("not{bits}({})", self.name(*v)),
            Op::Neg(v) => format!("neg{bits}({})", self.name(*v)),
            Op::Ext { signed, v } => format!(
                "{}{bits}({})",
                if *signed { "sext" } else { "zext" },
                self.name(*v)
            ),
            Op::Extract { lo, v } => format!("extract{bits}({}, {lo})", self.name(*v)),
            Op::Insert { lo, into, v } => {
                format!(
                    "insert{bits}({}, {lo}, {})",
                    self.name(*into),
                    self.name(*v)
                )
            }
            Op::Flags {
                rule,
                op,
                a,
                b,
                prev,
            } => {
                let rule = format!("{rule:?}").to_ascii_lowercase();
                let op = format!("{op:?}").to_ascii_lowercase();
                format!(
                    "flags_{rule}{bits}({op}, {})",
                    self.list([*a, *b].into_iter().chain(*prev))
                )
            }
            Op::FlagBit { which, flags } => format!(
                "flag_{}({})",
                format!("{which:?}").to_ascii_lowercase(),
                self.name(*flags)
            ),
            Op::Cond { cc, flags } => {
                let code = match cc {
                    CondCode::X86(code) => format!("x86_{}", code.name()),
                    CondCode::Aarch64(code) => format!("aarch64_{code}"),
                    CondCode::Arm32(code) => format!("arm32_{code}"),
                };
                format!("cond_{code}({})", self.name(*flags))
            }
            Op::Cmp { pred, a, b } => format!(
                "{}({})",
                format!("{pred:?}").to_ascii_lowercase(),
                self.list([*a, *b])
            ),
            Op::FloatCmp { pred, compare } => format!(
                "float_{}({})",
                format!("{pred:?}").to_ascii_lowercase(),
                self.name(*compare)
            ),
            Op::Select { c, t, f } => format!("select({})", self.list([*c, *t, *f])),
            Op::Load { mem, addr } => format!("load{bits}({})", self.list([*mem, *addr])),
            Op::Store { mem_in, addr, v } => format!(
                "store{}({})",
                function.value(*v).bits,
                self.list([*mem_in, *addr, *v])
            ),
            Op::Aarch64DitWrite { value } => {
                format!("__aarch64_write_dit({})", self.name(*value))
            }
            Op::SlotAddr(slot) => format!("slot_address({slot})"),
            Op::Call(site) => {
                let target = match site.target {
                    Target::Direct { address } => format!("0x{address:x}"),
                    Target::Indirect { value } => self.name(value),
                };
                let mut text = format!("call({target}; {}", self.name(site.mem));
                if self.explicit_call_arguments {
                    text.push_str("; arguments unknown; ABI state");
                }
                for arg in &site.args {
                    let ArgLoc::Register(var) = arg.loc;
                    let _ = write!(
                        text,
                        ", {} = {}",
                        function.var_name(var),
                        self.name(arg.value)
                    );
                }
                text.push(')');
                if let Some(convention) = site.convention {
                    let _ = write!(text, " /* assumed {} */", convention.name());
                }
                text
            }
            Op::CallResult { call, loc } => format!(
                "call_result({}, {})",
                self.name(*call),
                function.var_name(loc.var())
            ),
            Op::Intrinsic { name, args } => {
                // The LDG displacement is in the effect, and the SSA reads
                // are in variable order. Label each input at its actual use.
                if self.aarch64_ldg
                    && let Some(IntrinsicDef::Effect { effect, reads, .. }) =
                        function.intrinsics.get(*name as usize)
                    && let Effect::Aarch64LoadTag {
                        base,
                        destination,
                        offset,
                    } = effect.as_ref()
                {
                    let form = match destination {
                        None => "ldg_discard",
                        Some(old) if old == base => "ldg_in_place",
                        Some(_) => "ldg",
                    };
                    let is_old = |var| {
                        destination
                            .as_ref()
                            .is_some_and(|r| function.var_is(var, &r.root))
                    };
                    let mut text = format!("intrinsic_aarch64_{form}_{name}(");
                    for (index, &arg) in args.iter().enumerate() {
                        let role = match reads.get(index) {
                            Some(&var) if function.var_is(var, &base.root) => "base",
                            Some(&var) if function.var_is(var, "memory") => "memory",
                            Some(&var) if is_old(var) => "old",
                            _ => "unknown",
                        };
                        let _ = write!(text, "{role} = {}, ", self.name(arg));
                    }
                    let _ = write!(text, "offset = {offset})");
                    return text;
                }
                let label = match function.intrinsics.get(*name as usize) {
                    Some(IntrinsicDef::Effect { effect, .. }) => variant_name(effect),
                    Some(IntrinsicDef::Value { op }) => {
                        let text = format!("{op:?}");
                        let end = text
                            .find(|c: char| !c.is_ascii_alphanumeric())
                            .unwrap_or(text.len());
                        text[..end].to_ascii_lowercase()
                    }
                    Some(IntrinsicDef::Fence { fence }) => {
                        fence.intrinsic().trim_start_matches('_').to_owned()
                    }
                    None => "invalid".to_owned(),
                };
                format!(
                    "intrinsic_{label}_{name}({})",
                    self.list(args.iter().copied())
                )
            }
            Op::Result { of, index } => format!("result{index}({})", self.name(*of)),
            Op::OpaqueEffect { reason, memory } => {
                let reason = function
                    .symbols
                    .get(*reason as usize)
                    .map_or("", String::as_str)
                    .replace(['"', '\\', '\n', '\r'], " ");
                format!("opaque(\"{reason}\", memory = {memory})")
            }
        }
    }

    fn value_line(&mut self, id: ValueId) -> bool {
        let value = self.function.value(id);
        let expression = self.expression(id);
        let text = match value.class {
            Class::Tuple if !matches!(value.op, Op::Intrinsic { .. }) => {
                format!("    {expression};")
            }
            _ => format!("    v{id} = {expression};"),
        };
        let kind = match value.op {
            Op::OpaqueEffect { .. } => TokenKind::Unknown,
            Op::Intrinsic { .. } | Op::Aarch64DitWrite { .. } => TokenKind::Intrinsic,
            _ => TokenKind::Operator,
        };
        let call_site = match &value.op {
            Op::Call(site) => self.call_site(value.origin, site.target, false),
            _ => None,
        };
        self.push(
            text,
            value.origin,
            value.basis,
            kind,
            Some(EntityRef::Value { id }),
            call_site,
        )
    }

    fn terminator(&mut self, block: u32) -> bool {
        let function = self.function;
        let source = &function.blocks[block as usize];
        let origin = match source.insn_count {
            0 => 0,
            count => function.origins.find_single(source.first_insn + count - 1),
        };
        let (text, basis, kind) = match &source.term {
            Terminator::Jump(target) => (
                format!("    goto {};", self.label(*target)),
                Basis::Derived,
                TokenKind::Keyword,
            ),
            Terminator::Branch { cond, then_, else_ } => (
                format!(
                    "    if ({}) goto {}; else goto {};",
                    self.name(*cond),
                    self.label(*then_),
                    self.label(*else_)
                ),
                Basis::Derived,
                TokenKind::Keyword,
            ),
            Terminator::Switch { sel, cases, .. } => (
                format!(
                    "    switch ({}) /* {} cases */;",
                    self.name(*sel),
                    cases.len()
                ),
                Basis::Derived,
                TokenKind::Keyword,
            ),
            Terminator::Return { values, target, .. } => {
                let target = target.map_or_else(String::new, |target| self.name(target));
                (
                    format!("    return({target});{}", self.observed(values)),
                    Basis::Assumed,
                    TokenKind::Keyword,
                )
            }
            Terminator::TailCall { .. } => (
                "    tail_call();".to_owned(),
                Basis::Assumed,
                TokenKind::Keyword,
            ),
            Terminator::IndirectJump {
                target,
                targets,
                values,
            } => {
                let inferred = if targets.is_empty() {
                    String::new()
                } else {
                    format!(
                        " /* inferred destinations: {} */",
                        targets
                            .iter()
                            .map(|target| self.label(*target))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                (
                    format!(
                        "    jump_indirect({});{inferred}{}",
                        self.name(*target),
                        self.observed(values)
                    ),
                    Basis::Unknown,
                    TokenKind::Unknown,
                )
            }
            Terminator::Unrecovered {
                target,
                targets,
                values,
            } => {
                let text = match target {
                    Some(target) => format!("    jump_unrecovered(0x{target:x});"),
                    None => format!(
                        "    unknown_continuation({});",
                        targets
                            .iter()
                            .map(|target| self.label(*target))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                };
                (
                    format!("{text}{}", self.observed(values)),
                    Basis::Unknown,
                    TokenKind::Unknown,
                )
            }
            Terminator::NoReturn => (
                "    no_return();".to_owned(),
                Basis::Derived,
                TokenKind::Keyword,
            ),
        };
        let call_site = match &source.term {
            Terminator::TailCall { site, .. } => self.call_site(origin, site.target, true),
            _ => None,
        };
        self.push(text, origin, basis, kind, None, call_site)
    }

    fn body(&mut self) {
        let function = self.function;
        if !self.plain(format!("function sub_{:x}() {{", function.entry)) {
            return;
        }
        for (index, block) in function.blocks.iter().enumerate() {
            if !self.plain(format!("{}:", self.label(index as u32))) {
                return;
            }
            for &id in block.phis.iter().chain(&block.body) {
                if !self.value_line(id) {
                    return;
                }
            }
            if !self.terminator(index as u32) {
                return;
            }
        }
        self.plain("}".to_owned());
    }
}

fn variant_name(effect: &Effect) -> String {
    let text = format!("{effect:?}");
    let end = text
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(text.len());
    text[..end].to_ascii_lowercase()
}

pub(crate) fn issue_reason(kind: IssueKind) -> &'static str {
    match kind {
        IssueKind::SourcePartial => "source IR coverage is partial",
        IssueKind::MissingSuccessor => "an edge leaves the recovered blocks",
        IssueKind::UnreachableBlock => "block is not reachable from the entry",
        IssueKind::UnmodeledInstruction => "instruction is not modeled; its results are unknown",
        IssueKind::ConflictingWrites => "instruction writes the same state twice",
        IssueKind::MalformedEffect => "effect violates the IR schema",
        IssueKind::InferredCallAbi => "call results assume the inferred convention",
        IssueKind::UnprovenI386Stack => "i386 callee stack depth unproven at return",
        IssueKind::UnresolvedCallAbi => "call convention is unresolved",
        IssueKind::UnresolvedContinuation => "block continuation is unresolved",
        IssueKind::UnsupportedCondition => "condition code is not supported",
        IssueKind::SimplifyLimit => {
            "simplification stopped at a resource limit: the listing is partially simplified"
        }
        IssueKind::FloatReturnNotRendered => "floating-point return value is not rendered",
        IssueKind::FloatCallArgumentNotRendered => "floating-point call argument is not rendered",
        IssueKind::SecondResultInX1 => {
            "a value is left in x1 at the return; it may be the second half of the result"
        }
        IssueKind::SecondResultInRdx => {
            "a value is left in rdx at the return; it may be the second half of the result"
        }
        IssueKind::SecondResultInEdx => {
            "a value is left in edx at the return; it may be the second half of the result"
        }
        IssueKind::SecondResultInV1 => {
            "a value is left in v1 at the return; it may be the second half of a 64-bit result"
        }
        IssueKind::SecondResultInR4 => {
            "a value is left in r4 at the return; it may be the low half of a 64-bit result"
        }
        IssueKind::SecondResultInArmR1 => {
            "a value is left in r1 at the return; it may be the high half of a 64-bit result"
        }
        IssueKind::ResultAddressNotShown => {
            "x8 holds the address of a stack object that the call may write, and the text does not show it"
        }
        IssueKind::CalleeInputUnknown => {
            "a register that the function called reads holds what an earlier call or instruction left there, which is not known"
        }
        IssueKind::M68kValueLeftInRegister => {
            "a value the function wrote is left in a register other than d0 at the return; it may be a result"
        }
        IssueKind::M68kConditionCodesLeft => {
            "the condition codes of a compare or test reach the return unread; they may be a result"
        }
        IssueKind::DosValueLeftInRegister => {
            "a value the function wrote is left in a register at the return and may be a result; the text names it behind the return, unless on some path it is unknown"
        }
        IssueKind::DosFlagsLeft => {
            "the flags of a comparison, or a carry flag the function set, reach the return unread; they may be a result"
        }
        IssueKind::DosDirectionLeft => "the direction flag is or may be set at the return",
        IssueKind::CallArgumentNotRendered => {
            "an argument the call's format string takes is not rendered"
        }
        IssueKind::RegisterPairNotRendered => {
            "a value in an argument register that may be an argument of the call is not rendered"
        }
        IssueKind::StackArgumentNotRendered => {
            "an argument on the stack that the function called reads is not rendered"
        }
        IssueKind::NarrowStackArgument => {
            "an argument on the stack of the call is stored in part and not shown"
        }
        IssueKind::FloatResultReadByCaller => {
            "a caller reads a floating-point result in xmm0, which is not shown"
        }
        IssueKind::IntegerBesideFloatResult => {
            "a value the function wrote is left in rax beside the floating-point result; it may be another part of it"
        }
        IssueKind::TailResultNotFollowed => {
            "the tail calls the function ends in were not followed to a return, and may return a floating-point value"
        }
        IssueKind::SecondFloatResultNotProven => {
            "xmm1 may hold the second half of the floating-point result"
        }
        IssueKind::SecondFloatResultInD1 => {
            "s1 or d1 may hold the second half of the floating-point result"
        }
        IssueKind::CallersDisagree => {
            "the result is that of a call through a pointer, and the callers do not agree whether it is an integer or a floating-point value, or how wide that is"
        }
        IssueKind::BothResultsRead => {
            "an integer and a floating-point result are both read after the call, and a function returns only one of them"
        }
        IssueKind::SecondResultNotProven => {
            "the second result register is read after the call, and the callee is not known to return a value in it"
        }
        IssueKind::ConventionNotKnown => {
            "the calling convention of this code is not known: parameters and a result are not shown"
        }
        IssueKind::ResultOnOnePath => {
            "only some paths set the value returned; on the others the register is as the function received it"
        }
        IssueKind::FloatLeft(register) => float_left_reason(register),
        IssueKind::UsedResultNotProven => {
            "the function reads the value it leaves in the result register itself; whether that is a result is not known"
        }
    }
}

/// The reason of a register that may hold a floating-point result, or part
/// of one, and is not shown.
fn float_left_reason(register: super::hir::FloatRegister) -> &'static str {
    use super::hir::FloatRegister;
    macro_rules! left {
        ($register:literal) => {
            concat!(
                "a value is left in ",
                $register,
                " at the return, which does not show it; it may be a floating-point result or part of one"
            )
        };
    }
    match register {
        FloatRegister::D0 => left!("d0"),
        FloatRegister::S1 => left!("s1"),
        FloatRegister::D1 => left!("d1"),
        FloatRegister::D2 => left!("d2"),
        FloatRegister::D3 => left!("d3"),
        FloatRegister::V1 => left!("v1"),
        FloatRegister::Fa0 => left!("fa0"),
        FloatRegister::Fa1 => left!("fa1"),
        FloatRegister::F0 => left!("f0"),
        FloatRegister::F1 => left!("f1"),
        FloatRegister::F2 => left!("f2"),
    }
}

/// Render the flat listing of a function under a native profile.
pub fn render(ir: &FunctionIr, function: &Function, profile: &SemanticProfile) -> Decompilation {
    let mut coverage = Coverage {
        blocks: ir.blocks.len(),
        recorded_instructions: ir.blocks.iter().map(|block| block.instructions.len()).sum(),
        ..Coverage::default()
    };
    for insn in &function.insns {
        coverage.rendered_instructions += 1;
        match insn.status {
            LiftStatus::Exact => coverage.rendered_exact += 1,
            LiftStatus::Partial => coverage.rendered_partial += 1,
            LiftStatus::Opaque => coverage.rendered_opaque += 1,
        }
    }
    let mut listing = Listing {
        ir,
        function,
        bytes: 0,
        call_site_evidence: profile.has_call_site_evidence(),
        explicit_call_arguments: profile.has_explicit_call_arguments(),
        aarch64_ldg: profile.has_aarch64_ldg(),
        result: Decompilation {
            schema_version: profile.decompilation_schema,
            ir_schema_version: ir.schema_version,
            ssa_schema_version: profile.ssa_schema,
            entry: ir.entry,
            status: match function.status {
                Status::Complete => DecompilationStatus::Complete,
                Status::Partial => DecompilationStatus::Partial,
                Status::Unsupported => DecompilationStatus::Unsupported,
                Status::Failed => DecompilationStatus::Failed,
            },
            boundary_confidence: ir.boundary_confidence,
            coverage,
            lines: Vec::new(),
            unknowns: Vec::new(),
            omitted_unknowns: 0,
            confidence: None,
            library_types: None,
        },
    };
    for issue in &function.issues {
        listing
            .result
            .unknown(issue.address, issue_reason(issue.kind));
    }
    if function.omitted_issues > 0 {
        listing.result.unknown(
            None,
            format!("{} further issues omitted", function.omitted_issues),
        );
    }
    let unknown_values = function.unknown_count();
    if unknown_values > 0 {
        listing
            .result
            .unknown(None, format!("{unknown_values} unknown values are read"));
    }
    listing.body();
    if listing.result.coverage.output_limited {
        listing
            .result
            .unknown(None, "pseudocode output limit reached");
        listing.result.lines.push(SourceLine {
            text: "    /* output limit reached */".to_owned(),
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens: Vec::new(),
        });
    }
    listing.result
}

#[cfg(test)]
#[test]
fn ldg_listing_preserves_input_roles_signed_bytes_and_instruction_origin() {
    use crate::decompile::{profile, ssa_build};
    use crate::ir::{arm64e_x1_tests::graph, lift_function_for_profile};

    let prior = profile::before_aarch64_ldg();
    let request = profile::with_aarch64_ldg(prior);
    for (word, expected) in [
        (
            0xd960_1020,
            "ldg_0(old = in_x0, base = in_x1, memory = in_memory, offset = 16)",
        ),
        (
            0xd97f_f020,
            "ldg_0(old = in_x0, base = in_x1, memory = in_memory, offset = -16)",
        ),
        (
            0xd960_1001,
            "ldg_0(base = in_x0, old = in_x1, memory = in_memory, offset = 16)",
        ),
        (
            0xd960_0000,
            "ldg_in_place_0(base = in_x0, memory = in_memory, offset = 0)",
        ),
        (
            0xd960_001f,
            "ldg_discard_0(base = in_x0, memory = in_memory, offset = 0)",
        ),
        (
            0xd970_03ff,
            "ldg_discard_0(base = in_sp, memory = in_memory, offset = -4096)",
        ),
    ] {
        let mut g = graph(word, 0x1000, "next");
        let mut ret = graph(0xd65f_03c0, 0x1004, "return");
        ret.blocks[0].instructions[0].successors.clear();
        g.blocks[0]
            .instructions
            .extend(ret.blocks.remove(0).instructions);
        g.instruction_count = 2;
        let selected = profile::for_graph(request, &g);
        let ir = lift_function_for_profile(&g, selected);
        let f = ssa_build::build(&ir, &Default::default()).unwrap().function;
        let listing = render(&ir, &f, selected);
        assert_eq!(listing.status, DecompilationStatus::Partial);
        assert!(!listing.coverage.output_limited);
        let line = listing
            .lines
            .iter()
            .find(|line| line.text.contains("intrinsic_aarch64_ldg"))
            .unwrap();
        assert!(
            line.text.ends_with(&format!("{expected};")),
            "{}",
            line.text
        );
        let source = line.source.as_ref().unwrap();
        assert_eq!((source.address, source.size), (0x1000, 4));
        assert_eq!(source.bytes, ir.blocks[0].instructions[0].bytes.as_str());
        let [token] = line.tokens.as_slice() else {
            panic!("{line:?}");
        };
        assert_eq!(token.kind, TokenKind::Intrinsic);
        assert_eq!(token.basis, Basis::Unknown);
        assert_eq!(f.origins.members(token.origin), [0]);
        assert_eq!(
            token.start as usize + usize::from(token.len),
            line.text.len()
        );
        assert!(matches!(token.entity, Some(EntityRef::Value { .. })));

        let old = profile::for_graph(prior, &g);
        let old_ir = lift_function_for_profile(&g, old);
        let old_f = ssa_build::build(&old_ir, &Default::default())
            .unwrap()
            .function;
        let previous = render(&old_ir, &old_f, old);
        assert_eq!(previous.coverage.rendered_opaque, 1);
        assert!(!previous.text().contains("intrinsic_aarch64_ldg"));
    }
}
