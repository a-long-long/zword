//! The code of called functions, lifted once for all questions about them.
//!
//! What a function leaves in its result registers, what it does with X8, with
//! the vector registers and with the registers beside its arguments are
//! questions of their own, and callers ask several of them about the same
//! function, one after the other. Each reads the graph the plan's analyzer
//! makes and the lift the function's own text has.

use std::sync::Arc;

use super::profile::SemanticProfile;
use super::recent::Recent;
use crate::analysis::limit_use::{self, LimitUse};
use crate::analysis::{
    AnalysisProfile, AnalysisStatus, Block, CalleeCode, FunctionGraph, InstructionRecord, Limits,
};
use crate::arm32::ArmMode;
use crate::image::Image;
use crate::ir::{Effect, FunctionIr, InstructionIr, IrBlock, Value};

/// The bytes held for the next question.
const MAX_BYTES: usize = 1 << 20;

/// A function, the instruction set it is read in where the caller names it,
/// and the analyzer.
type Function = (u64, Option<ArmMode>, AnalysisProfile);

/// One function, lifted.
pub(super) struct Lifted {
    code: CalleeCode,
    /// The profile it was lifted under.
    pub(super) profile: &'static SemanticProfile,
    pub(super) ir: FunctionIr,
    used: LimitUse,
}

impl Lifted {
    pub(super) fn graph(&self) -> &FunctionGraph {
        self.code.to_lift()
    }

    /// Whether the graph is complete.
    pub(super) fn whole(&self) -> bool {
        self.graph().status == AnalysisStatus::Complete
    }

    /// Whether the traversal stopped at its limits.
    pub(super) fn stopped(&self) -> bool {
        self.used.stopped()
    }

    fn new(image: &Image, (entry, mode, analysis): Function, limits: Limits) -> Option<Self> {
        let (code, used) = limit_use::track(limits, || {
            // ARM32 graphs have no shorter form.
            if mode.is_none() {
                return crate::analysis::analyze_callee_code(image, entry, limits, analysis);
            }
            crate::analysis::analyze_function_with_profile(image, entry, limits, analysis, mode)
                .map(CalleeCode::from)
        });
        let code = code.ok()?;
        let graph = code.to_lift();
        let profile = super::profile::for_graph(super::profile::current(), graph);
        let ir = crate::ir::lift_function_for_profile(graph, profile);
        Some(Self {
            code,
            profile,
            ir,
            used,
        })
    }

    /// About what it takes: the values behind an effect are not counted one by
    /// one.
    fn bytes(&self) -> usize {
        const VALUES: usize = 2 * (size_of::<Value>() + size_of::<usize>());
        let graph = self.graph();
        let records = graph.blocks.iter().flat_map(|block| &block.instructions);
        let tables = records.clone().filter_map(|record| {
            let table = record.jump_table.as_ref()?;
            Some(size_of_val(&**table) + size_of_val(&table.entries[..]))
        });
        let lifted = self.ir.blocks.iter().flat_map(|block| &block.instructions);
        let effects: usize = lifted.clone().map(|lifted| lifted.effects.len()).sum();
        size_of::<Self>()
            + graph.blocks.len() * (size_of::<Block>() + size_of::<IrBlock>())
            + records.count() * size_of::<InstructionRecord>()
            + tables.sum::<usize>()
            + graph.warnings.iter().map(String::capacity).sum::<usize>()
            + lifted.count() * size_of::<InstructionIr>()
            + effects * (size_of::<Effect>() + VALUES)
    }
}

/// The functions lifted last.
pub(crate) struct LiftedCallees {
    /// By the limits, or without them where every traversal ended before it
    /// came to them.
    recent: Recent<(Function, Option<Limits>), Lifted>,
}

impl Default for LiftedCallees {
    fn default() -> Self {
        Self {
            recent: Recent::new(MAX_BYTES),
        }
    }
}

impl LiftedCallees {
    /// The function at `entry` as `analysis` reads it within `limits`. `None`
    /// where it cannot be read.
    pub(super) fn read(
        &self,
        image: &Image,
        entry: u64,
        mode: Option<ArmMode>,
        limits: Limits,
        analysis: AnalysisProfile,
    ) -> Option<Arc<Lifted>> {
        let function = (entry, mode, analysis);
        let ended = self.recent.get(&(function, None));
        if let Some(known) = ended.filter(|known| known.used.same_under(limits)) {
            return Some(known);
        }
        if let Some(known) = self.recent.get(&(function, Some(limits))) {
            return Some(known);
        }
        let read = Arc::new(Lifted::new(image, function, limits)?);
        // What a failed read of the file or a cancellation cut short is not
        // kept.
        if image.capture_failure().is_none() && !super::cancel::requested() {
            let bound = (!read.used.same_under(limits) || read.stopped()).then_some(limits);
            self.recent
                .insert((function, bound), read.clone(), read.bytes());
        }
        Some(read)
    }
}
