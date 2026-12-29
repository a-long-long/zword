//! Code of an instruction set whose calling convention this program does not
//! know, as that of the PlayStation 2 and of the Cell processors.
//!
//! Nothing says there which registers hold parameters and where a result is.
//! The text declares neither, so `int add(int a, int b)` would read
//! `void add() {}`, and an instruction that only makes the result is gone from
//! it. Such a function is partial, with the reason.

use super::abi::AbiId;
use super::hir::{Function, IssueKind, Status};
use super::pipeline::GraphSideInfo;
use super::profile::SemanticProfile;
use super::ssa_build::registers_of;
use crate::ir::{Effect, FunctionIr};

/// Whether nothing is known of how a function of `ir` is called. The 68000
/// family and DOS programs have rules of their own (`m68k_results`,
/// `dos_results`).
fn is_unknown(ir: &FunctionIr, side: &GraphSideInfo, profile: &SemanticProfile) -> bool {
    super::calls::function_convention(ir, Some(side), profile).is_none()
        && AbiId::default_for(&side.format, &side.architecture).is_none()
        && crate::m68k::Abi::for_architecture(&side.architecture).is_none()
        && side.format != crate::mz::FORMAT
}

/// Makes `function`, built from `ir`, partial where its calling convention is
/// not known and it uses a register: that may be a parameter or a result. One
/// that only returns has neither.
pub(super) fn settle(
    ir: &FunctionIr,
    side: Option<&GraphSideInfo>,
    profile: &SemanticProfile,
    function: &mut Function,
) {
    if !side.is_some_and(|side| is_unknown(ir, side, profile)) {
        return;
    }
    let instructions = ir.blocks.iter().flat_map(|block| &block.instructions);
    let returns = |effect: &&Effect| {
        matches!(
            effect,
            Effect::RegisterReturn { .. }
                | Effect::MipsReturn { .. }
                | Effect::MipsDelaySlot { .. }
                | Effect::Nop
        ) || crate::ir::mips_delay::keeps_return_address(effect)
            || crate::ir::r5900_ir::keeps_return_address(effect)
    };
    // Where a return finds its address is no parameter, and nothing is used by
    // the empty instruction behind it.
    let effects = instructions.flat_map(|one| &one.effects);
    let uses = effects.filter(|effect| !returns(effect)).any(|effect| {
        registers_of(effect).is_none_or(|(reads, writes)| !reads.is_empty() || !writes.is_empty())
    });
    if uses {
        let entry = function.entry;
        super::m68k_results::add_issue(function, IssueKind::ConventionNotKnown, entry);
        function.status = Status::Partial;
    }
}
