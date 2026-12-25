//! The saves of D8 to D15 in ARM code.
//!
//! A function that uses one of them saves it first, as it does with R4 or X19:
//! AAPCS32 has it keep D8 to D15, and AAPCS64 the low halves of V8 to V15. The
//! IR has no register that wide to store at once. `vpush {d8}` is two stores of
//! a word, `str d8, [sp]` one of the low half of V8, and the text printed them
//! as statements with a register that nothing declares: `local_c =
//! (uint32_t)(arm_d8 >> 32);`. A call behind them could take the slots for its
//! stack arguments.
//!
//! `emit::hide_saves` leaves such a store out of the text as it does with those
//! of the general registers, and `calls` ends the stack arguments of a call in
//! front of it. A store of the whole of V8 is no save: the callers rely on its
//! low half alone.
//!
//! Under the 0.2.5 outputs alone (`PassSet::OUTPUTS_025_LATER`).

use super::hir::{Function, Op, ValueId, VarId};
use crate::ir::CallConvention;

impl Function {
    /// The register of which `value` is the entry value or half of it, as a
    /// save under `convention` stores it, and the first byte of that part.
    pub(super) fn saved_half(
        &self,
        convention: CallConvention,
        value: ValueId,
    ) -> Option<(VarId, i64)> {
        // The field stands for the 0.2.5 outputs.
        if !self.joined_lanes {
            return None;
        }
        let bits = self.value(value).bits;
        let Op::Extract { lo, v } = self.value(value).op else {
            return None;
        };
        let Op::LiveIn(var) = self.value(v).op else {
            return None;
        };
        let prefix = match (convention, bits, lo) {
            (CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp, 32, 0 | 32) => "arm_d",
            (CallConvention::Aapcs64, 64, 0) => "v",
            _ => return None,
        };
        let name = self.var_name_ref(var);
        let number: u8 = name.strip_prefix(prefix)?.parse().ok()?;
        (8..=15)
            .contains(&number)
            .then_some((var, i64::from(lo / 8)))
    }
}
