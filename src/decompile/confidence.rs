//! The second status axis of a native decompilation: how much of the output
//! rests on assumptions or unknown values. Types only at this stage; the
//! stages that recover calls, memory and structure fill the counts in.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfidenceSummary {
    /// Calls whose effect assumes the convention inferred from the image.
    pub abi_assumed_calls: u32,
    pub prototype_calls: u32,
    /// Prototype calls whose fixed arity follows an exact libobjc binding
    /// and the documented ARC runtime signature. Their ABI effects still
    /// contribute to `abi_assumed_calls`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub documented_arc_signature_calls: u32,
    pub summary_calls: u32,
    pub heuristic_arity_calls: u32,
    pub alias_assumptions: u32,
    /// Unknown values that reach an emitted statement.
    pub live_unknown_values: u32,
    pub unstructured_edges: u32,
    pub min: Confidence,
    /// Whether the function returns a result is not decided
    /// (`shared_results`): one path leaves the return register as the
    /// function received it, and every other what a call left there or a
    /// value the function also uses. On ARM32 also where every path leaves
    /// one of the last two, which the text shows for the result, or where a
    /// floating-point result that the function uses is still in the result
    /// register at a return (`arm32_float_results`). The status does not count it. Written only
    /// when set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub undecided_result: bool,
    /// The parameters the header marks with `/*?*/`, in its order: nothing
    /// proves that the function takes them. Every other parameter is settled.
    /// Written only when there is one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertain_parameters: Vec<UncertainParameter>,
}

/// A register the header declares although nothing proves that the function
/// takes it (0.2.5 outputs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UncertainParameter {
    pub register: String,
    pub reason: UncertainReason,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UncertainReason {
    /// The function hands the register on, as it received it, to a call that
    /// may not take it (marked there too), and does nothing else with it.
    HandedOn,
    /// The text does not use the register. It keeps the place of the one
    /// behind it, which is handed on or stored.
    Position,
    /// The function only stores what it received in the register, and only
    /// behind a call whose code leaves the register alone. That can be an
    /// argument, or a register pushed for the alignment of the stack, or the
    /// padding of a structure (0.2.7 outputs).
    Stored,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}
