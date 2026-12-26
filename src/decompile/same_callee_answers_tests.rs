//! The same-answers layer (profile bit 56, `PassSet::SAME_CALLEE_ANSWERS`):
//! a recorded run, as a sweep makes it, is told what a one-function command
//! is told of its callees, so the two make the same text of a function.
//!
//! The case that set it apart: the `_cold_1` parts of an arm64 Mach-O image
//! (`BootabilityBrain` at 0x2347a0) end `bl objc_release; ...; retab`. The
//! release's result is documented `void` (`CalleeSource::returns_void`), so
//! the function returns nothing: a one-function command printed `void`, but
//! the recording a sweep runs through did not pass the question on, and the
//! sweep printed `uint64_t ... return objc_release(v1);`. A callee signature
//! read from the sweep's own run then differed from the one a read makes.

use crate::decomp_store::{CalleeLog, Recording};
use crate::decompile::calls::{Callee, CalleeSource};
use crate::decompile::pipeline::{self, GraphSideInfo};
use crate::decompile::ssa_build::tests::{constant, instruction, read, straight_line, write};
use crate::decompile::{profile, ssa_build, summary};
use crate::ir::{CallConvention, ControlTarget, Effect, FunctionIr, LiftStatus};

/// `objc_release` at 0x9010, bound exactly, its result documented `void`.
struct Release;

impl CalleeSource for Release {
    fn name(&self, address: u64) -> Option<String> {
        (address == 0x9010).then(|| "objc_release".to_owned())
    }

    fn returns_void(&self, callee: &Callee<'_>) -> bool {
        matches!(callee, Callee::Address(0x9010))
    }
}

/// `x0 = 11; bl objc_release; ret`: what the release leaves in x0 is all
/// that reaches the return.
fn release_then_return() -> FunctionIr {
    straight_line(
        [
            write("x0", constant(11)),
            Effect::AbiCall {
                target: ControlTarget::Direct { address: 0x9010 },
                convention: CallConvention::Aapcs64,
                link_address: Some(0x1008),
                go_evidence: None,
            },
            Effect::RegisterReturn {
                target: read("x30"),
            },
        ]
        .into_iter()
        .enumerate()
        .map(|(i, effect)| {
            let status = if matches!(effect, Effect::AbiCall { .. }) {
                LiftStatus::Partial
            } else {
                LiftStatus::Exact
            };
            instruction(0x1000 + 4 * i as u64, status, vec![effect])
        })
        .collect(),
    )
}

fn run(profile: &'static profile::SemanticProfile, callees: &dyn CalleeSource) -> pipeline::Output {
    let side = GraphSideInfo {
        second_registers: Default::default(),
        format: "macho".to_owned(),
        architecture: "aarch64".to_owned(),
        ..GraphSideInfo::default()
    };
    pipeline::native(
        release_then_return(),
        Some(side),
        profile,
        &ssa_build::BuildOptions {
            call_results: true,
            ..Default::default()
        },
        callees,
    )
}

fn text(output: &pipeline::Output) -> Vec<String> {
    output
        .decompilation
        .lines
        .iter()
        .map(|line| line.text.clone())
        .collect()
}

fn returns(output: &pipeline::Output) -> summary::Returns {
    output
        .emitted
        .as_ref()
        .expect("emitted text")
        .summary
        .returns
}

/// The Mach-O arm64 row with the Objective-C ARC contracts, whose calls of
/// a documented `void` release return nothing, under `layer`.
fn arc_profile(
    layer: fn(&'static profile::SemanticProfile) -> &'static profile::SemanticProfile,
) -> &'static profile::SemanticProfile {
    layer(profile::with_objc_arc_contracts(
        profile::profile(54).expect("row 54"),
    ))
}

#[test]
fn a_recorded_run_prints_the_one_function_text_of_a_void_release() {
    let now = arc_profile(profile::with_same_callee_answers);
    assert!(now.has_same_callee_answers() && now.has_objc_arc_contracts());
    let direct = run(now, &Release);
    assert_eq!(returns(&direct), summary::Returns::Nothing);
    let recording = Recording::for_profile(&Release, now);
    let recorded = run(now, &recording);
    assert_eq!(text(&recorded), text(&direct));
    assert_eq!(returns(&recorded), summary::Returns::Nothing);
    assert!(
        text(&recorded)
            .iter()
            .all(|line| !line.contains("return objc_release")),
        "{:?}",
        text(&recorded)
    );
    // The answer is recorded: a replay of the stored log makes the text.
    let log = recording.into_log();
    let replay = CalleeLog::decode(&log.encode(0x1000).unwrap(), 0x1000).unwrap();
    assert!(replay.returns_void(&Callee::Address(0x9010)));
    assert_eq!(text(&run(now, &replay)), text(&direct));
}

/// Plans made before the layer keep their text: their recording is told
/// nothing, and the release's result is the function's.
#[test]
fn a_recorded_run_before_the_layer_keeps_its_text() {
    let before = arc_profile(|row| row);
    assert!(!before.has_same_callee_answers());
    let recording = Recording::for_profile(&Release, before);
    let recorded = run(before, &recording);
    assert_eq!(returns(&recorded), summary::Returns::Value);
    assert!(
        text(&recorded)
            .iter()
            .any(|line| line.contains("return objc_release(")),
        "{:?}",
        text(&recorded)
    );
    let replay = CalleeLog::decode(&recording.into_log().encode(0x1000).unwrap(), 0x1000).unwrap();
    assert!(!replay.returns_void(&Callee::Address(0x9010)));
    assert_eq!(text(&run(before, &replay)), text(&recorded));
    // A one-function command was told: that is the difference the layer
    // removes.
    assert_eq!(returns(&run(before, &Release)), summary::Returns::Nothing);
}

/// `printf` at 0x9010 by its PLT entry, and the format string at 0x2010.
struct Printf;

impl CalleeSource for Printf {
    fn name(&self, address: u64) -> Option<String> {
        (address == 0x9010).then(|| "printf".to_owned())
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<crate::decompile::calls::Prototype> {
        let Callee::Address(0x9010) = *callee else {
            return None;
        };
        let family = crate::decompile::protos::Family::for_format("elf")?;
        let found = crate::decompile::protos::lookup(family, None, "printf")?;
        crate::decompile::callees::convert(found.prototype, "elf", "x86_64")
    }

    fn string_at(&self, address: u64) -> Option<(String, bool)> {
        (address == 0x2010).then(|| ("count: %lu\n".to_owned(), false))
    }
}

/// `rdi = 0x2010; rsi = 7; call printf; ret` on ELF x86-64.
fn printf_count() -> pipeline::Output {
    printf_count_with(profile::current(), &Printf)
}

fn printf_count_with(
    profile: &'static profile::SemanticProfile,
    callees: &dyn CalleeSource,
) -> pipeline::Output {
    let program = straight_line(
        [
            write("rdi", constant(0x2010)),
            write("rsi", constant(7)),
            Effect::AbiCall {
                target: ControlTarget::Direct { address: 0x9010 },
                convention: CallConvention::SysvAmd64,
                link_address: Some(0x1010),
                go_evidence: None,
            },
            Effect::Return { stack_pop_bytes: 0 },
        ]
        .into_iter()
        .enumerate()
        .map(|(i, effect)| {
            let status = if matches!(effect, Effect::AbiCall { .. }) {
                LiftStatus::Partial
            } else {
                LiftStatus::Exact
            };
            instruction(0x1000 + 4 * i as u64, status, vec![effect])
        })
        .collect(),
    );
    let side = GraphSideInfo {
        second_registers: Default::default(),
        format: "elf".to_owned(),
        architecture: "x86_64".to_owned(),
        ..GraphSideInfo::default()
    };
    pipeline::native(
        program,
        Some(side),
        profile,
        &ssa_build::BuildOptions {
            call_results: true,
            ..Default::default()
        },
        callees,
    )
}

/// The format a call argument points at: a one-function command prints
/// it and counts the call's arguments from it; a recorded run under the
/// layer does the same, and its log replays it.
#[test]
fn a_recorded_run_prints_the_string_a_call_argument_points_at() {
    let direct = printf_count();
    let joined = text(&direct).join("\n");
    assert!(
        joined.contains("\"count: %lu\\012\" /* 0x2010 */"),
        "{joined}"
    );
    let now = profile::current();
    assert!(now.has_same_callee_answers());
    let recording = Recording::for_profile(&Printf, now);
    let recorded = printf_count_with(now, &recording);
    assert_eq!(text(&recorded), text(&direct));
    let log = recording.into_log();
    let replay = CalleeLog::decode(&log.encode(0x1000).unwrap(), 0x1000).unwrap();
    assert_eq!(text(&printf_count_with(now, &replay)), text(&direct));
    // Before the layer the recorded run was told of no string.
    let before = profile::before_same_callee_answers();
    let recorded = printf_count_with(before, &Recording::for_profile(&Printf, before));
    let joined = text(&recorded).join("\n");
    assert!(!joined.contains("count: %lu"), "{joined}");
    assert_ne!(text(&recorded), text(&printf_count_with(before, &Printf)));
}
