//! Bit 106 and the shared output limits of an ELF body and landing pad.

use super::*;
use crate::analysis::analyze_function;
use crate::decomp_store::{CalleeLog, Recording};
use crate::decompile::limits::WORK_BUDGET;
use crate::decompile::unwind_parts::{
    Header, PAD_LIMITS, UnwindEntry, UnwindIndex,
    tests::{GUARDED, GUARDED_PAD, LOAD, elf_with_parts},
};
use crate::image::Image;
use crate::strings::fixtures::{Scratch, write};
use std::sync::Arc;

struct Tables<'a>(&'a Image, UnwindIndex);

impl CalleeSource for Tables<'_> {
    fn unwind_entry_with(
        &self,
        entry: u64,
        x64_evidence: bool,
        branch_owner: bool,
    ) -> Option<Arc<UnwindEntry>> {
        self.1
            .entry_with(self.0, entry, x64_evidence, branch_owner)
            .map(Arc::new)
    }

    fn landing_pad_graph(&self, pad: u64) -> Option<Arc<FunctionGraph>> {
        assert_eq!(pad, GUARDED_PAD);
        Some(Arc::new(analyze_function(self.0, pad, PAD_LIMITS).unwrap()))
    }
}

/// Keep guarded's push rbx, call, and exception table. The normal return
/// skips the pad's xor. Both paths then store and read two 32-bit slots.
fn shared_frame() -> Vec<u8> {
    let mut bytes = elf_with_parts();
    bytes[0x1006..0x1020].copy_from_slice(&[
        0xeb, 0x02, // jmp 0x40100a
        0x31, 0xc0, // pad at 0x401008: xor eax,eax
        0x89, 0x44, 0x24, 0xfc, // mov [rsp-4],eax
        0xc7, 0x44, 0x24, 0xf8, 5, 0, 0, 0, // mov dword [rsp-8],5
        0x8b, 0x44, 0x24, 0xfc, // mov eax,[rsp-4]
        0x03, 0x44, 0x24, 0xf8, // add eax,[rsp-8]
        0x5b, 0xc3, // pop rbx, ret
    ]);
    extend_guarded(&mut bytes);
    bytes
}

/// Give guarded's code and its symbol the bytes up to the next function.
fn extend_guarded(bytes: &mut [u8]) {
    // The first .eh_frame_hdr row points at guarded's FDE.
    let fde = 0x2000 + u32::from_le_bytes(bytes[0x2010..0x2014].try_into().unwrap()) as usize;
    for at in [fde + 12, 0x2400 + 24 + 16] {
        assert_eq!(bytes[at], 0x11);
        bytes[at] = 0x20;
    }
}

/// guarded returns, and its pad has two ends: a trap instruction, and a call
/// of a function that does not return.
#[test]
fn a_pad_shows_a_trap_only_for_a_trap_instruction() -> anyhow::Result<()> {
    let mut bytes = elf_with_parts();
    bytes[0x1008..0x1020].fill(0xcc);
    bytes[0x1008..0x1018].copy_from_slice(&[
        0x48, 0x83, 0xfa, 0x01, // cmp rdx,1
        0x74, 0x02, // je 0x401010
        0x0f, 0x0b, // ud2
        0x48, 0x89, 0xc7, // mov rdi,rax
        0xe8, 0x2c, 0x00, 0x00, 0x00, // call 0x401044
    ]);
    bytes[0x1044..0x1046].copy_from_slice(&[0x0f, 0x0b]); // ud2
    extend_guarded(&mut bytes);
    let scratch = Scratch::new("pad-trap-and-call");
    let image = Image::open(&write(&scratch.0, &bytes))?;
    let tables = Tables(&image, UnwindIndex::build(&image).unwrap());
    let graph = analyze_function(&image, GUARDED, PAD_LIMITS)?;
    let text_of = |context: &Context| {
        let output = run_with(&graph, context, &tables);
        let text = output.decompilation.text();
        let (body, pad) = text
            .split_once("landing_pad_401008(")
            .unwrap_or_else(|| panic!("no routine:\n{text}"));
        assert!(body.contains("return"), "{text}");
        assert!(!body.contains("__trap()") && !body.contains("__no_fallthrough"));
        pad.to_owned()
    };
    let count = |text: &str| {
        let calls = text.matches("__no_fallthrough(); /* inferred after call */");
        (text.matches("__trap();").count(), calls.count())
    };
    let pad = text_of(&Context::current());
    assert_eq!(count(&pad), (1, 1), "{pad}");
    // A plan of an earlier release keeps its text.
    let prior = Context::for_profile(profile::before_individual_frame_declarations());
    let before = text_of(&prior);
    assert_eq!(count(&before), (2, 0), "{before}");
    Ok(())
}

#[test]
fn a_shared_frame_keeps_both_groups_and_replays_without_the_pad_graph() -> anyhow::Result<()> {
    let scratch = Scratch::new("frame-declaration-pad");
    let image = Image::open(&write(&scratch.0, &shared_frame()))?;
    let tables = Tables(&image, UnwindIndex::build(&image).unwrap());
    let graph = analyze_function(&image, GUARDED, PAD_LIMITS)?;
    let prior = Context::for_profile(profile::before_individual_frame_declarations());
    let previous = Recording::for_graph(&tables, profile::for_graph(prior.profile, &graph), &graph);
    let old = run_with(&graph, &prior, &previous);
    let current = run_with(&graph, &Context::current(), &tables);
    assert_eq!(
        old.profile.id ^ current.profile.id,
        (1 << 60)
            | (1 << 88)
            | (1 << 89)
            | (1 << 93)
            | (1 << 94)
            | (1 << 96)
            | (1 << 98)
            | (1 << 106)
            | (1 << 107)
            | (1 << 108)
    );
    assert!(current.profile.has_individual_frame_declarations());
    let text = current.decompilation.text();
    let owner = "uint32_t local_c, local_10;";
    let pad = "uint32_t local_4, local_8;";
    assert_eq!(Header::read(text.lines()).shown, Some(1), "{text}");
    let (body, appended) = text.split_once("landing_pad_401008(").unwrap();
    assert!(body.contains(owner), "{text}");
    assert!(appended.contains(pad), "{text}");
    assert_eq!(current.decompilation.status, DecompilationStatus::Complete);
    let expected = serde_json::to_vec(&old.decompilation)?;
    assert_eq!(serde_json::to_vec(&current.decompilation)?, expected);

    // The selected sweep path can answer the same signature as a read
    // without rendering the report a second time.
    let selected = Context::for_profile(current.profile);
    let shadow = profile::without_callee_types(current.profile);
    let mut fork = SignatureFork::new(shadow, &tables);
    let recording = Recording::for_graph(&tables, current.profile, &graph);
    let saved = run_owned_selected_with_signature(
        graph.clone(),
        &selected,
        &recording,
        Some(&mut fork),
        true,
        &Default::default(),
    );
    assert_eq!(
        fork.answer(),
        Some(read_signature(graph.clone(), shadow, &tables))
    );
    assert_eq!(serde_json::to_vec(&saved.decompilation)?, expected);
    let bytes = recording.into_log().encode(GUARDED)?;
    assert_eq!(bytes, previous.into_log().encode(GUARDED)?);
    let log = CalleeLog::decode(&bytes, GUARDED)?;
    assert!(log.landing_pad_graph(GUARDED_PAD).is_none());
    let replay = run_owned_with(graph.clone(), &selected, &log);
    let missing = replay.decompilation.text();
    assert_eq!(
        Header::read(missing.lines()).pads,
        Some(Some(1)),
        "{missing}"
    );
    assert_eq!(replay.decompilation.status, DecompilationStatus::Partial);
    assert!(
        missing.contains(owner) && !missing.contains(pad),
        "{missing}"
    );
    for output in [&current, &saved, &replay] {
        assert_eq!(output.profile.id, selected.profile.id);
        assert_eq!(output.provenance, old.provenance);
        assert_eq!(
            serde_json::to_vec(&output.ir)?,
            serde_json::to_vec(&old.ir)?
        );
        let info = output.emitted.as_ref().unwrap();
        assert!(info.calls.compact_frame_declarations);
        let (printed, _) = emit_text::emit_recorded(
            &output.ir,
            output.ssa.hir().unwrap(),
            &info.calls,
            &info.summary,
            output.profile,
            &[],
            Budget::new(WORK_BUDGET),
            info.types.as_ref(),
        )
        .unwrap();
        assert!(printed.decompilation.text().contains(owner));
        assert_eq!(printed.stats, info.stats);
    }

    // Without an unwind report the very same graph may expand. The
    // presentation choice adds nothing to the recorded graph facts.
    let plain = run(&graph, &selected);
    assert_eq!(plain.profile.id, selected.profile.id);
    assert!(plain.before_unwind_parts.is_none());
    assert_eq!(
        serde_json::to_vec(&plain.side)?,
        serde_json::to_vec(&current.side)?
    );
    let expanded = "uint32_t local_c;\n    uint32_t local_10;";
    assert_eq!(
        plain.decompilation.text(),
        run(&graph, &prior)
            .decompilation
            .text()
            .replace(owner, expanded)
    );
    assert!(plain.decompilation.text().contains(expanded));
    Ok(())
}

#[test]
fn a_header_alone_also_shares_the_output_limit() -> anyhow::Result<()> {
    let scratch = Scratch::new("frame-declaration-header");
    let image = Image::open(&write(&scratch.0, &elf_with_parts()))?;
    let graph = analyze_function(&image, LOAD, PAD_LIMITS)?;
    let output = run_owned(graph, &Context::current());
    assert!(output.profile.has_individual_frame_declarations());
    assert_eq!(
        Header::read(output.decompilation.text().lines()).x87_result,
        Some(LOAD + 2)
    );
    assert!(output.emitted.unwrap().calls.compact_frame_declarations);
    Ok(())
}
