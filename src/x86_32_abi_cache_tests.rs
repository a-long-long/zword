//! What one thread, or one capture, keeps about a PE i386 image must never
//! answer for another binary.
//!
//! The images here have one layout, one entry point and the same bytes at
//! the entry, so `callee_effects::image_key` cannot tell them apart; they
//! differ in their import names, their load configuration and the code of a
//! callee. Each scenario runs on a thread of its own, so that what the
//! thread keeps is only what the scenario put there.

use super::*;
use crate::sweep::pe32_fixture::Pe32;

/// The profiles whose graphs have the outputs of 0.2.5, and those of earlier
/// plans.
const OUTPUTS_025: [(&str, AnalysisProfile); 2] = [
    ("Current", AnalysisProfile::Current),
    ("I386Outputs025", AnalysisProfile::I386Outputs025),
];
const EARLIER: [(&str, AnalysisProfile); 4] = [
    ("PreOutputs025", AnalysisProfile::PreOutputs025),
    ("I386CallerCleanup", AnalysisProfile::I386CallerCleanup),
    ("I386Returns", AnalysisProfile::I386Returns),
    ("I386Abi", AnalysisProfile::I386Abi),
];

const IMPORT_CALL: u64 = 0x40_1040;
const DIRECT_CALLER: u64 = 0x40_1050;
const GUARD_CALL: u64 = 0x40_1070;
const NORETURN_CALLER: u64 = 0x40_1090;
const GUARD_SLOT: u32 = 0x40_2200;

struct Variant {
    /// The names bound to the slots 0x402060 and 0x402064.
    imports: [&'static str; 2],
    /// The code of the callee at 0x401060.
    callee: &'static [u8],
    /// Whether the load configuration declares [`GUARD_SLOT`].
    guard: bool,
    /// The address of the stack cookie the load configuration declares.
    cookie: Option<u32>,
}

const FIRST: Variant = Variant {
    imports: ["Sleep", "ExitProcess"],
    callee: &[0xc3],
    guard: true,
    cookie: None,
};
const SECOND: Variant = Variant {
    imports: ["GetTickCount", "GetLastError"],
    callee: &[0xc2, 8, 0],
    guard: false,
    cookie: None,
};

/// | address  | content                                              |
/// |----------|------------------------------------------------------|
/// | 0x401000 | `ret` (the entry; the 64 bytes from it never change) |
/// | 0x401040 | `call [0x402060]; ret`                               |
/// | 0x401050 | `call 0x401060; ret`                                 |
/// | 0x401060 | the variant's callee                                 |
/// | 0x401070 | `call [0x402200]; ret`                               |
/// | 0x401080 | `call [0x402064]; ret`                               |
/// | 0x401090 | `call 0x401080; ret`                                 |
/// | 0x402000 | import descriptor: ILT 0x2040, name 0x20c0, IAT 0x2060|
/// | 0x402080 | hint and name of slot 0x402060; 0x4020a0 of 0x402064 |
/// | 0x402100 | load configuration, 0x5c bytes, cookie at +60, guard |
/// |          | check at +72                                         |
fn bytes(variant: &Variant) -> Vec<u8> {
    let mut pe = Pe32::new();
    pe.u32(0x2000, 0x2040);
    pe.u32(0x200c, 0x20c0);
    pe.u32(0x2010, 0x2060);
    for table in [0x2040, 0x2060] {
        pe.u32(table, 0x2080);
        pe.u32(table + 4, 0x20a0);
    }
    for (rva, name) in [0x2080, 0x20a0].into_iter().zip(variant.imports) {
        assert!(name.len() < 0x1c);
        pe.text(rva + 2, name.as_bytes());
    }
    pe.text(0x20c0, b"KERNEL32.dll");
    let configured = variant.guard || variant.cookie.is_some();
    if configured {
        pe.u32(0x2100, 0x5c);
        pe.u32(0x2100 + 60, variant.cookie.unwrap_or(0));
        pe.u32(0x2100 + 72, if variant.guard { GUARD_SLOT } else { 0 });
    }
    let mut bytes = pe.finish(false);
    let directory = |bytes: &mut [u8], index: usize, rva: u32, size: u32| {
        let at = 0x80 + 24 + 96 + 8 * index;
        bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
    };
    directory(&mut bytes, 1, 0x2000, 0x28);
    if configured {
        directory(&mut bytes, 10, 0x2100, 0x5c);
    }
    bytes[0x440..0x4a0].fill(0xcc);
    for (address, code) in [
        (
            0x40_1040_usize,
            &[0xff, 0x15, 0x60, 0x20, 0x40, 0, 0xc3][..],
        ),
        (0x40_1050, &[0xe8, 0x0b, 0, 0, 0, 0xc3]),
        (0x40_1060, variant.callee),
        (0x40_1070, &[0xff, 0x15, 0, 0x22, 0x40, 0, 0xc3]),
        (0x40_1080, &[0xff, 0x15, 0x64, 0x20, 0x40, 0, 0xc3]),
        (0x40_1090, &[0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]),
    ] {
        let at = 0x400 + (address - 0x40_1000);
        bytes[at..at + code.len()].copy_from_slice(code);
    }
    bytes
}

fn open(variant: &Variant) -> Image {
    Image::open_snapshot_bytes(std::path::Path::new("pe32.exe"), bytes(variant).into()).unwrap()
}

const PROFILES: [AnalysisProfile; 5] = [
    AnalysisProfile::Current,
    AnalysisProfile::I386Abi,
    AnalysisProfile::I386Returns,
    AnalysisProfile::I386CallerCleanup,
    AnalysisProfile::I386Outputs025,
];

fn graph_of(image: &Image, entry: u64, profile: AnalysisProfile) -> FunctionGraph {
    crate::analysis::analyze_function_with_profile(
        image,
        entry,
        Limits {
            max_instructions: 256,
            max_blocks: 64,
        },
        profile,
        None,
    )
    .unwrap()
}

/// Every graph of the fixture's functions under every profile, as text.
fn graphs(image: &Image) -> Vec<String> {
    let mut out = Vec::new();
    for profile in PROFILES {
        for entry in [IMPORT_CALL, DIRECT_CALLER, GUARD_CALL, NORETURN_CALLER] {
            out.push(serde_json::to_string(&graph_of(image, entry, profile)).unwrap());
        }
    }
    out
}

fn on_a_new_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(work).join().unwrap()
}

fn import_name(graph: &FunctionGraph) -> Option<String> {
    graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find_map(|record| record.pe_import.as_ref())
        .and_then(|import| import.target.name.as_ref())
        .map(|name| name.text.clone())
}

fn names_guard(graph: &FunctionGraph) -> bool {
    callee_summaries(graph)
        .get(&u64::from(GUARD_SLOT))
        .is_some_and(|summary| summary.guard)
}

/// What lies behind the failure branch of MSVC's cookie check saves every
/// register and is not the interface of the check. The graphs of plans made
/// before 0.2.5 keep what they said of the form that returns with `ret 0`.
#[test]
fn the_newer_cookie_check_reads_only_its_cookie() {
    // cmp ecx, [0x402200]; jne +3; ret N; jmp 0x4010b0
    const NEWER: [u8; 16] = [
        0x3b, 0x0d, 0, 0x22, 0x40, 0, 0x75, 3, 0xc2, 0, 0, 0xe9, 0x40, 0, 0, 0,
    ];
    const REMOVES_FOUR: [u8; 16] = [
        0x3b, 0x0d, 0, 0x22, 0x40, 0, 0x75, 3, 0xc2, 4, 0, 0xe9, 0x40, 0, 0, 0,
    ];
    // The same with a plain `ret`, which was known before.
    const OLDER: [u8; 14] = [
        0x3b, 0x0d, 0, 0x22, 0x40, 0, 0x75, 1, 0xc3, 0xe9, 0x42, 0, 0, 0,
    ];
    let with = |callee: &'static [u8], profile, cookie| {
        on_a_new_thread(move || {
            let mut bytes = bytes(&Variant {
                imports: FIRST.imports,
                callee,
                guard: false,
                cookie,
            });
            // mov [0x402204], eax; int 29h
            bytes[0x4b0..0x4b7].copy_from_slice(&[0xa3, 4, 0x22, 0x40, 0, 0xcd, 0x29]);
            let path = std::path::Path::new("pe32.exe");
            let image = Image::open_snapshot_bytes(path, bytes.into()).unwrap();
            let summaries = callee_summaries(&graph_of(&image, DIRECT_CALLER, profile));
            let summary = &summaries[&0x40_1060];
            (summary.pops.clone(), summary.ecx, summary.other.is_some())
        })
    };
    let of = |callee: &'static [u8], profile| with(callee, profile, None);
    for profile in [AnalysisProfile::Current, AnalysisProfile::I386Outputs025] {
        assert_eq!(of(&NEWER, profile), (Ok(0), true, false));
        assert_eq!(of(&REMOVES_FOUR, profile), (Ok(4), true, true));
    }
    for profile in [
        AnalysisProfile::PreOutputs025,
        AnalysisProfile::I386CallerCleanup,
        AnalysisProfile::I386Returns,
        AnalysisProfile::I386Abi,
    ] {
        assert_eq!(of(&NEWER, profile), (Ok(0), true, true));
        // Whatever address the load configuration names.
        for cookie in [None, Some(0x40_2200), Some(0x40_2208)] {
            assert_eq!(with(&OLDER, profile, cookie), (Ok(0), true, false));
        }
    }
    // Where it names the cookie, a comparison of ECX with another word is
    // read like any other code.
    let now = AnalysisProfile::Current;
    let forms: [&'static [u8]; 2] = [&NEWER, &OLDER];
    for form in forms {
        let known = with(form, now, Some(0x40_2200));
        assert_eq!(known, (Ok(0), true, false));
        let other = with(form, now, Some(0x40_2208));
        assert_eq!(other, (Ok(0), true, true));
    }
}

/// What a callee takes, as its caller's graph records it: a register it sets
/// to a constant is no input of it. The graphs of plans made before 0.2.5
/// keep what they said.
#[test]
fn a_callee_that_sets_a_register_to_a_constant_does_not_take_it() {
    // or ecx, -1; mov eax, ecx; ret
    const CALLEE: [u8; 6] = [0x83, 0xc9, 0xff, 0x8b, 0xc1, 0xc3];
    let takes_ecx = |profile| {
        on_a_new_thread(move || {
            let image = open(&Variant {
                imports: FIRST.imports,
                callee: &CALLEE,
                guard: false,
                cookie: None,
            });
            let summaries = callee_summaries(&graph_of(&image, DIRECT_CALLER, profile));
            let summary = &summaries[&0x40_1060];
            assert_eq!(summary.pops, Ok(0));
            summary.ecx
        })
    };
    for (name, profile) in OUTPUTS_025 {
        assert!(!takes_ecx(profile), "{name}");
    }
    for (name, profile) in EARLIER {
        assert!(takes_ecx(profile), "{name}");
    }
}

/// Which stack words a callee reads is said from 0.2.5 on. A graph of an
/// earlier plan, and what is lifted from it, has no new word.
#[test]
fn a_graph_made_before_0_2_5_does_not_say_which_words_a_callee_reads() {
    // mov eax, [esp+8]; ret
    const CALLEE: [u8; 5] = [0x8b, 0x44, 0x24, 0x08, 0xc3];
    let recorded = |profile| {
        on_a_new_thread(move || {
            let image = open(&Variant {
                imports: FIRST.imports,
                callee: &CALLEE,
                guard: false,
                cookie: None,
            });
            let graph = graph_of(&image, DIRECT_CALLER, profile);
            let ir =
                crate::ir::lift_function_for_schema(&graph, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
            let words = callee_summaries(&graph)[&0x40_1060].words();
            (words, serde_json::to_string(&ir).unwrap())
        })
    };
    for (name, profile) in OUTPUTS_025 {
        let (words, ir) = recorded(profile);
        assert_eq!(words, ["ret=0", "args=8", "reads=0x2"], "{name}");
        assert!(ir.contains(r#""basis":"callee_code","reads":2}"#), "{ir}");
    }
    for (name, profile) in EARLIER {
        let (words, ir) = recorded(profile);
        assert_eq!(words, ["ret=0", "args=8"], "{name}");
        assert!(ir.contains(r#""basis":"callee_code"}"#), "{ir}");
    }
}

#[test]
fn the_fixture_images_share_the_layout_key_and_differ_in_evidence() {
    let (first, second) = (open(&FIRST), open(&SECOND));
    assert_eq!(
        crate::callee_effects::image_key(&first),
        crate::callee_effects::image_key(&second),
        "one layout, one entry, the same entry bytes"
    );
    let name = |image: &Image, slot: u64| {
        let index = image.read_pe32_import_index().unwrap().unwrap();
        index.name(slot).unwrap().to_owned()
    };
    assert_eq!(name(&first, 0x40_2060), "Sleep");
    assert_eq!(name(&first, 0x40_2064), "ExitProcess");
    assert_eq!(name(&second, 0x40_2060), "GetTickCount");
    assert_eq!(name(&second, 0x40_2064), "GetLastError");
    assert_eq!(
        first.read_pe32_guard_check_slot().unwrap(),
        Some(u64::from(GUARD_SLOT))
    );
    assert_eq!(second.read_pe32_guard_check_slot().unwrap(), None);
}

#[test]
fn a_thread_names_the_imports_of_the_binary_it_is_analysing() {
    let (first, second) = on_a_new_thread(|| {
        let first = graph_of(&open(&FIRST), IMPORT_CALL, AnalysisProfile::Current);
        let second = graph_of(&open(&SECOND), IMPORT_CALL, AnalysisProfile::Current);
        (import_name(&first), import_name(&second))
    });
    assert_eq!(first.as_deref(), Some("Sleep"));
    assert_eq!(
        second.as_deref(),
        Some("GetTickCount"),
        "the second binary was given the first one's import"
    );
}

#[test]
fn a_thread_reads_the_guard_check_slot_of_the_binary_it_is_analysing() {
    // A slot the first binary declares must not be a guard check in the
    // second, and one the second declares must not be lost after a binary
    // without it.
    let (declared, after_declared) = on_a_new_thread(|| {
        let declared = graph_of(&open(&FIRST), GUARD_CALL, AnalysisProfile::Current);
        let after = graph_of(&open(&SECOND), GUARD_CALL, AnalysisProfile::Current);
        (names_guard(&declared), names_guard(&after))
    });
    assert!(declared);
    assert!(
        !after_declared,
        "the second binary has no load configuration"
    );
    let (absent, after_absent) = on_a_new_thread(|| {
        let absent = graph_of(&open(&SECOND), GUARD_CALL, AnalysisProfile::Current);
        let after = graph_of(&open(&FIRST), GUARD_CALL, AnalysisProfile::Current);
        (names_guard(&absent), names_guard(&after))
    });
    assert!(!absent);
    assert!(after_absent, "the guard check slot of the binary was lost");
}

#[test]
fn a_thread_summarizes_the_callees_of_the_binary_it_is_analysing() {
    let pops = |graph: &FunctionGraph| callee_summaries(graph)[&0x40_1060].pops.clone();
    let (first, second) = on_a_new_thread(move || {
        let first = graph_of(&open(&FIRST), DIRECT_CALLER, AnalysisProfile::Current);
        let second = graph_of(&open(&SECOND), DIRECT_CALLER, AnalysisProfile::Current);
        (pops(&first), pops(&second))
    });
    assert_eq!(first, Ok(0));
    assert_eq!(second, Ok(8), "the callee of the second binary is `ret 8`");
}

#[test]
fn graphs_do_not_depend_on_the_binaries_a_thread_analysed_before() {
    for (before, variant) in [(&FIRST, &SECOND), (&SECOND, &FIRST)] {
        let alone = on_a_new_thread(|| graphs(&open(variant)));
        let after = on_a_new_thread(|| {
            let _ = graphs(&open(before));
            graphs(&open(variant))
        });
        assert_eq!(alone.len(), after.len());
        for (alone, after) in alone.iter().zip(&after) {
            assert_eq!(alone, after);
        }
        // Two handles on one binary, used in turn on one thread, agree with
        // one handle too.
        let two_handles = on_a_new_thread(|| {
            let (one, other) = (open(variant), open(variant));
            let mut out = Vec::new();
            for profile in PROFILES {
                for (index, entry) in [IMPORT_CALL, DIRECT_CALLER, GUARD_CALL, NORETURN_CALLER]
                    .into_iter()
                    .enumerate()
                {
                    let image = if index % 2 == 0 { &one } else { &other };
                    out.push(serde_json::to_string(&graph_of(image, entry, profile)).unwrap());
                }
            }
            out
        });
        assert_eq!(alone, two_handles);
    }
}

/// The image of `variant` read through a paged verified capture of a file.
fn captured(variant: &Variant) -> (std::path::PathBuf, Image) {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let bytes = bytes(variant);
    let path = std::env::temp_dir().join(format!(
        "zword-pe32-evidence-{}-{}.exe",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, &bytes).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(&bytes)),
        16,
    )
    .unwrap();
    let image = Image::open_paged_snapshot(&path, pages).unwrap();
    (path, image)
}

#[test]
fn handles_on_one_capture_read_the_import_table_once_and_no_other_binary_sees_it() {
    let (first_path, first) = captured(&FIRST);
    let (second_path, second) = captured(&SECOND);
    // A sweep worker's handle.
    let worker = first.owned_snapshot().unwrap().open().unwrap();
    assert_eq!(worker.pe32_evidence_id(), first.pe32_evidence_id());
    assert_ne!(first.pe32_evidence_id(), second.pe32_evidence_id());
    let read = first.pe32_import_index().unwrap();
    assert!(
        std::sync::Arc::ptr_eq(read, worker.pe32_import_index().unwrap()),
        "one copy for every handle on the capture"
    );
    let name = |image: &Image| {
        let index = image.pe32_import_index().unwrap();
        index.name(0x40_2060).unwrap().to_owned()
    };
    assert_eq!(name(&worker), "Sleep");
    assert_eq!(name(&second), "GetTickCount");
    assert_eq!(worker.pe32_guard_check_slot(), Some(u64::from(GUARD_SLOT)));
    assert_eq!(second.pe32_guard_check_slot(), None);
    // The graphs of the two captures, in turn on one thread.
    let (after, alone) = (graphs(&second), on_a_new_thread(|| graphs(&open(&SECOND))));
    let _ = graphs(&worker);
    assert_eq!(after, alone);
    assert_eq!(graphs(&second), alone);
    drop((first, second, worker));
    let _ = std::fs::remove_file(first_path);
    let _ = std::fs::remove_file(second_path);
}

#[test]
fn handles_of_one_sweep_share_the_evidence_and_other_handles_have_their_own() {
    let shared = std::sync::Arc::<crate::image::Pe32Evidence>::default();
    let (one, other, outside) = (open(&FIRST), open(&FIRST), open(&FIRST));
    one.reuse_pe32_evidence(&shared);
    other.reuse_pe32_evidence(&shared);
    assert_eq!(one.pe32_evidence_id(), other.pe32_evidence_id());
    assert_ne!(one.pe32_evidence_id(), outside.pe32_evidence_id());
    assert!(std::sync::Arc::ptr_eq(
        one.pe32_import_index().unwrap(),
        other.pe32_import_index().unwrap()
    ));
    assert!(!std::sync::Arc::ptr_eq(
        one.pe32_import_index().unwrap(),
        outside.pe32_import_index().unwrap()
    ));
    // A handle opened from another's snapshot of bytes held whole shares
    // that handle's evidence: the sweep's, when it has it.
    let derived = outside.owned_snapshot().unwrap().open().unwrap();
    assert_eq!(derived.verified_capture_id(), None);
    assert_eq!(derived.pe32_evidence_id(), outside.pe32_evidence_id());
    derived.reuse_pe32_evidence(&shared);
    assert_eq!(derived.pe32_evidence_id(), outside.pe32_evidence_id());
    assert!(std::sync::Arc::ptr_eq(
        derived.pe32_import_index().unwrap(),
        outside.pe32_import_index().unwrap()
    ));
    let of_sweep = one.owned_snapshot().unwrap().open().unwrap();
    assert_eq!(of_sweep.pe32_evidence_id(), one.pe32_evidence_id());
    // A handle on a paged capture keeps its capture's evidence.
    let (path, paged) = captured(&FIRST);
    let before = paged.pe32_evidence_id();
    paged.reuse_pe32_evidence(&shared);
    assert_eq!(paged.pe32_evidence_id(), before);
    drop(paged);
    let _ = std::fs::remove_file(path);
}

/// A summary that took in every callee below is kept for all depths and
/// threads (`Summaries`). It says what it would if nothing had been asked
/// before.
#[test]
fn a_summary_is_the_same_whatever_was_asked_before() {
    let files: [&'static [u8]; 2] = [
        include_bytes!("../tests/fixtures/types/pdb/m32.exe"),
        include_bytes!("../tests/fixtures/classes/hier-msvc-i686-O2.exe"),
    ];
    let shared: usize = files.map(summaries_in_any_order).iter().sum();
    assert!(shared > 20, "{shared}");
}

/// The functions that a small program calls directly.
fn targets_of_calls(image: &Image) -> std::collections::BTreeSet<u64> {
    // The code of these files is less than one page.
    let mut code = [0; 0x1000];
    let start = image.info.entry.unwrap() & !0xfff;
    let code = image.read_code_into(start, &mut code).unwrap();
    let mut targets = std::collections::BTreeSet::new();
    for (at, bytes) in (start..).zip(code.windows(5)) {
        if let &[0xe8, a, b, c, d] = bytes {
            let distance = i32::from_le_bytes([a, b, c, d]);
            let target = (at + 5).wrapping_add_signed(distance.into());
            if (start..start + code.len() as u64).contains(&target) {
                targets.insert(target);
            }
        }
    }
    assert!(targets.len() >= 8, "{}", targets.len());
    targets
}

/// How many of the summaries of the functions that a program calls hold for a
/// greater depth than they were asked for.
fn summaries_in_any_order(file: &'static [u8]) -> usize {
    const PROFILE: AnalysisProfile = AnalysisProfile::I386Outputs025;
    let open = move || Image::open_snapshot_bytes("file.exe".as_ref(), file.into()).unwrap();
    let targets = targets_of_calls(&open());
    let of = |image: &Image, target: u64, depth: u32| {
        let (summary, reach) = summarize_levels(image, target, depth, PROFILE);
        let levels = match reach {
            Reach::Whole(levels) => Some(levels),
            Reach::Cut => None,
            Reach::Alone => panic!("0x{target:x}: nothing failed"),
        };
        assert!(levels.is_none_or(|levels| levels <= depth));
        (summary, levels)
    };
    let evidence = std::sync::Arc::<crate::image::Pe32Evidence>::default();
    let (image, handle) = (open(), open());
    image.reuse_pe32_evidence(&evidence);
    handle.reuse_pe32_evidence(&evidence);
    let mut shared = 0;
    for &target in targets.iter().rev() {
        for depth in (0..=NESTED_DEPTH).rev() {
            // Alone: neither this thread nor another has seen the image.
            let (alone, _) = of(&open(), target, depth);
            let (found, levels) = of(&image, target, depth);
            assert_eq!(found, alone, "0x{target:x} at {depth}");
            shared += usize::from(levels.is_some_and(|levels| levels < depth));
        }
    }
    // Another thread with a handle of its own on the same evidence.
    on_a_new_thread(move || {
        for target in targets {
            for depth in 0..=NESTED_DEPTH {
                // It finds them all, also those that stopped at their depth.
                let before = SUMMARIZED.get();
                let (found, _) = summarize_levels(&handle, target, depth, PROFILE);
                assert_eq!(SUMMARIZED.get(), before, "0x{target:x} at {depth}");
                let (alone, _) = summarize_levels(&open(), target, depth, PROFILE);
                assert_eq!(found, alone, "0x{target:x} at {depth}");
            }
        }
    });
    shared
}

/// What a cancelled request cut short stays with its thread, and so does the
/// summary of a caller that takes it in later.
#[test]
fn what_was_cut_short_reaches_no_other_thread() {
    let (whole, cut, alone) = (Reach::Whole(1), Reach::Cut, Reach::Alone);
    assert_eq!(Reach::Whole(0).with_callee(whole), Reach::Whole(2));
    assert_eq!(Reach::Whole(3).with_callee(whole), Reach::Whole(3));
    assert_eq!(whole.with_callee(cut), cut);
    assert_eq!(cut.with_callee(whole), cut);
    for other in [whole, cut, alone] {
        assert_eq!(alone.with_callee(other), alone);
        assert_eq!(other.with_callee(alone), alone);
    }

    let files: [&'static [u8]; 2] = [
        include_bytes!("../tests/fixtures/types/pdb/m32.exe"),
        include_bytes!("../tests/fixtures/classes/hier-msvc-i686-O2.exe"),
    ];
    let taken_in: usize = files.map(callers_of_what_was_cancelled).iter().sum();
    assert!(taken_in > 0);
}

/// How many summaries took in one that a cancelled request on the same thread
/// had cut short. No other thread may see them.
fn callers_of_what_was_cancelled(file: &'static [u8]) -> usize {
    use crate::decompile::cancel;
    const PROFILE: AnalysisProfile = AnalysisProfile::I386Outputs025;
    let open = move || Image::open_snapshot_bytes("file.exe".as_ref(), file.into()).unwrap();
    let evidence = std::sync::Arc::<crate::image::Pe32Evidence>::default();
    let (image, handle) = (open(), open());
    image.reuse_pe32_evidence(&evidence);
    handle.reuse_pe32_evidence(&evidence);
    let targets = targets_of_calls(&image);
    let token = cancel::CancelToken::new();
    token.cancel();
    cancel::scoped(Some(token.id()), || {
        for &target in &targets {
            let (_, reach) = summarize_levels(&image, target, 0, PROFILE);
            assert_eq!(reach, Reach::Alone);
        }
    });
    let mut kept = 0;
    for &target in &targets {
        let (_, reach) = summarize_levels(&image, target, 1, PROFILE);
        kept += usize::from(reach == Reach::Alone);
    }
    on_a_new_thread(move || {
        for target in targets {
            for depth in 0..=NESTED_DEPTH {
                let (found, _) = summarize_levels(&handle, target, depth, PROFILE);
                let (alone, _) = summarize_levels(&open(), target, depth, PROFILE);
                assert_eq!(found, alone, "0x{target:x} at {depth}");
            }
        }
    });
    kept
}
