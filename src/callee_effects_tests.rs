use super::*;
use crate::decompile::emit::tests::{check_traces, run, side, text};
use crate::decompile::ssa_build::tests::{
    based, block, branch, call, compare, constant, function, instruction, load, read, store,
    straight_line, write,
};

/// One instruction per effect at consecutive addresses; a call is marked
/// partial, as the lifter marks it.
fn program(effects: Vec<Effect>) -> FunctionIr {
    straight_line(
        effects
            .into_iter()
            .enumerate()
            .map(|(index, effect)| {
                let status = match effect {
                    Effect::AbiCall { .. } => LiftStatus::Partial,
                    _ => LiftStatus::Exact,
                };
                instruction(0x1000 + index as u64, status, vec![effect])
            })
            .collect(),
    )
}

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

const MICROSOFT: &[&str] = &["rcx", "rdx", "r8", "r9", "r10", "r11"];

#[test]
fn a_leaf_callee_keeps_what_it_does_not_write_and_defines_what_it_does() {
    // mov rax, rcx; mov r10, 5; ret. RCX, RDX, R8, R9 and R11 are never
    // written, so every return hands them back; R10 and RAX hold values
    // the callee's own instructions put there.
    let callee = program(vec![
        write("rax", read("rcx")),
        write("r10", constant(5)),
        ret(),
    ]);
    let summary = summarize_ir(&callee, MICROSOFT, false);
    assert_eq!(summary.kept, ["rcx", "rdx", "r8", "r9", "r11"]);
    let mut written = summary.written.clone();
    written.sort();
    assert_eq!(written, ["r10", "rax"]);
}

#[test]
fn an_omitted_or_conflicting_register_at_one_return_loses_its_summary() {
    let ir = function(vec![
        block(
            0,
            &[2, 8],
            vec![compare(read("rcx"), constant(0)), branch(8, Some("ne"))],
        ),
        block(2, &[], vec![write("r10", constant(5)), ret()]),
        block(8, &[], vec![write("r10", constant(6)), ret()]),
    ]);
    let options = BuildOptions {
        observe_all_exits: true,
        ..BuildOptions::default()
    };
    let mut function = ssa_build::build(&ir, &options).unwrap().function;
    let before = summarize_returns(&function, MICROSOFT, &[], false, false);
    assert!(before.kept.contains(&"rcx"));
    assert!(before.written.iter().any(|name| name == "r10"));

    // At the last return observe the constant as a second value of RCX,
    // leaving R10 unobserved. Neither register has a consistent answer.
    let register = |name: &str| {
        function
            .vars
            .iter()
            .position(|var| matches!(&var.variable, Variable::Register { root } if root == name))
            .unwrap() as VarId
    };
    let (rcx, r10) = (register("rcx"), register("r10"));
    let Terminator::Return { values, .. } = &mut function.blocks.last_mut().unwrap().term else {
        panic!("expected a return");
    };
    let location = values.iter().find(|(loc, _)| loc.var() == rcx).unwrap().0;
    values
        .iter_mut()
        .find(|(loc, _)| loc.var() == r10)
        .unwrap()
        .0 = location;
    let after = summarize_returns(&function, MICROSOFT, &[], false, false);
    assert_eq!(after.kept, ["rdx", "r8", "r9", "r11"]);
    assert_eq!(after.written, ["flags"]);
}

#[test]
fn a_callee_that_calls_keeps_only_what_the_inner_convention_preserves() {
    // mov r9, 1; call g (Microsoft x64); ret. The inner call may change
    // every volatile register (Microsoft x64 preserves RBX, RBP, RDI, RSI,
    // RSP, R12-R15 and XMM6-15 only), so nothing of the candidates is
    // known to survive, and a callee that calls has no output summary.
    let callee = program(vec![
        write("r9", constant(1)),
        call(CallConvention::MicrosoftX64, None),
        ret(),
    ]);
    assert_eq!(summarize_ir(&callee, MICROSOFT, false), Summary::default());
}

#[test]
fn what_the_blocks_and_calls_already_rule_out_is_told_without_the_values() {
    let quick = |ir: &FunctionIr| {
        let options = BuildOptions {
            observe_all_exits: true,
            ..BuildOptions::default()
        };
        let effects = ir.blocks.iter().flat_map(|block| &block.instructions);
        let conventions: Vec<CallConvention> = effects
            .flat_map(|instruction| &instruction.effects)
            .filter_map(|effect| match effect {
                Effect::AbiCall { convention, .. } => Some(*convention),
                _ => None,
            })
            .collect();
        let outline = ssa_build::Outline::of(ir, &options).unwrap();
        let quick = says_nothing(&outline, MICROSOFT, &conventions, false);
        // A quick no is what the values say, too.
        let full = outline.build(&options).unwrap().function;
        let full = summarize_returns(&full, MICROSOFT, &conventions, false, false);
        assert!(!quick || full == Summary::default());
        quick
    };
    let other = || call(CallConvention::MicrosoftX64, None);
    // On both sides of a branch, one of which calls.
    let split = |left: Vec<Effect>, right: Vec<Effect>| {
        let start = vec![compare(read("rcx"), constant(0)), branch(8, Some("ne"))];
        function(vec![
            block(0, &[2, 8], start),
            block(2, &[], left),
            block(8, &[], right),
        ])
    };
    // A call that every candidate may be lost in, on one path to a return.
    assert!(quick(&program(vec![other(), ret()])));
    assert!(quick(&split(vec![other(), ret()], vec![ret()])));
    // A jump out of the function.
    assert!(quick(&split(vec![branch(0x99, None)], vec![ret()])));
    // Without a call there is what the function writes.
    assert!(!quick(&program(vec![write("r10", constant(5)), ret()])));
    assert!(!quick(&split(vec![ret()], vec![ret()])));
    // The stack pointer and the flags behind the call are none of them.
    let behind = |effect: Effect| program(vec![other(), effect, ret()]);
    assert!(quick(&behind(write("rsp", read("rbp")))));
    assert!(quick(&behind(compare(read("rax"), constant(0)))));
    // The check of a signed return address changes no register.
    assert!(quick(&behind(Effect::Aarch64PointerAuth {
        op: crate::ir::Aarch64PacOp::Authenticate,
        key: crate::ir::Aarch64PacKey::Ib,
        pointer: read("x30"),
        modifier: Some(Box::new(read("sp"))),
        modifier2: None,
        destination: None,
    })));
    // What brings something else, or an unknown effect, against a register
    // that may have been put aside in another.
    assert!(quick(&behind(write("r10", constant(5)))));
    assert!(!quick(&behind(write("r10", read("rbx")))));
    let aside = vec![
        write("rbx", read("r10")),
        other(),
        write("r10", read("rbx")),
        ret(),
    ];
    let aside = program(aside);
    assert!(!quick(&aside));
    assert_eq!(summarize_ir(&aside, MICROSOFT, false).kept, ["r10"]);
    // A call that is known to hand R10 back, alone and behind another.
    let mut keeping = program(vec![other(), other(), ret()]);
    let calls = &mut keeping.blocks[0].instructions;
    calls[1].effects.push(write("r10", read("r10")));
    assert!(quick(&keeping));
    keeping.blocks[0].instructions.remove(0);
    assert!(!quick(&keeping));
    assert_eq!(summarize_ir(&keeping, MICROSOFT, false).kept, ["r10"]);
}

#[test]
fn a_callee_without_a_recovered_return_gives_no_summary() {
    // An instruction the lifter does not model.
    let callee = program(vec![
        Effect::Opaque {
            reason: "x".to_owned(),
        },
        ret(),
    ]);
    assert_eq!(summarize_ir(&callee, MICROSOFT, false), Summary::default());
    // No return at all.
    let callee = program(vec![write("r10", constant(5))]);
    assert_eq!(summarize_ir(&callee, MICROSOFT, false), Summary::default());
}

#[test]
fn preserved_write_distinguishes_all_returns_from_some_returns() {
    let callee = |other: Vec<Effect>| {
        function(vec![
            block(
                0,
                &[2, 8],
                vec![compare(read("x0"), constant(0)), branch(8, Some("ne"))],
            ),
            block(2, &[], vec![write("x21", constant(7)), ret()]),
            block(8, &[], other),
        ])
    };
    let all = summarize_ir(&callee(vec![write("x21", constant(0)), ret()]), &[], true);
    assert_eq!(all.preserved_writes, [("x21", true)]);
    let some = summarize_ir(&callee(vec![ret()]), &[], true);
    assert_eq!(some.preserved_writes, [("x21", false)]);
}

/// cbnz x0, fail; ret / fail: mov x1, #7; bl abort (no successor). The
/// failing path reaches no return, so its call and its write of X1 change
/// nothing a return hands back.
fn failing_path() -> FunctionIr {
    function(vec![
        block(
            0,
            &[2, 8],
            vec![compare(read("x0"), constant(0)), branch(8, Some("ne"))],
        ),
        block(2, &[], vec![ret()]),
        block(
            8,
            &[],
            vec![
                write("x1", constant(7)),
                call(CallConvention::Aapcs64, Some(0xa)),
            ],
        ),
    ])
}

#[test]
fn a_block_that_ends_in_a_call_with_no_successor_reaches_no_return() {
    assert_eq!(ending_blocks(&failing_path()), [false, false, true]);
    // A block whose only successor reaches no return reaches none either.
    let mut ir = failing_path();
    ir.blocks[2].start = 9;
    ir.blocks[0].successors = vec![2, 6];
    ir.blocks.push(block(
        6,
        &[9],
        vec![write("x2", constant(1)), branch(9, None)],
    ));
    assert_eq!(ending_blocks(&ir), [false, false, true, true]);
    // A block with no successor that ends in neither a call nor a trap (an
    // indirect jump the analysis did not resolve) may return.
    let ir = function(vec![block(0, &[], vec![write("x1", constant(7))])]);
    assert_eq!(ending_blocks(&ir), [false]);
    // A trap ends its path as a call that does not return does.
    let ir = function(vec![block(
        0,
        &[],
        vec![Effect::Aarch64Trap {
            trap: crate::ir::Aarch64TrapKind::Breakpoint,
            immediate: 1,
        }],
    )]);
    assert_eq!(ending_blocks(&ir), [true]);
}

#[test]
fn a_path_that_reaches_no_return_does_not_hold_back_the_summary() {
    const AAPCS64: &[&str] = &["x1", "x2", "x8"];
    // The returning path writes X8; the failing path also runs an
    // instruction the lifter does not model before its call.
    let mut ir = failing_path();
    ir.blocks[1] = block(2, &[], vec![write("x8", constant(3)), ret()]);
    ir.blocks[2].instructions.insert(
        0,
        instruction(
            7,
            LiftStatus::Opaque,
            vec![Effect::Opaque {
                reason: "x".to_owned(),
            }],
        ),
    );
    // Counting the failing path, nothing is known.
    assert_eq!(summarize_ir(&ir, AAPCS64, true), Summary::default());
    // Without it the callee calls nothing on its way to the return, keeps
    // X1 and X2 and defines X8 (and the flags of its comparison).
    let ends = ending_blocks(&ir);
    assert_eq!(ends, [false, false, true]);
    let summary = summarize_ir_with(&ir, AAPCS64, true, &ends, false);
    assert_eq!(summary.kept, ["x1", "x2"]);
    assert_eq!(summary.written, ["flags", "x8"]);
}

#[test]
fn saved_register_reload_is_not_proven_to_replace_the_entry_value() {
    let callee = program(vec![
        store(based("sp", 16), read("x21")),
        write("x21", constant(7)),
        write("x20", load(based("sp", 16))),
        write("x21", read("x20")),
        ret(),
    ]);
    assert!(summarize_ir(&callee, &[], true).preserved_writes.is_empty());
}

#[test]
fn the_warning_lists_each_callee_and_reads_back() {
    let summaries = BTreeMap::from([
        (0x1000, vec!["rcx".to_owned(), "r10".to_owned()]),
        (0x2000, Vec::new()),
        (0x3000, vec!["x8".to_owned()]),
    ]);
    let texts = warnings(CALLEE_PRESERVES_WARNING_PREFIX, &summaries);
    assert_eq!(texts, ["callee preserves: 0x1000 rcx r10; 0x3000 x8"]);
    let text = &texts[0];
    assert_eq!(
        parse_warning(CALLEE_PRESERVES_WARNING_PREFIX, text),
        [
            (0x1000, vec!["rcx".to_owned(), "r10".to_owned()]),
            (0x3000, vec!["x8".to_owned()]),
        ]
    );
    // Another prefix, and malformed parts, read as nothing.
    assert!(parse_warning(CALLEE_WRITES_WARNING_PREFIX, text).is_empty());
    assert!(parse_warning(CALLEE_PRESERVES_WARNING_PREFIX, "callee preserves: zz; 0x5").is_empty());
    assert!(warnings(CALLEE_WRITES_WARNING_PREFIX, &BTreeMap::new()).is_empty());
}

fn caller() -> FunctionIr {
    // mov r10, 7; call 0x9000; mov [rsp], r10; ret.
    program(vec![
        write("r10", constant(7)),
        call(CallConvention::MicrosoftX64, None),
        store(based("rsp", 0), read("r10")),
        ret(),
    ])
}

#[test]
fn a_register_the_callee_hands_back_keeps_its_value_over_the_call() {
    // Under the convention alone R10 is unknown after the call.
    let plain = run(&caller(), Some(side("pe", "x86_64")));
    assert!(text(&plain).contains("unknown_r10"), "{}", text(&plain));
    // With the callee's summary it still holds 7.
    let mut kept = side("pe", "x86_64");
    kept.kept_across_calls = vec![(0x9000, vec!["r10".to_owned()])];
    let output = run(&caller(), Some(kept));
    let printed = text(&output);
    assert!(!printed.contains("unknown"), "{printed}");
    assert!(printed.contains("= 7;"), "{printed}");
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{printed}"
    );
    assert!(check_traces("kept r10", &output.ir, &output) > 0);
    // A summary of another callee changes nothing.
    let mut other = side("pe", "x86_64");
    other.kept_across_calls = vec![(0x9001, vec!["r10".to_owned()])];
    assert!(text(&run(&caller(), Some(other))).contains("unknown_r10"));
}

#[test]
fn kept_calls_are_recognized_only_in_their_own_shape() {
    let mut ir = caller();
    assert_eq!(
        keep_across_calls(&mut ir, &[(0x9000, vec!["r10".to_owned()])]),
        1
    );
    let effects = &ir.blocks[0].instructions[1].effects;
    // The call and R10 kept.
    assert_eq!(effects.len(), 2);
    assert_eq!(kept_call(effects), Some(CallConvention::MicrosoftX64));
    assert_eq!(kept_registers(effects), ["r10"]);
    // A write of another value is not a kept register.
    let mut changed = effects.clone();
    changed[1] = write("r10", constant(1));
    assert_eq!(kept_call(&changed), None);
    // A call alone is not this shape.
    assert_eq!(kept_call(&effects[..1]), None);
}

/// An x86-64 ELF whose one segment maps `code` at 0x1000 (read, execute).
fn elf_image(code: &[u8]) -> (std::path::PathBuf, crate::image::Image) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[0x100..].copy_from_slice(code);
    let path = std::env::temp_dir().join(format!(
        "zword-callee-effects-{}-{}.elf",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, bytes).unwrap();
    let image = crate::image::Image::open(&path).unwrap();
    (path, image)
}

#[test]
fn a_capture_skips_the_fingerprint_copy_but_still_checks_record_sizes() {
    let code = [0x90, 0xc3];
    let (path, image) = elf_image(&code);
    let mut graph = crate::analysis::analyze_function(&image, 0x1000, SUMMARY_LIMITS).unwrap();
    drop(image);
    let _ = std::fs::remove_file(path);
    assert_eq!(
        fingerprint(&graph, true),
        Some(vec![(0x1000, code.to_vec())])
    );
    assert_eq!(fingerprint(&graph, false), Some(Vec::new()));
    graph.blocks[0].instructions[0].size += 1;
    assert_eq!(fingerprint(&graph, true), None);
    assert_eq!(fingerprint(&graph, false), None);
}

/// Bytes the store keeps of one graph warning (`MAX_WARNING_BYTES` in
/// `src/store.rs`): a graph with a longer one is refused.
const STORE_WARNING_BYTES: usize = 512;

#[test]
fn many_summaries_split_into_warnings_the_store_keeps() {
    // 64 callees (the most summarized per function), each handing back all
    // fifteen AArch64 candidates: one warning would be about 4 KiB.
    let registers: Vec<String> = (1..=15).map(|index| format!("x{index}")).collect();
    let summaries: BTreeMap<u64, Vec<String>> = (0..64_u64)
        .map(|index| (0x1_0000_0000 + index * 0x40, registers.clone()))
        .collect();
    let texts = warnings(CALLEE_PRESERVES_WARNING_PREFIX, &summaries);
    assert!(texts.len() > 1, "{texts:?}");
    for text in &texts {
        assert!(text.len() <= STORE_WARNING_BYTES, "{} bytes", text.len());
        assert!(text.starts_with(CALLEE_PRESERVES_WARNING_PREFIX), "{text}");
    }
    // Every callee reads back, once, with its registers.
    let read: Vec<(u64, Vec<String>)> = texts
        .iter()
        .flat_map(|text| parse_warning(CALLEE_PRESERVES_WARNING_PREFIX, text))
        .collect();
    assert_eq!(read, summaries.into_iter().collect::<Vec<_>>());
}

#[test]
fn a_register_reloaded_from_the_stack_is_neither_kept_nor_written() {
    // 0x1000: call 0x1010; ret. 0x1010: push rbx; push rcx; mov ebx, 5;
    // mov ecx, 6; pop rcx; pop rbx; ret. RCX and RBX are restored from the
    // callee's frame: not an output of the callee (the caller's values come
    // back), and not proven kept either, as SSA does not follow the stack.
    // RDX, RSI, RDI and R8-R11 are never named: kept.
    let mut code = vec![0xcc_u8; 0x30];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x10..0x1f].copy_from_slice(&[
        0x53, 0x51, 0xbb, 5, 0, 0, 0, 0xb9, 6, 0, 0, 0, 0x59, 0x5b, 0xc3,
    ]);
    let (path, image) = elf_image(&code);
    let (summary, fingerprint) = summarize_uncached(&image, 0x1010);
    drop(image);
    let _ = std::fs::remove_file(path);
    assert_eq!(
        summary.kept,
        ["rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
    );
    assert!(
        !summary
            .written
            .iter()
            .any(|root| root == "rcx" || root == "rbx"),
        "{summary:?}"
    );
    // The bytes behind the summary: the callee's 15 bytes, one run.
    let runs: Option<Vec<(u64, usize)>> = fingerprint.map(|runs| {
        runs.iter()
            .map(|(address, bytes)| (*address, bytes.len()))
            .collect()
    });
    assert_eq!(runs, Some(vec![(0x1010, 15)]));
}

#[test]
fn a_register_the_callee_computes_is_still_written() {
    // 0x1010: mov ecx, 6; ret. RCX holds the callee's constant at its
    // return: an output.
    let mut code = vec![0xcc_u8; 0x30];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x10..0x16].copy_from_slice(&[0xb9, 6, 0, 0, 0, 0xc3]);
    let (path, image) = elf_image(&code);
    let (summary, _) = summarize_uncached(&image, 0x1010);
    drop(image);
    let _ = std::fs::remove_file(path);
    assert!(
        summary.written.iter().any(|root| root == "rcx"),
        "{summary:?}"
    );
    assert!(!summary.kept.contains(&"rcx"), "{summary:?}");
}

#[test]
fn a_callee_without_nested_calls_is_summarized_once_for_every_depth() {
    // A caller at 0x1000 calls the leaf at 0x1010 (`mov ecx, 6; ret`) and
    // the caller at 0x1020, which calls the leaf too.
    let mut code = vec![0xcc_u8; 0x40];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x10..0x16].copy_from_slice(&[0xb9, 6, 0, 0, 0, 0xc3]);
    code[0x20..0x26].copy_from_slice(&[0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]);
    let (path, image) = elf_image(&code);
    let key = image_key(&image);
    let leaf = summarize(&image, key, 0x1010);
    let nested = summarize(&image, key, 0x1020);
    let held = |target: u64, depth: u32| {
        image
            .callee_summaries()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .summaries
            .contains_key(&(target, depth))
    };
    // The leaf looks into nothing: one entry answers every depth, the
    // nested reads of it included.
    assert!(held(0x1010, ANY_DEPTH));
    assert!(!held(0x1010, NESTED_DEPTH) && !held(0x1010, NESTED_DEPTH - 1));
    assert_eq!(summarize_at(&image, key, 0x1010, 0).0, leaf);
    // The caller looks into its callee: its summary is kept for its depth.
    assert!(held(0x1020, NESTED_DEPTH) && !held(0x1020, ANY_DEPTH));
    assert_eq!(summarize(&image, key, 0x1020), nested);
    drop(image);
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_cached_summary_is_not_reused_for_a_patched_copy() {
    // One image whose layout and entry bytes stay the same while its callee
    // at 0x1010 changes from RET to `mov ecx, 6; ret`. The cache key stays
    // the same; the fingerprint must reject the old entry.
    let mut code = vec![0xcc_u8; 0x70];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x10..0x50].fill(0x90);
    code[0x50] = 0xc3;
    let (path, image) = elf_image(&code);
    let key = image_key(&image);
    let kept_first = summarize(&image, key, 0x1010);
    assert!(kept_first.kept.contains(&"rcx"), "{kept_first:?}");
    assert_eq!(
        summarize(&image, key, 0x1010),
        kept_first,
        "the second call is served from the cache"
    );

    // Same file, same key, different callee bytes.
    let mut patched = code.clone();
    patched[0x50..0x56].copy_from_slice(&[0xb9, 6, 0, 0, 0, 0xc3]);
    use std::io::{Seek, SeekFrom, Write};
    let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(0x100 + 0x50)).unwrap();
    file.write_all(&patched[0x50..0x56]).unwrap();
    file.sync_all().unwrap();

    assert_eq!(image_key(&image), key, "layout and entry bytes unchanged");
    let kept_second = summarize(&image, key, 0x1010);
    drop(image);
    let _ = std::fs::remove_file(path);
    assert!(!kept_second.kept.contains(&"rcx"), "{kept_second:?}");
}

/// The image of `path` read through a paged verified capture of it.
fn captured(path: &std::path::Path) -> crate::image::Image {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(&bytes)),
        16,
    )
    .unwrap();
    crate::image::Image::open_paged_snapshot(path, pages).unwrap()
}

#[test]
fn a_verified_capture_caches_summaries_without_a_copy_of_the_callee() {
    // The images of `a_cached_summary_is_not_reused_for_a_patched_copy`,
    // each read through its own verified capture: one layout, one entry,
    // and a callee at 0x1010 that hands RCX back in the first only.
    let mut code = vec![0xcc_u8; 0x70];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x10..0x50].fill(0x90);
    let mut original = code.clone();
    original[0x50] = 0xc3;
    let mut patched = code;
    patched[0x50..0x56].copy_from_slice(&[0xb9, 6, 0, 0, 0, 0xc3]);
    let (first_path, file_image) = elf_image(&original);
    let (second_path, _) = elf_image(&patched);
    let (first, second) = (captured(&first_path), captured(&second_path));
    let worker = first.owned_snapshot().unwrap().open().unwrap();
    assert_eq!(worker.verified_capture_id(), first.verified_capture_id());
    let key = image_key(&first);
    assert_eq!(key, image_key(&second), "the images share a layout key");
    assert_ne!(first.verified_capture_id(), second.verified_capture_id());
    assert_eq!(file_image.verified_capture_id(), None);

    let held = |image: &crate::image::Image| {
        let cache = image
            .callee_summaries()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = cache.held(0x1010, NESTED_DEPTH);
        (cache.capture, cache.bytes, entry)
    };
    let from_file = summarize(&file_image, key, 0x1010);
    let (capture, bytes, entry) = held(&file_image);
    assert_eq!(capture, None);
    assert!(bytes >= 0x41, "a file's summary keeps the callee's bytes");
    assert_eq!(entry.map(|(fingerprint, _)| fingerprint.len()), Some(1));

    // The capture answers the same, and keeps the summary alone.
    let kept_first = summarize(&first, key, 0x1010);
    assert_eq!(kept_first, from_file);
    assert!(kept_first.kept.contains(&"rcx"), "{kept_first:?}");
    let (capture, bytes, entry) = held(&first);
    assert_eq!(capture, first.verified_capture_id());
    assert_eq!(bytes, 0);
    assert_eq!(
        entry,
        Some((Arc::new(Vec::new()), kept_first.clone())),
        "cached with an empty fingerprint"
    );
    // The patched copy has its own identity and its own summary; going
    // back computes the first again.
    let kept_second = summarize(&second, key, 0x1010);
    assert!(!kept_second.kept.contains(&"rcx"), "{kept_second:?}");
    assert_eq!(held(&second).0, second.verified_capture_id());
    assert_eq!(summarize(&first, key, 0x1010), kept_first);

    // A second handle of one capture reuses the entry even after the file
    // is gone: nothing is read to confirm it.
    drop(first);
    let _ = std::fs::remove_file(&first_path);
    let _ = std::fs::remove_file(&second_path);
    let before = held(&worker);
    assert_eq!(before.0, worker.verified_capture_id());
    assert_eq!(summarize(&worker, key, 0x1010), kept_first);
    assert_eq!(held(&worker), before);
}

#[test]
fn a_summary_computed_while_a_read_failed_is_not_cached() {
    use sha2::{Digest, Sha256};
    // The callee at 0x1010 is 64 NOPs and a RET: it hands RCX back.
    let mut code = vec![0xcc_u8; 0x70];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x10..0x50].fill(0x90);
    code[0x50] = 0xc3;
    let (path, _) = elf_image(&code);
    let bytes = std::fs::read(&path).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(&bytes)),
        16,
    )
    .unwrap();
    let image =
        crate::image::Image::open_paged_snapshot(&path, std::sync::Arc::clone(&pages)).unwrap();
    let _ = std::fs::remove_file(&path);
    let key = image_key(&image);
    let cached = |target: u64| {
        image
            .callee_summaries()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held(target, NESTED_DEPTH)
            .is_some()
    };
    assert_eq!(image.capture_failure(), None);

    // Every read of the callee fails: it is summarized as a callee that is
    // not understood, which hands nothing back. That answer is not kept.
    pages.forget_resident_pages();
    pages.inject_read_failures(usize::MAX);
    let unread = summarize(&image, key, 0x1010);
    assert_eq!(unread, Summary::default());
    let cause = image.capture_failure().expect("the capture is marked");
    assert!(cause.contains("injected page read failure"), "{cause}");
    assert!(!cached(0x1010));

    // Reads work again. The mark stays, the summary is the real one, and
    // it is still not kept for a capture that failed once.
    pages.inject_read_failures(0);
    let read = summarize(&image, key, 0x1010);
    assert!(read.kept.contains(&"rcx"), "{read:?}");
    assert!(image.capture_failure().is_some());
    assert!(!cached(0x1010));
}

#[test]
fn a_caller_of_many_summarized_callees_can_be_stored() {
    // 0x1000: mov rcx, rdx; mov rsi, rdi; mov r8, r9; mov r10, r11; then 40
    // calls, the i-th to a RET at 0x1200 + 0x10 * i; ret. Each callee hands
    // back all eight System V candidates, which the caller names: about
    // 1.5 KiB of evidence, more than one stored warning holds.
    let mut code = vec![0xcc_u8; 0x200 + 0x10 * 40];
    let mut caller = vec![
        0x48, 0x89, 0xd1, 0x48, 0x89, 0xfe, 0x4d, 0x89, 0xc8, 0x4d, 0x89, 0xda,
    ];
    for index in 0..40_u64 {
        let next = 0x1000 + caller.len() as u64 + 5;
        let target = 0x1200 + 0x10 * index;
        let relative = (target as i64 - next as i64) as i32;
        caller.push(0xe8);
        caller.extend(relative.to_le_bytes());
    }
    caller.push(0xc3);
    code[..caller.len()].copy_from_slice(&caller);
    for index in 0..40 {
        code[0x200 + 0x10 * index] = 0xc3;
    }
    let (path, image) = elf_image(&code);
    let graph = crate::analysis::analyze_function_with_profile(
        &image,
        0x1000,
        crate::analysis::Limits {
            max_instructions: 8192,
            max_blocks: 2048,
        },
        crate::analysis::AnalysisProfile::Current,
        None,
    )
    .unwrap();
    drop(image);
    let _ = std::fs::remove_file(&path);
    let evidence: Vec<&String> = graph
        .warnings
        .iter()
        .filter(|warning| warning.starts_with(CALLEE_PRESERVES_WARNING_PREFIX))
        .collect();
    assert!(evidence.len() > 1, "{:?}", graph.warnings);
    for warning in &graph.warnings {
        assert!(warning.len() <= STORE_WARNING_BYTES, "{warning}");
    }
    let summarized: Vec<(u64, Vec<String>)> = evidence
        .iter()
        .flat_map(|warning| parse_warning(CALLEE_PRESERVES_WARNING_PREFIX, warning))
        .collect();
    assert_eq!(summarized.len(), 40);
    assert!(summarized.iter().all(|(_, registers)| registers.len() == 8));
    // The store accepts the graph.
    let root = std::env::temp_dir().join(format!(
        "zword-callee-effects-store-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let binary_id = "ab".repeat(32);
    let staged = crate::store::stage_function(
        &root,
        &binary_id,
        &graph,
        crate::analysis::AnalysisProfile::Current,
    )
    .map(|_| ());
    let _ = std::fs::remove_dir_all(&root);
    assert!(staged.is_ok(), "{staged:?}");
}

#[test]
fn the_summary_cache_stays_within_its_byte_bound() {
    let mut cache = Cache {
        image: 1,
        capture: None,
        summaries: std::collections::HashMap::new(),
        bytes: 0,
    };
    // Fingerprints of 40% of the bound each: the third starts the cache
    // over, so at most two are held at a time.
    let big = |address: u64| Arc::new(vec![(address, vec![0x90_u8; MAX_CACHED_BYTES * 2 / 5])]);
    for target in 0..5_u64 {
        cache.remember((target, 0), big(target), Summary::default());
        assert!(cache.bytes <= MAX_CACHED_BYTES, "{}", cache.bytes);
        assert!(cache.summaries.len() <= 2);
        assert_eq!(
            cache.bytes,
            cache
                .summaries
                .values()
                .map(|(fingerprint, _)| fingerprint_bytes(fingerprint))
                .sum::<usize>()
        );
    }
    // Remembering a callee again replaces its entry.
    cache.remember((4, 0), big(4), Summary::default());
    assert!(cache.summaries.contains_key(&(4, 0)));
    // One larger than the bound is not kept.
    cache.remember(
        (9, 0),
        Arc::new(vec![(9, vec![0; MAX_CACHED_BYTES + 1])]),
        Summary::default(),
    );
    assert!(!cache.summaries.contains_key(&(9, 0)));
    assert!(cache.bytes <= MAX_CACHED_BYTES);
}

/// A Mach-O arm64 image whose `__text` (0x100000300 to 0x100000320) holds
/// `words`, with `_main` at 0x100000300 and the local symbol at `symbol`.
fn arm64_text_image(words: [u32; 8], symbol: u64) -> Vec<u8> {
    let put32 = |bytes: &mut [u8], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let mut bytes = crate::strings::fixtures::macho64();
    put32(&mut bytes, 4, 0x0100_000c); // CPU_TYPE_ARM64
    put32(&mut bytes, 8, 0); // CPU_SUBTYPE_ARM64_ALL
    // __text's size.
    bytes[0x20 + 72 + 40..0x20 + 72 + 48].copy_from_slice(&0x20_u64.to_le_bytes());
    bytes[0x408..0x410].copy_from_slice(&symbol.to_le_bytes());
    for (index, word) in words.into_iter().enumerate() {
        put32(&mut bytes, 0x300 + index * 4, word);
    }
    bytes
}

/// `_main` (0x100000300): `brk #1`, which nothing returns from; and at
/// 0x100000304 a callee: `cbnz x0, fail; ret; udf; fail: mov x1, #7;
/// bl _main`, then `mov x1, #3; ret`, code the call to `_main` never
/// returns to.
fn failing_callee_image() -> Vec<u8> {
    arm64_text_image(
        [
            0xd420_0020, // brk #1
            0xb500_0060, // cbnz x0, +12
            0xd65f_03c0, // ret
            0x0000_0000, // udf #0 (not reached)
            0xd280_00e1, // mov x1, #7
            0x97ff_fffb, // bl 0x100000300
            0xd280_0061, // mov x1, #3
            0xd65f_03c0, // ret
        ],
        FAILING_CALLEE,
    )
}

/// The setting of Mach-O arm64 `Current` (sweeps from v178).
const KEEPS: crate::analysis::callee_keeps::Setting = crate::analysis::callee_keeps::Setting {
    profile: crate::analysis::AnalysisProfile::Current,
    system_summaries: true,
    auth_slots: true,
    dylinker_tables: true,
};

fn summary_under(
    bytes: &[u8],
    target: u64,
    setting: Option<crate::analysis::callee_keeps::Setting>,
) -> Summary {
    let root = crate::strings::fixtures::Scratch::new("callee-keeps");
    let binary_id = crate::strings::import_fixture(&root.0, bytes);
    let snapshot = crate::store::open_snapshot(&root.0, &binary_id).unwrap();
    let image = crate::image::Image::open(&snapshot).unwrap();
    let _scope = crate::analysis::callee_keeps::enter(setting);
    summarize(&image, image_key(&image), target)
}

/// A machine-outlined helper as dyld's `_OUTLINED_FUNCTION_2`: `ldrb w8,
/// [x19]; dmb ishst; sub w9, w8, #2; cmp w9, #2; ret`. Lifted with barriers
/// modeled (`Current`, sweeps from v164) its summary is exact: it calls
/// nothing, defines X8, X9 and the flags on its return and keeps every
/// other candidate. At the native schema (`PreSystemSummaries`, sweeps v162
/// and v163) the barrier is unmodeled and nothing is known.
#[test]
fn an_outlined_helper_with_a_barrier_is_summarized_where_barriers_are_modeled() {
    const HELPER: u64 = 0x1_0000_0304;
    let bytes = arm64_text_image(
        [
            0xd420_0020, // brk #1
            0x3940_0268, // ldrb w8, [x19]
            0xd503_3abf, // dmb ishst
            0x5100_0909, // sub w9, w8, #2
            0x7100_093f, // cmp w9, #2
            0xd65f_03c0, // ret
            0xd503_201f, // nop
            0xd503_201f, // nop
        ],
        HELPER,
    );
    let modeled = summary_under(&bytes, HELPER, Some(KEEPS));
    for register in ["x8", "x9"] {
        assert!(
            modeled.written.iter().any(|name| name == register),
            "{modeled:?}"
        );
    }
    assert!(modeled.written.len() == 3, "{modeled:?}");
    assert!(modeled.kept.contains(&"x1"), "{modeled:?}");
    assert!(!modeled.kept.contains(&"x8"), "{modeled:?}");
    let native = crate::analysis::callee_keeps::Setting {
        profile: crate::analysis::AnalysisProfile::PreSystemSummaries,
        system_summaries: false,
        auth_slots: false,
        dylinker_tables: false,
    };
    assert_eq!(
        summary_under(&bytes, HELPER, Some(native)),
        Summary::default()
    );
}

const FAILING_CALLEE: u64 = 0x1_0000_0304;

#[test]
fn private_callee_traversal_keeps_the_proof_without_formatting_instructions() {
    use crate::analysis::{analyze_function_with_profile, callee_keeps};
    let root = crate::strings::fixtures::Scratch::new("summary-text");
    let binary_id = crate::strings::import_fixture(&root.0, &failing_callee_image());
    let snapshot = crate::store::open_snapshot(&root.0, &binary_id).unwrap();
    let image = crate::image::Image::open(&snapshot).unwrap();
    let analyze = || {
        analyze_function_with_profile(&image, FAILING_CALLEE, SUMMARY_LIMITS, KEEPS.profile, None)
            .unwrap()
    };
    let private = {
        let _guard = callee_keeps::summarizing();
        analyze()
    };
    let mut public = analyze();
    assert_eq!(public.instruction_count, 4);
    for record in public
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.instructions)
    {
        assert!(!record.text.is_empty());
        record.text.clear();
    }
    assert_eq!(
        serde_json::to_value(public).unwrap(),
        serde_json::to_value(private).unwrap()
    );
}

/// Under `callee_keeps` (Mach-O arm64 `Current`, sweeps from v162) the
/// summary reads the callee's own graph, where the call to `_main` ends its
/// path: the callee hands X1 back on its only return. The earlier traversal
/// runs on past the call into `mov x1, #3; ret` and keeps nothing.
#[test]
fn a_macho_arm64_callee_summary_under_callee_keeps_stops_at_a_call_that_does_not_return() {
    use crate::strings::import_fixture;
    let root = crate::strings::fixtures::Scratch::new("callee-keeps");
    let binary_id = import_fixture(&root.0, &failing_callee_image());
    let snapshot = crate::store::open_snapshot(&root.0, &binary_id).unwrap();
    let image = crate::image::Image::open(&snapshot).unwrap();
    let key = image_key(&image);
    let earlier = summarize(&image, key, FAILING_CALLEE);
    assert!(!earlier.kept.contains(&"x1"), "{earlier:?}");
    let kept = {
        let _scope = crate::analysis::callee_keeps::enter(Some(KEEPS));
        summarize(&image, key, FAILING_CALLEE)
    };
    assert!(kept.kept.contains(&"x1"), "{kept:?}");
    assert!(kept.kept.contains(&"x2"), "{kept:?}");
    // The two settings keep their summaries apart in the image's cache.
    assert_eq!(summarize(&image, key, FAILING_CALLEE), earlier);
}
