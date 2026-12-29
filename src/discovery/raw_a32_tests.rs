//! Three builds of one small program (`tests/fixtures/raw_arm32`), whose
//! functions are known, and images of a few instructions.

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::super::{
    CandidateConfidence, CandidateEvidence, DiscoveryLimits, DiscoveryPolicy, FunctionCandidate,
    discover_with_policy,
};
use crate::{
    arm32::ArmMode,
    image::Image,
    raw_firmware::{RawFirmwareView, ViewSegment},
};

const BASE: u32 = 0x2004_0000;

fn policy() -> DiscoveryPolicy {
    DiscoveryPolicy {
        arm32_literal_pools: true,
        arm32_raw_tables: true,
        arm32_raw_system: true,
        ..DiscoveryPolicy::CURRENT
    }
}

fn opened(bytes: &[u8]) -> Image {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-raw-a32-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, bytes).unwrap();
    let size = bytes.len() as u64;
    let view = RawFirmwareView {
        version: 1,
        parent_binary_id: "0".repeat(64),
        label: "raw".to_owned(),
        architecture: "arm".to_owned(),
        entry: Some(BASE.into()),
        entry_mode: None,
        base: Some(BASE.into()),
        base_state: "user_supplied".to_owned(),
        base_confidence: "user".to_owned(),
        layout_state: "inferred_layout".to_owned(),
        segments: vec![ViewSegment {
            name: "code".to_owned(),
            address: BASE.into(),
            file_offset: 0,
            file_size: size,
            memory_size: size,
            executable: true,
            writable: false,
        }],
        entries: Vec::new(),
        abi: None,
        platform: None,
        container: None,
    };
    let image = Image::open_raw_firmware(&path, &view).unwrap();
    std::fs::remove_file(&path).unwrap();
    image
}

fn found_by(bytes: &[u8], policy: DiscoveryPolicy) -> Vec<FunctionCandidate> {
    discover_with_policy(&opened(bytes), DiscoveryLimits::default(), policy).candidates
}

type Functions = BTreeMap<u64, ArmMode>;

fn modes(found: &[FunctionCandidate]) -> Functions {
    let mode = |start: &FunctionCandidate| (start.address, start.arm_mode.unwrap());
    found.iter().map(mode).collect()
}

fn listed(list: &str) -> Functions {
    let line = |line: &str| {
        let mut fields = line.split_whitespace();
        let address = u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let thumb = fields.next().unwrap() == "thumb";
        (address, if thumb { ArmMode::Thumb } else { ArmMode::Arm })
    };
    list.lines().map(line).collect()
}

macro_rules! fixture {
    ($name:literal) => {
        (
            include_bytes!(concat!("../../tests/fixtures/raw_arm32/", $name, ".bin")).as_slice(),
            listed(include_str!(concat!(
                "../../tests/fixtures/raw_arm32/",
                $name,
                ".functions.txt"
            ))),
        )
    };
}

/// The functions of `list` not found, and the starts found that are none.
fn compare(found: &[FunctionCandidate], list: &Functions) -> (Vec<u64>, Vec<u64>) {
    let found = modes(found);
    let not_in = |a: &Functions, b: &Functions| {
        let rows = a
            .iter()
            .filter(|(address, mode)| b.get(address) != Some(mode));
        rows.map(|(&address, _)| address).collect()
    };
    (not_in(list, &found), not_in(&found, list))
}

#[test]
fn thumb_code_behind_an_a32_entry_is_found() {
    let (bytes, list) = fixture!("thumb");
    let found = found_by(bytes, policy());
    // `reset`, where the first instruction jumps, is read as part of `_start`.
    let expected = (vec![0x2004_0010], vec![]);
    assert_eq!(compare(&found, &list), expected, "{found:#x?}");
    let of = |address: u64| found.iter().find(|start| start.address == address).unwrap();
    for start in &found {
        if start.arm_mode == Some(ArmMode::Thumb) {
            assert_eq!(start.confidence, CandidateConfidence::Inferred);
        }
    }
    // main, by the literal the reset code calls; on_read, by the table; and
    // the function nothing leads to, by its prologue.
    let by = |address, test: fn(&CandidateEvidence) -> bool| {
        assert!(of(address).evidence.iter().any(test), "{:x?}", of(address));
    };
    by(0x2004_0100, |evidence| {
        matches!(evidence, CandidateEvidence::Arm32LiteralPool { .. })
    });
    by(0x2004_01dc, |evidence| {
        matches!(evidence, CandidateEvidence::DataPointer { .. })
    });
    by(0x2004_0288, |evidence| {
        matches!(evidence, CandidateEvidence::ProloguePattern)
    });
}

/// A32 functions nothing decoded leads to are not looked for, so some stay
/// unfound; what is found has the right instruction set.
#[test]
fn a32_code_is_never_taken_for_thumb_code() {
    let (bytes, list) = fixture!("a32");
    let found = found_by(bytes, policy());
    assert_eq!(compare(&found, &list).1, [] as [u64; 0], "{found:#x?}");
    assert!(modes(&found).values().all(|&mode| mode == ArmMode::Arm));

    let (bytes, list) = fixture!("both");
    let found = found_by(bytes, policy());
    let (missed, wrong) = compare(&found, &list);
    assert_eq!(wrong, [] as [u64; 0], "{found:#x?}");
    let thumb = |address: &u64| list[address] == ArmMode::Thumb;
    assert!(!missed.iter().any(thumb), "{missed:x?}");
}

/// The rules of 0.2.6 stay what they were: they stop at the first instruction
/// they do not know.
#[test]
fn older_policies_find_what_they_found() {
    let old = || DiscoveryPolicy {
        arm32_raw_system: false,
        ..policy()
    };
    for (bytes, _) in [fixture!("thumb"), fixture!("a32"), fixture!("both")] {
        let starts = modes(&found_by(bytes, old()));
        assert_eq!(starts, Functions::from([(BASE.into(), ArmMode::Arm)]));
    }
}

/// The graph of the reset code goes on to its call of `main`; that of 0.2.6
/// ends at `cpsid if`, and still does.
#[test]
fn the_reset_code_is_analyzed_to_its_end() {
    use crate::analysis::{AnalysisProfile, Limits, analyze_function_with_profile};
    let image = opened(fixture!("thumb").0);
    let ends = |profile| {
        let limits = Limits {
            max_instructions: 1000,
            max_blocks: 100,
        };
        let graph =
            analyze_function_with_profile(&image, BASE.into(), limits, profile, None).unwrap();
        let code = graph.blocks.iter().flat_map(|block| &block.instructions);
        code.map(|record| record.address).max().unwrap()
    };
    assert_eq!(ends(AnalysisProfile::Current), 0x2004_003c);
    assert_eq!(ends(AnalysisProfile::PreOutputs027), 0x2004_0010);
}

fn image(words: &[u32], rest: &[u8]) -> Vec<u8> {
    let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    bytes.extend(rest);
    bytes
}

/// Two Thumb functions, 8 bytes each: push {r4, lr}; movs r4, r0; adds r0, r4,
/// #1; pop {r4, pc}.
const THUMB: [u8; 16] = [
    0x10, 0xb5, 0x04, 0x00, 0x60, 0x1c, 0x10, 0xbd, 0x10, 0xb5, 0x04, 0x00, 0x60, 0x1c, 0x10, 0xbd,
];

/// Without a transfer to Thumb code or a table, bytes that read as Thumb
/// functions are not evidence that any is Thumb code.
#[test]
fn prologues_alone_do_not_show_thumb_code() {
    // b .
    let found = modes(&found_by(&image(&[0xeaff_fffe], &THUMB), policy()));
    assert_eq!(found, Functions::from([(BASE.into(), ArmMode::Arm)]));
}

#[test]
fn a_constant_built_in_halves_is_followed() {
    // movw r1, #0x11; movt r1, #0x2004; blx r1; b .
    let code = [0xe300_1011, 0xe342_1004, 0xe12f_ff31, 0xeaff_fffe];
    let found = modes(&found_by(&image(&code, &THUMB), policy()));
    let at = |offset: u32| u64::from(BASE + offset);
    let expected = [
        (at(0), ArmMode::Arm),
        (at(0x10), ArmMode::Thumb),
        (at(0x18), ArmMode::Thumb),
    ];
    assert_eq!(found, Functions::from(expected));
    // A write between them: mov r1, #0.
    let code = [
        0xe300_1011,
        0xe3a0_1000,
        0xe342_1004,
        0xe12f_ff31,
        0xeaff_fffe,
    ];
    let found = modes(&found_by(&image(&code, &THUMB), policy()));
    assert_eq!(found, Functions::from([(at(0), ArmMode::Arm)]));
}

/// A run of pointers shows Thumb code by itself when there are four and each
/// names a function of its own.
#[test]
fn a_table_shows_thumb_code_only_as_a_whole() {
    let functions = [THUMB, THUMB].concat();
    let table = |targets: [u32; 4]| {
        let mut words = vec![0xeaff_fffe];
        words.extend(targets.map(|offset| BASE + 0x14 + offset + 1));
        let found = modes(&found_by(&image(&words, &functions), policy()));
        found.len() - 1
    };
    assert_eq!(table([0, 8, 16, 24]), 4);
    // One of them points into a function, or two are the same.
    assert_eq!(table([0, 8, 16, 26]), 0);
    assert_eq!(table([0, 8, 16, 16]), 0);
}

/// Odd words of a table that lead into A32 code or text name nothing, though
/// Thumb code is known.
#[test]
fn odd_pointers_to_a32_code_or_text_name_nothing() {
    // ldr r1, [pc, #4]; blx r1; b .; .word main + 1; the table; A32 code;
    // text; main.
    let at = |offset: u32| BASE + offset + 1;
    let words = [
        0xe59f_1004,
        0xe12f_ff31,
        0xeaff_fffe,
        at(0x3c),
        at(0x1c),
        at(0x20),
        at(0x2c),
        0xe92d_4010, // push {r4, lr}
        0xe1a0_4000, // mov r4, r0
        0xe284_0001, // add r0, r4, #1
        0xe8bd_8010, // pop {r4, pc}
    ];
    let mut rest = b"what is written\0".to_vec();
    rest.extend(THUMB);
    let found = modes(&found_by(&image(&words, &rest), policy()));
    let at = |offset: u32| u64::from(BASE + offset);
    assert_eq!(found.get(&at(0x3c)), Some(&ArmMode::Thumb), "{found:x?}");
    for none in [0x1c, 0x20, 0x2c] {
        assert_eq!(found.get(&at(none)), None, "{found:x?}");
    }
}

/// A function that does something before its `PUSH` begins there, not at the
/// `PUSH`; and one behind a jump begins behind the jump.
#[test]
fn a_function_begins_before_its_push() {
    // ldr r1, [pc, #4]; blx r1; b .; .word main + 1
    let words = [0xe59f_1004, 0xe12f_ff31, 0xeaff_fffe, BASE + 0x11];
    let mut rest = THUMB[..8].to_vec();
    let halves: [u16; 15] = [
        0xf242, 0x7370, 0xf2c2, 0x0301, // movw r3, #0x2770; movt r3, #0x2001
        0xb510, 0x0004, 0x1c60, 0xbd10, // as in THUMB
        0xe7fe, 0xbf00, // b .; nop
        0x2900, // cmp r1, #0
        0xb510, 0x0004, 0x1c60, 0xbd10,
    ];
    rest.extend(halves.iter().flat_map(|half| half.to_le_bytes()));
    let found = modes(&found_by(&image(&words, &rest), policy()));
    let at = |offset: u32| u64::from(BASE + offset);
    let expected = [
        (at(0), ArmMode::Arm),
        (at(0x10), ArmMode::Thumb),
        (at(0x18), ArmMode::Thumb),
        (at(0x2c), ArmMode::Thumb),
    ];
    assert_eq!(found, Functions::from(expected), "{found:x?}");
}

/// The cases of a `switch` in Thumb code are odd addresses in a table too.
#[test]
fn the_cases_of_a_switch_are_no_functions() {
    // ldr r1, [pc, #4]; blx r1; b .; .word main + 1; main: b .; nop
    let mut words = vec![0xe59f_1004, 0xe12f_ff31, 0xeaff_fffe, BASE + 0x11];
    words.push(0xbf00_e7fe);
    // Nothing leads to: cmp r0, #3; bhi 1f; ldr.w pc, [pc, r0, lsl #2]; table
    words.extend([0xd80f_2803, 0xf020_f85f]);
    words.extend([0x2d, 0x31, 0x35, 0x31].map(|case| BASE + case));
    // movs r0, #1; bx lr; and so on; 1: bx lr
    words.extend([0x4770_2001, 0x4770_2002, 0x4770_2003, 0x0000_4770]);
    let found = modes(&found_by(&image(&words, &[]), policy()));
    let at = |offset: u32| u64::from(BASE + offset);
    let expected = [(at(0), ArmMode::Arm), (at(0x10), ArmMode::Thumb)];
    assert_eq!(found, Functions::from(expected), "{found:x?}");
}

/// The function and the code index read such a view as a new sweep plan does,
/// and an index that a release up to 0.2.6 made of it is built again.
#[test]
fn the_indexes_find_what_a_sweep_finds() -> anyhow::Result<()> {
    use crate::{
        function_index::{self, Stored},
        raw_firmware::{self, SelectOptions},
        references::code_index,
        store,
    };
    let scratch = std::env::temp_dir().join(format!("zword-raw-a32-index-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)?;
    let (bytes, list) = fixture!("thumb");
    let file = scratch.join("thumb.bin");
    std::fs::write(&file, bytes)?;
    let root = scratch.join("store");
    store::snapshot_input(&file, &root, u64::MAX)?;
    let parent = store::hash_file(&file)?;
    let options = SelectOptions {
        arch: Some(crate::firmware_base::RawArch::Arm32),
        base: Some(BASE.into()),
        ..SelectOptions::default()
    };
    let (view, _, _) = raw_firmware::select(&root, &file, &parent, &options)?;
    let id = &view.binary_id;

    let path = store::open_snapshot(&root, id)?;
    let image = crate::native_view::ImageSource::resolve_in_store(&root, &path)?.open()?;
    let index = function_index::build(&root, id, &path, &image)?;
    let starts: Vec<u64> = (0..index.len())
        .map(|at| index.function(at).address)
        .collect();
    let mut expected: Vec<u64> = list.keys().copied().collect();
    // As in the first test.
    expected.retain(|&address| address != 0x2004_0010);
    assert_eq!(starts, expected);
    assert!(matches!(function_index::load(&root, id)?, Stored::Ready(_)));
    function_index::store_without_raw_arm_starts(&root, id, &index)?;
    assert!(matches!(function_index::load(&root, id)?, Stored::Absent));

    let code = code_index::build_or_open(&root, id)?;
    assert!(code.built && !code_index::build_or_open(&root, id)?.built);
    code_index::store_without_raw_arm_starts(&root, &code)?;
    let again = code_index::build_or_open(&root, id)?;
    assert_eq!((again.built, &again.index_id), (true, &code.index_id));
    std::fs::remove_dir_all(&scratch)?;
    Ok(())
}
