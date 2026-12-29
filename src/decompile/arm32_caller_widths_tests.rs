//! The caller-widths index (semantic bit 95) and what the printer makes of
//! its answers.

use super::{CallerWidths, Effect, walk};
use crate::arm32::ArmMode;
use crate::decompile::arm32_calls::Arm32Calls;
use crate::decompile::calls::CalleeSource;
use crate::decompile::pipeline::{GraphSideInfo, build_options, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::system_float_values_tests::graph;
use crate::ir::lift_function_for_profile;

const BASE: u64 = 0x8000;
/// The called function.
const CALLEE: u64 = 0x8400;

const PUSH: [u8; 2] = [0x10, 0xb5]; // push {r4, lr}
const POP: [u8; 2] = [0x10, 0xbd]; // pop {r4, pc}
const LDRB: [u8; 2] = [0x60, 0x78]; // ldrb r0, [r4, #1]
const LDRH: [u8; 2] = [0x60, 0x88]; // ldrh r0, [r4, #2]
const LDR: [u8; 2] = [0x60, 0x68]; // ldr r0, [r4, #4]
const LDRSB: [u8; 2] = [0x00, 0x57]; // ldrsb r0, [r0, r4]
const ADDS: [u8; 2] = [0x60, 0x1c]; // adds r0, r4, #1
const UXTB: [u8; 2] = [0xc0, 0xb2]; // uxtb r0, r0
const UXTH: [u8; 2] = [0x80, 0xb2]; // uxth r0, r0
const MOVS5: [u8; 2] = [0x05, 0x20]; // movs r0, #5
const MOVS_R0_R4: [u8; 2] = [0x20, 0x00]; // movs r0, r4
const CMP: [u8; 2] = [0x00, 0x2a]; // cmp r2, #0
const UXTB_R0_R3: [u8; 2] = [0xd8, 0xb2]; // uxtb r0, r3
const BX_LR: [u8; 2] = [0x70, 0x47];

/// `bl to` at `from`.
fn bl(from: u64, to: u64) -> [u8; 4] {
    let offset = (to as i64 - (from as i64 + 4)) as i32;
    let s = (offset >> 24 & 1) as u32;
    let imm10 = (offset >> 12 & 0x3ff) as u32;
    let imm11 = (offset >> 1 & 0x7ff) as u32;
    let j1 = !((offset >> 23 & 1) as u32 ^ s) & 1;
    let j2 = !((offset >> 22 & 1) as u32 ^ s) & 1;
    let first = 0xf000 | s << 10 | imm10;
    let second = 0xd000 | j1 << 13 | j2 << 11 | imm11;
    let [a, b] = (first as u16).to_le_bytes();
    let [c, d] = (second as u16).to_le_bytes();
    [a, b, c, d]
}

/// An image of callers, each `push`, its instructions, `bl CALLEE` and
/// `pop`, one after another from `BASE`, and the callee at `CALLEE`.
/// `words` are appended as data after the callee.
fn image(callers: &[&[[u8; 2]]], words: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for caller in callers {
        bytes.extend(PUSH);
        for insn in *caller {
            bytes.extend(insn);
        }
        let at = BASE + bytes.len() as u64;
        bytes.extend(bl(at, CALLEE));
        bytes.extend(POP);
    }
    assert!(BASE + (bytes.len() as u64) <= CALLEE);
    bytes.resize((CALLEE - BASE) as usize, 0);
    bytes.extend(BX_LR);
    bytes.extend([0, 0]);
    for word in words {
        bytes.extend(word.to_le_bytes());
    }
    bytes
}

fn widths(bytes: &[u8]) -> u16 {
    let calls = Arm32Calls::of_bytes(BASE, bytes, true);
    assert!(calls.called(CALLEE, ArmMode::Thumb));
    CallerWidths::of_bytes(BASE, bytes, &calls).widths(CALLEE | 1)
}

#[test]
fn a_byte_every_caller_cuts_or_loads_is_claimed() {
    // One caller computes and cuts the byte, another loads it.
    let bytes = image(&[&[ADDS, UXTB], &[LDRB]], &[]);
    assert_eq!(widths(&bytes), 1);
    // A constant that fits the byte agrees; the A32 address never answers.
    let bytes = image(&[&[ADDS, UXTB], &[MOVS5]], &[]);
    assert_eq!(widths(&bytes), 1);
    let calls = Arm32Calls::of_bytes(BASE, &bytes, true);
    let index = CallerWidths::of_bytes(BASE, &bytes, &calls);
    assert_eq!(index.widths(CALLEE), 0);
    assert_eq!(index.widths(BASE | 1), 0);
}

#[test]
fn a_byte_only_loaded_is_no_claim() {
    // `-fshort-enums` keeps an enumeration in a byte: a load alone does not
    // tell it from `unsigned char`.
    assert_eq!(widths(&image(&[&[LDRB], &[LDRB]], &[])), 0);
    assert_eq!(widths(&image(&[&[MOVS5]], &[])), 0);
}

#[test]
fn a_halfword_load_or_cut_claims_16_bits() {
    assert_eq!(widths(&image(&[&[LDRH], &[MOVS5]], &[])), 2);
    assert_eq!(widths(&image(&[&[ADDS, UXTH], &[ADDS, UXTB]], &[])), 2);
    // A copy keeps what the register held.
    assert_eq!(
        widths(&image(&[&[ADDS, UXTH, MOVS_R0_R4], &[LDRH]], &[])),
        0
    );
}

#[test]
fn any_word_signed_value_or_pointer_takes_the_claim_away() {
    assert_eq!(widths(&image(&[&[ADDS, UXTB], &[LDR]], &[])), 0);
    assert_eq!(widths(&image(&[&[ADDS, UXTB], &[LDRSB]], &[])), 0);
    assert_eq!(widths(&image(&[&[ADDS, UXTB], &[ADDS]], &[])), 0);
    // The function's address is data: its other callers are not known.
    assert_eq!(widths(&image(&[&[ADDS, UXTB]], &[CALLEE as u32 | 1])), 0);
    assert_eq!(widths(&image(&[&[ADDS, UXTB]], &[CALLEE as u32])), 1);
}

#[test]
fn a_branch_into_the_line_ends_what_it_knows() {
    // uxtb r0, r0; cmp r2, #0; beq L; uxtb r0, r3; L: bl CALLEE
    let beq = [0x00, 0xd0]; // beq to the instruction after the next
    let bytes = image(&[&[ADDS, UXTB, CMP, beq, UXTB_R0_R3]], &[]);
    assert_eq!(widths(&bytes), 0);
    // The same line without the branch target in it.
    let bytes = image(&[&[ADDS, UXTB, CMP, UXTB_R0_R3]], &[]);
    assert_eq!(widths(&bytes), 1);
}

#[test]
fn code_after_a_return_is_no_call() {
    // pop {r4, pc}; ldr r0, [r4, #4]; bl CALLEE: the bytes are not reached,
    // so the call is no call (a literal pool may read as one).
    let at = 2 + 2 * 2 + 4 + 2;
    let mut dead = Vec::new();
    dead.extend(LDR);
    dead.extend(bl(BASE + at as u64 + 2, CALLEE));
    let mut bytes = image(&[&[ADDS, UXTB]], &[]);
    bytes.splice(at..at + dead.len(), dead.clone());
    assert_eq!(widths(&bytes), 1);
    // A code pointer to them makes them a function that is called.
    let mut bytes = image(&[&[ADDS, UXTB]], &[(BASE + at as u64) as u32 | 1]);
    bytes.splice(at..at + dead.len(), dead);
    assert_eq!(widths(&bytes), 0);
}

/// The function at `BASE + 0x400` answered by its callers.
struct Callers(u16);

impl CalleeSource for Callers {
    fn caller_widths(&self, address: u64) -> u16 {
        assert_eq!(address, CALLEE | 1);
        self.0
    }
}

/// The text of a Thumb function at `CALLEE` before bit 95 and with it.
fn texts(code: &[(&[u8], &str)], answer: u16) -> (String, String) {
    let bytes: Vec<&[u8]> = code.iter().map(|row| row.0).collect();
    let mut graph = graph("elf", "arm", CALLEE, &[(&bytes, &[])]);
    graph.arm_mode = Some(ArmMode::Thumb);
    for (record, (_, flow)) in graph.blocks[0].instructions.iter_mut().zip(code) {
        let next = record.address + u64::from(record.size);
        record.flow = (*flow).to_owned().into();
        record.successors = match *flow {
            "return" => Vec::new(),
            _ => vec![next],
        }
        .into();
    }
    let run = |dispatcher: &'static SemanticProfile| {
        let selected = profile::for_graph(dispatcher, &graph);
        let ir = lift_function_for_profile(&graph, selected);
        let answers = Callers(answer);
        let side = GraphSideInfo::for_semantics(&graph, selected, &answers);
        native(ir, side, selected, &build_options(selected), &answers)
    };
    let old = run(profile::before_arm32_caller_widths());
    let new = run(profile::current());
    assert_eq!(
        old.profile.id ^ new.profile.id,
        profile::ARM32_CALLER_WIDTHS_PROFILE_OFFSET
            | profile::OUTPUTS_025_PROFILE_OFFSET
            | profile::OUTPUTS_027_PROFILE_OFFSET
    );
    assert!(new.profile.has_arm32_caller_widths());
    assert_eq!(old.decompilation.status, new.decompilation.status);
    (old.decompilation.text(), new.decompilation.text())
}

#[test]
fn an_extended_argument_prints_at_its_width() {
    // adds r0, #3; bx lr
    let code: &[(&[u8], &str)] = &[(&[0x03, 0x30], "next"), (&BX_LR, "return")];
    for (answer, ty) in [(1, "uint8_t"), (2, "uint16_t")] {
        let (old, new) = texts(code, answer);
        assert!(old.contains("uint32_t arm_r0"), "{old}");
        assert_eq!(
            new,
            old.replacen("uint32_t arm_r0", &format!("{ty} arm_r0"), 1)
        );
    }
    let (old, new) = texts(code, 0);
    assert_eq!(old, new);
}

#[test]
fn a_word_the_callee_keeps_or_signs_stays_a_word() {
    for code in [
        // str r0, [r1]; bx lr
        &[(&[0x08, 0x60][..], "next"), (&BX_LR[..], "return")][..],
        // subs r0, #3; lsrs r0, r0, #1; bx lr
        &[
            (&[0x03, 0x38][..], "next"),
            (&[0x40, 0x08][..], "next"),
            (&BX_LR[..], "return"),
        ][..],
    ] {
        let (old, new) = texts(code, 1);
        assert!(old.contains("uint32_t arm_r0"), "{old}");
        assert_eq!(old, new);
    }
}

/// The 32-bit halves of a Thumb-2 `MOVW` (`top` false) or `MOVT` of `value`
/// to `rd`.
fn mov16(top: bool, rd: u32, value: u32) -> [[u8; 2]; 2] {
    let first = if top { 0xf2c0 } else { 0xf240 } | (value >> 11 & 1) << 10 | value >> 12 & 15;
    let second = (value >> 8 & 7) << 12 | rd << 8 | value & 255;
    [(first as u16).to_le_bytes(), (second as u16).to_le_bytes()]
}

#[test]
fn code_a_built_pointer_enters_is_a_caller() {
    // After the first caller's return: ldr r0, [r4, #4]; bl CALLEE.
    let at = 2 + 2 * 2 + 8 + 4 + 2;
    let mut dead = Vec::new();
    dead.extend(LDR);
    dead.extend(bl(BASE + at as u64 + 2, CALLEE));
    let entry = (BASE + at as u64) as u32 | 1;
    let [lo0, lo1] = mov16(false, 3, entry & 0xffff);
    let [hi0, hi1] = mov16(true, 3, entry >> 16);
    // MOVW and MOVT of another register's value leave the bytes unreached.
    let [other0, other1] = mov16(false, 3, 0x1235);
    for (pair, expected) in [([lo0, lo1, hi0, hi1], 0), ([other0, other1, hi0, hi1], 1)] {
        let mut bytes = image(&[&[ADDS, UXTB, pair[0], pair[1], pair[2], pair[3]]], &[]);
        bytes.splice(at..at + dead.len(), dead.clone());
        assert_eq!(widths(&bytes), expected);
    }
}

#[test]
fn an_address_taken_with_adr_is_a_caller() {
    // adr r3, the instruction after the first caller's return.
    let at = 2 + 2 * 2 + 2 + 2 + 4 + 2;
    assert_eq!(at % 4, 0);
    let pc = 2 + 2 * 2;
    let adr = [((at - ((pc + 4) & !3)) / 4) as u8, 0xa3];
    let mut dead = Vec::new();
    dead.extend(LDR);
    dead.extend(bl(BASE + at as u64 + 2, CALLEE));
    let mut bytes = image(&[&[ADDS, UXTB, adr, CMP]], &[]);
    bytes.splice(at..at + dead.len(), dead);
    assert_eq!(widths(&bytes), 0);
}

fn effects(bytes: &[u8], boundary: &dyn Fn(u64) -> bool) -> Vec<(u64, Effect)> {
    let mut seen = Vec::new();
    walk(BASE, bytes, boundary, &mut |pc, _, effect, _| {
        seen.push((pc, effect));
        Some(())
    })
    .unwrap();
    seen
}

#[test]
fn a_wide_instruction_never_spans_a_destination() {
    // 0xf000 0x2000: a 32-bit word, or a halfword and movs r0, #0.
    let bytes = [0x00, 0xf0, 0x00, 0x20];
    assert_eq!(effects(&bytes, &|_| false).len(), 1);
    let split = effects(&bytes, &|at| at == BASE + 2);
    assert_eq!(
        split,
        [
            (BASE, Effect::Unknown),
            (BASE + 2, Effect::Write(1, super::Class::Constant(0)))
        ]
    );
}

#[test]
fn a_table_cut_short_or_elsewhere_hides_its_destinations() {
    // tbb [pc, r0] with one row whose destination lies past the bytes.
    let cut = [0xdf, 0xe8, 0x00, 0xf0, 0x10];
    assert_eq!(effects(&cut, &|_| false)[0], (BASE, Effect::Opaque));
    // tbb [r1, r0]: the table is elsewhere.
    let elsewhere = [0xd1, 0xe8, 0x00, 0xf0];
    assert_eq!(effects(&elsewhere, &|_| false)[0], (BASE, Effect::Opaque));
    // A whole table: two rows, then the code they enter.
    let whole = [0xdf, 0xe8, 0x00, 0xf0, 0x01, 0x02, 0x70, 0x47, 0x70, 0x47];
    let seen = effects(&whole, &|_| false);
    assert_eq!(seen[0], (BASE, Effect::Table(false)));
    assert_eq!(seen[1], (BASE + 6, Effect::End));
    // Calls after an unknown table are callers with unknown arguments.
    let opaque = [[0xd1, 0xe8], [0x00, 0xf0]];
    let bytes = image(&[&[ADDS, UXTB], &[opaque[0], opaque[1], ADDS, UXTB]], &[]);
    assert_eq!(widths(&bytes), 0);
    let bytes = image(&[&[ADDS, UXTB], &[ADDS, UXTB]], &[]);
    assert_eq!(widths(&bytes), 1);
}

#[test]
fn an_executable_image_answers_through_its_stored_reader() {
    use crate::decompile::callee_reads::StoredReads;
    use crate::image::Image;

    let mut bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/arm32_modes/cortex-m.elf"
    ))
    .to_vec();
    // The reset vector (0x08000011) is the second word of the vectors at
    // 0x08000000; the code follows them.
    // The ELF header holds the same word as its entry.
    let vector = 0x80
        + bytes[0x80..]
            .windows(4)
            .position(|word| word == 0x0800_0011u32.to_le_bytes())
            .unwrap();
    let text = vector - 4;
    let base = 0x0800_0000u64;
    let callee = base + 0x40;
    let mut put = |offset: usize, half: [u8; 2]| {
        bytes[text + offset..text + offset + 2].copy_from_slice(&half);
    };
    for offset in (0x10..0x52).step_by(2) {
        put(offset, [0x00, 0xbf]);
    }
    // reset_handler: push {r4, lr}; adds r0, r4, #1; uxtb r0, r0;
    // bl callee; pop {r4, pc}. callee: adds r0, #3; bx lr.
    for (offset, half) in [(0x10, PUSH), (0x12, ADDS), (0x14, UXTB), (0x1a, POP)] {
        put(offset, half);
    }
    let call = bl(base + 0x16, callee);
    put(0x16, [call[0], call[1]]);
    put(0x18, [call[2], call[3]]);
    put(0x40, [0x03, 0x30]);
    put(0x42, BX_LR);
    let image = Image::open_snapshot_bytes("cortex-m.elf".as_ref(), bytes.into()).unwrap();
    let reads = StoredReads::of_image(image);
    let index = reads
        .arm32_caller_widths()
        .expect("an executable ARM32 image");
    assert_eq!(index.widths(callee | 1), 1);
    // The reset handler is the vector table's: its callers are not known.
    assert_eq!(index.widths(base + 0x11), 0);
    // The same reader answers again without a second build.
    assert!(std::sync::Arc::ptr_eq(
        &index,
        &reads.arm32_caller_widths().unwrap()
    ));
}
