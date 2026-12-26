use super::*;
use crate::decompile::{callees, calls};
use crate::ir::LiftStatus;
use std::collections::BTreeSet;

/// Code at `BASE`, assembled from the listing above each.
struct Fixture<'a> {
    thumb: bool,
    starts: &'static [(&'static str, u64)],
    code: &'a [u8],
}

const BASE: u64 = 0x1000;

/// No name says that a call does not return.
fn returns(_: u64) -> bool {
    false
}

/// The prototypes of the starts named as a library function.
struct Library(&'static [(&'static str, u64)]);

impl CalleeSource for Library {
    fn prototype(&self, target: &Callee<'_>) -> Option<calls::Prototype> {
        let Callee::Address(address) = *target else {
            return None;
        };
        let (name, _) = self.0.iter().find(|start| start.1 == address)?;
        if !matches!(*name, "strlen" | "memset" | "abort") {
            return None;
        }
        let found = protos::lookup(protos::Family::for_format("elf")?, None, name)?;
        callees::convert(found.prototype, "elf", "aarch64")
    }
}

impl Fixture<'_> {
    /// The pointer and width masks of every named start, each asked of its
    /// own evidence and of one that answered all before it.
    fn answers(&self, isa: &'static Isa) -> Vec<(&'static str, u16, u16)> {
        self.answers_ending(isa, &returns)
    }

    /// [`Fixture::answers`], where a call to an address `ends` names does
    /// not return.
    fn answers_ending(
        &self,
        isa: &'static Isa,
        ends: &dyn Fn(u64) -> bool,
    ) -> Vec<(&'static str, u16, u16)> {
        let wide = isa.word == 8;
        let calls = if wide {
            Arm32Calls::of_aarch64_bytes(BASE, self.code)
        } else {
            Arm32Calls::of_bytes(BASE, self.code, self.thumb)
        };
        let read = |address: u64, buffer: &mut [u8], _| {
            let from = (address - BASE) as usize;
            let bytes = self.code.get(from..).unwrap_or(&[]);
            let len = bytes.len().min(buffer.len());
            buffer[..len].copy_from_slice(&bytes[..len]);
            len
        };
        let library = Library(self.starts);
        let callees = wide.then_some(&library as &dyn CalleeSource);
        let mut shared = Evidence::default();
        let ask = |evidence: &mut Evidence, at: u64| {
            let start = at | u64::from(self.thumb);
            if !evidence.rows.contains_key(&start) {
                let settled = evidence.explore(isa, callees, &read, &calls, ends, start);
                settled.unwrap();
            }
            let row = Row::from(evidence.rows[&start]);
            (row.pointers(), row.widths(isa))
        };
        self.starts
            .iter()
            .map(|&(name, at)| {
                let alone = ask(&mut Evidence::default(), at);
                assert_eq!(ask(&mut shared, at), alone, "{name}");
                (name, alone.0, alone.1)
            })
            .collect()
    }

    fn check(&self, expected: &[(&str, u16, u16)]) {
        self.check_as(&ARM32, expected);
    }

    fn check_as(&self, isa: &'static Isa, expected: &[(&str, u16, u16)]) {
        let answers = self.answers(isa);
        for &(name, pointers, widths) in expected {
            let found = answers.iter().find(|answer| answer.0 == name).unwrap();
            assert_eq!(
                (found.1, found.2),
                (pointers, widths),
                "{name}: {:#x} {:#x}",
                found.1,
                found.2
            );
        }
        assert_eq!(answers.len(), self.starts.len());
    }
}

#[test]
fn big_endian_images_do_not_supply_little_endian_evidence() {
    for (class, machine) in [(1, 40), (2, 183)] {
        for endian in [1, 2] {
            let mut header = [0u8; 64];
            header[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, endian, 1]);
            let low = usize::from(endian == 2);
            header[16 + low] = 2; // ET_EXEC
            header[18 + low] = machine;
            let image = Image::open_snapshot_bytes("arm.elf".as_ref(), header.into()).unwrap();
            assert_eq!(supported(&image), endian == 1);
        }
    }
}

#[test]
fn arm32_go_sections_rule_out_aapcs_argument_evidence() {
    let mut bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/arm32_modes/cortex-a.elf"
    ))
    .to_vec();
    let image =
        |bytes: &[u8]| Image::open_snapshot_bytes("arm.elf".as_ref(), Arc::from(bytes)).unwrap();
    assert!(supported(&image(&bytes)));
    let at = bytes
        .windows(16)
        .position(|s| s == b".ARM.attributes\0")
        .unwrap();
    for name in [b".gopclntab\0".as_slice(), b".go.buildinfo\0"] {
        bytes[at..at + name.len()].copy_from_slice(name);
        assert!(!supported(&image(&bytes)));
    }
}

#[test]
fn a_read_near_the_address_limit_cannot_wrap_into_the_window() {
    let mut code = Code {
        read: &|_, _, _| 0,
        at: 0,
        len: WINDOW,
        bytes: [1; WINDOW],
    };
    assert_eq!(code.word(0), Some(0x0101_0101));
    assert_eq!(code.word(usize::MAX as u64 - 1), None);
}

#[test]
fn a_branch_after_a_flag_write_cannot_prove_a_parameter_zero() {
    // cmp x0, #0; ...; b.ne end; bl uses; end: ret; uses: ldr x9, [x0]; ret
    for (word, pointer) in [
        (0xd503201f, 0), // NOP leaves the comparison in place.
        (0x1e612000, 1), // FCMP d0, d1
        (0x1e610400, 1), // FCCMP d0, d1, #0, eq
        (0xd51b4209, 1), // MSR NZCV, x9
    ] {
        let words = [
            0xf100001fu32,
            word,
            0x54000041,
            0x94000002,
            0xd65f03c0,
            0xf9400009,
            0xd65f03c0,
        ];
        let code: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        Fixture {
            thumb: false,
            starts: &[("f", BASE)],
            code: &code,
        }
        .check_as(&A64, &[("f", pointer, 0)]);
    }
    // cmp r0, #0; ...; bleq uses; bx lr; uses: ldr r3, [r0]; bx lr
    for (word, pointer) in [
        (0xe0040695, 0), // MUL r4, r5, r6
        (0xe0140695, 1), // MULS r4, r5, r6
        (0xe128f004, 1), // MSR APSR_nzcvq, r4
        (0xe328f000, 1), // MSR APSR_nzcvq, #0
    ] {
        let words = [
            0xe3500000u32,
            word,
            0x0b000000,
            0xe12fff1e,
            0xe5903000,
            0xe12fff1e,
        ];
        let code: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        Fixture {
            thumb: false,
            starts: &[("f", BASE)],
            code: &code,
        }
        .check(&[("f", pointer, 0)]);
    }
}

#[test]
fn thumb_status_writes_also_replace_a_zero_test() {
    // cmp r0, #0; msr apsr_nzcvq, r4; bne end; bl uses; end: bx lr;
    // uses: ldr r3, [r0]; bx lr
    Fixture {
        thumb: true,
        starts: &[("f", BASE)],
        code: &[
            0x00, 0x28, 0x84, 0xf3, 0x00, 0x88, 0x01, 0xd1, 0x00, 0xf0, 0x01, 0xf8, 0x70, 0x47,
            0x03, 0x68, 0x70, 0x47,
        ],
    }
    .check(&[("f", 1, 0)]);
}

#[test]
fn a_switch_can_read_data_but_must_jump_to_code() {
    // WIDE's switch table is at 0x10cc with three branches right after
    // it. A read of data can return the entire suffix in one window.
    let calls = Arm32Calls::default();
    for executable in [true, false] {
        let read = |address: u64, buffer: &mut [u8], table: bool| {
            let limit = if table || executable && address > 0x10cc {
                WIDE.code.len()
            } else {
                0xcc
            };
            let suffix = WIDE
                .code
                .get((address - BASE) as usize..limit)
                .unwrap_or_default();
            let len = buffer.len().min(suffix.len());
            buffer[..len].copy_from_slice(&suffix[..len]);
            len
        };
        let mut evidence = Evidence::default();
        evidence
            .explore(&A64, None, &read, &calls, &returns, 0x10b0)
            .unwrap();
        assert_eq!(Row::from(evidence.rows[&0x10b0]).whole, executable);
    }
}

#[test]
fn a_table_cannot_start_an_instruction_at_the_address_limit() {
    // cmp x1, #0; b.hi end; adr x9, table; ldr x11, [x9, x1, lsl #3];
    // br x11; end: ret; table: .quad target
    let words = [
        0xf100003fu32,
        0x54000088,
        0x10000089,
        0xf861792b,
        0xd61f0160,
        0xd65f03c0,
    ];
    for (target, whole) in [(BASE + 20, true), (u64::MAX, false)] {
        let mut code: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        code.extend_from_slice(&target.to_le_bytes());
        let read = |address: u64, buffer: &mut [u8], _| {
            let suffix = &code[(address - BASE) as usize..];
            let len = buffer.len().min(suffix.len());
            buffer[..len].copy_from_slice(&suffix[..len]);
            len
        };
        let mut evidence = Evidence::default();
        let calls = Arm32Calls::default();
        evidence
            .explore(&A64, None, &read, &calls, &returns, BASE)
            .unwrap();
        assert_eq!(Row::from(evidence.rows[&BASE]).whole, whole);
    }
}

#[test]
fn a_switch_needs_a_frozen_table_and_an_exact_row_formula() {
    for (at, word, frozen) in [
        (0xc4, 0x8b4b094au32, true), // LSR #2
        (0xc4, 0x8b0b294a, true),    // LSL #10
        (0xc0, 0x7861492b, true),    // unscaled halfword
        (0xc0, 0x3861692b, true),    // X1 indexed after a W1 check
        (0xc4, 0x8b0b094a, false),   // ordinary code read covers a mutable table
    ] {
        let mut code = WIDE.code.to_vec();
        code[at..at + 4].copy_from_slice(&word.to_le_bytes());
        let read = |address: u64, buffer: &mut [u8], table: bool| {
            if table && !frozen {
                return 0;
            }
            let bytes = &code[(address - BASE) as usize..];
            let len = bytes.len().min(buffer.len());
            buffer[..len].copy_from_slice(&bytes[..len]);
            len
        };
        let mut evidence = Evidence::default();
        evidence
            .explore(&A64, None, &read, &Arm32Calls::default(), &returns, 0x10b0)
            .unwrap();
        assert!(!Row::from(evidence.rows[&0x10b0]).whole, "{word:x}");
    }
}

#[test]
fn a_returning_conditional_call_does_not_prove_zero_on_the_joined_path() {
    // push {r4,lr}; mov r4,r0; cmp r0,#0; blne first; mov r0,r4;
    // bl second; pop {r4,pc}. A dereference and a scalar use conflict.
    for (first, second, mask) in [(0xe5903000, 0xe6ef2070, 0), (0xe3a03001, 0xe5903000, 1)] {
        let words = [
            0xe92d4010u32,
            0xe1a04000,
            0xe3500000,
            0x1b000002,
            0xe1a00004,
            0xeb000002,
            0xe8bd8010,
            first,
            0xe12fff1e,
            second,
            0xe12fff1e,
        ];
        let code: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        Fixture {
            thumb: false,
            starts: &[("f", BASE)],
            code: &code,
        }
        .check(&[("f", mask, 0)]);
    }
}

#[test]
fn a_zero_only_thumb_call_and_ambiguous_widths_say_nothing() {
    for code in [
        // cmp r0,#0; it eq; bleq uses; ... uses: ldr r3,[r0]; bx lr
        &[
            0x10, 0xb5, 0x00, 0x28, 0x08, 0xbf, 0x00, 0xf0, 0x01, 0xf8, 0x10, 0xbd, 0x03, 0x68,
            0x70, 0x47,
        ][..],
        // strb r1,[r2]; bl echo; bl consume. Echo returns r1 in r0,
        // then consume stores the entire word.
        &[
            0x10, 0xb5, 0x11, 0x70, 0x00, 0xf0, 0x03, 0xf8, 0x00, 0xf0, 0x03, 0xf8, 0x10, 0xbd,
            0x08, 0x46, 0x70, 0x47, 0x10, 0x60, 0x70, 0x47,
        ],
        // bl thunk; str r0,[r2]; ... thunk: b echo; ... echo: mov r0,r1; bx lr
        &[
            0x10, 0xb5, 0x11, 0x70, 0x00, 0xf0, 0x02, 0xf8, 0x10, 0x60, 0x10, 0xbd, 0x00, 0xe0,
            0x00, 0xbf, 0x08, 0x46, 0x70, 0x47, 0xff, 0xf7, 0xfc, 0xff,
        ],
        // movs r3,r1; bmi done; strb r1,[r2]; done: bx lr
        &[0x0b, 0x00, 0x00, 0xd4, 0x11, 0x70, 0x70, 0x47],
        // setend be; strb r1,[r2]; bx lr
        &[0x58, 0xb6, 0x11, 0x70, 0x70, 0x47],
    ] {
        Fixture {
            thumb: true,
            starts: &[("f", BASE)],
            code,
        }
        .check(&[("f", 0, 0)]);
    }
}

#[test]
fn the_carry_and_sign_flags_can_read_more_than_a_narrow_store() {
    // LSLS r2,r0,#24 or #16; BCS done; STRB/H r0,[r1]; done: BX lr.
    // C observes the first bit beyond the byte or halfword.
    for code in [
        &[0x02, 0x06, 0x00, 0xd2, 0x08, 0x70, 0x70, 0x47][..],
        &[0x02, 0x04, 0x00, 0xd2, 0x08, 0x80, 0x70, 0x47],
        &[0x5f, 0xea, 0x00, 0x62, 0x00, 0xd2, 0x08, 0x70, 0x70, 0x47],
        &[0x5f, 0xea, 0x00, 0x42, 0x00, 0xd2, 0x08, 0x80, 0x70, 0x47],
    ] {
        Fixture {
            thumb: true,
            starts: &[("f", BASE)],
            code,
        }
        .check(&[("f", 0, 0)]);
    }
    // A32 MOVS shifted by 24 or 16, and TST r0,#0x80000000; BMI.
    for (word, branch, store) in [
        (0xe1b02c00u32, 0x2a000000, 0xe5c10000),
        (0xe1b02800, 0x2a000000, 0xe1c100b0),
        (0xe3100102, 0x4a000000, 0xe5c10000),
    ] {
        let code: Vec<_> = [word, branch, store, 0xe12fff1e]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        Fixture {
            thumb: false,
            starts: &[("f", BASE)],
            code: &code,
        }
        .check(&[("f", 0, 0)]);
    }
}

#[test]
fn a_partial_store_leaves_the_high_bytes_of_a_pushed_parameter_live() {
    // The low byte of r0 replaces part of the saved r1. The later full
    // load reads r1's remaining high bits, so only r0 can narrow.
    Fixture {
        thumb: true,
        starts: &[("f", BASE)],
        code: &[
            0x02, 0xb5, 0x6b, 0x46, 0x11, 0x70, 0x18, 0x70, 0x00, 0x9b, 0x53, 0x60, 0x02, 0xbd,
        ],
    }
    .check(&[("f", 0, 1)]);
}

#[test]
fn authentication_modifiers_use_the_full_register() {
    // strb w1,[x2], then RETAASPPCR x1 or AUTIASPPCR x1; ret.
    for word in [0xd65f0be1, 0xdac1903e] {
        let code: Vec<_> = [0x39000041u32, word, 0xd65f03c0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        Fixture {
            thumb: false,
            starts: &[("f", BASE)],
            code: &code,
        }
        .check_as(&A64, &[("f", 0, 0)]);
    }
}

#[test]
fn blocks_and_frame_unions_stop_at_their_bounds() {
    let mut blocks = Blocks::default();
    let state = State::default();
    for i in 0..MAX_BLOCKS {
        blocks.merge(4 * i as u64, &state).unwrap();
    }
    assert_eq!(blocks.merge(0, &state), Some(()));
    assert_eq!(blocks.merge(4 * MAX_BLOCKS as u64, &state), None);
    assert_eq!(blocks.list.len(), MAX_BLOCKS);
    assert_eq!(blocks.states.len(), MAX_BLOCKS);

    let mut left = State::default();
    let mut right = State::default();
    for i in 0..super::SLOTS {
        left.slots.push((4 * i as i16, Held::default()));
    }
    right.slots.push((-4, Held::default()));
    assert_eq!(left.join(&right), None);
    assert_eq!(left.slots.len(), super::SLOTS);
}

#[test]
fn cached_calls_cannot_bypass_the_graph_limit() {
    // A chain of MAX_EDGES + 1 calls, with a narrow store at its end.
    // The second function fits exactly and must not make the first fit.
    let end = BASE + 8 * (MAX_EDGES as u64 + 1);
    let read = |address, buffer: &mut [u8], _| {
        let instruction: u32 = if address == end {
            0x39000020 // strb w0, [x1]
        } else {
            0x94000002 // bl pc+8
        };
        buffer[..4].copy_from_slice(&instruction.to_le_bytes());
        buffer[4..8].copy_from_slice(&0xd65f03c0u32.to_le_bytes()); // ret
        8
    };
    let calls = Arm32Calls::default();
    let mut evidence = Evidence::default();
    assert!(
        evidence
            .explore(&A64, None, &read, &calls, &returns, BASE)
            .is_none()
    );
    assert!(evidence.rows.is_empty());
    evidence
        .explore(&A64, None, &read, &calls, &returns, BASE + 8)
        .unwrap();
    let row = Row::from(evidence.rows[&(BASE + 8)]);
    assert_eq!(row.widths(&A64), 1);
    assert!(
        evidence
            .explore(&A64, None, &read, &calls, &returns, BASE)
            .is_none()
    );
    assert!(!evidence.rows.contains_key(&BASE));
}

fn forwards(caller: u32, callee: u32, slot: usize, param: u8) -> Edge {
    let mut args = [Held::default(); PARAMS];
    args[slot] = Held {
        may: 1 << param,
        ..Held::of(Source::Parameter(param))
    };
    Edge {
        caller,
        callee,
        args,
        held: 1 << slot,
        stacked: 0,
    }
}

#[test]
fn a_gap_is_not_a_read_even_when_the_callee_was_settled_first() {
    // A stores its first parameter as a byte and passes it to B. B passes
    // its second parameter in C's unused first register. No instruction
    // reads B's second parameter. It cannot imply a gap in B's first.
    let mut a = Row::NOTHING;
    a.stored = 1;
    a.low[0] = level(1);
    let b = Row::NOTHING;
    let mut c = Row::NOTHING;
    c.low[1] = WHOLE;
    let mut all = [a, b, c];
    solve(&mut all, &[forwards(0, 1, 0, 0), forwards(1, 2, 0, 1)], 3);
    let mut tail = [b, c];
    solve(&mut tail, &[forwards(0, 1, 0, 1)], 2);
    let mut first = [a, Settled::from(tail[0]).into()];
    solve(&mut first, &[forwards(0, 1, 0, 0)], 1);
    assert_eq!(first[0].widths(&ARM32), 1);
    assert_eq!(all[0].widths(&ARM32), first[0].widths(&ARM32));
}

#[test]
fn a_changed_return_address_is_not_forgotten_when_a_callee_also_changes_it() {
    let changed = Row {
        strays: true,
        ..Row::NOTHING
    };
    let mut rows = [Row::NOTHING, changed, changed];
    solve(&mut rows, &[forwards(1, 2, 0, 0), forwards(0, 1, 0, 0)], 3);
    assert!(!rows[0].whole);
    assert!(!rows[1].whole);
    assert!(Row::from(Settled::from(rows[1])).strays);
}

#[test]
fn a_width_follows_copies_and_calls_to_a_narrow_store() {
    COPIES.check(&[
        // The parameter waits in r4 for the second call.
        ("f", 0, 1),
        ("store", 0, 1),
        // A halfword, and a byte beside a test of one bit.
        ("own", 0, 2 | 1 << 2),
        // Code that extends a value was not given a narrow one, and a test
        // alone does not tell.
        ("extends", 0, 0),
        // A tail call.
        ("branch", 0, 1),
    ]);
}

#[test]
fn a_pointer_comes_up_from_the_callee_that_uses_it() {
    POINTERS.check(&[
        // Byte 0, a word, and one byte at a distance.
        ("f", 0x0107, 0),
        // The local rules read the body itself.
        ("uses", 0, 0),
        // An address that moved points elsewhere in the same object.
        ("moved", 4, 0),
        // Words here and bytes there, and a shifted number.
        ("mixed", 0, 0),
        // An index of a table, and an address indexed by a number.
        ("g", 0x0202, 0),
        // A loop to the entry is no call.
        ("waits", 0, 0),
        ("h", 1, 0),
        // No call enters `hidden`, and it lies past one that is called.
        ("jumps", 1, 0),
        // Words where the address allows it, and bytes elsewhere.
        ("copies", 1, 0),
    ]);
}

#[test]
fn the_frame_keeps_what_it_is_given() {
    SLOTS.check(&[
        ("f", 1, 0),
        // The address of the slot above r1 goes to the callee.
        ("given", 0, 1 << 2),
        // A push that makes room is no read. The callee may take it.
        ("pushed", 0, 1 << 2),
        ("stacked", 0, 0),
    ]);
}

#[test]
fn a_register_read_after_a_call_counts_if_the_callee_spares_it() {
    KEPT.check(&[
        ("spares", 0, 0),
        ("clears", 0, 1 << 2),
        // The callee returns its second argument, which is read, or leaves
        // it in r1, which is not.
        ("echoed", 0, 0),
        ("result", 0, 1 << 2),
        // The callee reads its second argument only.
        ("gap", 0, 1 << 2),
        ("loops", 0, 1),
        ("empty", 0, 0),
    ]);
}

#[test]
fn a_body_ends_at_a_call_that_does_not_return() {
    ENDS.check(&[
        // The next bytes are another function, or a word the body loads.
        ("fails", 0, 1),
        ("data", 0, 1),
        // Read as code before the end was clear.
        ("doubt", 0, 0),
        // The callee returns past a table at LR.
        ("helped", 0, 0),
        ("through", 0, 0),
        ("unknown", 0, 0),
    ]);
}

#[test]
fn a_body_ends_at_a_call_whose_name_says_it_does_not_return() {
    // Unnamed, the callee may return, and the store after the call is
    // read as the body's own.
    assert_eq!(NAMED.answers(&ARM32)[0], ("f", 0, 1 << 2));
    // The bytes after a call to `abort` belong to a function that only a
    // pointer reaches. They say nothing of the parameters of `f`.
    let abort = |target| target == 0x100c;
    assert_eq!(
        NAMED.answers_ending(&ARM32, &abort),
        [("f", 0, 0), ("abort", 0, 0)]
    );
}

#[test]
fn a_predicated_instruction_may_not_run() {
    PREDICATED.check(&[
        // Either of two parameters is stored.
        ("f", 0, 1 | 1 << 2),
        ("either", 0, 0),
        ("leaves", 0, 0),
        // Through the rows of the table, whose index is bounded or not.
        ("switch", 0, 1 << 4),
        ("open", 0, 0),
    ]);
}

#[test]
fn a32_code_reads_the_same_way() {
    A32.check(&[
        ("f", 0, 1 | 1 << 2),
        ("switch", 0, 0),
        ("list", 0, 0),
        ("when", 0, 1),
    ]);
}

#[test]
fn aarch64_code_reads_the_same_way() {
    // A byte store and a 32-bit sum, in the third and fourth parameters.
    let widths = 1 << 4 | 3 << 6;
    for isa in [&A64, &A64_APPLE] {
        WIDE.check_as(
            isa,
            &[
                // Bytes, and a word and a byte at a distance.
                ("f", 0x0103, widths),
                ("uses", 0, widths),
                // Through x19 and through the frame, whose narrow store is a
                // read of 32 bits.
                ("keeps", 0x0101, 0),
                ("spills", 0x0202, 3 << 4 | 3 << 6),
                ("jumps", 0x0103, widths),
                // An index of 32 bits is a number, and a scaled one too.
                ("g", 0x0105, 3 << 2),
                // Through the rows of a table, whose index is bounded or
                // not.
                ("switch", 0, 3 | 3 << 2),
                ("open", 0, 0),
            ],
        );
    }
    // Apple's callers extend a narrow argument, and no others need to.
    WIDE.check_as(&A64, &[("extends", 0, 1)]);
    WIDE.check_as(&A64_APPLE, &[("extends", 0, 3)]);
}

#[test]
fn a_known_prototype_is_a_callee_with_a_row() {
    LIBRARY.check_as(
        &A64,
        &[
            ("f", 0x0202, 0),
            // `memset(void *, int, size_t)`.
            ("fills", 1, 3 << 2),
            // Nothing runs on after `abort`.
            ("ends", 0, 1 << 2),
        ],
    );
}

/// A call made only where the parameter was found to be zero passes a null
/// pointer, or the number 0.
#[test]
fn a_parameter_that_is_zero_on_the_path_says_nothing() {
    NULLS.check(&[
        // Where it is not zero, it is the address.
        ("f", 1 << 2, 0),
        // Both paths meet before the call.
        ("joins", 1, 0),
        // The branch tests another register.
        ("sets", 1, 0),
    ]);
    // The call itself depends on the test.
    CALLED.check(&[("f", 1 << 1, 0)]);
    NULLS64.check_as(&A64, &[("f", 1 << 1, 0)]);
}

/// What a call leaves in the argument registers may come back in its result,
/// as far as the caller's code can tell.
#[test]
fn a_parameter_that_nothing_reads_has_no_width() {
    UNREAD.check_as(&A64, &[("f", 0, 0), ("g", 0, 3 << 2)]);
}

/// The general registers an instruction reads and writes, as it is lifted.
fn lifted(mode: Option<ArmMode>, bytes: &[u8]) -> Option<(BTreeSet<u8>, BTreeSet<u8>)> {
    fn visit(value: &serde_json::Value, reads: &mut BTreeSet<u8>) {
        let register = |value: &serde_json::Value| {
            let name = value.as_str()?;
            let number = name
                .strip_prefix("arm_r")
                .or_else(|| name.strip_prefix('x'))?;
            number.parse::<u8>().ok()
        };
        match value {
            serde_json::Value::Object(fields) => {
                for (_, field) in fields {
                    reads.extend(register(field));
                    visit(field, reads);
                }
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    visit(value, reads);
                }
            }
            _ => {}
        }
    }
    let lifted = match mode {
        Some(mode) => crate::ir::arm32_instruction(mode, bytes, BASE)?,
        None => crate::ir::aarch64_instruction(u32::from_le_bytes(bytes.try_into().ok()?), BASE)?,
    };
    if lifted.status != LiftStatus::Exact {
        return None;
    }
    let (mut reads, mut writes) = (BTreeSet::new(), BTreeSet::new());
    for effect in &lifted.effects {
        let mut effect = serde_json::to_value(effect).unwrap();
        let fields = effect.as_object_mut().unwrap();
        // CAS reads the register it then writes.
        if let Some(compare) = fields.get("compare") {
            visit(compare, &mut writes);
        }
        for field in ["destination", "status"] {
            let Some(written) = fields.remove(field) else {
                continue;
            };
            // A register, or a place in memory whose address is read.
            let memory = written["kind"] == "memory";
            visit(&written, if memory { &mut reads } else { &mut writes });
        }
        visit(&effect, &mut reads);
    }
    Some((reads, writes))
}

/// Compares what the walk of one instruction set reads and writes with what
/// the lifter does, one register at a time.
struct Comparison {
    isa: &'static Isa,
    /// The instructions the walk does not know, the registers looked at and
    /// those read in vain.
    seen: [usize; 3],
    failures: Vec<(&'static str, String)>,
    unknown: Vec<String>,
}

impl Comparison {
    fn of(isa: &'static Isa) -> Self {
        Self {
            isa,
            seen: [0; 3],
            failures: Vec::new(),
            unknown: Vec::new(),
        }
    }

    /// Whether the lifter knows the instruction exactly.
    fn add(&mut self, mode: ArmMode, bytes: &[u8]) -> bool {
        let wide = self.isa.word == 8;
        let Some((reads, writes)) = lifted((!wide).then_some(mode), bytes) else {
            return false;
        };
        let read = |address: u64, buffer: &mut [u8], _| {
            let mut code = [0u8; 256];
            code[..bytes.len()].copy_from_slice(bytes);
            let from = (address.wrapping_sub(BASE) as usize).min(code.len());
            let len = (code.len() - from).min(buffer.len());
            buffer[..len].copy_from_slice(&code[from..from + len]);
            len
        };
        let mut prototypes = HashMap::default();
        for reg in (0..self.isa.sp)
            .filter(|&reg| wide || reg != 13)
            .chain([self.isa.link])
        {
            let mut walk = Walk {
                isa: self.isa,
                callees: None,
                prototypes: &mut prototypes,
                ends: (&returns, &mut HashMap::default()),
                called: &Arm32Calls::default(),
                end: u64::MAX,
                code: Code {
                    read: &read,
                    at: 0,
                    len: 0,
                    bytes: [0; WINDOW],
                },
                state: State::default(),
                row: Row::NOTHING,
                calls: Vec::new(),
                conditional: false,
                literals: SmallVec::new(),
                lowest: u64::MAX,
                compared: None,
                bound: None,
                split: None,
                table: None,
                known: SmallVec::new(),
            };
            walk.state.put(self.isa.sp, Held::of(Source::Frame(0)));
            let held = Held {
                value: Source::Parameter(0),
                may: 1,
                ..Held::default()
            };
            walk.state.put(reg, held);
            let Some(step) = walk.step(BASE, mode) else {
                self.seen[0] += 1;
                self.unknown.push(format!("{mode:?} {bytes:02x?}"));
                return true;
            };
            // `linked` looks at the link register, and a return ends the
            // body.
            if reg == self.isa.link && step.flow == Flow::Return {
                continue;
            }
            self.seen[1] += 1;
            // A register keeps the parameter, or a 64-bit copy its value.
            let has = |walk: &Walk<'_>, reg: u8| {
                let held = walk.get(reg);
                held.may != 0 || held.value == Source::Parameter(0)
            };
            let others = (0..REGISTERS as u8).filter(|&other| other != reg);
            let moved = others.into_iter().any(|other| has(&walk, other));
            let kept = has(&walk, reg);
            // A move of a register to itself.
            let same = kept && reads.contains(&reg) && writes.contains(&reg);
            let read = walk.row.low[0] != 0 || moved || !walk.state.slots.is_empty() || same;
            let wrong = if !read && reads.contains(&reg) {
                "not read"
            } else if !kept && !writes.contains(&reg) {
                "forgotten"
            } else if kept && !same && !walk.conditional && writes.contains(&reg) {
                "not written"
            } else {
                ""
            };
            if !wrong.is_empty() {
                let text = format!("{mode:?} {bytes:02x?} r{reg} {reads:?} {writes:?}");
                self.failures.push((wrong, text));
            }
            self.seen[2] += usize::from(read && !reads.contains(&reg));
        }
        true
    }

    /// The walk misses no register the lifter reads, and forgets none that
    /// the lifter does not write.
    fn agree(&self) {
        let failures = &self.failures;
        let shown: Vec<_> = failures.iter().step_by(failures.len() / 40 + 1).collect();
        assert!(failures.is_empty(), "{} {shown:#?}", failures.len());
    }
}

/// The same numbers in every run.
fn random() -> impl FnMut() -> u32 {
    let mut random = 0x2545_f491_4f6c_dd1du64;
    move || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 16) as u32
    }
}

#[test]
fn the_walk_reads_and_writes_what_the_arm32_lifter_does() {
    let mut comparison = Comparison::of(&ARM32);
    // The instructions compared: T16, T32 and A32.
    let mut compared = [0usize; 3];
    for half in 0..0xe800u16 {
        compared[0] += usize::from(comparison.add(ArmMode::Thumb, &half.to_le_bytes()));
    }
    let mut next = random();
    for first in 0xe800..=0xffffu16 {
        for _ in 0..48 {
            let [a, b] = first.to_le_bytes();
            let [c, d] = (next() as u16).to_le_bytes();
            compared[1] += usize::from(comparison.add(ArmMode::Thumb, &[a, b, c, d]));
        }
    }
    for _ in 0..300_000 {
        // Half of the words run on every condition.
        let word = next();
        let word = if word & 1 << 27 != 0 {
            word & 0x0fff_ffff | 0xe000_0000
        } else {
            word
        };
        compared[2] += usize::from(comparison.add(ArmMode::Arm, &word.to_le_bytes()));
    }
    comparison.agree();
    // The walk knows all of them, and reads no register in vain.
    assert_eq!([comparison.seen[0], comparison.seen[2]], [0, 0]);
    assert!(compared.iter().all(|&count| count > 20_000), "{compared:?}");
}

#[test]
fn the_walk_reads_and_writes_what_the_aarch64_lifter_does() {
    let mut comparison = Comparison::of(&A64);
    let mut next = random();
    let mut compared = 0usize;
    for _ in 0..900_000 {
        compared += usize::from(comparison.add(ArmMode::Arm, &next().to_le_bytes()));
    }
    comparison.agree();
    let unknown = &comparison.unknown;
    let shown: Vec<_> = unknown.iter().step_by(unknown.len() / 40 + 1).collect();
    assert!(unknown.is_empty(), "{} {shown:#?}", unknown.len());
    assert!(compared > 100_000, "{compared}");
    assert!(
        comparison.seen[2] * 50 < comparison.seen[1],
        "{:?}",
        comparison.seen
    );
}

/// ```text
/// f: push {r4, lr}
///    mov r4, r0
///    bl leaf
///    mov r0, r4
///    bl store
///    pop {r4, pc}
/// leaf: movs r1, #0
///    movs r0, #1
///    bx lr
/// store: mov.w r3, #0x20000000
///    strb r0, [r3]
///    bx lr
/// own: mov.w r3, #0x20000000
///    strh r0, [r3]
///    tst r0, #4
///    bne 1f
///    strb r1, [r3, #2]
/// 1: bx lr
/// extends: mov.w r3, #0x20000000
///    uxtb r0, r0
///    strb r0, [r3]
///    tst r1, #4
///    bx lr
/// branch: cmp r1, #3
///    beq 2f
///    b store
/// 2: bx lr
/// ```
const COPIES: Fixture = Fixture {
    thumb: true,
    starts: &[
        ("f", 0x1000),
        ("leaf", 0x1010),
        ("store", 0x1016),
        ("own", 0x101e),
        ("extends", 0x102e),
        ("branch", 0x103c),
    ],
    code: &[
        0x10, 0xb5, 0x04, 0x46, 0x00, 0xf0, 0x04, 0xf8, 0x20, 0x46, 0x00, 0xf0, 0x04, 0xf8, 0x10,
        0xbd, 0x00, 0x21, 0x01, 0x20, 0x70, 0x47, 0x4f, 0xf0, 0x00, 0x53, 0x18, 0x70, 0x70, 0x47,
        0x4f, 0xf0, 0x00, 0x53, 0x18, 0x80, 0x10, 0xf0, 0x04, 0x0f, 0x00, 0xd1, 0x99, 0x70, 0x70,
        0x47, 0x4f, 0xf0, 0x00, 0x53, 0xc0, 0xb2, 0x18, 0x70, 0x11, 0xf0, 0x04, 0x0f, 0x70, 0x47,
        0x03, 0x29, 0x00, 0xd0, 0xe9, 0xe7, 0x70, 0x47,
    ],
};

/// ```text
/// f: push {r3, lr}
///    bl uses
///    pop {r3, pc}
/// uses: ldrb r3, [r0]
///    ldr r3, [r1, #4]
///    ldrb r3, [r2, #5]
///    bx lr
/// moved: push {r4, lr}
///    adds r0, #4
///    adds r1, #8
///    bl uses
///    pop {r4, pc}
/// mixed: push {r4, lr}
///    ldr r4, [r0]
///    lsls r2, r1, #2
///    bl uses
///    pop {r4, pc}
/// index: mov.w r3, #0x20000000
///    ldrb r2, [r3, r0]
///    ldrb r2, [r1, r2]
///    bx lr
/// g: push {r4, lr}
///    bl index
///    pop {r4, pc}
/// waits: ldr r3, [r0]
///    cmp r3, #0
///    beq waits
///    bx lr
/// h: push {r4, lr}
///    bl waits
///    bl last
///    pop {r4, pc}
/// jumps: b hidden
/// last: bx lr
/// hidden: ldr r3, [r0]
///    bx lr
/// copies: push {r4, lr}
///    bl memory
///    pop {r4, pc}
/// memory: tst r0, #3
///    ite eq
///    ldreq r3, [r0]
///    ldrbne r3, [r0]
///    bx lr
/// ```
const POINTERS: Fixture = Fixture {
    thumb: true,
    starts: &[
        ("f", 0x1000),
        ("uses", 0x1008),
        ("moved", 0x1010),
        ("mixed", 0x101c),
        ("index", 0x1028),
        ("g", 0x1032),
        ("waits", 0x103a),
        ("h", 0x1042),
        ("jumps", 0x104e),
        ("last", 0x1050),
        ("hidden", 0x1052),
        ("copies", 0x1056),
        ("memory", 0x105e),
    ],
    code: &[
        0x08, 0xb5, 0x00, 0xf0, 0x01, 0xf8, 0x08, 0xbd, 0x03, 0x78, 0x4b, 0x68, 0x53, 0x79, 0x70,
        0x47, 0x10, 0xb5, 0x04, 0x30, 0x08, 0x31, 0xff, 0xf7, 0xf7, 0xff, 0x10, 0xbd, 0x10, 0xb5,
        0x04, 0x68, 0x8a, 0x00, 0xff, 0xf7, 0xf1, 0xff, 0x10, 0xbd, 0x4f, 0xf0, 0x00, 0x53, 0x1a,
        0x5c, 0x8a, 0x5c, 0x70, 0x47, 0x10, 0xb5, 0xff, 0xf7, 0xf8, 0xff, 0x10, 0xbd, 0x03, 0x68,
        0x00, 0x2b, 0xfc, 0xd0, 0x70, 0x47, 0x10, 0xb5, 0xff, 0xf7, 0xf9, 0xff, 0x00, 0xf0, 0x02,
        0xf8, 0x10, 0xbd, 0x00, 0xe0, 0x70, 0x47, 0x03, 0x68, 0x70, 0x47, 0x10, 0xb5, 0x00, 0xf0,
        0x01, 0xf8, 0x10, 0xbd, 0x10, 0xf0, 0x03, 0x0f, 0x0c, 0xbf, 0x03, 0x68, 0x03, 0x78, 0x70,
        0x47, 0x00, 0xbf,
    ],
};

/// ```text
/// f: push {r7, lr}
///    sub sp, #8
///    add r7, sp, #0
///    str r0, [r7, #4]
///    str r1, [r7, #0]
///    ldr r0, [r7, #4]
///    bl uses
///    adds r7, #8
///    mov sp, r7
///    pop {r7, pc}
/// uses: ldr r3, [r0]
///    bx lr
/// given: push {r0, r1, r2, lr}
///    mov.w r3, #0x20000000
///    strb r1, [r3]
///    add r0, sp, #8
///    bl uses
///    add sp, #12
///    pop {pc}
/// pushed: push {r1, lr}
///    mov.w r3, #0x20000000
///    strb r1, [r3]
///    bl leaf
///    pop {r1, pc}
/// stacked: push {r1, lr}
///    mov.w r3, #0x20000000
///    strb r1, [r3]
///    bl takes
///    pop {r1, pc}
/// leaf: movs r0, #1
///    bx lr
/// takes: ldr r0, [sp]
///    bx lr
/// ```
const SLOTS: Fixture = Fixture {
    thumb: true,
    starts: &[
        ("f", 0x1000),
        ("uses", 0x1016),
        ("given", 0x101a),
        ("pushed", 0x102c),
        ("stacked", 0x103a),
        ("leaf", 0x1048),
        ("takes", 0x104c),
    ],
    code: &[
        0x80, 0xb5, 0x82, 0xb0, 0x00, 0xaf, 0x78, 0x60, 0x39, 0x60, 0x78, 0x68, 0x00, 0xf0, 0x03,
        0xf8, 0x08, 0x37, 0xbd, 0x46, 0x80, 0xbd, 0x03, 0x68, 0x70, 0x47, 0x07, 0xb5, 0x4f, 0xf0,
        0x00, 0x53, 0x19, 0x70, 0x02, 0xa8, 0xff, 0xf7, 0xf7, 0xff, 0x03, 0xb0, 0x00, 0xbd, 0x02,
        0xb5, 0x4f, 0xf0, 0x00, 0x53, 0x19, 0x70, 0x00, 0xf0, 0x08, 0xf8, 0x02, 0xbd, 0x02, 0xb5,
        0x4f, 0xf0, 0x00, 0x53, 0x19, 0x70, 0x00, 0xf0, 0x03, 0xf8, 0x02, 0xbd, 0x01, 0x20, 0x70,
        0x47, 0x00, 0x98, 0x70, 0x47,
    ],
};

/// ```text
/// spares: push {r4, lr}
///    mov.w r4, #0x20000000
///    strb r1, [r4]
///    bl leaf
///    str r1, [r4, #4]
///    pop {r4, pc}
/// clears: push {r4, lr}
///    mov.w r4, #0x20000000
///    strb r1, [r4]
///    bl writes
///    str r1, [r4, #4]
///    pop {r4, pc}
/// leaf: movs r0, #1
///    bx lr
/// writes: movs r1, #1
///    bx lr
/// echo: mov r0, r1
///    bx lr
/// echoed: push {r4, lr}
///    mov.w r4, #0x20000000
///    strb r1, [r4]
///    bl echo
///    str r0, [r4, #4]
///    pop {r4, pc}
/// result: push {r4, lr}
///    mov.w r4, #0x20000000
///    strb r1, [r4]
///    bl leaf
///    str r0, [r4, #4]
///    pop {r4, pc}
/// gap: push {r4, lr}
///    mov.w r4, #0x20000000
///    strb r0, [r4]
///    strb r1, [r4]
///    bl second
///    pop {r4, pc}
/// second: mov.w r3, #0x20000000
///    strb r1, [r3]
///    bx lr
/// loops: mov.w r3, #0x20000000
///    strb r0, [r3]
///    push {r4, lr}
///    bl loops
///    pop {r4, pc}
/// empty: push {r4, lr}
///    bl empty
///    pop {r4, pc}
/// ```
const KEPT: Fixture = Fixture {
    thumb: true,
    starts: &[
        ("spares", 0x1000),
        ("clears", 0x1010),
        ("leaf", 0x1020),
        ("writes", 0x1024),
        ("echo", 0x1028),
        ("echoed", 0x102c),
        ("result", 0x103c),
        ("gap", 0x104c),
        ("second", 0x105c),
        ("loops", 0x1064),
        ("empty", 0x1072),
    ],
    code: &[
        0x10, 0xb5, 0x4f, 0xf0, 0x00, 0x54, 0x21, 0x70, 0x00, 0xf0, 0x0a, 0xf8, 0x61, 0x60, 0x10,
        0xbd, 0x10, 0xb5, 0x4f, 0xf0, 0x00, 0x54, 0x21, 0x70, 0x00, 0xf0, 0x04, 0xf8, 0x61, 0x60,
        0x10, 0xbd, 0x01, 0x20, 0x70, 0x47, 0x01, 0x21, 0x70, 0x47, 0x08, 0x46, 0x70, 0x47, 0x10,
        0xb5, 0x4f, 0xf0, 0x00, 0x54, 0x21, 0x70, 0xff, 0xf7, 0xf8, 0xff, 0x60, 0x60, 0x10, 0xbd,
        0x10, 0xb5, 0x4f, 0xf0, 0x00, 0x54, 0x21, 0x70, 0xff, 0xf7, 0xec, 0xff, 0x60, 0x60, 0x10,
        0xbd, 0x10, 0xb5, 0x4f, 0xf0, 0x00, 0x54, 0x20, 0x70, 0x21, 0x70, 0x00, 0xf0, 0x01, 0xf8,
        0x10, 0xbd, 0x4f, 0xf0, 0x00, 0x53, 0x19, 0x70, 0x70, 0x47, 0x4f, 0xf0, 0x00, 0x53, 0x18,
        0x70, 0x10, 0xb5, 0xff, 0xf7, 0xfa, 0xff, 0x10, 0xbd, 0x10, 0xb5, 0xff, 0xf7, 0xfd, 0xff,
        0x10, 0xbd, 0x00, 0xbf,
    ],
};

/// ```text
/// fails: push {r4, lr}
///    mov r4, r1
///    mov.w r3, #0x20000000
///    strb r0, [r3]
///    bl stops
/// next: str r4, [r4]
///    bx lr
/// data: push {r4, lr}
///    ldr r3, 3f
///    strb r0, [r3]
///    bl stops
/// 3: .word 0x20000000
/// doubt: push {r4, lr}
///    ldr r3, 3f
///    strb r0, [r3]
///    bl stops
///    nop
///    .align 2
/// 3: .word 0x20000000
/// stops: b stops
/// calls: push {r4, lr}
///    bl next
///    bl table
///    bl through
///    pop {r4, pc}
/// table: push {r1}
///    mov r1, lr
///    ldrb r1, [r1, r0]
///    add lr, r1
///    pop {r1}
///    bx lr
/// helped: push {r4, lr}
///    mov.w r3, #0x20000000
///    strb r1, [r3]
///    bl table
///    pop {r4, pc}
/// through: mov.w r3, #0x20000000
///    strb r1, [r3]
///    ldr r3, [r3]
///    blx r3
///    bx lr
/// unknown: mov.w r3, #0x20000000
///    strb r0, [r3]
///    ldrexd r2, r3, [r3]
///    bx lr
/// ```
const ENDS: Fixture = Fixture {
    thumb: true,
    starts: &[
        ("fails", 0x1000),
        ("next", 0x100e),
        ("data", 0x1012),
        ("doubt", 0x1020),
        ("stops", 0x1030),
        ("calls", 0x1032),
        ("table", 0x1042),
        ("helped", 0x104e),
        ("through", 0x105c),
        ("unknown", 0x1068),
    ],
    code: &[
        0x10, 0xb5, 0x0c, 0x46, 0x4f, 0xf0, 0x00, 0x53, 0x18, 0x70, 0x00, 0xf0, 0x11, 0xf8, 0x24,
        0x60, 0x70, 0x47, 0x10, 0xb5, 0x01, 0x4b, 0x18, 0x70, 0x00, 0xf0, 0x0a, 0xf8, 0x00, 0x00,
        0x00, 0x20, 0x10, 0xb5, 0x02, 0x4b, 0x18, 0x70, 0x00, 0xf0, 0x03, 0xf8, 0x00, 0xbf, 0x00,
        0x00, 0x00, 0x20, 0xfe, 0xe7, 0x10, 0xb5, 0xff, 0xf7, 0xeb, 0xff, 0x00, 0xf0, 0x03, 0xf8,
        0x00, 0xf0, 0x0e, 0xf8, 0x10, 0xbd, 0x02, 0xb4, 0x71, 0x46, 0x09, 0x5c, 0x8e, 0x44, 0x02,
        0xbc, 0x70, 0x47, 0x10, 0xb5, 0x4f, 0xf0, 0x00, 0x53, 0x19, 0x70, 0xff, 0xf7, 0xf4, 0xff,
        0x10, 0xbd, 0x4f, 0xf0, 0x00, 0x53, 0x19, 0x70, 0x1b, 0x68, 0x98, 0x47, 0x70, 0x47, 0x4f,
        0xf0, 0x00, 0x53, 0x18, 0x70, 0xd3, 0xe8, 0x7f, 0x23, 0x70, 0x47,
    ],
};

/// ```text
/// f: push {r4, lr}
///    mov r4, r1
///    bl abort
/// hidden: strb r4, [r3]
///    bx lr
/// abort: b abort
/// ```
const NAMED: Fixture = Fixture {
    thumb: true,
    starts: &[("f", 0x1000), ("abort", 0x100c)],
    code: &[
        0x10, 0xb5, 0x0c, 0x46, 0x00, 0xf0, 0x02, 0xf8, 0x1c, 0x70, 0x70, 0x47, 0xfe, 0xe7,
    ],
};

/// ```text
/// f: mov.w r3, #0x20000000
///    cmp r2, #0
///    it eq
///    moveq r0, r1
///    strb r0, [r3]
///    bx lr
/// either: mov.w r3, #0x20000000
///    cmp r2, #0
///    ite eq
///    strbeq r0, [r3]
///    strne r0, [r3]
///    bx lr
/// leaves: mov.w r3, #0x20000000
///    strb r0, [r3]
///    cmp r2, #0
///    it eq
///    bxeq lr
///    str r0, [r3]
///    bx lr
/// switch: cmp r0, #2
///    bhi 4f
///    mov.w r3, #0x20000000
///    strb r1, [r3]
///    tbb [pc, r0]
/// 5: .byte (6f-5b)/2, (7f-5b)/2, (4f-5b)/2, 0
/// 6: strb r2, [r3]
///    bx lr
/// 7: str r1, [r3]
/// 4: bx lr
/// open: mov.w r3, #0x20000000
///    strb r1, [r3]
///    tbb [pc, r0]
///    .short 0
/// ```
const PREDICATED: Fixture = Fixture {
    thumb: true,
    starts: &[
        ("f", 0x1000),
        ("either", 0x100e),
        ("leaves", 0x101c),
        ("switch", 0x102c),
        ("open", 0x1046),
    ],
    code: &[
        0x4f, 0xf0, 0x00, 0x53, 0x00, 0x2a, 0x08, 0xbf, 0x08, 0x46, 0x18, 0x70, 0x70, 0x47, 0x4f,
        0xf0, 0x00, 0x53, 0x00, 0x2a, 0x0c, 0xbf, 0x18, 0x70, 0x18, 0x60, 0x70, 0x47, 0x4f, 0xf0,
        0x00, 0x53, 0x18, 0x70, 0x00, 0x2a, 0x08, 0xbf, 0x70, 0x47, 0x18, 0x60, 0x70, 0x47, 0x02,
        0x28, 0x09, 0xd8, 0x4f, 0xf0, 0x00, 0x53, 0x19, 0x70, 0xdf, 0xe8, 0x00, 0xf0, 0x02, 0x04,
        0x05, 0x00, 0x1a, 0x70, 0x70, 0x47, 0x19, 0x60, 0x70, 0x47, 0x4f, 0xf0, 0x00, 0x53, 0x19,
        0x70, 0xdf, 0xe8, 0x00, 0xf0, 0x00, 0x00, 0x00, 0xbf,
    ],
};

/// ```text
/// f: push {r4, lr}
///    mov r4, r1
///    bl store
///    mov r0, r4
///    bl store
///    pop {r4, pc}
/// store: mov r3, #0x20000000
///    strb r0, [r3]
///    bx lr
/// switch: mov r3, #0x20000000
///    strb r1, [r3]
///    cmp r0, #1
///    ldrls pc, [pc, r0, lsl #2]
///    b 8f
///    .word 9f, 8f
/// 9: str r1, [r3]
/// 8: bx lr
/// list: mov r3, #0x20000000
///    strb r1, [r3]
///    cmp r0, #1
///    addls pc, pc, r0, lsl #2
///    b 8b
///    b 8b
///    b 9b
/// when: mov r3, #0x20000000
///    strb r0, [r3]
///    cmp r1, #0
///    bxeq lr
///    strne r2, [r3]
///    popne {r4, pc}
///    uxtb r2, r2
///    bx lr
/// ```
const A32: Fixture = Fixture {
    thumb: false,
    starts: &[
        ("f", 0x1000),
        ("store", 0x1018),
        ("switch", 0x1024),
        ("list", 0x1048),
        ("when", 0x1064),
    ],
    code: &[
        0x10, 0x40, 0x2d, 0xe9, 0x01, 0x40, 0xa0, 0xe1, 0x02, 0x00, 0x00, 0xeb, 0x04, 0x00, 0xa0,
        0xe1, 0x00, 0x00, 0x00, 0xeb, 0x10, 0x80, 0xbd, 0xe8, 0x02, 0x32, 0xa0, 0xe3, 0x00, 0x00,
        0xc3, 0xe5, 0x1e, 0xff, 0x2f, 0xe1, 0x02, 0x32, 0xa0, 0xe3, 0x00, 0x10, 0xc3, 0xe5, 0x01,
        0x00, 0x50, 0xe3, 0x00, 0xf1, 0x9f, 0x97, 0x02, 0x00, 0x00, 0xea, 0x40, 0x10, 0x00, 0x00,
        0x44, 0x10, 0x00, 0x00, 0x00, 0x10, 0x83, 0xe5, 0x1e, 0xff, 0x2f, 0xe1, 0x02, 0x32, 0xa0,
        0xe3, 0x00, 0x10, 0xc3, 0xe5, 0x01, 0x00, 0x50, 0xe3, 0x00, 0xf1, 0x8f, 0x90, 0xf9, 0xff,
        0xff, 0xea, 0xf8, 0xff, 0xff, 0xea, 0xf6, 0xff, 0xff, 0xea, 0x02, 0x32, 0xa0, 0xe3, 0x00,
        0x00, 0xc3, 0xe5, 0x00, 0x00, 0x51, 0xe3, 0x1e, 0xff, 0x2f, 0x01, 0x00, 0x20, 0x83, 0x15,
        0x10, 0x80, 0xbd, 0x18, 0x72, 0x20, 0xef, 0xe6, 0x1e, 0xff, 0x2f, 0xe1,
    ],
};

/// ```text
/// f: stp x29, x30, [sp, #-16]!
///    mov x29, sp
///    bl uses
///    ldp x29, x30, [sp], #16
///    ret
/// uses: ldrb w8, [x0]
///    ldr x9, [x1, #8]
///    strb w2, [x1, #8]
///    add w10, w3, #1
///    str x4, [x1]
///    ret
/// keeps: stp x29, x30, [sp, #-32]!
///    str x19, [sp, #16]
///    mov x19, x0
///    bl nothing
///    mov x0, x19
///    bl uses
///    ldr x19, [sp, #16]
///    ldp x29, x30, [sp], #32
///    ret
/// spills: sub sp, sp, #32
///    stp x29, x30, [sp, #16]
///    str x1, [sp, #8]
///    str w2, [sp, #4]
///    ldr x0, [sp, #8]
///    mov x1, #0
///    bl uses
///    ldp x29, x30, [sp, #16]
///    add sp, sp, #32
///    ret
/// jumps: b uses
/// nothing: mov x0, #0
///    ret
/// extends: and w8, w0, #0xff
///    cmp w8, #3
///    cset w0, eq
///    ret
/// indexes: ldrb w8, [x0, w1, uxtw]
///    ldr x9, [x2, x3, lsl #3]
///    ret
/// g: stp x29, x30, [sp, #-16]!
///    bl indexes
///    ldp x29, x30, [sp], #16
///    ret
/// switch: cmp w1, #2
///    b.hi 3f
///    adr x9, 1f
///    adr x10, 2f
///    ldrb w11, [x9, w1, uxtw]
///    add x10, x10, x11, lsl #2
///    br x10
/// 1: .byte 0, 2, 3, 0
/// 2: strb w0, [x2]
///    ret
///    str w0, [x2]
/// 3: ret
/// open: adr x9, 1b
///    ldrb w11, [x9, w1, uxtw]
///    add x10, x9, x11, lsl #2
///    br x10
/// ```
const WIDE: Fixture = Fixture {
    thumb: false,
    starts: &[
        ("f", 0x1000),
        ("uses", 0x1014),
        ("keeps", 0x102c),
        ("spills", 0x1050),
        ("jumps", 0x1078),
        ("nothing", 0x107c),
        ("extends", 0x1084),
        ("indexes", 0x1094),
        ("g", 0x10a0),
        ("switch", 0x10b0),
        ("open", 0x10e0),
    ],
    code: &[
        0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0x03, 0x00, 0x00, 0x94, 0xfd, 0x7b, 0xc1,
        0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0x08, 0x00, 0x40, 0x39, 0x29, 0x04, 0x40, 0xf9, 0x22, 0x20,
        0x00, 0x39, 0x6a, 0x04, 0x00, 0x11, 0x24, 0x00, 0x00, 0xf9, 0xc0, 0x03, 0x5f, 0xd6, 0xfd,
        0x7b, 0xbe, 0xa9, 0xf3, 0x0b, 0x00, 0xf9, 0xf3, 0x03, 0x00, 0xaa, 0x11, 0x00, 0x00, 0x94,
        0xe0, 0x03, 0x13, 0xaa, 0xf5, 0xff, 0xff, 0x97, 0xf3, 0x0b, 0x40, 0xf9, 0xfd, 0x7b, 0xc2,
        0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0xff, 0x83, 0x00, 0xd1, 0xfd, 0x7b, 0x01, 0xa9, 0xe1, 0x07,
        0x00, 0xf9, 0xe2, 0x07, 0x00, 0xb9, 0xe0, 0x07, 0x40, 0xf9, 0x01, 0x00, 0x80, 0xd2, 0xeb,
        0xff, 0xff, 0x97, 0xfd, 0x7b, 0x41, 0xa9, 0xff, 0x83, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6,
        0xe7, 0xff, 0xff, 0x17, 0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6, 0x08, 0x1c, 0x00,
        0x12, 0x1f, 0x0d, 0x00, 0x71, 0xe0, 0x17, 0x9f, 0x1a, 0xc0, 0x03, 0x5f, 0xd6, 0x08, 0x48,
        0x61, 0x38, 0x49, 0x78, 0x63, 0xf8, 0xc0, 0x03, 0x5f, 0xd6, 0xfd, 0x7b, 0xbf, 0xa9, 0xfc,
        0xff, 0xff, 0x97, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0x3f, 0x08, 0x00, 0x71,
        0x48, 0x01, 0x00, 0x54, 0xa9, 0x00, 0x00, 0x10, 0xaa, 0x00, 0x00, 0x10, 0x2b, 0x49, 0x61,
        0x38, 0x4a, 0x09, 0x0b, 0x8b, 0x40, 0x01, 0x1f, 0xd6, 0x00, 0x02, 0x03, 0x00, 0x40, 0x00,
        0x00, 0x39, 0xc0, 0x03, 0x5f, 0xd6, 0x40, 0x00, 0x00, 0xb9, 0xc0, 0x03, 0x5f, 0xd6, 0x69,
        0xff, 0xff, 0x10, 0x2b, 0x49, 0x61, 0x38, 0x2a, 0x09, 0x0b, 0x8b, 0x40, 0x01, 0x1f, 0xd6,
    ],
};

/// ```text
/// f: stp x29, x30, [sp, #-16]!
///    mov x0, x1
///    bl strlen
///    ldp x29, x30, [sp], #16
///    ret
/// fills: stp x29, x30, [sp, #-16]!
///    bl memset
///    ldp x29, x30, [sp], #16
///    ret
/// ends: stp x29, x30, [sp, #-16]!
///    mov x19, x0
///    strb w1, [x2]
///    bl abort
///    str x19, [x19]
///    str x1, [x2]
/// strlen: ret
/// memset: ret
/// abort: ret
/// ```
const LIBRARY: Fixture = Fixture {
    thumb: false,
    starts: &[
        ("f", 0x1000),
        ("fills", 0x1014),
        ("ends", 0x1024),
        ("strlen", 0x103c),
        ("memset", 0x1040),
        ("abort", 0x1044),
    ],
    code: &[
        0xfd, 0x7b, 0xbf, 0xa9, 0xe0, 0x03, 0x01, 0xaa, 0x0d, 0x00, 0x00, 0x94, 0xfd, 0x7b, 0xc1,
        0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0xfd, 0x7b, 0xbf, 0xa9, 0x0a, 0x00, 0x00, 0x94, 0xfd, 0x7b,
        0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0xfd, 0x7b, 0xbf, 0xa9, 0xf3, 0x03, 0x00, 0xaa, 0x41,
        0x00, 0x00, 0x39, 0x05, 0x00, 0x00, 0x94, 0x73, 0x02, 0x00, 0xf9, 0x41, 0x00, 0x00, 0xf9,
        0xc0, 0x03, 0x5f, 0xd6, 0xc0, 0x03, 0x5f, 0xd6, 0xc0, 0x03, 0x5f, 0xd6,
    ],
};

/// ```text
/// f: push {r4, r5, r6, lr}
///    mov r4, r0
///    mov r5, r1
///    mov r6, r2
///    cbnz r0, 1f
///    mov r0, r4
///    bl uses
/// 1: cmp r5, #0
///    bne 2f
///    mov r0, r5
///    bl uses
/// 2: cbz r6, 3f
///    mov r0, r6
///    bl uses
/// 3: pop {r4, r5, r6, pc}
/// joins: push {r4, lr}
///    mov r4, r0
///    cbnz r0, 1f
///    bl nothing
/// 1: mov r0, r4
///    bl uses
///    pop {r4, pc}
/// sets: cmp r0, #0
///    movs r3, #1
///    bne 1f
///    b uses
/// 1: bx lr
/// uses: ldr r3, [r0]
///    bx lr
/// nothing: movs r0, #0
///    bx lr
///    bl sets
/// ```
const NULLS: Fixture = Fixture {
    thumb: true,
    starts: &[
        ("f", 0x1000),
        ("joins", 0x1024),
        ("sets", 0x1036),
        ("uses", 0x1040),
        ("nothing", 0x1044),
    ],
    code: &[
        0x70, 0xb5, 0x04, 0x46, 0x0d, 0x46, 0x16, 0x46, 0x10, 0xb9, 0x20, 0x46, 0x00, 0xf0, 0x18,
        0xf8, 0x00, 0x2d, 0x02, 0xd1, 0x28, 0x46, 0x00, 0xf0, 0x13, 0xf8, 0x16, 0xb1, 0x30, 0x46,
        0x00, 0xf0, 0x0f, 0xf8, 0x70, 0xbd, 0x10, 0xb5, 0x04, 0x46, 0x08, 0xb9, 0x00, 0xf0, 0x0b,
        0xf8, 0x20, 0x46, 0x00, 0xf0, 0x06, 0xf8, 0x10, 0xbd, 0x00, 0x28, 0x01, 0x23, 0x00, 0xd1,
        0x00, 0xe0, 0x70, 0x47, 0x03, 0x68, 0x70, 0x47, 0x00, 0x20, 0x70, 0x47, 0xff, 0xf7, 0xf5,
        0xff,
    ],
};

/// ```text
/// f: push {r4, lr}
///    mov r4, r1
///    cmp r0, #0
///    bleq uses
///    cmp r4, #0
///    mov r0, r4
///    blne uses
///    pop {r4, pc}
/// uses: ldr r3, [r0]
///    bx lr
/// ```
const CALLED: Fixture = Fixture {
    thumb: false,
    starts: &[("f", 0x1000), ("uses", 0x1020)],
    code: &[
        0x10, 0x40, 0x2d, 0xe9, 0x01, 0x40, 0xa0, 0xe1, 0x00, 0x00, 0x50, 0xe3, 0x03, 0x00, 0x00,
        0x0b, 0x00, 0x00, 0x54, 0xe3, 0x04, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0x00, 0x1b, 0x10, 0x80,
        0xbd, 0xe8, 0x00, 0x30, 0x90, 0xe5, 0x1e, 0xff, 0x2f, 0xe1,
    ],
};

/// ```text
/// f: stp x29, x30, [sp, #-32]!
///    stp x19, x20, [sp, #16]
///    mov x19, x1
///    mov x20, x2
///    cbnz x0, 1f
///    bl uses
/// 1: cbz x19, 2f
///    mov x0, x19
///    bl uses
/// 2: cmp x20, #0
///    b.ne 3f
///    mov x0, x20
///    bl uses
/// 3: ldp x19, x20, [sp, #16]
///    ldp x29, x30, [sp], #32
///    ret
/// uses: ldr x9, [x0]
///    ret
/// ```
const NULLS64: Fixture = Fixture {
    thumb: false,
    starts: &[("f", 0x1000), ("uses", 0x1040)],
    code: &[
        0xfd, 0x7b, 0xbe, 0xa9, 0xf3, 0x53, 0x01, 0xa9, 0xf3, 0x03, 0x01, 0xaa, 0xf4, 0x03, 0x02,
        0xaa, 0x40, 0x00, 0x00, 0xb5, 0x0b, 0x00, 0x00, 0x94, 0x73, 0x00, 0x00, 0xb4, 0xe0, 0x03,
        0x13, 0xaa, 0x08, 0x00, 0x00, 0x94, 0x9f, 0x02, 0x00, 0xf1, 0x61, 0x00, 0x00, 0x54, 0xe0,
        0x03, 0x14, 0xaa, 0x04, 0x00, 0x00, 0x94, 0xf3, 0x53, 0x41, 0xa9, 0xfd, 0x7b, 0xc2, 0xa8,
        0xc0, 0x03, 0x5f, 0xd6, 0x09, 0x00, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6,
    ],
};

/// ```text
/// f: stp x29, x30, [sp, #-16]!
///    bl keeps
///    bl keeps
///    cmp w0, #1
///    cset w0, eq
///    ldp x29, x30, [sp], #16
///    ret
/// g: stp x29, x30, [sp, #-16]!
///    bl reads
///    bl keeps
///    cmp w0, #1
///    cset w0, eq
///    ldp x29, x30, [sp], #16
///    ret
/// keeps: mov x9, #0
///    ret
/// reads: add w0, w1, #1
///    ret
/// ```
const UNREAD: Fixture = Fixture {
    thumb: false,
    starts: &[
        ("f", 0x1000),
        ("g", 0x101c),
        ("keeps", 0x1038),
        ("reads", 0x1040),
    ],
    code: &[
        0xfd, 0x7b, 0xbf, 0xa9, 0x0d, 0x00, 0x00, 0x94, 0x0c, 0x00, 0x00, 0x94, 0x1f, 0x04, 0x00,
        0x71, 0xe0, 0x17, 0x9f, 0x1a, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0xfd, 0x7b,
        0xbf, 0xa9, 0x08, 0x00, 0x00, 0x94, 0x05, 0x00, 0x00, 0x94, 0x1f, 0x04, 0x00, 0x71, 0xe0,
        0x17, 0x9f, 0x1a, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0x09, 0x00, 0x80, 0xd2,
        0xc0, 0x03, 0x5f, 0xd6, 0x20, 0x04, 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6,
    ],
};
