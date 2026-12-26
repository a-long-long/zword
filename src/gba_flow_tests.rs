use super::*;

fn bytes(halves: &[u16]) -> Vec<u8> {
    halves.iter().flat_map(|half| half.to_le_bytes()).collect()
}

/// A reader of `code` mapped at `base`.
fn reader(base: u64, code: Vec<u8>) -> impl Fn(u64, usize) -> Option<Vec<u8>> {
    move |address, size| {
        let start = usize::try_from(address.checked_sub(base)?).ok()?;
        Some(code.get(start..start.checked_add(size)?)?.to_vec())
    }
}

#[test]
fn case_helpers_are_known_by_their_exact_code() {
    let uqi = [
        0xb402, 0x4671, 0x0849, 0x0049, 0x5c09, 0x0049, 0x448e, 0xbc02, 0x4770,
    ];
    assert_eq!(CaseHelper::of(&bytes(&uqi)), Some(CaseHelper::U8));
    let mut signed = uqi;
    signed[4] = 0x5609;
    assert_eq!(CaseHelper::of(&bytes(&signed)), Some(CaseHelper::I8));
    for index in 0..uqi.len() {
        let mut other = uqi;
        other[index] ^= 0x0100;
        assert_eq!(CaseHelper::of(&bytes(&other)), None, "halfword {index}");
        assert_eq!(CaseHelper::of(&bytes(&uqi[..index])), None);
    }
    for helper in [
        CaseHelper::I8,
        CaseHelper::U8,
        CaseHelper::I16,
        CaseHelper::U16,
        CaseHelper::I32,
    ] {
        assert_eq!(CaseHelper::of_encoding(helper.encoding()), Some(helper));
    }
}

/// `CMP r0, #4; BHI; LSLS r0, #2; LDR r1, =table; ADDS r0, r1; LDR r0, [r0];
/// MOV PC, r0`, then the table.
fn absolute_switch(rows: &[u32]) -> Vec<u8> {
    let mut code = bytes(&[
        0x2804, 0xd820, 0x0080, 0x4902, 0x1840, 0x6800, 0x4687, 0x0000,
    ]);
    code.extend(0x0800_1014_u32.to_le_bytes());
    for row in rows {
        code.extend(row.to_le_bytes());
    }
    code
}

#[test]
fn an_absolute_table_is_read_within_its_bounds_check() {
    let rows = [
        0x0800_1031,
        0x0800_1035,
        0x0800_1039,
        0x0800_103d,
        0x0800_1041,
    ];
    // Two halfwords pad the pool word to 0x1010, so the table is at 0x1014.
    let read = reader(0x0800_1000, absolute_switch(&rows));
    let code = read(0x0800_100c, 2).unwrap();
    let found = scan_table(&code, 0x0800_100c, None, &read);
    let (range, targets) = found.expect("the table is found");
    assert_eq!(range, 0x0800_1014..0x0800_1028);
    assert_eq!(
        targets,
        [
            0x0800_1030,
            0x0800_1034,
            0x0800_1038,
            0x0800_103c,
            0x0800_1040
        ]
    );
    // A table the file cuts short is not read in part.
    let read = reader(0x0800_1000, absolute_switch(&rows[..4]));
    assert!(scan_table(&code, 0x0800_100c, None, &read).is_none());
}

#[test]
fn an_arm_table_needs_the_compare_of_its_own_register() {
    let switch = |compare: u32| {
        let mut code = Vec::new();
        for word in [compare, 0x979f_f103, 0xea00_0010, 0x0800_2020, 0x0800_2030] {
            code.extend(u32::to_le_bytes(word));
        }
        code
    };
    let read = reader(0x0800_2000, switch(0xe353_0001));
    let (range, targets) = scan_arm_table(0x979f_f103, 0x0800_2004, &read).unwrap();
    assert_eq!(range, 0x0800_200c..0x0800_2014);
    assert_eq!(targets, [0x0800_2020, 0x0800_2030]);
    for compare in [0xe352_0001, 0xe353_00ff, 0xe353_04ff] {
        let read = reader(0x0800_2000, switch(compare));
        assert!(scan_arm_table(0x979f_f103, 0x0800_2004, &read).is_none());
    }
}

#[test]
fn register_routines_and_their_warnings() {
    assert_eq!(register_routine(&0x4708_u16.to_le_bytes()), Some(1));
    assert_eq!(register_routine(&0x4760_u16.to_le_bytes()), Some(12));
    // BX LR, BX PC, BLX R1.
    for half in [0x4770_u16, 0x4778, 0x4788] {
        assert_eq!(register_routine(&half.to_le_bytes()), None);
    }
    let warning = register_call_warning(0x0800_0174, 3, 0x0800_017e);
    assert_eq!(parse_register_call(&warning), Some((0x0800_0174, 3)));
    for text in [
        "",
        REGISTER_CALL_PREFIX,
        "call through a register at 0x1: r99, by",
        "call through a register at 0xzz: r1, by",
        "call through a register at 0x1: r300, by",
    ] {
        assert_eq!(parse_register_call(text), None, "{text}");
    }
}

#[test]
fn an_arm_run_enters_thumb_code_by_a_computed_address() {
    // ADR R0, 0x080000ed; BX R0.
    let code = [0xe28f_001d_u32, 0xe12f_ff10]
        .map(u32::to_le_bytes)
        .concat();
    let read = reader(0x0800_00c8, code.clone());
    let bx = &code[4..];
    let target = |start| state_change(ArmMode::Arm, bx, start, 0x0800_00cc, &read);
    assert_eq!(target(0x0800_00c8), Some((0x0800_00ec, ArmMode::Thumb)));
    // Something else may reach the BX: nothing before it is assumed.
    assert_eq!(target(0x0800_00cc), None);
    for add in [0xe28f_101d_u32, 0xe28f_001c, 0x128f_001d, 0xe280_001d] {
        let mut code = code.clone();
        code[..4].copy_from_slice(&add.to_le_bytes());
        let read = reader(0x0800_00c8, code);
        assert_eq!(
            state_change(ArmMode::Arm, bx, 0x0800_00c8, 0x0800_00cc, &read),
            None,
            "{add:x}"
        );
    }
    assert_eq!(state_change(ArmMode::Arm, bx, 0, 0, &read), None);
}

fn veneer(code: &[u8], address: u64, read: &dyn Fn(u64, usize) -> Option<Vec<u8>>) -> Option<u64> {
    state_change(ArmMode::Thumb, code, 0, address, read).map(|(target, mode)| {
        assert_eq!(mode, ArmMode::Arm);
        target
    })
}

/// `BX PC; NOP; LDR PC, [PC, #-4]; .word target`, as the linker writes to
/// reach work RAM from the ROM, and the ARM half alone.
#[test]
fn a_long_veneer_goes_to_the_address_after_it() {
    let base = 0x0800_06a0;
    let code = |load: u32, target: u32| {
        let mut code = bytes(&[0x4778, 0x46c0]);
        code.extend(load.to_le_bytes());
        code.extend(target.to_le_bytes());
        reader(base, code)
    };
    let read = code(LONG_VENEER, 0x0300_0040);
    let first = [0x78, 0x47];
    assert_eq!(veneer(&first, base, &read), Some(0x0300_0040));
    let load = LONG_VENEER.to_le_bytes();
    let arm = state_change(ArmMode::Arm, &load, base + 4, base + 4, &read);
    assert_eq!(arm, Some((0x0300_0040, ArmMode::Arm)));
    // LDR PC does not enter Thumb code on ARMv4T.
    assert_eq!(veneer(&first, base, &code(LONG_VENEER, 0x0300_0041)), None);
    // LDR PC, [PC, #-8] reads itself.
    assert_eq!(veneer(&first, base, &code(0xe51f_f008, 0x0300_0040)), None);
    // MOV LR, PC; LDR PC, [PC, #-4] is a call.
    let mut call = 0xe1a0_e00f_u32.to_le_bytes().to_vec();
    call.extend(load);
    call.extend(0x0300_0040_u32.to_le_bytes());
    let read = reader(base, call);
    assert_eq!(
        state_change(ArmMode::Arm, &load, base, base + 4, &read),
        None
    );
}

#[test]
fn a_veneer_goes_where_its_arm_branch_does() {
    // BX PC; B .-2; B 0x080004c8, as the linker writes it.
    let mut code = bytes(&[0x4778, 0xe7fd]);
    code.extend(0xeaff_ff87_u32.to_le_bytes());
    let read = reader(0x0800_06a0, code.clone());
    let first = [0x78, 0x47];
    assert_eq!(veneer(&first, 0x0800_06a0, &read), Some(0x0800_04c8));
    // Not at a word boundary, not BX PC, not a branch, cut short.
    assert_eq!(veneer(&first, 0x0800_06a2, &read), None);
    assert_eq!(veneer(&[0x70, 0x47], 0x0800_06a0, &read), None);
    code[7] = 0xe1;
    assert_eq!(
        veneer(&first, 0x0800_06a0, &reader(0x0800_06a0, code.clone())),
        None
    );
    code.truncate(6);
    assert_eq!(
        veneer(&first, 0x0800_06a0, &reader(0x0800_06a0, code)),
        None
    );
}

/// What a `BL` at the start of a ROM to `code` 4 KiB further on is.
fn far(code: &[u16]) -> Option<FarBranch> {
    let read = reader(0x0800_1000, bytes(code));
    FarBranches::new(1 << 16).classify(0x0800_0000, 0x0800_1000, &read)
}

#[test]
fn a_far_bl_is_a_jump_only_to_code_that_takes_back_a_frame() {
    use FarBranch::{Call, Jump, Undecided};
    // LSLS r0, r4, #1; POP {r4}; POP {r1}; BX r1.
    assert_eq!(far(&[0x0060, 0xbc10, 0xbc02, 0x4708]), Some(Jump));
    // ADD SP, #8; POP {r4, pc}.
    assert_eq!(far(&[0xb002, 0xbd10]), Some(Jump));
    // MOV ip, r4 ... MOV r4, ip; BX lr: a callee that saves R4 elsewhere.
    assert_eq!(far(&[0x46a4, 0x00c4, 0x1c60, 0x4664, 0x4770]), Some(Call));
    // LDRB r0, [r4, #2]; BX lr: a callee with an argument in R4.
    assert_eq!(far(&[0x78a0, 0x4770]), Some(Call));
    // A callee that pops what it pushed.
    assert_eq!(far(&[0xb410, 0x0004, 0xbc10, 0x4770]), Some(Call));
    assert_eq!(far(&[0xb084, 0xb004, 0x4770]), Some(Call));
    // ... on one path, with PUSH {lr} on the other.
    assert_eq!(far(&[0x2800, 0xd000, 0xb500, 0x4770]), Some(Call));
    // MOVS r0, #0; B itself: neither.
    assert_eq!(far(&[0x2000, 0xe7fd]), Some(Undecided));
    // MOV SP, r7; ADD SP, #16; POP {r7}: R7 is the frame pointer of the
    // function that was running (-O0).
    assert_eq!(far(&[0x0018, 0x46bd, 0xb004, 0xbc80]), Some(Jump));
    assert_eq!(far(&[0x46bd, 0xbd80]), Some(Jump));
    // ... but not when the code there set it, nor from R3, as code that
    // switches stacks does, nor without a POP.
    assert_eq!(far(&[0x466f, 0x46bd, 0xbd80]), Some(Undecided));
    assert_eq!(far(&[0x469d, 0xbd80]), Some(Undecided));
    assert_eq!(far(&[0x46bd, 0xe7fe]), Some(Undecided));
    // MOVS r3, #202; LSLS r3, #2; ADD SP, r3: a frame of 808 bytes (-O2).
    assert_eq!(far(&[0x23ca, 0x009b, 0x449d]), Some(Jump));
    // LDR r4, =size; ADD SP, r4; B itself.
    let pool = |size: i32| {
        let [low, high] = [size as u16, (size >> 16) as u16];
        far(&[0x4c01, 0x44a5, 0xe7fe, 0, low, high])
    };
    assert_eq!(pool(4096), Some(Jump));
    assert_eq!(pool(-4096), Some(Undecided));
    // An unknown size.
    assert_eq!(far(&[0x6803, 0x449d, 0xbd80]), Some(Undecided));
    // A callee's own large frame.
    let own = [
        0x4b04, 0x449d, 0x23ca, 0x009b, 0x449d, 0x4770, 0, 0, 0, 0, 0xfcd8, 0xffff,
    ];
    assert_eq!(far(&own), Some(Call));
    // B reaches this far, but GCC may have counted a little more.
    let read = reader(0x0800_1000, bytes(&[0xbd10]));
    let mut branches = FarBranches::new(1 << 16);
    assert_eq!(branches.classify(0x0800_0f00, 0x0800_1000, &read), None);
    let near = branches.classify(0x0800_0900, 0x0800_1000, &read);
    assert_eq!(near, Some(Jump));
    let read = reader(0x0800_1000, bytes(&[0x2000, 0xe7fd]));
    let mut branches = FarBranches::new(1 << 16);
    // ... so what is undecided there is said too.
    assert_eq!(
        branches.classify(0x0800_0900, 0x0800_1000, &read),
        Some(Undecided)
    );
    assert_eq!(branches.classify(0x0800_0f00, 0x0800_1000, &read), None);
}

#[test]
fn a_callback_under_a_condition_is_a_call() {
    use FlowControl::{ConditionalBranch, IndirectCall};
    let base = 0x0800_1000;
    let flow = |first: u32, second: u32| {
        let code = [first, second].map(u32::to_le_bytes).concat();
        let read = reader(base, code.clone());
        let decoded = missing_flow(ArmMode::Arm, &code[4..])?;
        Some(refine(
            ArmMode::Arm,
            &code[4..],
            base,
            base + 4,
            None,
            decoded,
            &mut FarBranches::new(1 << 16),
            &read,
        ))
    };
    // MOVNE LR, PC; BXNE r1, and LDRNE PC, [r1] and MOVNE PC, r1.
    for call in [0x112f_ff11, 0x1591_f000, 0x11a0_f001] {
        assert_eq!(flow(0x11a0_e00f, call), Some(IndirectCall), "{call:x}");
    }
    // Under another condition, or none, LR may be another address.
    for link in [0x01a0_e00f, 0xe1a0_e00f, 0x11a0_e001] {
        assert_eq!(flow(link, 0x112f_ff11), Some(ConditionalBranch), "{link:x}");
    }
    // BXNE PC, BX r1, which always runs, and LDRNE r0.
    assert_eq!(flow(0x11a0_e00f, 0x112f_ff1f), None);
    assert_eq!(flow(0x11a0_e00f, 0xe12f_ff11), None);
    assert_eq!(flow(0x11a0_e00f, 0x1591_0000), Some(FlowControl::Next));
}

/// The decoder reads the first as invalid, and gives the others no flow.
#[test]
fn instructions_the_decoder_does_not_follow_go_on() {
    let flow = |word: u32| missing_flow(ArmMode::Arm, &word.to_le_bytes());
    for word in [
        0xe1d0_20d8_u32, // ldrsb r2, [r0, #8]
        0xc1c2_35b4,     // strhgt r3, [r2, #84]
        0x0000_0291,     // muleq r0, r1, r2
        0x18bd_0010,     // ldmne sp!, {r4}
    ] {
        assert_eq!(flow(word), Some(FlowControl::Next), "{word:x}");
    }
    for word in [
        0x18bd_8010_u32, // ldmne sp!, {r4, pc}
        0x108f_f100,     // addne pc, pc, r0, lsl #2
        0x1a00_0000,     // bne
        0x1f05_0000,     // swine
        0xe1c1_00d0,     // ldrd, not on the console
    ] {
        assert_eq!(flow(word), None, "{word:x}");
    }
}

#[test]
fn undecided_calls_say_how_many_are_not_listed() {
    let call = |index: u64| undecided_warning(0x0800_0000 + index * 4, 0x0800_4000);
    let mut warnings = vec!["another warning".to_owned()];
    warnings.extend((0..4).map(call));
    assert_eq!(list_undecided(&warnings, 4), warnings[1..]);
    warnings.extend((4..7).map(call));
    let listed = list_undecided(&warnings, 4);
    assert_eq!(listed[..4], warnings[1..5]);
    assert_eq!(listed[4..], ["and 3 more"]);
    warnings.push(crate::analysis::WARNINGS_OMITTED.to_owned());
    let listed = list_undecided(&warnings, 4);
    assert!(listed[4].starts_with("and 3 or more others"), "{listed:?}");
    assert!(list_undecided(&warnings[..1], 4).is_empty());
}

/// Code that goes on by a far jump of its own to code of the same function.
#[test]
fn a_far_jump_shows_what_the_code_that_makes_it_is() {
    let mut code = vec![0; 4096];
    // 0x08001000: MOVS r0, #0; BL 0x08002000; B itself.
    code[..4].copy_from_slice(&[0x2000, 0xf000, 0xfffd, 0xe7fe]);
    // 0x08002000: BL 0x08001800; B itself, and there POP {r4, pc}.
    code[2048..2051].copy_from_slice(&[0xf7ff, 0xfbfe, 0xe7fe]);
    code[1024] = 0xbd10;
    let classify = |code: &[u16]| {
        let read = reader(0x0800_1000, bytes(code));
        FarBranches::new(1 << 16).classify(0x0800_4000, 0x0800_1000, &read)
    };
    assert_eq!(classify(&code), Some(FarBranch::Jump));
    // A function of its own at the end of the chain says nothing.
    code[1024] = 0xb510;
    assert_eq!(classify(&code), Some(FarBranch::Undecided));
}

#[test]
fn far_targets_are_read_once_and_within_a_limit() {
    let mut code = vec![0x1c64; 4096];
    code.extend([0xe7fe]);
    let read = reader(0x0800_1000, bytes(&code));
    let mut branches = FarBranches::new(3000);
    for from in 0..500 {
        assert_eq!(
            branches.classify(0x0900_0000 + from * 4, 0x0800_1000, &read),
            Some(FarBranch::Undecided)
        );
    }
    assert_eq!(branches.steps, FarBranches::MAX_REACHED as u64);
    // The next target spends the rest, and no other is read.
    for target in [0x0800_1800, 0x0800_1900, 0x0800_1a00] {
        assert_eq!(
            branches.classify(0x0900_0000, target, &read),
            Some(FarBranch::Undecided)
        );
    }
    assert_eq!(branches.steps, 3000);
    assert!(branches.exhausted());
}

#[test]
fn only_instructions_of_the_arm7tdmi_are_taken() {
    let arm = |word: u32| on_arm7tdmi(ArmMode::Arm, &word.to_le_bytes());
    for word in [
        0xe3a0_0000_u32, // mov r0, #0
        0xe000_0291,     // mul r0, r1, r2
        0xe0c1_0392,     // smull r0, r1, r2, r3
        0xe102_0091,     // swp r0, r1, [r2]
        0xe1d1_00b2,     // ldrh r0, [r1, #2]
        0xe1c1_00b2,     // strh r0, [r1, #2]
        0xe1d1_00d2,     // ldrsb r0, [r1, #2]
        0xe1d1_00f2,     // ldrsh r0, [r1, #2]
        0xe10f_0000,     // mrs r0, cpsr
        0xe129_f000,     // msr cpsr_cf, r0
        0xe321_f0d2,     // msr cpsr_c, #0xd2
        0xe12f_ff1e,     // bx lr
        0x012f_ff1e,     // bxeq lr
        0xe151_0002,     // cmp r1, r2
        0xe8bd_8010,     // ldmfd sp!, {r4, pc}
        0xeb00_0000,     // bl
        0xef00_0000,     // swi 0
    ] {
        assert!(arm(word), "{word:x}");
    }
    for word in [
        0xe16f_0f11_u32, // clz r0, r1
        0xe120_0070,     // bkpt 0
        0xe1c1_00d0,     // ldrd r0, r1, [r1]
        0xe1c1_00f0,     // strd r0, r1, [r1]
        0xe181_00f2,     // strd r0, r1, [r1, r2]
        0xe102_0051,     // qadd r0, r1, r2
        0xe122_0051,     // qsub r0, r1, r2
        0xe142_0051,     // qdadd r0, r1, r2
        0xe162_0051,     // qdsub r0, r1, r2
        0xe100_3281,     // smlabb r0, r1, r2, r3
        0xe120_3281,     // smlawb r0, r1, r2, r3
        0xe160_0281,     // smulbb r0, r1, r2
        0xf5d1_f000,     // pld [r1]
        0xe12f_ff31,     // blx r1
        0xfa00_0000,     // blx to Thumb code
        0xe12f_ff21,     // bxj r1
        0xe300_0001,     // movw r0, #1
        0xe340_0001,     // movt r0, #1
        0xe191_0f9f,     // ldrex r0, [r1]
        0xe6ef_0071,     // uxtb r0, r1
        0xe040_0291,     // umaal r0, r0, r1, r2
        0xed91_0b00,     // vldr d0, [r1]
        0xee01_0f10,     // mcr p15
    ] {
        assert!(!arm(word), "{word:x}");
    }
    let thumb = |half: u16| on_arm7tdmi(ArmMode::Thumb, &half.to_le_bytes());
    for half in [0xb510_u16, 0xbd10, 0xb082, 0x4708, 0x46c0, 0xdf05, 0xe7fe] {
        assert!(thumb(half), "{half:x}");
    }
    // BLX r0, BKPT, CBZ, SXTH, REV, CPSID, IT, UDF.
    for half in [
        0x4780_u16, 0xbe00, 0xb100, 0xb200, 0xba00, 0xb672, 0xbf08, 0xde00,
    ] {
        assert!(!thumb(half), "{half:x}");
    }
    assert!(on_arm7tdmi(ArmMode::Thumb, &[0x00, 0xf0, 0x00, 0xf8]));
    // BLX to ARM code, and LDR.W.
    assert!(!on_arm7tdmi(ArmMode::Thumb, &[0x00, 0xf0, 0x00, 0xe8]));
    assert!(!on_arm7tdmi(ArmMode::Thumb, &[0xd1, 0xf8, 0x00, 0x00]));
}

/// A `BX LR` whose LR was moved on does not return to the caller's next
/// instruction.
#[test]
fn a_bx_lr_after_an_addition_to_lr_is_no_return() {
    let flow = |code: &[u16]| {
        let base = 0x0800_1000;
        let last = base + 2 * (code.len() as u64 - 1);
        let read = reader(base, bytes(code));
        let mut far = FarBranches::new(1 << 16);
        let bx = 0x4770_u16.to_le_bytes();
        let decoded = FlowControl::Return;
        refine(
            ArmMode::Thumb,
            &bx,
            base,
            last,
            None,
            decoded,
            &mut far,
            &read,
        )
    };
    // The end of `__gnu_thumb1_case_uqi`: ADD LR, r1; POP {r1}; BX LR.
    assert_eq!(flow(&[0x448e, 0xbc02, 0x4770]), FlowControl::IndirectBranch);
    assert_eq!(flow(&[0x448e, 0x4770]), FlowControl::IndirectBranch);
    // POP {r1}; MOV LR, r1; BX LR, and POP {r1} alone.
    assert_eq!(flow(&[0xbc02, 0x468e, 0x4770]), FlowControl::Return);
    assert_eq!(flow(&[0x2000, 0xbc02, 0x4770]), FlowControl::Return);
    // ADD r1, LR; BX LR.
    assert_eq!(flow(&[0x4471, 0x4770]), FlowControl::Return);
    assert_eq!(flow(&[0x4770]), FlowControl::Return);
}

/// The listing names the extra loads and stores the instruction decoder
/// refuses, as it does for a raw view.
#[test]
fn the_listing_reads_every_extra_load() -> anyhow::Result<()> {
    let mut rom = include_bytes!("../tests/fixtures/gba/mixed.gba").to_vec();
    // In place of `reset`, where the first word branches in ARM state.
    let code = [
        0xe1d0_00d8_u32, // ldrsb r0, [r0, #8]
        0xe191_00b0,     // ldrh r0, [r1, r0]
        0xe12f_ff1e,     // bx lr
    ];
    for (index, word) in code.iter().enumerate() {
        rom[0xc0 + index * 4..][..4].copy_from_slice(&word.to_le_bytes());
    }
    let image = crate::image::Image::open_snapshot_bytes("rom.gba".as_ref(), rom.into())?;
    let limits = crate::analysis::Limits {
        max_instructions: 16,
        max_blocks: 4,
    };
    let graph = crate::analysis::analyze_function_with_profile(
        &image,
        0x0800_00c0,
        limits,
        crate::analysis::AnalysisProfile::Current,
        Some(ArmMode::Arm),
    )?;
    let listing: Vec<&str> = (graph.blocks.iter())
        .flat_map(|block| &block.instructions)
        .map(|record| record.text.as_str())
        .collect();
    assert_eq!(
        listing,
        ["ldrsb r0, [r0, 0x8]", "ldrh r0, [r1, r0]", "bx lr"]
    );
    assert!(graph.warnings.is_empty(), "{:?}", graph.warnings);
    Ok(())
}

#[test]
fn a_jump_knows_how_far_back_its_meaning_reaches() {
    let thumb = |halves: &[u16]| {
        let read = reader(0x0800_1000, bytes(halves));
        let at = 0x0800_1000 + (halves.len() as u64 - 1) * 2;
        let code = read(at, 2).unwrap();
        let flow = if code == [0x70, 0x47] {
            FlowControl::Return
        } else {
            FlowControl::IndirectBranch
        };
        look_back(ArmMode::Thumb, &code, at, flow, &read).map(|first| at - first)
    };
    // POP {r1}; BX r1, and with ADD SP, #8 between them.
    assert_eq!(thumb(&[0xbc02, 0x4708]), Some(2));
    assert_eq!(thumb(&[0xbc02, 0xb002, 0x4708]), Some(4));
    // ADD LR, r1; BX LR, and with POP {r1} between them.
    assert_eq!(thumb(&[0x448e, 0x4770]), Some(2));
    assert_eq!(thumb(&[0x448e, 0xbc02, 0x4770]), Some(4));
    // Another register; nothing before it; a plain return.
    assert_eq!(thumb(&[0xbc04, 0x4708]), None);
    assert_eq!(thumb(&[0x4708]), None);
    assert_eq!(thumb(&[0xbc02, 0x4770]), None);

    let arm = |words: &[u32]| {
        let code = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let read = reader(0x0800_1000, code);
        let at = 0x0800_1000 + (words.len() as u64 - 1) * 4;
        let flow = FlowControl::IndirectBranch;
        look_back(ArmMode::Arm, &read(at, 4).unwrap(), at, flow, &read).map(|first| at - first)
    };
    // MOV LR, PC and ADR r3, label + 1 before BX r3.
    assert_eq!(arm(&[0xe1a0_e00f, 0xe12f_ff13]), Some(4));
    assert_eq!(arm(&[0xe28f_3009, 0xe12f_ff13]), Some(4));
    assert_eq!(arm(&[0xe28f_2009, 0xe12f_ff13]), None);
}
