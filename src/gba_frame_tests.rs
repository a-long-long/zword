use super::*;

fn thumb(half: u16) -> Step {
    thumb_step(half)
}

#[test]
fn thumb_steps() {
    assert_eq!(thumb(0xb5f0), Step::Move(20)); // push {r4-r7, lr}
    assert_eq!(thumb(0xbdf0), Step::Pop(20)); // pop {r4-r7, pc}
    assert_eq!(thumb(0xb082), Step::Move(8)); // sub sp, #8
    assert_eq!(thumb(0xb002), Step::Move(-8)); // add sp, #8
    assert_eq!(thumb(0x9801), Step::Keep); // ldr r0, [sp, #4]
    assert_eq!(thumb(0xa801), Step::Keep); // add r0, sp, #4
    assert_eq!(thumb(0x466f), Step::Keep); // mov r7, sp
    assert_eq!(thumb(0x46bd), Step::Unknown); // mov sp, r7
    assert_eq!(thumb(0x4485), Step::Unknown); // add sp, r0
    assert_eq!(thumb(0xdf06), Step::Keep); // swi 6
}

#[test]
fn arm_steps() {
    for (word, expected) in [
        (0xe92d_4070, Step::Move(16)),  // push {r4, r5, r6, lr}
        (0xe8bd_4070, Step::Pop(16)),   // pop {r4, r5, r6, lr}
        (0xe8fd_8000, Step::Unknown),   // ldm sp!, {pc}^
        (0x08bd_4070, Step::Unknown),   // popeq {r4, r5, r6, lr}
        (0xe52d_e004, Step::Move(4)),   // push {lr}
        (0xe49d_f004, Step::Pop(4)),    // pop {pc}
        (0xe28d_d010, Step::Move(-16)), // add sp, sp, #16
        (0xe24d_dc01, Step::Move(256)), // sub sp, sp, #256
        (0xe28d_0008, Step::Keep),      // add r0, sp, #8
        (0xe35d_0000, Step::Keep),      // cmp sp, #0
        (0xe59d_0010, Step::Keep),      // ldr r0, [sp, #16]
        (0xe89d_0003, Step::Keep),      // ldm sp, {r0, r1}
        (0xe1cd_00d0, Step::Keep),      // ldrd-like transfer without write-back
        (0xe89d_a800, Step::Unknown),   // ldm sp, {fp, sp, pc}
        (0xe1a0_d00b, Step::Unknown),   // mov sp, fp
        (0xe24b_d004, Step::Unknown),   // sub sp, fp, #4
        (0xe59f_d010, Step::Unknown),   // ldr sp, [pc, #16]
        (0xe129_f000, Step::Unknown),   // msr cpsr_fc, r0
        (0xe321_f0d2, Step::Unknown),   // msr cpsr_c, #0xd2
        (0xe12f_ff13, Step::Keep),      // bx r3
        (0xe10f_0000, Step::Keep),      // mrs r0, cpsr
        (0xeb00_0010, Step::Keep),      // bl
        (0xef06_0000, Step::Keep),      // swi 0x60000
        (0xe000_0291, Step::Keep),      // mul r0, r1, r2
    ] {
        assert_eq!(arm_step(word), expected, "{word:08x}");
    }
}
