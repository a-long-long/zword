@ Calls under the hard-float convention with a double in d0. Where nothing puts
@ a value in r0, it holds what the caller received there or what the last call
@ left.
    .syntax unified
    .text
    .fpu vfpv3-d16
    .eabi_attribute 28, 1   @ Tag_ABI_VFP_args: the linker marks the file hard float
#ifdef THUMB
    .thumb
#else
    .arm
#endif
    .macro func name
    .globl \name
    .align 2
    .type \name, %function
#ifdef THUMB
    .thumb_func
#endif
\name:
    .endm
    .macro done name
    .size \name, . - \name
    .endm

    func halve              @ double halve(double x)
    vmov.f64 d1, #0.5
    vmul.f64 d0, d0, d1
    bx lr
    done halve
    func add_count          @ double add_count(int *count, double x)
    vldr s2, [r0]
    vcvt.f64.s32 d1, s2
    vadd.f64 d0, d0, d1
    bx lr
    done add_count

    @ double loop_NAME(double x, double least) { while (x > least) x = NAME(x); return x; }
    .macro loop name
    func loop_\name
    push {r4, lr}
    vpush {d8}
    vmov.f64 d8, d1
1:  vcmpe.f64 d0, d8
    vmrs APSR_nzcv, fpscr
    ble 2f
    bl \name
    b 1b
2:  vpop {d8}
    pop {r4, pc}
    done loop_\name
    .endm
    loop halve
    loop unheard_of         @ an import nobody declares
    loop add_count          @ double loop_add_count(int *count, double x, double least)

    @ double saved_NAME(int *count, double x, double least): the same, and *count is read
    func saved_unheard_of
    push {r4, lr}
    vpush {d8}
    vmov.f64 d8, d1
    ldr r4, [r0]
1:  vcmpe.f64 d0, d8
    vmrs APSR_nzcv, fpscr
    ble 2f
    bl unheard_of
    b 1b
2:  vmov s0, r4
    vcvt.f64.s32 d0, s0
    vpop {d8}
    pop {r4, pc}
    done saved_unheard_of

    @ double two_unheard_of(double x, double least): the same loop with unheard_of(?, 1, x)
    func two_unheard_of
    push {r4, lr}
    vpush {d8}
    vmov.f64 d8, d1
1:  vcmpe.f64 d0, d8
    vmrs APSR_nzcv, fpscr
    ble 2f
    mov r1, #1
    bl unheard_of
    b 1b
2:  vpop {d8}
    pop {r4, pc}
    done two_unheard_of

    @ double ninth_unheard_of(nine doubles): the same loop, least is the ninth
    func ninth_unheard_of
    push {r4, lr}
    vpush {d8}
    vldr d8, [sp, #16]
1:  vcmpe.f64 d0, d8
    vmrs APSR_nzcv, fpscr
    ble 2f
    bl unheard_of
    b 1b
2:  vpop {d8}
    pop {r4, pc}
    done ninth_unheard_of

    func given_or_made      @ use(p ? p : make(), 0.5)
    push {r4, lr}
    cmp r0, #0
    bne 1f
    bl make
1:  vmov.f64 d0, #0.5
    bl use
    vadd.f64 d0, d0, d0
    pop {r4, pc}
    done given_or_made

    func one_or_received    @ r0 is set to 1 on one of the paths
    push {r4, lr}
    vcmpe.f64 d0, #0.0
    vmrs APSR_nzcv, fpscr
    ble 1f
    mov r0, #1
1:  bl unheard_of
    vadd.f64 d0, d0, d0
    pop {r4, pc}
    done one_or_received
