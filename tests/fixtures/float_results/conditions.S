@ Hard-float A32 code that runs under a condition in front of the last call or
@ the return, as GCC writes it at -O2.
    .syntax unified
    .arch armv7-a
    .fpu neon
    .eabi_attribute Tag_ABI_VFP_args, 1  @ floating-point arguments in registers
    .arm
    .text
    .macro func name
    .globl \name
    .type \name, %function
\name:
    .endm
    .macro done name
    .size \name, . - \name
    .endm

    func scaled                 @ takes and returns a double
    vadd.f64 d0, d0, d0
    bx lr
    done scaled

    func power                  @ one over the double, and the count turned round
    cmp r0, #0
    vldrlt.f64 d7, [r1]
    rsblt r0, r0, #0
    vdivlt.f64 d0, d7, d0
    b scaled
    done power

    func over                   @ the result of the call, or a value loaded over it
    push {r4, lr}
    mov r4, r0
    bl scaled
    cmp r4, #0
    vldrne.f64 d0, [r4]
    pop {r4, pc}
    done over

    func perhaps                @ calls on one of two paths, and loads on neither
    push {r4, lr}
    cmp r0, #0
    bleq scaled
    pop {r4, pc}
    done perhaps

    func early                  @ returns one of three doubles, two of them early
    vmov.f64 d16, d0
    vmov.f64 d0, d1
    vcmpe.f64 d16, d1
    vmrs apsr_nzcv, fpscr
    bxmi lr
    vcmpe.f64 d16, d2
    vmrs apsr_nzcv, fpscr
    vmovle.f64 d0, d16
    vmovgt.f64 d0, d2
    bx lr
    done early

    .section .note.GNU-stack, "", %progbits
