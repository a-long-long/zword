@ The branch of the program right behind instructions under its condition or
@ the inverse one: each side of them knows where it goes on. The functions
@ b_* are of that form; in n_* the branch asks something else, or later.
@ f(p, a, b, c): p points at the middle of a buffer of words. See README.md.
        .syntax unified
        .arch armv7-a
        .fpu vfpv3
        .eabi_attribute 28, 1   @ hard-float calls
        .arm
        .text
        .macro FN name
        .globl \name
        .type \name, %function
        .p2align 2
\name:
        .endm
        .macro END name
        .size \name, .-\name
        .endm
FN b_other               @ taken where the store did not run
        cmp r1, r2
        strgt r3, [r0]
        ble 1f
        str r1, [r0, #4]
        bx lr
1:      str r2, [r0, #8]
        bx lr
END b_other
FN b_same                @ taken where it ran
        cmp r1, r2
        strgt r3, [r0]
        bgt 1f
        str r1, [r0, #4]
        bx lr
1:      str r2, [r0, #8]
        bx lr
END b_same
FN b_both_other          @ a store on each side
        cmp r1, r2
        strgt r3, [r0]
        strle r3, [r0, #12]
        ble 1f
        str r1, [r0, #4]
        bx lr
1:      str r2, [r0, #8]
        bx lr
END b_both_other
FN b_both_same
        cmp r1, r2
        strgt r3, [r0]
        strle r3, [r0, #12]
        bgt 1f
        str r1, [r0, #4]
        bx lr
1:      str r2, [r0, #8]
        bx lr
END b_both_same
FN b_loop                @ the branch is the one of a loop
        and r1, r1, #7
        mov ip, #0
1:      cmp ip, r1
        strlt r3, [r0], #4
        addlt ip, ip, #1
        blt 1b
        str r2, [r0]
        bx lr
END b_loop
FN b_return              @ a return under the condition is such a branch
        cmp r1, r2
        strgt r3, [r0]
        bxgt lr
        str r2, [r0, #8]
        bx lr
END b_return
FN b_double              @ double f(double x): the result of g, or 1.0
        push {r4, lr}
        sub sp, sp, #8
        mov r0, sp
        bl fill
        cmp r0, #0
        vldreq d0, [sp]
        bne 1f
2:      add sp, sp, #8
        pop {r4, pc}
1:      vmov.f64 d0, #1.0
        b 2b
END b_double
FN n_flags               @ the flags are those of the second comparison
        cmp r1, r2
        strgt r3, [r0]
        cmpgt r2, r3
        ble 1f
        str r1, [r0, #4]
        bx lr
1:      str r2, [r0, #8]
        bx lr
END n_flags
FN n_later               @ and those of the instruction between
        cmp r1, r2
        strgt r3, [r0]
        subs r3, r3, r2
        ble 1f
        str r1, [r0, #4]
        bx lr
1:      str r2, [r0, #8]
        bx lr
END n_later
FN n_question            @ another condition
        cmp r1, r2
        strgt r3, [r0]
        bhi 1f
        str r1, [r0, #4]
        bx lr
1:      str r2, [r0, #8]
        bx lr
END n_question
FN n_call                @ the flags after a call are the callee's
        push {r4, lr}
        cmp r1, r2
        blgt fill
        ble 1f
        mov r0, #1
        pop {r4, pc}
1:      mov r0, #2
        pop {r4, pc}
END n_call
FN n_next                @ both ways lead to one place
        cmp r1, r2
        strgt r3, [r0]
        ble 1f
1:      str r2, [r0, #8]
        bx lr
END n_next
FN fill                  @ int fill(double *out)
        mov r2, #0
        str r2, [r0]
        str r2, [r0, #4]
        mov r0, #0
        bx lr
END fill
