@ f(p, a, b, c): p points at the middle of a buffer of words, and the word
@ before it is the address of a function. See README.md.
        .syntax unified
        .arch armv7-a
        .fpu vfpv3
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
FN p_ldr
        cmp r1, #0
        ldrne r2, [r0]
        mov r0, r2
        bx lr
END p_ldr
FN p_ldr_null            @ p is NULL when a == 0: the load must not run
        cmp r1, #0
        moveq r0, #0
        cmp r0, #0
        ldrne r0, [r0, #4]
        bx lr
END p_ldr_null
FN p_ldrb_post
        cmp r1, r2
        ldrbhi r3, [r0], #1
        str r0, [r0, #16]
        mov r0, r3
        bx lr
END p_ldrb_post
FN p_ldrsb
        cmp r1, r2
        ldrsblt r3, [r0, #3]
        mov r0, r3
        bx lr
END p_ldrsb
FN p_ldrh_pre
        cmp r1, r2
        ldrhge r3, [r0, #2]!
        strb r3, [r0, #4]
        mov r0, r3
        bx lr
END p_ldrh_pre
FN p_ldrsh_reg
        and r2, r2, #6
        cmp r1, #5
        ldrshls r3, [r0, r2]
        mov r0, r3
        bx lr
END p_ldrsh_reg
FN p_ldr_scaled
        and r2, r2, #3
        cmp r1, #0
        ldrmi r3, [r0, r2, lsl #2]
        mov r0, r3
        bx lr
END p_ldr_scaled
FN p_str
        cmp r1, #0
        strne r2, [r0, #4]
        mov r0, #7
        bx lr
END p_str
FN p_str_post
        cmp r1, r2
        strcs r3, [r0], #8
        str r2, [r0, #4]
        bx lr
END p_str_post
FN p_str_pre
        cmp r1, r2
        strvs r3, [r0, #-8]!
        str r2, [r0, #4]
        bx lr
END p_str_pre
FN p_strb
        cmp r1, r2
        strbgt r3, [r0, #5]
        bx lr
END p_strb
FN p_strh
        cmp r1, r2
        strhle r3, [r0, #-6]
        bx lr
END p_strh
FN p_conds               @ the conditions no other function has
        cmp r1, r2
        ldrls r3, [r0]
        str r3, [r0, #16]
        ldrbpl r3, [r0, #5]
        strb r3, [r0, #20]
        ldrhcc r3, [r0, #6]
        strh r3, [r0, #24]
        ldrvc r3, [r0, #8]
        mov r0, r3
        bx lr
END p_conds
FN p_both                @ ne and eq forms interleaved
        cmp r1, #0
        ldrne r2, [r0]
        moveq r3, #9
        ldreq r2, [r0, #4]
        addne r3, r2, #1
        strne r3, [r0, #8]
        streq r3, [r0, #12]
        add r0, r2, r3
        bx lr
END p_both
FN p_chain               @ the shape of the issue's countdown
        cmp r1, #0
        ldrne r1, [r0]
        cmpne r1, #0
        moveq r1, #0
        subne r1, r1, #1
        str r1, [r0]
        mov r0, r1
        bx lr
END p_chain
FN p_subs                @ predicated flag writer
        cmp r1, r2
        subsne r3, r3, #1
        ldreq r3, [r0, #4]
        mov r0, r3
        bx lr
END p_subs
FN p_ldrd
        cmp r1, #0
        ldrdne r2, r3, [r0, #8]
        eor r0, r2, r3
        bx lr
END p_ldrd
FN p_strd
        cmp r1, #0
        strdeq r2, r3, [r0, #-8]
        bx lr
END p_strd
FN p_strd_wb
        cmp r1, #0
        strdne r2, r3, [r0], #16
        str r2, [r0]
        bx lr
END p_strd_wb
FN p_ldm
        push {r4, r5}
        mov r4, #0
        cmp r1, #0
        ldmne r0!, {r2, r3, r4}
        str r1, [r0]
        eor r0, r2, r3
        eor r0, r0, r4
        pop {r4, r5}
        bx lr
END p_ldm
FN p_stm
        cmp r1, #0
        stmdbeq r0!, {r2, r3}
        str r1, [r0]
        bx lr
END p_stm
FN p_loop                @ predicated store inside a loop
        and r1, r1, #7
        mov r12, #0
1:      cmp r12, r1
        bcs 2f
        ldr r3, [r0, r12, lsl #2]
        tst r3, #1
        strne r2, [r0, r12, lsl #2]
        add r12, r12, #1
        b 1b
2:      mov r0, r12
        bx lr
END p_loop
FN strd_near
        mov r1, #0
        str r1, [r0, #8]
        strd r2, r3, [r0]
        str r1, [r0, #12]
        bx lr
END strd_near
FN strd_pre
        strd r2, r3, [r0, #-16]!
        str r1, [r0, #8]
        bx lr
END strd_pre
FN strd_over             @ the next store overlaps the pair's high word
        strd r2, r3, [r0]
        str r1, [r0, #4]
        ldr r0, [r0, #4]
        bx lr
END strd_over
FN ldrd_base             @ the base is also the first destination
        mov r12, r0
        ldrd r0, r1, [r0]
        str r1, [r12, #16]
        str r0, [r12, #20]
        bx lr
END ldrd_base
FN v_move                @ predicated vldr and vstr of a single
        ldr r2, [r0, #8]
        cmp r1, #0
        vldrne s0, [r0, #4]
        vstrne s0, [r0, #12]
        mov r0, r2
        bx lr
END v_move
FN v_moved
        cmp r1, r2
        vldrlt d1, [r0, #8]
        vstrlt d1, [r0, #-8]
        bx lr
END v_moved
FN v_keep                @ d1 keeps its first value when the condition fails
        vldr d1, [r0]
        cmp r1, #0
        vldrne d1, [r0, #8]
        vstr d1, [r0, #-16]
        bx lr
END v_keep
FN c_call                @ conditional call: r0 is the result or stays p
        push {r4, lr}
        mov r4, r0
        mov r0, r2
        cmp r1, #0
        blne helper
        str r0, [r4, #4]
        pop {r4, pc}
END c_call
FN t_call                @ tail call through a register
        ldr r2, [r0, #-4]
        bx r2
END t_call
FN c_after                @ the flags after a call are the callee's
        push {r4, lr}
        mov r4, r0
        cmp r1, #0
        blne helper
        streq r2, [r4, #8]
        pop {r4, pc}
END c_after
FN p_pop                 @ predicated load multiple from the stack
        push {r2, r3}
        cmp r1, #0
        popne {r2, r3}
        addeq sp, sp, #8
        eor r0, r2, r3
        bx lr
END p_pop
FN p_ret                 @ a predicated return is not a tail call
        cmp r1, #0
        bxne lr
        mov r0, r2
        bx lr
END p_ret
FN n_linked              @ a call made by hand, not a tail call
        push {r4, lr}
        ldr r3, [r0, #-4]
        mov lr, pc
        bx r3
        add r0, r0, #1
        pop {r4, pc}
END n_linked
FN n_return              @ an interworking return through ip
        push {r4, lr}
        mov r4, r1
        add r0, r4, r2
        pop {r4, ip}
        bx ip
END n_return
FN n_overlap             @ strd r2, r3, [r2, #8]!: UNPREDICTABLE
        .inst 0xe1e220f8
        bx lr
END n_overlap
FN n_overlap_ne          @ the same under a condition
        cmp r1, #0
        .inst 0x11e220f8
        bx lr
END n_overlap_ne
        .thumb
        .thumb_func
FN n_thumb               @ Thumb code is not changed
        cmp r1, #0
        it ne
        ldrne r2, [r0]
        mov r0, r2
        bx lr
END n_thumb
        .arm
FN helper
        add r0, r0, r0, lsl #1
        add r0, r0, #1
        bx lr
END helper
        .section .note.GNU-stack,"",%progbits
