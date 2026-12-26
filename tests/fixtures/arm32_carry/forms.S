@ f(p, a, b, c): p points at the middle of a buffer of words. See README.md.
        .syntax unified
        .arch armv7-a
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
        .arm
@ Additions and subtractions of two words.
FN w_add64
        adds r1, r1, r3
        adc r2, r2, #0
        str r2, [r0]
        mov r0, r1
        bx lr
END w_add64
FN w_sub64
        subs r1, r1, r3
        sbc r2, r2, r3
        str r2, [r0]
        mov r0, r1
        bx lr
END w_sub64
FN w_neg64
        rsbs r1, r1, #0
        rsc r2, r2, #0
        str r2, [r0]
        mov r0, r1
        bx lr
END w_neg64
FN w_less64              @ (int64_t)(r2:r1) < (int64_t)(r3:r1), as GCC writes it
        cmp r1, r3
        sbcs r12, r2, r3
        movlt r0, #1
        movge r0, #0
        bx lr
END w_less64
FN w_below64
        cmp r1, r3
        sbcs r12, r2, r1
        movcc r0, #1
        movcs r0, #0
        bx lr
END w_below64
FN w_add96
        adds r1, r1, r3
        adcs r2, r2, r3
        adc r3, r3, r1
        str r1, [r0]
        str r2, [r0, #4]
        mov r0, r3
        bx lr
END w_add96
@ Logic with the flags of the result.
FN w_ands_reg
        and r3, r3, #63
        ands r1, r2, r1, lsl r3
        moveq r1, #7
        mov r0, r1
        bx lr
END w_ands_reg
FN w_ands_carry          @ C is the last bit shifted out
        ands r1, r2, r1, lsr #5
        movcs r1, #7
        mov r0, r1
        bx lr
END w_ands_carry
FN w_orrs
        orrs r1, r1, r2
        moveq r1, #7
        mov r0, r1
        bx lr
END w_orrs
FN w_orrs_reg_carry
        and r3, r3, #63
        orrs r1, r2, r1, ror r3
        movcs r1, #7
        mov r0, r1
        bx lr
END w_orrs_reg_carry
FN w_bics
        bics r1, r1, r2, asr #31
        movmi r1, #7
        mov r0, r1
        bx lr
END w_bics
FN w_eors_v              @ V is the one of the comparison
        cmp r1, r2
        eors r1, r1, r3
        movvs r1, #7
        mov r0, r1
        bx lr
END w_eors_v
FN w_rrx                 @ a shift right of two words
        movs r2, r2, lsr #1
        mov r1, r1, rrx
        str r2, [r0]
        mov r0, r1
        bx lr
END w_rrx
FN w_lsl_reg             @ no flags, a register for the count
        and r3, r3, #63
        orr r0, r2, r1, lsl r3
        bx lr
END w_lsl_reg
FN w_asrs_reg
        and r3, r3, #63
        movs r1, r1, asr r3
        movcs r1, #7
        mov r0, r1
        bx lr
END w_asrs_reg
        .thumb
        .thumb_func
FN t_add64
        adds r1, r1, r3
        adcs r2, r3
        str r2, [r0]
        mov r0, r1
        bx lr
END t_add64
        .thumb_func
FN t_sub64
        subs r1, r1, r3
        sbc.w r2, r2, r3, lsl #1
        str r2, [r0]
        mov r0, r1
        bx lr
END t_sub64
        .thumb_func
FN t_less64
        cmp r1, r3
        sbcs.w r12, r2, r3
        ite lt
        movlt r0, #1
        movge r0, #0
        bx lr
END t_less64
        .thumb_func
FN t_bics
        bics.w r1, r1, r2, lsl #3
        beq 1f
        mov r0, r1
        bx lr
1:      movs r0, #7
        bx lr
END t_bics
        .thumb_func
FN t_orrs_carry
        orrs.w r1, r1, r2, lsr #4
        bcs 1f
        mov r0, r1
        bx lr
1:      movs r0, #7
        bx lr
END t_orrs_carry
        .thumb_func
FN t_orns
        orns r1, r1, r2
        bmi 1f
        mov r0, r1
        bx lr
1:      movs r0, #7
        bx lr
END t_orns
        .thumb_func
FN t_rors                @ a count of 0 leaves C as it was
        cmp r1, r2
        uxtb r3, r3
        rors r1, r3
        bcs 1f
        mov r0, r1
        bx lr
1:      movs r0, #7
        bx lr
END t_rors
        .arm
@ What stays partial.
FN n_adcs_ne             @ flags with a carry under a condition
        cmp r1, #0
        adcsne r2, r2, r3
        movcs r2, #7
        mov r0, r2
        bx lr
END n_adcs_ne
FN n_ands_pc             @ UNPREDICTABLE: PC as an operand of a register shift
        .inst 0xe011031f
        bx lr
END n_ands_pc
