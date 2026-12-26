@ The "cases" image: hardware access, resets, copied code and long calls that
@ are easy to print wrongly. Written for zword's tests; nothing is derived
@ from an existing ROM.
        .cpu    arm7tdmi
        .syntax unified

        .macro  thumb_fn name
        .thumb
        .align  2
        .type   \name, %function
        .thumb_func
\name:
        .endm
        .macro  arm_fn name
        .arm
        .align  2
        .type   \name, %function
\name:
        .endm

        .section .start, "ax", %progbits
        .arm
        .global _start
        .type   _start, %function
_start: b       boot
        .space  156, 0                          @ boot logo: left blank on purpose
        .ascii  "ZWORDCASES\0\0"                @ title
        .ascii  "ZWCE"                          @ game code
        .ascii  "ZW"                            @ maker code
        .byte   0x96, 0, 0                      @ fixed value, unit, device
        .space  7, 0
        .byte   3                               @ software version
        .byte   0                               @ complement, set by build.sh
        .space  2, 0
        .size   _start, . - _start
        .space  32, 0                           @ 0x080000c4: the GPIO port

        .text

arm_fn boot
        ldr     sp, =0x03007f00
        ldr     r0, =__iwram_lma                @ copy the overlay to IWRAM
        ldr     r1, =__iwram_start
        ldr     r2, =__iwram_words
        swi     0x0b0000                        @ CpuSet
        adr     r0, thumb_main + 1
        bx      r0
        .pool

thumb_fn thumb_main
        bl      gpio_read
        bl      gpio_wait
        bl      gpio_send
        bl      gpio_mirror
        bl      flash_id
        bl      fifo_two
        bl      dma_restart
        bl      timer_restart
        bl      spill_twice
        bl      vcount_delta
        bl      vcount_wait
        bl      pending
        bl      save_delta
        bl      save_branch
        bl      reset_soft
        bl      after_reset
        ldr     r3, =reset_hard
        bl      call_r3
        ldr     r3, =after_hard
        bl      call_r3
        ldr     r3, =reset_when_zero
        bl      call_r3
        ldr     r3, =patch_own_pool
        bl      call_r3
        ldr     r3, =patch_by_pointer
        bl      call_r3
        ldr     r3, =keep_own_pool
        bl      call_r3
        bl      calls_far_saver
        bl      calls_far_custom
        bl      calls_far_endless
        bl      long_function
        ldr     r3, =argument_or_sum
        bl      call_r3
        bl      status_or_one
        bl      timer_stop
        bl      pointer_pair
        bl      save_wake
        b       thumb_main
call_r3: bx     r3
        .pool

@ The GPIO port answers for the device on the cartridge, not the ROM.
thumb_fn gpio_read
        ldr     r1, =0x080000c4
        ldrh    r0, [r1]
        bx      lr
        .pool
thumb_fn gpio_wait
        ldr     r1, =0x080000c4
1:      ldrh    r0, [r1]
        lsls    r0, r0, #30
        bpl     1b
        bx      lr
        .pool
thumb_fn gpio_send
        ldr     r1, =0x080000c4
        movs    r0, #1
        strh    r0, [r1, #4]
        movs    r0, #7
        strh    r0, [r1, #2]
        movs    r0, #1
        strh    r0, [r1]
        movs    r0, #5
        strh    r0, [r1]
        ldrh    r0, [r1]
        bx      lr
        .pool
thumb_fn gpio_mirror
        ldr     r1, =0x0a0000c4
        ldrh    r0, [r1]
        ldrh    r2, [r1]
        subs    r0, r0, r2
        bx      lr
        .pool

@ Every one of these stores reaches the device.
thumb_fn flash_id
        ldr     r1, =0x0e005555
        ldr     r2, =0x0e002aaa
        movs    r0, #0xaa
        strb    r0, [r1]
        movs    r0, #0x55
        strb    r0, [r2]
        movs    r0, #0x90
        strb    r0, [r1]
        ldr     r1, =0x0e000000
        ldrb    r0, [r1]
        bx      lr
        .pool
thumb_fn fifo_two
        ldr     r3, =0x040000a0
        str     r0, [r3]
        str     r1, [r3]
        bx      lr
        .pool
thumb_fn dma_restart
        ldr     r1, =0x040000d4
        movs    r2, #0
        str     r2, [r1, #8]
        str     r0, [r1]
        ldr     r2, =0x84000010
        str     r2, [r1, #8]
        bx      lr
        .pool
thumb_fn timer_restart
        ldr     r1, =0x04000100
        movs    r2, #0
        strh    r2, [r1, #2]
        movs    r2, #0x80
        strh    r2, [r1, #2]
        bx      lr
        .pool
@ The same through an address that depends on an argument.
thumb_fn timer_stop
        ldr     r1, =0x04000102
        lsls    r0, r0, #2
        adds    r1, r1, r0
        movs    r2, #0
        strh    r2, [r1]
        movs    r2, #0xc0
        strh    r2, [r1]
        bx      lr
        .pool
@ Nothing says what R0 points to: it may be a register of the console.
thumb_fn pointer_pair
        ldrh    r1, [r0]
        ldrh    r2, [r0]
        subs    r1, r1, r2
        movs    r2, #0xaa
        strh    r2, [r0]
        movs    r2, #0x55
        strh    r2, [r0]
        movs    r0, r1
        bx      lr
@ The first store to the stack slot is dead, and may be left out.
thumb_fn spill_twice
        sub     sp, #8
        movs    r2, #77
        str     r2, [sp, #4]
        str     r0, [sp, #4]
        ldr     r0, [sp, #4]
        adds    r0, #1
        add     sp, #8
        bx      lr

@ One load is one read, and reads keep their order.
thumb_fn vcount_delta
        ldr     r1, =0x04000006
        ldrh    r0, [r1]
        ldrh    r2, [r1]
        subs    r0, r2, r0
        bx      lr
        .pool
thumb_fn vcount_wait
        ldr     r1, =0x04000006
1:      ldrh    r0, [r1]
        cmp     r0, #160
        bne     1b
2:      ldrh    r0, [r1]
        cmp     r0, #160
        beq     2b
        bx      lr
        .pool
thumb_fn pending
        ldr     r3, =0x04000200
        ldr     r2, [r3]
        lsrs    r1, r2, #16
        ands    r1, r2
        ldr     r3, =0x02000100
        str     r1, [r3]
        str     r2, [r3, #4]
        movs    r0, r1
        bx      lr
        .pool
thumb_fn save_delta
        ldr     r1, =0x0e000000
        ldrb    r0, [r1]
        ldrb    r2, [r1]
        subs    r0, r0, r2
        bx      lr
        .pool
@ The read happens whichever way the branch goes.
thumb_fn save_branch
        ldr     r1, =0x0e000010
        ldrb    r2, [r1]
        cmp     r0, #0
        beq     1f
        movs    r0, r2
        bx      lr
1:      movs    r0, #3
        bx      lr
        .pool

@ A read whose value is not used still reaches the chip.
thumb_fn save_wake
        ldr     r1, =0x0e000020
        ldrb    r0, [r1]
        movs    r0, #1
        bx      lr
        .pool

@ SoftReset and HardReset do not return: what follows is not their code.
thumb_fn reset_soft
        push    {lr}
        movs    r0, #0xff
        svc     1
        svc     0
thumb_fn after_reset
        ldr     r0, =0x02000200
        ldrh    r0, [r0]
        bx      lr
        .pool
arm_fn reset_hard
        mov     r0, #0
        swi     0x260000
arm_fn after_hard
        mov     r0, #7
        bx      lr
arm_fn reset_when_zero
        cmp     r0, #0
        swieq   0x000000
        add     r0, r0, #1
        bx      lr

@ Two returns, one of which leaves in R0 what the caller or the last call put
@ there.
arm_fn argument_or_sum
        cmp     r0, #9
        bne     1f
        bx      lr
1:      add     r0, r0, r1
        bx      lr
thumb_fn status_or_one
        push    {r4, lr}
        bl      after_reset
        cmp     r0, #9
        beq     1f
        movs    r0, #1
        pop     {r4}
        pop     {r1}
        bx      r1
1:      pop     {r4}
        pop     {r1}
        bx      r1

@ Callees further than B reaches that use R4 before saving it with PUSH.
thumb_fn calls_far_saver
        push    {r4, lr}
        movs    r4, r0
        bl      far_saver
        adds    r0, r0, r4
        ldr     r1, =0x02000300
        str     r0, [r1]
        pop     {r4}
        pop     {r1}
        bx      r1
        .pool
thumb_fn calls_far_custom
        push    {r4, lr}
        movs    r4, r0
        bl      far_custom
        adds    r0, #3
        ldr     r1, =0x02000304
        str     r0, [r1]
        pop     {r4}
        pop     {r1}
        bx      r1
        .pool
thumb_fn calls_far_endless
        push    {r4, lr}
        movs    r4, r0
        bl      far_endless
        ldr     r1, =0x02000308
        str     r0, [r1]
        pop     {r4}
        pop     {r1}
        bx      r1
        .pool

@ A function longer than B reaches: BL jumps to its own end.
thumb_fn long_function
        push    {r4, lr}
        movs    r4, r0
        cmp     r0, #9
        bne     1f
        bl      long_end
1:      adds    r4, #1
        ldr     r1, =0x02000400
        str     r4, [r1]
        b       2f
        .pool
2:
        .rept   1100
        adds    r4, #3
        .endr
long_end:
        lsls    r0, r4, #1
        pop     {r4}
        pop     {r1}
        bx      r1

thumb_fn far_saver
        mov     ip, r4
        lsls    r4, r0, #3
        adds    r0, r4, #1
        mov     r4, ip
        bx      lr
thumb_fn far_custom
        ldrb    r0, [r4, #2]
        lsls    r0, r0, #1
        bx      lr
thumb_fn far_endless
        adds    r4, #1
        b       far_endless

@ Passes a string on. Nothing calls it.
thumb_fn greet
        push    {r4, lr}
        ldr     r0, =greeting
        bl      gpio_mirror
        pop     {r4}
        pop     {r1}
        bx      r1
        .pool
greeting:
        .asciz  "PRESS START TO ZWORD"
        .balign 4

@ Runs in IWRAM: its literal pool is memory that can be written.
        .section .overlay, "ax", %progbits
arm_fn patch_own_pool
        adr     r1, 1f
        str     r0, [r1]
        ldr     r0, 1f
        bx      lr
1:      .word   0x12345678
arm_fn patch_by_pointer
        str     r1, [r0]
        ldr     r0, 1f
        bx      lr
1:      .word   0x23456789
@ Its stores reach the stack and a register, never the word.
arm_fn keep_own_pool
        sub     sp, sp, #8
        str     r0, [sp, #4]
        ldr     r2, 2f
        strh    r0, [r2]
        ldr     r0, 1f
        ldr     r1, [sp, #4]
        add     r0, r0, r1
        add     sp, sp, #8
        bx      lr
1:      .word   0x3456789a
2:      .word   0x04000000
