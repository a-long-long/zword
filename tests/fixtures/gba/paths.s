@ The "paths" image: a register jump whose meaning depends on the
@ instruction before it, reached in a second way, and memory that something
@ other than the code writes. Written for zword's tests; nothing is derived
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
        .ascii  "ZWORDPATHS\0\0"                @ title
        .ascii  "ZWPE"                          @ game code
        .ascii  "ZW"                            @ maker code
        .byte   0x96, 0, 0                      @ fixed value, unit, device
        .space  7, 0
        .byte   1                               @ software version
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
        bl      return_then_jump
        bl      jump_then_return
        bl      return_drop_then_jump
        bl      return_shared
        bl      skip_after_call
        bl      skip_before_call
        ldr     r3, =enter_then_jump
        bl      call_r3
        ldr     r3, =jump_then_enter
        bl      call_r3
        ldr     r3, =call_then_jump
        bl      call_r3
        ldr     r3, =jump_then_call
        bl      call_r3
        bl      dma_twice
        bl      dma_out
        bl      dma_in
        bl      dma_away
        bl      mirror_store
        bl      mirror_field
        ldr     r3, =patch_by_mirror
        bl      call_r3
        ldr     r3, =keep_beside_mirror
        bl      call_r3
        ldr     r3, =patch_own_address
        bl      call_r3
1:      b       1b
        .pool
@ No function of its own: a part of the calls to it.
        .thumb
        .align  2
call_r3:
        bx      r3
thumb_fn target_thumb
        movs    r0, #7
        bx      lr
arm_fn target_arm
        mov     r0, #9
        bx      lr

@ The jump to target_thumb ends in the BX that returns. The return is read
@ first.
thumb_fn return_then_jump
        push    {lr}
        cmp     r0, #0
        beq     2f
        pop     {r1}
1:      bx      r1
2:      pop     {r2}
        mov     lr, r2
        ldr     r1, =target_thumb
        b       1b
        .pool

@ The same, and the BX is read before the POP.
thumb_fn jump_then_return
        push    {lr}
        ldr     r1, =target_thumb
        cmp     r0, #0
        beq     1f
        pop     {r1}
1:      bx      r1
        .pool

@ The second way skips the POP, but not the ADD between it and the BX.
thumb_fn return_drop_then_jump
        push    {r0, lr}
        ldr     r1, =target_thumb
        cmp     r0, #0
        beq     2f
        ldr     r2, [sp]
        str     r2, [sp, #4]
        add     sp, #4
        pop     {r1}
1:      add     sp, #0
        bx      r1
2:      b       1b
        .pool

@ Two ways to the POP: both return.
thumb_fn return_shared
        push    {lr}
        cmp     r0, #0
        beq     1f
        movs    r0, #3
1:      pop     {r1}
        bx      r1

@ BX LR goes on behind the call on one way and returns on the other.
thumb_fn skip_after_call
        cmp     r0, #0
        beq     2f
        add     lr, r1
1:      bx      lr
2:      movs    r0, #1
        b       1b
thumb_fn skip_before_call
        cmp     r0, #0
        beq     1f
        add     lr, r1
1:      bx      lr

@ ADR and BX enter Thumb code; the BX also ends a jump to target_arm.
arm_fn enter_then_jump
        cmp     r0, #0
        beq     2f
        adr     r3, target_near + 1
1:      bx      r3
2:      ldr     r3, =target_arm
        b       1b
        .pool
arm_fn jump_then_enter
        ldr     r3, =target_arm
        cmp     r0, #0
        beq     1f
        adr     r3, target_near + 1
1:      bx      r3
        .pool

thumb_fn target_near
        movs    r0, #5
        bx      lr

@ MOV LR, PC and BX call; the BX is also a jump that leaves.
arm_fn call_then_jump
        push    {r4, lr}
        cmp     r0, #0
        beq     2f
        ldr     r3, =target_arm
        mov     lr, pc
1:      bx      r3
        add     r0, r0, #1
        pop     {r4, lr}
        bx      lr
2:      pop     {r4, lr}
        ldr     r3, =target_arm
        b       1b
        .pool
arm_fn jump_then_call
        ldr     r3, =target_arm
        cmp     r0, #0
        beq     1f
        push    {r4, lr}
        mov     lr, pc
1:      bx      r3
        add     r0, r0, #1
        pop     {r4, lr}
        bx      lr
        .pool

@ Two transfers into one buffer on the stack. What the first brought is
@ used twice after the second.
thumb_fn dma_twice
        sub     sp, #8
        ldr     r3, =0x040000d4
        str     r0, [r3]
        mov     r0, sp
        str     r0, [r3, #4]
        ldr     r0, =0x84000001
        str     r0, [r3, #8]
        ldr     r2, [sp]
        str     r1, [r3]
        str     r0, [r3, #8]
        adds    r0, r2, #1
        muls    r0, r2
        ldr     r1, [sp]
        eors    r0, r1
        add     sp, #8
        bx      lr
        .pool

@ The transfer reads the buffer before it is written again.
thumb_fn dma_out
        sub     sp, #8
        ldr     r3, =0x040000d4
        str     r0, [sp]
        mov     r2, sp
        str     r2, [r3]
        ldr     r2, =0x84000001
        str     r2, [r3, #8]
        str     r1, [sp]
        str     r2, [r3, #8]
        add     sp, #8
        bx      lr
        .pool

@ The transfer writes the word after it was stored.
thumb_fn dma_in
        sub     sp, #8
        ldr     r3, =0x040000d4
        str     r0, [sp]
        mov     r2, sp
        str     r2, [r3, #4]
        ldr     r2, =0x84000001
        str     r2, [r3, #8]
        ldr     r0, [sp]
        add     sp, #8
        bx      lr
        .pool

@ Nothing outside knows the slot.
thumb_fn dma_away
        sub     sp, #8
        str     r1, [sp, #4]
        ldr     r3, =0x040000d4
        str     r0, [r3]
        ldr     r2, =0x84000001
        str     r2, [r3, #8]
        ldr     r0, [sp, #4]
        add     sp, #8
        bx      lr
        .pool

@ 0x03ffff20 is the word at 0x03007f20.
thumb_fn mirror_store
        ldr     r2, =0x03007f20
        ldr     r3, =0x03ffff20
        ldr     r1, [r2]
        str     r0, [r3]
        adds    r0, r1, #1
        muls    r0, r1
        bx      lr
        .pool

@ And so is any word 32 KiB further on in IWRAM.
thumb_fn mirror_field
        movs    r3, #128
        lsls    r3, r3, #8
        adds    r3, r0, r3
        ldr     r2, [r0]
        str     r1, [r3]
        adds    r0, r2, #1
        muls    r0, r2
        bx      lr

@ Runs in IWRAM: its literal pool is memory that can be written.
        .section .overlay, "ax", %progbits
arm_fn patch_by_mirror
        ldr     r1, 2f
        str     r0, [r1]
        ldr     r0, 1f
        bx      lr
1:      .word   0x12345678
2:      .word   1b + 0x00ff8000
arm_fn keep_beside_mirror
        ldr     r1, 2f
        str     r0, [r1]
        ldr     r0, 1f
        bx      lr
1:      .word   0x23456789
2:      .word   1b + 0x00ff8008
@ It stores to the word it takes the address from: the next call stores
@ elsewhere, and may reach either word.
arm_fn patch_own_address
        ldr     r1, 2f
        str     r0, [r1]
        ldr     r0, 1f
        bx      lr
1:      .word   0x3456789a
2:      .word   1b + 0x00ff8004
