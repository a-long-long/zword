@ The "asm" image: hand-written ARM and Thumb code, with a routine copied to
@ EWRAM. Written for zword's tests; nothing is derived from an existing ROM.
        .cpu    arm7tdmi
        .syntax unified
        .section .start, "ax", %progbits
        .arm
        .global _start
        .type   _start, %function
_start: b       boot
        .space  156, 0                          @ boot logo: left blank on purpose
        .ascii  "ZWORDASM\0\0\0\0"              @ title
        .ascii  "ZWAE"                          @ game code
        .ascii  "ZW"                            @ maker code
        .byte   0x96, 0, 0                      @ fixed value, unit, device
        .space  7, 0
        .byte   2                               @ software version
        .byte   0                               @ complement, set by build.sh
        .space  2, 0
        .size   _start, . - _start

        .type   boot, %function
boot:   ldr     sp, =0x03007f00
        ldr     r0, =__ewram_lma                @ copy the overlay to EWRAM
        ldr     r1, =__ewram_start
        ldr     r2, =__ewram_words
        swi     0x0c0000                        @ CpuFastSet
        adr     r0, thumb_main + 1
        bx      r0
        .size   boot, . - boot
        .pool

        .thumb
        .align  2
        .type   thumb_main, %function
        .thumb_func
thumb_main:
        ldr     r4, =0x04000000
        movs    r0, #0x80
        strh    r0, [r4]                        @ DISPCNT
1:      bl      keys
        bl      command
        bl      run_overlay
        bl      each
        svc     5                               @ VBlankIntrWait
        b       1b
        .size   thumb_main, . - thumb_main
        .pool

        .type   keys, %function
        .thumb_func
keys:   ldr     r1, =0x04000130
        ldrh    r0, [r1]
        mvns    r0, r0
        lsls    r0, r0, #22
        lsrs    r0, r0, #22
        bx      lr
        .size   keys, . - keys
        .pool

@ A jump table of absolute Thumb addresses.
        .type   command, %function
        .thumb_func
command:
        push    {r4, lr}
        cmp     r0, #4
        bhi     9f
        lsls    r0, r0, #2
        ldr     r1, =command_table
        adds    r0, r0, r1
        ldr     r0, [r0]
        mov     pc, r0
        .align  2
        .pool
command_table:
        .word   2f, 3f, 4f, 5f, 2f
2:      movs    r0, #11
        b       8f
3:      movs    r0, #22
        b       8f
4:      movs    r0, #100
        movs    r1, #7
        svc     6                               @ Div
        b       8f
5:      movs    r0, #81
        svc     8                               @ Sqrt
        b       8f
9:      movs    r0, #0
8:      pop     {r4}
        pop     {r1}
        bx      r1
        .size   command, . - command

@ Calls through a table that holds both states.
        .type   each, %function
        .thumb_func
each:   push    {r4, r5, lr}
        ldr     r4, =handlers
        movs    r5, #3
1:      ldm     r4!, {r1}
        movs    r0, r5
        bl      call_r1
        subs    r5, r5, #1
        bne     1b
        pop     {r4, r5}
        pop     {r0}
        bx      r0
call_r1:
        bx      r1
        .size   each, . - each
        .pool

        .type   run_overlay, %function
        .thumb_func
run_overlay:
        push    {lr}
        ldr     r2, =overlay_sum
        bl      call_r2
        pop     {r1}
        bx      r1
call_r2:
        bx      r2
        .size   run_overlay, . - run_overlay
        .pool

@ Enters ARM state in place.
        .align  2
        .type   scale, %function
        .thumb_func
scale:  bx      pc
        nop
        .arm
        add     r0, r0, r0, lsl #2
        mov     r0, r0, asr #1
        bx      lr
        .size   scale, . - scale

        .type   on_arm, %function
on_arm: stmfd   sp!, {r4, lr}
        mov     r4, r0
        mov     r1, #3
        swi     0x060000                        @ Div
        add     r0, r0, r4
        ldmfd   sp!, {r4, lr}
        bx      lr
        .size   on_arm, . - on_arm

        .thumb
        .type   on_thumb, %function
        .thumb_func
on_thumb:
        ldr     r1, =0x0e000000                 @ save memory
        ldrb    r2, [r1]
        adds    r0, r0, r2
        strb    r0, [r1]
        bx      lr
        .size   on_thumb, . - on_thumb
        .pool

        .section .rodata
        .align  2
handlers:
        .word   scale + 1, on_arm, on_thumb + 1
        .asciz  "FLASH1M_V102"
        .align  2
        .word   0x080000f3, 0x12345678, 0x08000200, 0xe12fff1e

@ Copied to EWRAM by boot.
        .section .overlay, "ax", %progbits
        .arm
        .type   overlay_sum, %function
overlay_sum:
        stmfd   sp!, {r4, lr}
        mov     r4, #0
        ldr     r2, =overlay_words
        mov     r1, #4
1:      ldr     r3, [r2], #4
        add     r4, r4, r3
        subs    r1, r1, #1
        bne     1b
        mov     r0, r4
        bl      overlay_mask
        ldmfd   sp!, {r4, lr}
        bx      lr
        .size   overlay_sum, . - overlay_sum
        .pool
        .type   overlay_mask, %function
overlay_mask:
        bic     r0, r0, #0xff000000
        bx      lr
        .size   overlay_mask, . - overlay_mask
overlay_words:
        .word   1, 2, 3, 4
