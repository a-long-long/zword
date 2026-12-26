@ Start-up code of zword's Game Boy Advance test images.
@ Written for zword's tests; nothing is derived from an existing ROM.
        .cpu    arm7tdmi
        .syntax unified
        .section .start, "ax", %progbits
        .arm
        .global _start
        .type   _start, %function
_start: b       reset
        .space  156, 0                          @ boot logo: left blank on purpose
        .ascii  "ZWORDTEST\0\0\0"               @ title
        .ascii  "ZWTE"                          @ game code
        .ascii  "ZW"                            @ maker code
        .byte   0x96, 0, 0                      @ fixed value, unit, device
        .space  7, 0
        .byte   1                               @ software version
        .byte   0                               @ complement, set by build.sh
        .space  2, 0
        .size   _start, . - _start

        .type   reset, %function
reset:  mov     r0, #0x12                       @ IRQ mode
        msr     cpsr_c, r0
        ldr     sp, =0x03007fa0
        mov     r0, #0x1f                       @ system mode
        msr     cpsr_c, r0
        ldr     sp, =0x03007f00
        ldr     r0, =__iwram_lma
        ldr     r1, =__iwram_start
        ldr     r2, =__iwram_end
        bl      copy_words
        ldr     r0, =__data_lma
        ldr     r1, =__data_start
        ldr     r2, =__data_end
        bl      copy_words
        ldr     r1, =__bss_start
        ldr     r2, =__bss_end
        bl      clear_words
        ldr     r0, =irq_master
        ldr     r1, =0x03007ffc
        str     r0, [r1]
        ldr     r0, =main
        mov     lr, pc
        bx      r0
hang:   b       hang
        .size   reset, . - reset
        .pool

        .type   copy_words, %function
copy_words:
        cmp     r1, r2
        ldrlo   r3, [r0], #4
        strlo   r3, [r1], #4
        blo     copy_words
        bx      lr
        .size   copy_words, . - copy_words

        .type   clear_words, %function
clear_words:
        mov     r3, #0
1:      cmp     r1, r2
        strlo   r3, [r1], #4
        blo     1b
        bx      lr
        .size   clear_words, . - clear_words

@ Interrupt handler, copied to IWRAM: acknowledges the interrupt and calls
@ the handler the program stored.
        .section .iwram.irq, "ax", %progbits
        .arm
        .global irq_master
        .type   irq_master, %function
irq_master:
        mov     r3, #0x04000000
        add     r3, r3, #0x200
        ldr     r2, [r3]                        @ IE and IF
        and     r1, r2, r2, lsr #16
        strh    r1, [r3, #2]
        ldr     r3, =0x03007ff8
        ldrh    r0, [r3]
        orr     r0, r0, r1
        strh    r0, [r3]
        ldr     r3, =irq_handler
        ldr     r3, [r3]
        cmp     r3, #0
        bxeq    lr
        bx      r3
        .size   irq_master, . - irq_master
        .pool
