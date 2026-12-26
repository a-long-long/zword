@ The "multiboot" image: linked at the start of EWRAM, where the BIOS loads
@ a program received over the link cable. Written for zword's tests.
        .cpu    arm7tdmi
        .syntax unified
        .text
        .arm
        .global _start
        .type   _start, %function
_start: b       boot
        .space  156, 0                          @ boot logo: left blank on purpose
        .ascii  "ZWORDBOOT\0\0\0"               @ title
        .ascii  "ZWBE"                          @ game code
        .ascii  "ZW"                            @ maker code
        .byte   0x96, 0, 0                      @ fixed value, unit, device
        .space  7, 0
        .byte   0                               @ software version
        .byte   0                               @ complement, set by build.sh
        .space  2, 0
        b       boot                            @ multiboot entry
        .space  28, 0                           @ boot mode, slave ID, reserved
        .size   _start, . - _start

        .type   boot, %function
boot:   ldr     sp, =0x03007f00
        ldr     r0, =thumb_main + 1
        bx      r0
        .size   boot, . - boot
        .pool

        .thumb
        .align  2
        .type   thumb_main, %function
        .thumb_func
thumb_main:
        push    {r4, lr}
        ldr     r4, =handlers
        movs    r0, #0
1:      lsls    r1, r0, #2
        ldr     r3, [r4, r1]
        bl      call_r3
        b       1b
call_r3: bx     r3
        .pool
        .align  2
        .type   show, %function
        .thumb_func
show:   push    {lr}
        ldr     r1, =0x05000000
        strh    r0, [r1]
        pop     {r0}
        bx      r0
        .pool
        .align  2
        .type   keys, %function
        .thumb_func
keys:   push    {r4, lr}
        ldr     r4, =0x04000130
        ldrh    r0, [r4]
        ldr     r1, =total
        str     r0, [r1]
        pop     {r4}
        pop     {r1}
        bx      r1
        .pool
        .section .rodata
        .align  2
handlers: .word show, keys, show, keys
total:  .word   0
