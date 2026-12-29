@ The start of an ARMv7-A image: A32 code that masks interrupts, sets the
@ system registers and a stack for two modes, and enters the program through a
@ register, which selects its instruction set.
    .syntax unified
    .arch armv7-a
    .section .start, "ax"
    .arm
    .globl _start
    .type _start, %function
_start:
    b       reset
    .word   0x12345678, 0x20048000, 0
    .type reset, %function
reset:
    cpsid   if
    mov     r12, r0
    mov     r0, #0
    mcr     p15, 0, r0, c7, c5, 0
    clrex
    msr     cpsr_c, #0xd2
    ldr     sp, =0x20098000
    cps     #0x1f
    ldr     sp, =0x20090000
    ldr     r1, =main
    blx     r1
1:  b       1b
    .ltorg
