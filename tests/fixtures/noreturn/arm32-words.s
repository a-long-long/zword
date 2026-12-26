@ Thumb functions with a word behind a call that does not return. Its second
@ half, 0x4801, is `ldr r0, [pc, #4]` for whoever runs on into it, and that
@ names the address behind the next call as a constant.
    .syntax unified
    .arch armv7-a
    .thumb
    .text
    .macro function name
    .p2align 2
    .globl \name
    .type \name, %function
    .thumb_func
\name:
    .fnstart
    .endm
    .macro leave name
    .cantunwind
    .fnend
    .size \name, . - \name
    .endm

@ long work(long *value)
    function work
    ldr r0, [r0]
    bx lr
    leave work

@ [[noreturn]] void dies(void)
    .hidden dies
    function dies
    push {r3, lr}
    bl abort
    leave dies

@ long through(long *value, void (**leave)(long)): the word is loaded for the
@ call through the pointer, which is not proven not to return.
    function through
    push {r4, lr}
    cbz r0, 1f
    ldr r3, [r1]
    .inst.n 0x4801
    mov r4, r1
    blx r3
    .inst.n 0x0000
    .inst.n 0x4801
1:  bl work
    adds r0, #1
    pop {r4, pc}
    leave through

@ long direct(long *value): nothing loads the word. The call is proven not to
@ return.
    function direct
    push {r4, lr}
    cbz r0, 1f
    nop
    nop
    bl dies
    .inst.n 0x0000
    .inst.n 0x4801
1:  bl work
    adds r0, #1
    pop {r4, pc}
    leave direct
    .section .note.GNU-stack, "", %progbits
