@ Functions that return one register, and code behind their calls that names R1
@ without reading what the call left there. In A32 code, or in T32 code with
@ -DTHUMB.
    .syntax unified
#ifdef THUMB
    .thumb
#else
    .arm
#endif
    .text

    .macro function name
    .p2align 2
    .globl \name
    .type \name, %function
\name:
    .endm
    .macro close name
    .size \name, . - \name
    .endm

function leaf
    ldrb r0, [r0]
    bx lr
close leaf

    .irp name, guarded, joined, sometimes, last, other, taken
function \name
.L\name:
    push {r4, lr}
    bl leaf
    pop {r4, pc}
close \name
    .endr

@ R1 is written where the read behind it is reached.
function reads_guarded
    push {r4, lr}
    mov r4, r0
    bl guarded
    cmp r0, #0
    it ne
    movne r1, r4
    beq 1f
    add r0, r0, r1
1:  pop {r4, pc}
close reads_guarded

@ The same with branches: a path that wrote R1 comes to the read as well.
function reads_joined
    push {r4, lr}
    mov r4, r0
    bl joined
    cmp r0, #0
    beq 1f
    mov r1, r4
1:  cmp r0, #0
    it ne
    addne r0, r0, r1
    pop {r4, pc}
close reads_joined

@ R1 is read where the call was not made.
function reads_sometimes
    push {r4, lr}
    movs r4, r0
    it ne
    blne sometimes
    cmp r4, #0
    it eq
    addeq r0, r0, r1
    pop {r4, pc}
close reads_sometimes

@ The call does not come back, and the next function has a parameter in R1.
function calls_last
    push {r4, lr}
    bl last
close calls_last
function next_one
    add r0, r0, r1
    bx lr
close next_one

@ The words of a T32 `bl other` and `adds r0, r0, r1`, in A32 code.
function holds_words
    ldr r0, 1f
    bx lr
    .p2align 2
1:
#ifndef THUMB
    .short 0xf400 | ((.Lother - 1b - 4) >> 12) & 0x3ff, 0xf800 | ((.Lother - 1b - 4) >> 1) & 0x7ff
    .short 0x1840, 0x4770
#else
    .long 0
#endif
close holds_words

@ A caller that does read it.
function reads_taken
    push {r4, lr}
    bl taken
    add r0, r0, r1
    pop {r4, pc}
close reads_taken
