@ Functions with a stack protector, in the order of instructions that GCC 15
@ gives them. The guard lies at sp + 12, a local of 8 bytes at sp + 4.
    .syntax unified
    .arch armv7-a
    .arm
    .eabi_attribute 28, 1
    .text
    .macro function name
    .globl \name
    .type \name, %function
    .p2align 4
\name:
    .endm
    .macro enter address, value
    push {r4, lr}
    sub sp, sp, #16
    ldr ip, 8f
    ldr \address, 8f + 4
7:  add ip, pc, ip
    ldr \address, [ip, \address]
    ldr \value, [\address]
    str \value, [sp, #12]
    mov \value, #0
    .endm
    .macro check
    ldr r2, 8f + 8
    ldr r3, 8f + 4
6:  add r2, pc, r2
    ldr r3, [r2, r3]
    ldr r2, [r3]
    ldr r3, [sp, #12]
    eors r2, r3, r2
    mov r3, #0
    bne 9f
    add sp, sp, #16
    .endm
    .macro leave name
    check
    pop {r4, pc}
    fails \name
    .endm
    .macro fails name
9:  bl __stack_chk_fail
8:  .word _GLOBAL_OFFSET_TABLE_ - (7b + 8)
    .word __stack_chk_guard(GOT)
    .word _GLOBAL_OFFSET_TABLE_ - (6b + 8)
    .size \name, . - \name
    .endm

@ long load(long *state, long *piece, long name)
    function load
    ldr r1, [r1]
    stm r0, {r1, r2}
    mov r0, #0
    bx lr
    .size load, . - load
@ void count(long *state, int index)
    function count
    ldr r2, [r0, r1, lsl #2]
    str r2, [r0]
    bx lr
    .size count, . - count
@ long check(long *state, int index, long *size)
    function check
    ldr r0, [r0, r1, lsl #2]
    cmp r2, #0
    bxeq lr
    str r0, [r2]
    bx lr
    .size check, . - check
@ long four(long *state, int index, long other, long *size)
    function four
    ldr r0, [r0, r1, lsl #2]
    cmp r3, #0
    bxeq lr
    str r2, [r3]
    bx lr
    .size four, . - four
@ void fail(long *state, long *which, ...)
    function fail
    push {r2, r3}
    ldr r1, [r1]
    ldr r1, [sp, r1, lsl #2]
    str r1, [r0]
    add sp, sp, #8
    bx lr
    .size fail, . - fail

@ load(state, &local, name)
    function load_text
    enter r3, r3
    str r1, [sp, #4]
    add r1, sp, #4
    bl load
    leave load_text
@ count(state, index)
    function length
    enter r2, r3
    bl count
    leave length
@ check(state, 1, 0)
    function begin
    enter r3, r2
    mov r1, #1
    bl check
    leave begin
@ four(state, 1, 2, 0)
    function begin_four
    enter r2, r3
    mov r1, #1
    mov r2, #2
    bl four
    leave begin_four
@ outside(state, index), of which the file says nothing
    function ask
    enter r2, r3
    bl outside
    leave ask
@ placed(state, 0, &local), of which the file says nothing
    function put
    enter r3, r1
    add r2, sp, #4
    bl placed
    leave put
@ fail(state, state)
    function complain
    enter r2, r3
    add r1, r0, #4
    bl fail
    leave complain
@ outside(state, 1) as a jump behind the check
    function last
    enter r2, r3
    mov r1, #1
    check
    pop {r4, lr}
    b outside
    fails last
    .section .note.GNU-stack, "", %progbits
