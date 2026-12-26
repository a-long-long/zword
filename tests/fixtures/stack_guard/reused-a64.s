// Functions with a stack protector, in the order of instructions that GCC 15
// gives them. The guard lies at sp + 40, a local of 16 bytes at sp + 24.
    .text
    .macro function name
    .globl \name
    .type \name, %function
    .p2align 4
\name:
    .endm
    .macro enter address, value
    stp x29, x30, [sp, #-48]!
    mov x29, sp
    adrp \address, :got:__stack_chk_guard
    ldr \address, [\address, :got_lo12:__stack_chk_guard]
    ldr \value, [\address]
    str \value, [sp, #40]
    mov \value, #0
    .endm
    .macro check address, value, copy
    adrp \address, :got:__stack_chk_guard
    ldr \address, [\address, :got_lo12:__stack_chk_guard]
    ldr \copy, [sp, #40]
    ldr \value, [\address]
    subs \copy, \copy, \value
    mov \value, #0
    b.ne 9f
    .endm
    .macro leave name
    check x1, x2, x3
    ldp x29, x30, [sp], #48
    ret
9:  bl __stack_chk_fail
    .size \name, . - \name
    .endm

// long load(long *state, long kind, long *piece, long name, long mode)
    function load
    ldr x2, [x2]
    stp x1, x2, [x0]
    stp x3, x4, [x0, #16]
    mov x0, #0
    ret
    .size load, . - load
// void count(long *state, int index)
    function count
    ldr x2, [x0, w1, sxtw #3]
    str x2, [x0]
    ret
    .size count, . - count
// long check(long *state, int index, long *size)
    function check
    ldr x0, [x0, w1, sxtw #3]
    cbz x2, 1f
    str x0, [x2]
1:  ret
    .size check, . - check
// void save(long *state, int index, long *size): hands all three on
    function save
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    mov x19, x0
    mov w20, w1
    bl check
    str x20, [x19]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #32
    ret
    .size save, . - save
// void fail(long *state, long *which, ...)
    function fail
    sub sp, sp, #64
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    ldr x1, [x1]
    add x2, sp, #16
    ldr x2, [x2, x1, lsl #3]
    str x2, [x0]
    add sp, sp, #64
    ret
    .size fail, . - fail

// load(state, 1, &local, name, mode)
    function load_text
    enter x5, x6
    stp x1, x2, [sp, #24]
    add x2, sp, #24
    mov x1, #1
    bl load
    leave load_text
// count(state, index)
    function length
    enter x2, x3
    bl count
    leave length
// check(state, 1, 0)
    function begin
    enter x1, x2
    mov w1, #1
    bl check
    leave begin
// save(state, 1, 0)
    function begin_save
    enter x1, x2
    mov w1, #1
    bl save
    leave begin_save
// outside(state, index), of which the file says nothing
    function ask
    enter x2, x3
    bl outside
    leave ask
// placed(state, 0, &local), of which the file says nothing
    function put
    enter x2, x1
    add x2, sp, #24
    bl placed
    leave put
// placed(0, state, &local), of which the file says nothing: X3 is a value of
// the function's own as well, and the zero is that of the guard
    function put_first
    mov x1, x0
    enter x2, x0
    add x2, sp, #24
    mov x3, #5
    str x3, [sp, #24]
    bl placed
    leave put_first
// fail(state, &which)
    function complain
    enter x2, x3
    adrp x1, which
    add x1, x1, :lo12:which
    bl fail
    leave complain
// outside(state, 1) as a jump behind the check
    function last
    enter x2, x3
    mov w1, #1
    check x2, x3, x4
    ldp x29, x30, [sp], #48
    b outside
9:  bl __stack_chk_fail
    .size last, . - last
    .section .rodata
    .p2align 3
which:
    .xword 0
    .section .note.GNU-stack, "", %progbits
