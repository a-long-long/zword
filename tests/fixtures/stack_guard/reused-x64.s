# Functions with a stack protector, in the order of instructions that GCC 15
# gives them. The guard lies at rsp + 24, a local of 16 bytes at rsp + 8.
    .intel_syntax noprefix
    .text
    .macro function name
    .globl \name
    .type \name, @function
    .p2align 4
\name:
    .endm
    .macro enter value, half
    sub rsp, 40
    mov \value, QWORD PTR fs:40
    mov QWORD PTR [rsp+24], \value
    xor \half, \half
    .endm
    .macro check
    mov rdx, QWORD PTR [rsp+24]
    sub rdx, QWORD PTR fs:40
    jne 9f
    add rsp, 40
    .endm
    .macro leave name
    check
    ret
9:  call __stack_chk_fail@PLT
    .size \name, . - \name
    .endm

# long check(long *state, int index, long *size)
    function check
    movsxd rsi, esi
    mov rax, QWORD PTR [rdi+rsi*8]
    test rdx, rdx
    je 1f
    mov QWORD PTR [rdx], rax
1:  ret
    .size check, . - check

# check(state, 1, 0)
    function begin
    enter rdx, edx
    mov esi, 1
    call check@PLT
    leave begin
# outside(state, index, 0), of which the file says nothing
    function ask
    enter rdx, edx
    call outside@PLT
    leave ask
# placed(state, 0, &local), of which the file says nothing
    function put
    enter rsi, esi
    lea rdx, [rsp+8]
    call placed@PLT
    leave put
# outside(state, 1) as a jump behind the check
    function last
    enter rax, eax
    mov esi, 1
    check
    jmp outside@PLT
9:  call __stack_chk_fail@PLT
    .size last, . - last
    .section .note.GNU-stack, "", @progbits
