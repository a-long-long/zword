# Calls with a value in RAX in front of them. Each `over_NAME` puts its second
# argument into RAX, calls NAME, and returns.
    .intel_syntax noprefix
    .text

    .macro function name
    .p2align 4
    .type \name, @function
\name:
    .endm
    .macro done name
    .size \name, .-\name
    .endm
    .macro over name, target
    .globl over_\name
    function over_\name
    sub rsp, 8
    mov rax, rsi
    call \target
    add rsp, 8
    ret
    done over_\name
    .endm

# It leaves RAX alone.
    function keeps
    mov qword ptr [rdi], 0
    ret
    done keeps

# The same, behind a jump.
    function jumps
    add rdi, 8
    jmp keeps
    done jumps

# The lowest eight bits of RAX are its own.
    function sets_al
    mov al, 1
    mov byte ptr [rdi], al
    ret
    done sets_al

# RAX is its own on one path.
    function on_one_path
    test rdi, rdi
    je 1f
    mov rax, qword ptr [rdi]
1:  ret
    done on_one_path

# It calls itself.
    function circle
    sub rsp, 8
    test rdi, rdi
    je 1f
    mov rdi, qword ptr [rdi]
    call circle
1:  add rsp, 8
    ret
    done circle

# It ends in a function of another file.
    function leaves
    add rdi, 8
    jmp outside@PLT
    done leaves

    over keeps, keeps
    over jumps, jumps
    over sets_al, sets_al
    over on_one_path, on_one_path
    over circle, circle
    over leaves, leaves
    over import, outside@PLT

# The same with the argument in RCX, which goes into RAX behind the call.
    .macro behind name, target
    .globl behind_\name
    function behind_\name
    sub rsp, 8
    mov rcx, rsi
    call \target
    mov rax, rcx
    add rsp, 8
    ret
    done behind_\name
    .endm

# It calls down five levels, and the last one leaves RCX alone, or not.
    .macro chain name, last
    .macro step from, to
    function \from
    sub rsp, 8
    call \to
    add rsp, 8
    ret
    done \from
    .endm
    step \name\()4, \last
    step \name\()3, \name\()4
    step \name\()2, \name\()3
    step \name\()1, \name\()2
    step \name\()0, \name\()1
    .purgem step
    .endm
    function counts
    mov ecx, 8
    xor eax, eax
    rep stosb
    ret
    done counts
    function through
    jmp qword ptr [rdi]
    done through
    chain deep, keeps
    chain deep_counts, counts
    chain deep_circle, circle
    chain deep_import, leaves
    chain deep_pointer, through

    behind deep, deep0
    behind counts, deep_counts0
    behind circle, deep_circle0
    behind import, deep_import0
    behind pointer, deep_pointer0

# One path has RSI from in front of a call that leaves it alone, the other sets
# it. The function stores what is there, and calls another one: it reads RSI, or
# does not, or is one of another file.
    function takes_one
    mov qword ptr [rdi + 16], 1
    ret
    done takes_one
    function takes_two
    mov qword ptr [rdi + 16], rsi
    ret
    done takes_two
    .macro two_ways name, target
    .globl two_ways_\name
    function two_ways_\name
    push rbx
    mov rbx, rdi
    test rdx, rdx
    je 1f
    call deep0
    jmp 2f
1:  mov esi, 7
2:  mov qword ptr [rbx + 8], rsi
    mov rdi, rbx
    call \target
    pop rbx
    ret
    done two_ways_\name
    .endm
    two_ways one, takes_one
    two_ways two, takes_two
    two_ways import, outside@PLT

# A call through a pointer.
    .globl over_pointer
    function over_pointer
    sub rsp, 8
    mov rax, rsi
    call qword ptr [rdi]
    add rsp, 8
    ret
    done over_pointer

# Forty functions that leave RAX alone, and one that holds its second argument
# there while it calls them all.
    .irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40
    function leaf_\n
    mov dword ptr [rdi + 4 * \n], \n
    ret
    done leaf_\n
    .endr
    .globl over_forty
    function over_forty
    push rbx
    mov rbx, rdi
    mov rax, rsi
    .irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40
    mov rdi, rbx
    call leaf_\n
    .endr
    pop rbx
    ret
    done over_forty

# What it had in RAX is behind a call on one path, and the callee's on the other.
    .globl on_two_ways
    function on_two_ways
    sub rsp, 8
    test rsi, rsi
    je 1f
    mov rax, rsi
    call keeps
    add rsp, 8
    ret
1:  call sets_al
    add rsp, 8
    ret
    done on_two_ways

# R8 holds the fifth argument, if there is one. Each `fifth_NAME` calls down five
# levels and then uses it, or does so in front of the call.
    .macro fifth name, use, second, third
    .globl fifth_\name
    function fifth_\name
    push rbx
    mov rbx, rdi
    call deep0
    \use
    \second
    \third
    pop rbx
    ret
    done fifth_\name
    .endm
    fifth stored, "mov qword ptr [rbx + 8], r8"
    fifth read, "mov qword ptr [r8], 1"
    fifth returned, "mov rax, r8"
    fifth compared, "cmp r8, 5", "sete byte ptr [rbx + 8]"
    fifth added, "add r8, 1", "mov qword ptr [rbx + 8], r8"
    fifth passed, "mov rdi, rbx", "mov rsi, r8", "call takes_two"
    .globl fifth_first
    function fifth_first
    push rbx
    mov rbx, rdi
    mov qword ptr [rdi + 8], r8
    call deep0
    pop rbx
    ret
    done fifth_first

# On one path R8 has a number for a byte. On the other nothing is set, and the
# byte is written all the same: the padding of a structure.
    .globl padding
    function padding
    push rbx
    mov rbx, rdi
    test rsi, rsi
    je 1f
    call deep0
    jmp 2f
1:  movzx r8d, byte ptr [rdx]
2:  mov byte ptr [rbx + 9], r8b
    pop rbx
    ret
    done padding

# R9 is pushed to align the stack for a call with one word on it.
    function takes_word
    mov rax, qword ptr [rsp + 8]
    mov qword ptr [rdi], rax
    ret
    done takes_word
    .globl aligned
    function aligned
    push rbx
    mov rbx, rdi
    test rsi, rsi
    je 1f
    call deep0
    jmp 2f
1:  mov r9, qword ptr [rdx]
2:  mov rdi, rbx
    push r9
    push qword ptr [rbx + 24]
    call takes_word
    add rsp, 16
    pop rbx
    ret
    done aligned

# They call `fifth_stored` with five arguments, and with one. By a name of this
# file alone the call goes there, and not through the linker's table.
    .set stores_fifth, fifth_stored
    .globl calls_with_five
    function calls_with_five
    sub rsp, 8
    mov esi, 11
    mov edx, 12
    mov ecx, 13
    mov r8d, 14
    call stores_fifth
    add rsp, 8
    ret
    done calls_with_five
    .globl calls_with_one
    function calls_with_one
    sub rsp, 8
    mov rdi, qword ptr [rdi]
    call stores_fifth
    add rsp, 8
    ret
    done calls_with_one

    .section .note.GNU-stack, "", @progbits
