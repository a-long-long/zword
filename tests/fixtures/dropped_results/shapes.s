# x86-64 functions that a compiler makes of longer ones, in GNU assembler. Built
# by build.sh.
    .intel_syntax noprefix
    .text

    .macro function name
    .globl \name
    .p2align 4
    .type \name, @function
\name:
    .endm
    .macro done name
    .size \name, .-\name
    .endm

# The address of the function that the loop calls is loaded behind it, for the
# next round, and is still in RAX when the loop ends. Without a round RAX is as it
# came. No result.
    function call_in_a_loop
    push rbx
    push r14
    mov rbx, rdi
    lea r14, [rdi + rsi*8]
    cmp rbx, r14
    je 14f
    mov rax, qword ptr [rip + outside@GOTPCREL]
1:  mov rdi, rbx
    call rax
    add rbx, 8
    mov rax, qword ptr [rip + outside@GOTPCREL]
    cmp rbx, r14
    jne 1b
14: pop r14
    pop rbx
    ret
    done call_in_a_loop

# The same loop, with a result of its own behind it.
    function call_in_a_loop_counted
    push rbx
    push r14
    push r15
    mov rbx, rdi
    xor r15d, r15d
    lea r14, [rdi + rsi*8]
    cmp rbx, r14
    je 15f
    mov rax, qword ptr [rip + outside@GOTPCREL]
2:  mov rdi, rbx
    call rax
    add r15, rbx
    add rbx, 8
    mov rax, qword ptr [rip + outside@GOTPCREL]
    cmp rbx, r14
    jne 2b
15: mov rax, r15
    pop r15
    pop r14
    pop rbx
    ret
    done call_in_a_loop_counted

# RAX is put away for an instruction that needs it, and put back. No result.
    function fills
    mov r9, rax
    mov r8, rdi
    mov rdi, rcx
    mov ecx, esi
    movzx eax, dl
    rep stosb
    mov rdi, r8
    mov rax, r9
    ret
    done fills

# A walk to the last entry of a list. Without one, RAX is what the caller had
# there: nobody set it.
    function last_of_list
    test rdi, rdi
    je 4f
3:  mov rax, rdi
    mov rdi, qword ptr [rdi + 8]
    test rdi, rdi
    jne 3b
4:  ret
    done last_of_list

# A part of a longer function: the first entry of a chain comes in RAX, and the last
# one is returned there.
    function end_of_chain
7:  mov r8, rax
    mov rax, qword ptr [rax + 0x18]
    test rax, rax
    jne 7b
    mov rax, r8
    ret
    done end_of_chain

# The old value is loaded to double it, and the new one is stored. What is left in
# RAX is read by nothing, and one path does not touch it.
    function doubles
    test edi, 1
    je 5f
    mov rax, qword ptr [rsi]
    add qword ptr [rsi + 8], rax
5:  ret
    done doubles

# The instruction hands back what was in memory, which nothing looks at.
    function adds_and_drops
    test edi, 1
    je 6f
    mov eax, 1
    lock xadd dword ptr [rsi], eax
6:  ret
    done adds_and_drops

# One path computes the result in two steps, the second for the return alone. The
# other path leaves RAX as it came.
    function area_if_even
    test edi, 1
    jne 8f
    mov rax, rdx
    imul rax, rdi
8:  ret
    done area_if_even

# One path loads a result, and another calls `free`. What that left in RAX is no
# result.
    function loads_or_frees
    test esi, 1
    je 9f
    mov rax, qword ptr [rdi + 0x10]
    ret
9:  push rbx
    call free@PLT
    pop rbx
    ret
    done loads_or_frees

# The same with a third path, which leaves RAX as it came. All of them share one
# return.
    function loads_frees_or_leaves
    push rbx
    test esi, 1
    je 10f
    mov rax, qword ptr [rdi + 0x10]
    jmp 11f
10: test esi, 2
    je 11f
    call free@PLT
11: pop rbx
    ret
    done loads_frees_or_leaves

# One path loads a result, one leaves RAX as it came, and one ends in a jump to
# `free`.
    function loads_or_jumps
    test esi, 1
    jne 12f
    test esi, 2
    je 13f
    jmp free@PLT
12: mov rax, qword ptr [rdi + 0x10]
13: ret
    done loads_or_jumps

# Copies through XMM0 and returns what was there.
    function moves
    mov rax, qword ptr [rdi]
    movups xmm0, xmmword ptr [rsi]
    movups xmmword ptr [rdi], xmm0
    ret
    done moves

# A part of a longer function: RAX comes with a value that is kept in RBX over a call
# and returned, or replaced with the result of another call. XMM0 is used to copy
# with. Behind the calls it holds what they left, and one path does not touch it.
    function kept_or_called
    push rbx
    mov rbx, rax
    test edi, 1
    je 17f
    call checks@PLT
    test al, al
    jne 16f
    mov rax, rbx
    jmp 17f
16: movups xmm0, xmmword ptr [rbx]
    movups xmmword ptr [rbx + 16], xmm0
    mov rdi, rbx
    mov rsi, rbx
    call moves
17: pop rbx
    ret
    done kept_or_called

# A result in RAX and EDX. On one path EDX says that there is none, and RAX is as it
# came.
    function pair_or_none
    test edi, 1
    je 18f
    mov rax, qword ptr [rsi]
    mov edx, 1
    jmp 20f
18: xor edx, edx
20: ret
    done pair_or_none

    function takes_the_pair
    push rbx
    mov rbx, rsi
    call pair_or_none
    test edx, edx
    je 19f
    mov qword ptr [rbx + 8], rax
19: pop rbx
    ret
    done takes_the_pair

    .section .note.GNU-stack,"",@progbits
