# Jumps to functions that return nothing, with a value in RAX in front of them.
# Most functions have another way out, which returns a value. The unwind
# information says where each function starts.
    .intel_syntax noprefix
    .text

    .macro function name
    .p2align 4
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    .endm
    .macro done name
    .cfi_endproc
    .size \name, .-\name
    .endm

# It leaves RAX alone.
    .hidden clears
    function clears
    mov qword ptr [rdi], 0
    ret
    done clears

# The same for other files too, so that this one calls it through a stub.
    function clears_for_all
    mov qword ptr [rdi], 0
    ret
    done clears_for_all

# It ends in a function of the C library, which returns nothing and may write
# over RAX.
    .hidden frees
    function frees
    mov rdi, qword ptr [rdi]
    jmp free@plt
    done frees

# It has a result.
    .hidden counts
    function counts
    mov rax, qword ptr [rdi]
    add rax, qword ptr [rdi + 8]
    ret
    done counts

# A number.
    function number
    test rsi, rsi
    jne 1f
    mov eax, dword ptr [rdi]
    ret
1:  mov eax, 7
    jmp clears
    done number

# A word that the function behind the jump writes over.
    function word_in_front
    test rsi, rsi
    jne 1f
    mov eax, 7
    ret
1:  mov rax, qword ptr [rdi]
    jmp clears
    done word_in_front

# What an earlier call returned.
    function result_in_front
    push rbx
    .cfi_adjust_cfa_offset 8
    mov rbx, rdi
    call counts
    test rax, rax
    je 1f
    mov rdi, rbx
    .cfi_remember_state
    pop rbx
    .cfi_adjust_cfa_offset -8
    jmp clears
1:  .cfi_restore_state
    mov eax, 7
    pop rbx
    .cfi_adjust_cfa_offset -8
    ret
    done result_in_front

# The argument.
    function argument_in_front
    test rsi, rsi
    jne 1f
    mov eax, 7
    ret
1:  mov rax, rsi
    jmp clears
    done argument_in_front

# Two numbers meet in front of the jump.
    function either_number
    cmp rsi, 2
    ja 1f
    mov eax, 7
    ret
1:  mov eax, 8
    cmp rsi, 5
    je 2f
    mov eax, 9
2:  jmp clears
    done either_number

# Through a stub.
    function number_by_stub
    test rsi, rsi
    jne 1f
    mov eax, dword ptr [rdi]
    ret
1:  mov eax, 7
    jmp clears_for_all@plt
    done number_by_stub

# RAX has a number on one of the two paths to the jump.
    function number_on_one_path
    test rsi, rsi
    je 2f
    cmp rsi, 5
    jne 1f
    mov eax, 7
1:  jmp clears
2:  mov eax, 3
    ret
    done number_on_one_path

# The number is lost behind the jump.
    function number_lost
    test rsi, rsi
    jne 1f
    mov eax, dword ptr [rdi]
    ret
1:  mov eax, 7
    jmp frees
    done number_lost

# The function behind the jump has a result.
    function result_behind
    test rsi, rsi
    jne 1f
    mov eax, 7
    ret
1:  mov eax, 8
    jmp counts
    done result_behind

# The function calls one that returns nothing first, so what is in RAX in front
# of the jump is no value.
    function leftover_in_front
    push rbx
    .cfi_adjust_cfa_offset 8
    mov rbx, rdi
    test rsi, rsi
    je 1f
    call frees
    mov rdi, rbx
    .cfi_remember_state
    pop rbx
    .cfi_adjust_cfa_offset -8
    jmp clears
1:  .cfi_restore_state
    mov eax, 7
    pop rbx
    .cfi_adjust_cfa_offset -8
    ret
    done leftover_in_front

# Both ways out are jumps, and one of the functions there has a result.
    function number_beside_a_jump
    test rsi, rsi
    jne 1f
    jmp counts
1:  mov eax, 7
    jmp clears
    done number_beside_a_jump

# Two registers hold the result.
    function pair_in_front
    test rsi, rsi
    jne 1f
    mov rax, qword ptr [rdi]
    mov rdx, qword ptr [rdi + 8]
    ret
1:  mov eax, 1
    mov edx, 2
    jmp clears
    done pair_in_front

# One byte of the register is written.
    function byte_in_front
    test rsi, rsi
    jne 1f
    xor eax, eax
    ret
1:  mov al, 1
    jmp clears
    done byte_in_front

# The result is a floating-point number, and the function behind the jump may
# write over RAX. Its code does not say what becomes of XMM0.
    function double_in_front
    test rsi, rsi
    jne 1f
    movsd xmm0, qword ptr [rdi]
    addsd xmm0, xmm0
    ret
1:  movsd xmm0, qword ptr [rdi + 8]
    addsd xmm0, xmm0
    jmp frees
    done double_in_front

# The other way out returns a floating-point number: RAX was only used to set a
# word.
    function number_beside_a_double
    test rsi, rsi
    jne 1f
    movsd xmm0, qword ptr [rdi]
    addsd xmm0, xmm0
    ret
1:  mov eax, 7
    mov qword ptr [rsi], rax
    movsd xmm0, qword ptr [rdi + 8]
    addsd xmm0, xmm0
    jmp clears
    done number_beside_a_double

# No way out returns a value: RAX was only used to copy a word.
    function word_copied
    mov rax, qword ptr [rdi]
    mov qword ptr [rsi], rax
    jmp clears
    done word_copied

# Nor here, on two ways.
    function word_copied_or_not
    test rsi, rsi
    je 1f
    mov rax, qword ptr [rdi]
    mov qword ptr [rsi], rax
    jmp clears
1:  ret
    done word_copied_or_not

    .section .note.GNU-stack, "", @progbits
