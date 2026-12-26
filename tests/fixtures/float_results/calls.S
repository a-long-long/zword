# Callers a compiler does not produce reliably.
    .intel_syntax noprefix
    .text
    .macro func name
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    .endm
    .macro done name
    ret
    .cfi_endproc
    .size \name, . - \name
    .endm

    # A value in each register, one body per caller below.
    .irp name, read_both, merged_only, zeroed, unread, by_switch
    func \name
    mov rax, [rdi]
    movsd xmm0, [rdi+8]
    addsd xmm0, xmm0
    done \name
    .endr

    func use_read_both          # reads both: undecided
    push rbx
    mov rbx, rdi
    call read_both
    mov [rbx+16], rax
    movsd [rbx+24], xmm0
    pop rbx
    done use_read_both

    func use_merged_only        # sqrtsd and cvtsi2sd only merge into XMM0
    push rbx
    mov rbx, rdi
    call merged_only
    sqrtsd xmm0, xmm1
    cvtsi2sd xmm0, ecx
    xor eax, eax
    movsd [rbx+24], xmm0
    pop rbx
    done use_merged_only

    func use_guarded_status     # as after `fprem`: AX is the status word
    push rbx
    mov rbx, rdi
    mov esi, 7
    call guarded_status
    fnstsw ax
    test ah, 4
    jne 1f
    movsd [rbx+24], xmm0
1:  mov eax, 1
    pop rbx
    done use_guarded_status

    func use_zeroed             # xorps names XMM0 without using it
    push rbx
    mov rbx, rdi
    call zeroed
    xorps xmm0, xmm0
    xor eax, eax
    movsd [rbx+24], xmm0
    pop rbx
    done use_zeroed

    # A local function that never writes XMM0: the caller's own value is
    # still there, and says nothing about a result.
    func on_one_path
    mov rax, [rdi]
    test rax, rax
    je 1f
    movsd xmm0, [rdi+8]
    addsd xmm0, xmm0
1:
    done on_one_path
    func use_on_one_path
    push rbx
    mov rbx, rdi
    call on_one_path
    movsd [rbx+24], xmm0
    xor eax, eax
    pop rbx
    done use_on_one_path

    # The code behind a switch is not followed.
    func use_by_switch
    push rbx
    mov rbx, rdi
    call by_switch
    movsd [rbx+24], xmm0
    jmp qword ptr [rbx+rcx*8]
    .cfi_endproc
    .size use_by_switch, . - use_by_switch

    func clears_and_hands_on    # RAX overwritten, XMM0 as the call left it
    push rbx
    call guarded_alone
    mov eax, 1
    pop rbx
    done clears_and_hands_on
    func use_clears
    push rbx
    mov rbx, rdi
    call clears_and_hands_on
    movsd [rbx+24], xmm0
    mov eax, 1
    pop rbx
    done use_clears

    # A value in XMM0 beside one in RAX that the function has used.
    .irp name, many, ladder
    func \name
    mov rax, [rdi]
    movsd xmm0, [rax+8]
    addsd xmm0, xmm0
    done \name
    .endr

    func use_many               # more calls than are looked at
    push rbx
    mov rbx, rdi
    .rept 70
    mov rdi, rbx
    call many
    movsd [rbx+24], xmm0
    .endr
    mov eax, 1
    pop rbx
    done use_many

    # Callers that hand both registers on, two at each level. Looked at once
    # each, their calls are 194; once for each way up they would be 400.
    .macro rung name, first, second
    func \name
    push rbx
    mov rbx, rdi
    test esi, esi
    je 1f
    .rept 12
    mov rdi, rbx
    call \first
    .endr
    pop rbx
    ret
1:  .rept 12
    mov rdi, rbx
    call \second
    .endr
    pop rbx
    done \name
    .endm
    rung rung_1a, ladder, ladder
    rung rung_1b, ladder, ladder
    rung rung_2a, rung_1a, rung_1b
    rung rung_2b, rung_1a, rung_1b
    rung rung_3a, rung_2a, rung_2b
    rung rung_3b, rung_2a, rung_2b
    rung rung_4a, rung_3a, rung_3b
    rung rung_4b, rung_3a, rung_3b
    func use_ladder
    push rbx
    mov rbx, rdi
    call rung_4a
    movsd [rbx+24], xmm0
    call rung_4b
    movsd [rbx+24], xmm0
    mov eax, 1
    pop rbx
    done use_ladder

    .section .note.GNU-stack, "", @progbits
