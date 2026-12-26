# Results in XMM0 whose width the function's own code does not show.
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

    func moved                  # the last write moves the whole register
    movsd xmm1, [rdi]
    addsd xmm1, xmm1
    movapd xmm0, xmm1
    done moved

    .irp name, read_as_double, read_as_float, unread
    func \name
    mov rdi, [rdi]
    jmp moved
    .cfi_endproc
    .size \name, . - \name
    .endr

    .macro reads name, last
    func use_\name
    push rbx
    mov rbx, rdi
    call \name
    add\last xmm0, xmm0
    mov\last [rbx], xmm0
    xor eax, eax
    pop rbx
    done use_\name
    .endm
    reads read_as_double, sd
    reads read_as_float, ss

    func scaled                 # takes and returns a double
    mulsd xmm0, [rdi]
    done scaled

    func passes_first           # writes XMM0 for the call, as at -O0
    push rbp
    mov rbp, rsp
    movq xmm0, rsi
    call scaled
    leave
    done passes_first

    .section .note.GNU-stack, "", @progbits
