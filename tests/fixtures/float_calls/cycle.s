# Functions that hand a floating-point argument on, three of them in a call
# cycle (`tests/fixtures/float_calls/README.md`): `pick` goes on in `many`, in
# `store` or returns 0.0; `many` goes on in one of 30 others or calls `behind`,
# and that one goes on in `pick`.
    .intel_syntax noprefix
    .text
    .macro start name
    .globl \name
    .type \name, @function
    .balign 16
\name:
    .endm
    .macro end name
    .size \name, . - \name
    .endm

# int alone(void) { float x; return pick(5, &x) + 1; }
    start alone
    sub rsp, 24
    mov edi, 5
    lea rsi, [rsp + 12]
    call pick
    add eax, 1
    add rsp, 24
    ret
    end alone

# int beside(int n) { float x; store(n, &x); return pick(5, &x) + 2; }
    start beside
    sub rsp, 24
    lea rsi, [rsp + 12]
    cvtsi2ss xmm0, edi
    call store
    mov edi, 5
    lea rsi, [rsp + 12]
    call pick
    add eax, 2
    add rsp, 24
    ret
    end beside

# Goes on in `pick` with what it got.
    start behind
    jmp pick
    end behind

    start pick
    test edi, edi
    je 1f
    cmp edi, 1
    je 2f
    jmp many
1:  jmp store
2:  xorps xmm0, xmm0
    ret
    end pick

    start many
    .altmacro
    .macro case n
    cmp edi, \n + 8
    jne 9f
    jmp step_\n
9:
    .endm
    .set i, 0
    .rept 30
    case %i
    .set i, i + 1
    .endr
    sub rsp, 8
    call step_1
    mov edi, eax
    call behind
    call step_2
    add rsp, 8
    ret
    end many

    .macro step n
    start step_\n
    mov eax, \n
    ret
    end step_\n
    .endm
    .set i, 0
    .rept 30
    step %i
    .set i, i + 1
    .endr

# Behind the others: the callees of `pick` are looked at by address.
    start store
    movss dword ptr [rsi], xmm0
    ret
    end store
    .section .note.GNU-stack, "", @progbits
