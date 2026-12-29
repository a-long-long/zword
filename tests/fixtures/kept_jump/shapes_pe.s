# The same for Windows, where RAX is no register a call passes anything in.
    .intel_syntax noprefix
    .text

    .macro function name
    .p2align 4
    .globl \name
    .def \name; .scl 2; .type 32; .endef
    .seh_proc \name
\name:
    .seh_endprologue
    .endm
    .macro done name
    .seh_endproc
    .endm

# It leaves RAX alone.
    function clears
    mov qword ptr [rcx], 0
    ret
    done clears

# It writes over RAX and has no result: what it calls returns nothing.
    function frees
    mov rcx, qword ptr [rcx]
    jmp free
    done frees

    function number
    test rdx, rdx
    jne 1f
    mov eax, dword ptr [rcx]
    ret
1:  mov eax, 7
    jmp clears
    done number

    function word_in_front
    test rdx, rdx
    jne 1f
    mov eax, 7
    ret
1:  mov rax, qword ptr [rcx]
    jmp clears
    done word_in_front

    function number_lost
    test rdx, rdx
    jne 1f
    mov eax, dword ptr [rcx]
    ret
1:  mov eax, 7
    jmp frees
    done number_lost

    .section .drectve
    .ascii " -export:number -export:word_in_front -export:number_lost"
