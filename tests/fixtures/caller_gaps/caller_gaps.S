# Functions whose callers all ignore RAX, where the evidence has a gap.
# Every call site overwrites RAX right after the call.
        .intel_syntax noprefix
        .text

        .macro FUNCTION name
        .p2align 5
        .globl \name
        .type \name, @function
\name:
        .cfi_startproc
        .endm
        .macro END name
        .cfi_endproc
        .size \name, .-\name
        .endm

# The first address of the segment also stands in the program headers, which
# are mapped: a function there counts as one whose address is taken.
FUNCTION first
        ret
END first

# `mov [rbp-0x10], rsi` is 48 89 75 F0, and 75 F0 there reads as `jne inside`.
FUNCTION inside
        endbr64
        push rbp
        mov rbp, rsp
        mov [rbp-0x8], rdi
        mov [rbp-0x10], rsi
        mov rax, [rbp-0x8]
        mov rdx, [rbp-0x10]
        mov [rax], rdx
        pop rbp
        ret
END inside

# The same bytes, and a way out that is not followed.
FUNCTION inside_unknown
        endbr64
        push rbp
        mov rbp, rsp
        mov [rbp-0x8], rdi
        mov [rbp-0x10], rsi
        mov rax, [rbp-0x8]
        mov rcx, [rbp-0x10]
        mov [rax], rcx
        test rcx, rcx
        je 1f
        pop rbp
        ret
1:      jmp [rax+rdi*8+0x20]
END inside_unknown

# 75 F0 as a real `jne` of another function, to `entered`.
FUNCTION entered
        mov [rdi], rsi
        mov rax, rdi
        ret
        .cfi_endproc
        .size entered, .-entered
        .globl enters
        .type enters, @function
enters:
        .cfi_startproc
        test rdi, rdi
        nop
        nop
        nop
        nop
        .byte 0x75, 0xf0
        xor eax, eax
        ret
END enters

# RAX is overwritten before the caller's switch; nothing else is left.
FUNCTION counted
        mov rax, [rdi]
        inc rax
        mov [rdi], rax
        ret
END counted

FUNCTION switch_counted
        push rbx
        .cfi_adjust_cfa_offset 8
        mov ebx, esi
        and ebx, 3
        call counted
        mov eax, ebx
        jmp [table_counted+rax*8]
.Lc0:   mov eax, 5
        jmp 2f
.Lc1:   mov eax, 9
        jmp 2f
.Lc2:   mov eax, 12
        jmp 2f
.Lc3:   xor eax, eax
2:      pop rbx
        .cfi_adjust_cfa_offset -8
        ret
END switch_counted

# A double used only behind the caller's switch.
FUNCTION scaled
        mov rax, [rdi]
        inc rax
        mov [rdi], rax
        cvtsi2sd xmm0, rax
        ret
END scaled

FUNCTION switch_scaled
        push rbx
        .cfi_adjust_cfa_offset 8
        mov ebx, esi
        and ebx, 3
        call scaled
        mov eax, ebx
        jmp [table_scaled+rax*8]
.Ls0:   addsd xmm0, xmm0
        jmp 3f
.Ls1:   mulsd xmm0, xmm0
        jmp 3f
.Ls2:   xorps xmm0, xmm0
        jmp 3f
.Ls3:   subsd xmm0, xmm0
3:      cvttsd2si eax, xmm0
        pop rbx
        .cfi_adjust_cfa_offset -8
        ret
END switch_scaled

# A second half in RDX read only behind the caller's switch.
FUNCTION halves
        mov rax, [rdi]
        mov rdx, [rdi+8]
        lea rdx, [rdx+rdx*4]
        ret
END halves

FUNCTION switch_halves
        push rbx
        .cfi_adjust_cfa_offset 8
        mov ebx, esi
        and ebx, 3
        call halves
        mov eax, ebx
        jmp [table_halves+rax*8]
.Lh0:   lea rax, [rdx+1]
        jmp 4f
.Lh1:   lea rax, [rdx+2]
        jmp 4f
.Lh2:   xor eax, eax
        jmp 4f
.Lh3:   mov eax, 7
4:      pop rbx
        .cfi_adjust_cfa_offset -8
        ret
END switch_halves

FUNCTION _start
        and rsp, -16
        lea rdi, [rip+state]
        mov esi, 3
        call inside
        xor eax, eax
        lea rdi, [rip+state]
        call inside_unknown
        xor eax, eax
        lea rdi, [rip+state]
        call entered
        xor eax, eax
        lea rdi, [rip+state]
        call enters
        mov esi, eax
        lea rdi, [rip+state]
        call switch_counted
        mov esi, eax
        lea rdi, [rip+state]
        call switch_scaled
        mov esi, eax
        lea rdi, [rip+state]
        call switch_halves
        mov edi, eax
        mov eax, 60
        syscall
        hlt
END _start

        .section .rodata
        .p2align 3
table_counted: .quad .Lc0, .Lc1, .Lc2, .Lc3
table_scaled:  .quad .Ls0, .Ls1, .Ls2, .Ls3
table_halves:  .quad .Lh0, .Lh1, .Lh2, .Lh3
        .data
        .p2align 3
state:  .quad state, 2, 3, 4, 5
        .section .note.GNU-stack,"",@progbits
