.text
.globl _main
_main:
    pushq %rbp
    movq %rsp,%rbp
    testl %edi,%edi
    jne Lstack
    xorl %eax,%eax
    popq %rbp
    ret
Lstack:
    callq ___stack_chk_fail
    ud2
.globl _squares
_squares:
    mulsd %xmm0, %xmm0
    ret
.globl _ordinary
_ordinary:
    leal 3(%rdi), %eax
    ret
