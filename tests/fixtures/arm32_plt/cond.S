@ int conditional(int a, int b): aborts for a nonzero a, else returns b + 1.
        .syntax unified
        .text
#ifdef __thumb__
        .thumb
#endif
        .global conditional
        .type conditional, %function
conditional:
        push    {r4, lr}
        mov     r4, r1
        cmp     r0, #0
#ifdef __thumb__
        it      ne
#endif
        blne    abort
        add     r0, r4, #1
        pop     {r4, pc}
        .size conditional, . - conditional
        .section .note.GNU-stack,"",%progbits
