@ Functions that push r3 beside lr to keep the stack pointer a multiple of
@ eight, and functions that push a register because they need it.
    .syntax unified
#ifdef __ARM_PCS_VFP
    .eabi_attribute Tag_ABI_VFP_args, 1  @ floating-point arguments in registers
#endif
    .text
#ifdef THUMB
    .thumb
#else
    .arm
#endif
    .macro func name
    .globl \name
    .align 2
    .type \name, %function
#ifdef THUMB
    .thumb_func
#endif
\name:
    .endm
    .macro done name
    .size \name, . - \name
    .endm

    func next               @ int next(void)
    ldr r2, 1f
2:  add r2, pc
    ldr r0, [r2]
    add r0, r0, #1
    str r0, [r2]
    bx lr
    .align 2
#ifdef THUMB
1:  .word counter - (2b + 4)
#else
1:  .word counter - (2b + 8)
#endif
    done next
    func takes_three        @ int takes_three(int a, int b, int c)
    add r0, r0, r1
    add r0, r0, r2
    bx lr
    done takes_three
    func takes_four         @ int takes_four(int a, int b, int c, int d)
    add r0, r0, r1
    add r0, r0, r2
    add r0, r0, r3
    bx lr
    done takes_four
    func takes_five         @ int takes_five(int a, int b, int c, int d, int e)
    ldr r12, [sp]
    add r0, r0, r1
    add r0, r0, r2
    add r0, r0, r3
    add r0, r0, r12
    bx lr
    done takes_five

    @ Nothing means r3.

    func call               @ int call(void) { next(); return next(); }
    push {r3, lr}
    bl next
    bl next
    pop {r3, pc}
    done call
    func jump               @ int jump(void) { next(); return next(); }
    push {r3, lr}
    bl next
    pop {r3, lr}
    b next
    done jump
    func jump_with_three    @ return takes_three(next(), 2, 3)
    push {r3, lr}
    bl next
    mov r1, #2
    mov r2, #3
    pop {r3, lr}
    b takes_three
    done jump_with_three
    func leave_early        @ if (next()) return; next();
    push {r3, lr}
    bl next
    cmp r0, #0
#ifdef THUMB
    beq 3f
    pop {r3, pc}
3:
#else
    popne {r3, pc}
#endif
    bl next
    pop {r3, pc}
    done leave_early
    func three_words        @ int three_words(void) { next(); return next(); }
    push {r1, r2, r3, lr}
    bl next
    bl next
    add sp, sp, #12
    ldr pc, [sp], #4
    done three_words
    func through_pointer    @ int through_pointer(int (**f)(void)) { return (*f)() + 1; }
    push {r3, lr}
    ldr r3, [r0]
    blx r3
    add r0, r0, #1
    pop {r3, pc}
    done through_pointer
    .macro caller name      @ int calls_NAME(void) { return NAME() + 1; }
    func calls_\name
    push {r4, lr}
    bl \name
    add r0, r0, #1
    pop {r4, pc}
    done calls_\name
    .endm
    func mixed              @ int mixed(int a, int b) { return takes_three(a ^ b, b, 3); }
    push {r3, lr}
    eor r0, r0, r1
    mov r2, #3
    bl takes_three
    pop {r3, pc}
    done mixed
    caller call
    caller mixed
    caller jump
    caller jump_with_three
    caller three_words
    caller through_pointer

    @ The function needs the register it pushes.

    func jump_with_four     @ int jump_with_four(int, int, int, int d) { next(); return takes_four(1, 2, 3, d); }
    push {r3, lr}
    bl next
    mov r0, #1
    mov r1, #2
    mov r2, #3
    pop {r3, lr}
    b takes_four
    done jump_with_four
    caller jump_with_four
    func read_back          @ int read_back(int, int, int, int d) { next(); return d; }
    push {r3, lr}
    bl next
    ldr r0, [sp]
    pop {r3, pc}
    done read_back
    caller read_back
    func pointer_below      @ takes_three(&{b, c, d}, 2, 3)
    push {r1, r2, r3, lr}
    mov r0, sp
    mov r1, #2
    mov r2, #3
    bl takes_three
    add sp, sp, #12
    ldr pc, [sp], #4
    done pointer_below
    caller pointer_below
    func on_the_stack       @ takes_five(1, a, b, c, d)
    push {r3, lr}
    mov r3, r2
    mov r2, r1
    mov r1, r0
    mov r0, #1
    bl takes_five
    pop {r3, pc}
    done on_the_stack
    caller on_the_stack
    func put_back           @ int put_back(int, int, int c) { next(); return takes_three(1, 2, c); }
    push {r2, lr}
    bl next
    mov r0, #1
    mov r1, #2
    pop {r2, lr}
    b takes_three
    done put_back
    func returned           @ int returned(int a) { next(); return a; }
    push {r0, lr}
    bl next
    pop {r0, pc}
    done returned
    func variadic           @ int variadic(int a, ...)
    push {r0, r1, r2, r3}
    push {r3, lr}
    bl next
    pop {r3, lr}
    add sp, sp, #16
    bx lr
    done variadic
    func variadic_of_two    @ int variadic_of_two(int a, int b, ...)
    push {r2, r3}
    push {r3, lr}
    bl next
    pop {r3, lr}
    add sp, sp, #8
    bx lr
    done variadic_of_two
    caller variadic_of_two
    func block              @ all four at once
    push {r0, r1, r2, r3, r4, lr}
    bl next
    add sp, sp, #16
    pop {r4, pc}
    done block
    caller block

    .data
    .align 2
counter:
    .word 0
