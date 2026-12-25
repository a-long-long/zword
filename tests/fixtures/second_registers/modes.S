@ A32 and Thumb code that call each other. The file without symbols does not
@ say which is which: only the calls do.
    .syntax unified
    .arch armv7-a
    .text

    .macro func name, state
    .balign 4
    .\state
    .globl \name
    .type \name, %function
\name:
    .endm
    .macro done name
    .size \name, . - \name
    .endm

    @ int NAME(a, b) { return TARGET(a) + r1; }. The linker writes bl or blx,
    @ as TARGET needs it.
    .macro caller name, state, target
    func \name, \state
    push {r4, lr}
    bl \target
    add r0, r0, r1
    pop {r4, pc}
    done \name
    .endm

    @ All of them are called from here, so that a sweep finds them.
    func _start, arm
    .irp name, a_by_a_keeps, a_by_t_keeps, a_by_t_through_a, a_by_a_writes, a_by_t_writes, a_by_a_jumps_t, a_by_named_thumb
    bl \name
    .endr
    .irp name, t_by_t_keeps, t_by_a_keeps, t_by_a_through_t, t_by_t_jumps_a, t_by_t_writes, t_by_a_writes
    bl \name
    .endr
1:  b 1b
    done _start

    caller a_by_a_keeps, arm, a_keeps
    caller a_by_t_keeps, arm, t_keeps
    caller a_by_t_through_a, arm, t_through_a
    caller a_by_a_writes, arm, a_writes
    caller a_by_t_writes, arm, t_writes
    caller t_by_t_keeps, thumb, t_keeps
    caller t_by_a_keeps, thumb, a_keeps
    caller t_by_a_through_t, thumb, a_through_t
    caller a_by_a_jumps_t, arm, a_jumps_t
    caller t_by_t_jumps_a, thumb, t_jumps_a
    caller t_by_t_writes, thumb, t_writes
    caller t_by_a_writes, thumb, a_writes

    func a_keeps, arm
    add r0, r0, #1
    bx lr
    done a_keeps
    func t_keeps, thumb
    adds r0, #1
    bx lr
    done t_keeps
    func a_writes, arm
    mov r1, #0
    bx lr
    done a_writes
    func t_writes, thumb
    movs r1, #0
    bx lr
    done t_writes

    @ A call into the other instruction set behind the first call.
    func a_through_t, arm
    push {r3, lr}
    bl t_keeps
    pop {r3, pc}
    done a_through_t
    func t_through_a, thumb
    push {r3, lr}
    bl a_keeps
    pop {r3, pc}
    done t_through_a

    @ A jump cannot change the instruction set: the linker puts a stub between.
    func a_jumps_t, arm
    b t_keeps
    done a_jumps_t
    func t_jumps_a, thumb
    b.w a_keeps
    done t_jumps_a

    @ A32 code whose mapping symbol says Thumb, and a bl that stays in A32.
    .balign 4
    .thumb
    .inst.n 0x0001, 0xe280  @ add r0, r0, #1
    .inst.w 0xff1ee12f      @ bx lr
    .arm
    .globl a_by_named_thumb
    .type a_by_named_thumb, %function
a_by_named_thumb:
    push {r4, lr}
    .inst 0xebfffffb        @ bl to that code, 12 bytes back
    add r0, r0, r1
    pop {r4, pc}
    done a_by_named_thumb
