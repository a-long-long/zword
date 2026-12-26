@ Calls a compiler does not produce, or not reliably. Every caller reads r1
@ after its call.
    .syntax unified
    .text
#ifdef THUMB
    .thumb
#else
    .arm
#endif
    .macro func name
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
    @ int by_NAME(a, b) { NAME(a); return result + r1; }
    .macro caller name
    .globl by_\name
    func by_\name
    push {r4, lr}
    bl \name
    add r0, r0, r1
    pop {r4, pc}
    done by_\name
    .endm

    func loads_two          @ ldrd
    ldrd r0, r1, [r0]
    bx lr
    done loads_two
    func loads_many         @ ldm
    ldm r0, {r0, r1}
    bx lr
    done loads_many
    func pops               @ pop
    push {r0, lr}
    pop {r1, lr}
    bx lr
    done pops
    func on_one_path        @ a write on one path only
    cmp r0, #0
    beq 1f
    mov r1, #0
1:  bx lr
    done on_one_path
    func asks_kernel        @ svc: what the kernel leaves is not modeled
    push {r7, lr}
    mov r7, #20
    svc #0
    pop {r7, pc}
    done asks_kernel
    func by_pointer         @ a call through a pointer gives r1 up
    push {r4, lr}
    ldr r3, [r0]
    blx r3
    pop {r4, pc}
    done by_pointer
    func round              @ a cycle in which nothing writes r1
    push {r4, lr}
    subs r0, r0, #1
    beq 1f
    bl back
1:  pop {r4, pc}
    done round
    func back
    push {r4, lr}
    subs r0, r0, #2
    beq 1f
    bl round
1:  pop {r4, pc}
    done back
    func jumps_on           @ a tail jump to a function that writes r1
    add r0, r0, #4
    b loads_two
    done jumps_on
    func jumps_away         @ and to one that does not
    add r0, r0, #4
    b round
    done jumps_away
    func jumps_if           @ the same behind a condition
    cmp r0, #0
    beq loads_two
    bx lr
    done jumps_if
    func jumps_to_import    @ a tail call of an import, through the PLT
    add r0, r0, #4
    b unheard_of
    done jumps_to_import
    func jumps_by_pointer   @ bx: a tail call through a pointer
    ldr r3, [r0]
    bx r3
    done jumps_by_pointer
    func jumps_unknown      @ a jump nothing resolves, which may be a table
    ldr r3, [r0]
    mov pc, r3
    done jumps_unknown
    func too_long             @ more instructions than one question reads
    .rept 600
    add r0, r0, #1
    .endr
    bx lr
    done too_long
    func takes_two
    add r0, r0, r1
    bx lr
    done takes_two

    caller loads_two
    caller loads_many
    caller pops
    caller on_one_path
    caller asks_kernel
    caller by_pointer
    caller round
    caller jumps_on
    caller jumps_away
    caller jumps_if
    caller jumps_to_import
    caller jumps_by_pointer
    caller jumps_unknown
    caller too_long
    caller strlen           @ declared: one register
    caller unheard_of       @ an import without a declaration

#ifdef THUMB
    func into_it            @ a jump into the slot of an IT instruction
    cmp r0, #0
    beq 1f
    .inst.n 0xbf18          @ it ne
1:  .inst.n 0x3001          @ addne r0, #1
    bx lr
    done into_it
#endif

    @ int by_NAME(a) { mov r1, #7; round(a); SECOND(result); }: round keeps the
    @ 7 in r1, and nothing here reads it.
    .macro handing name, second
    .globl by_\name
    func by_\name
    push {r4, lr}
    mov r1, #7
    bl round
    bl \second
    pop {r4, pc}
    done by_\name
    .endm
    handing the_next, round         @ one parameter
    handing the_next_of_two, takes_two

    @ int by_NAME(a) { FIRST(a); round(result); return result + r1; }: r1 is
    @ what FIRST left there.
    .macro behind name, first
    .globl by_\name
    func by_\name
    push {r4, lr}
    bl \first
    bl round
    add r0, r0, r1
    pop {r4, pc}
    done by_\name
    .endm
    behind two_with_result, loads_two
    behind two_unknown, jumps_unknown
    behind two_too_long, too_long

    @ int by_NAME(a, b) { if (b) a = CALLED(a); return a + r1; }: without a
    @ call r1 is b.
    .macro conditional name, called
    .globl by_\name
    func by_\name
    push {r4, lr}
    cmp r1, #0
    it ne
    blne \called
    add r0, r0, r1
    pop {r4, pc}
    done by_\name
    .endm
    conditional if_round, round
    conditional if_loads_two, loads_two
    conditional if_unknown, jumps_unknown

    @ int by_loop(n, b) { do n = round(n); while (n); return n + r1; }
    .globl by_loop
    func by_loop
    push {r4, lr}
1:  cmp r0, #9
    beq 2f
    bl round
    b 1b
2:  add r0, r0, r1
    pop {r4, pc}
    done by_loop

    .section .note.GNU-stack, "", %progbits
