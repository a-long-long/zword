@ Calls of functions without a result, and what is in r0 behind them. See
@ README.md.
	.syntax unified
	.arch armv7-a
	.text
	.macro fn name
	.globl \name
	.type \name, %function
	.p2align 2
\name:
	.endm
	.macro done name
	.size \name, .-\name
	.endm
	.arm
fn frees_field
	push {r4, lr}
	ldr r0, [r0]
	bl free
	pop {r4, pc}
done frees_field
fn calls_it
	push {r4, lr}
	mov r3, #0
	str r3, [r0, #4]
	bl frees_field
	pop {r4, pc}
done calls_it
fn jumps_there
	ldr r0, [r0, #4]
	b free
done jumps_there
fn picks
	push {r4, lr}
	cmp r1, #0
	beq 1f
	mov r0, #7
	pop {r4, pc}
1:	bl free
	pop {r4, pc}
done picks

@ A destructor hands `this` back, and the one that deletes returns nothing.
fn _ZN1AD1Ev
	push {r4, lr}
	mov r4, r0
	ldr r0, [r0, #4]
	bl free
	mov r0, r4
	pop {r4, pc}
done _ZN1AD1Ev
fn _ZN1AD0Ev
	push {r4, lr}
	mov r4, r0
	bl _ZN1AD1Ev
	mov r0, r4
	bl _ZdlPv
	pop {r4, pc}
done _ZN1AD0Ev

@ The callee does not touch r0.
fn clears_second
	mov r3, #0
	str r3, [r1]
	bx lr
done clears_second
fn number_behind
	push {r4, lr}
	mov r0, #5
	bl clears_second
	pop {r4, pc}
done number_behind
fn stores_own
	push {r4, lr}
	mov r4, r1
	bl clears_second
	str r0, [r4, #4]
	pop {r4, pc}
done stores_own

@ A value of the function stays in r0 over the call of a function that does not
@ touch it.
fn counted
	ldr r0, [r0]
	add r0, r0, #7
	bx lr
done counted
fn sets_shared
	ldr r3, 2f
	mov r2, #0
1:	add r3, pc, r3
	str r2, [r3]
	bx lr
2:	.word shared - (1b + 8)
done sets_shared
fn counts_then_sets
	push {r4, lr}
	bl counted
	bl sets_shared
	pop {r4, pc}
done counts_then_sets
fn sets_if_none
	push {r4, lr}
	bl counted
	cmp r0, #0
	bne 1f
	bl sets_shared
1:	pop {r4, pc}
done sets_if_none
@ Nothing of its own is there.
fn only_sets
	push {r4, lr}
	mov r3, #0
	str r3, [r0]
	bl sets_shared
	pop {r4, pc}
done only_sets

	.bss
	.p2align 3
shared:
	.zero 8
