@ Results of which a function sets the second register alone, and a function that
@ has the name of one in the C library. See README.md.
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
fn sets_second
	ldr r1, [r1]
	bx lr
done sets_second

fn passes_five
	push {r4, lr}
	mov r1, r0
	mov r0, #5
	bl sets_second
	pop {r4, pc}
done passes_five

fn jumps_to_it
	add r1, r1, #8
	b sets_second
done jumps_to_it

fn counted
	ldr r0, [r0]
	add r0, r0, #7
	bx lr
done counted

fn sync
	ldr r3, 2f
	mov r2, #1
1:	add r3, pc, r3
	str r2, [r3]
	bx lr
2:	.word shared - (1b + 8)
done sync

fn sets_shared
	ldr r3, 2f
	mov r2, #2
1:	add r3, pc, r3
	str r2, [r3]
	bx lr
2:	.word shared - (1b + 8)
done sets_shared

fn counts_then_sync
	push {r4, lr}
	bl counted
	bl sync
	pop {r4, pc}
done counts_then_sync

fn counts_then_sets
	push {r4, lr}
	bl counted
	bl sets_shared
	pop {r4, pc}
done counts_then_sets

	.bss
	.p2align 3
shared:
	.zero 8
