// Calls of functions of the same library through its PLT stubs. See README.md.
	.text
	.macro fn name
	.type \name, %function
	.p2align 2
\name:
	.endm
	.macro done name
	.size \name, .-\name
	.endm

	.macro writes name
fn \name
	stp x0, x0, [x8]
	ret
done \name
	.endm
	.globl by_global, by_other, by_protected, by_scratch
	.weak by_weak
	.protected by_protected
	writes by_global
	writes by_other
	writes by_weak
	writes by_protected
	writes by_local
fn by_scratch
	mov x8, #3
	mul x0, x0, x8
	ret
done by_scratch
// Has the name of a function that a library declares with a scalar result, and
// reads x8.
	.globl strlen
fn strlen
	ldr x9, [x8]
	add x0, x0, x9
	ret
done strlen
// Its code only chooses a function, and does not read x8.
	.globl by_choice
	.type by_choice, %gnu_indirect_function
	.p2align 2
by_choice:
	adr x0, by_local
	ret
done by_choice
	.globl gets_through_stub
fn gets_through_stub
	add x0, x0, #1
	b by_global
done gets_through_stub
	.globl gets_handed_on_through_stub
fn gets_handed_on_through_stub
	add x0, x0, #2
	b by_other
done gets_handed_on_through_stub
fn hands_result_on
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	bl gets_handed_on_through_stub
	ldp x29, x30, [sp], #48
	ret
done hands_result_on

	.macro over name callee
	.globl over_\name
fn over_\name
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x0, [sp, #24]
	mov x9, #5
	str x9, [sp, #32]
	add x8, sp, #24
	bl \callee
	ldr x0, [sp, #24]
	ldr x1, [sp, #32]
	add x0, x0, x1
	ldp x29, x30, [sp], #48
	ret
done over_\name
	.endm
	over global by_global
	over weak by_weak
	over protected by_protected
	over scratch by_scratch
	over choice by_choice
	over declared strlen
