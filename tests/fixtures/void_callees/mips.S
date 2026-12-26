# Calls of functions without a result, and what is in $2 behind them. See
# README.md.
	.option pic0
	.set noreorder
	.set noat
	.text
	.macro fn name
	.globl \name
	.type \name, @function
	.p2align 2
\name:
	.endm
	.macro done name
	.size \name, .-\name
	.endm
	.macro enter
	addiu $sp, $sp, -32
	sw $ra, 28($sp)
	.endm
	.macro leave
	lw $ra, 28($sp)
	jr $ra
	addiu $sp, $sp, 32
	.endm

# A value of the function stays in $2 over the call of a function that does not
# touch it.
fn counted
	lw $2, 0($4)
	jr $ra
	addiu $2, $2, 7
done counted
fn sets_shared
	lui $3, %hi(shared)
	jr $ra
	sw $0, %lo(shared)($3)
done sets_shared
fn counts_then_sets
	enter
	jal counted
	nop
	jal sets_shared
	nop
	leave
done counts_then_sets
# The value is set in the delay slot of the call.
fn sets_then_five
	enter
	jal sets_shared
	addiu $2, $0, 5
	leave
done sets_then_five
fn sets_if_none
	enter
	jal counted
	nop
	bnez $2, 1f
	nop
	jal sets_shared
	nop
1:	leave
done sets_if_none
# Nothing of its own is there.
fn only_sets
	enter
	jal sets_shared
	sw $0, 0($4)
	leave
done only_sets

	.bss
	.p2align 3
shared:
	.zero 8
