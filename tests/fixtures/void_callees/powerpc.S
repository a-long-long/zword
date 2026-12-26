# Calls of functions without a result, and what is in r3 behind them. See
# README.md.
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
	stwu 1, -16(1)
	mflr 0
	stw 0, 20(1)
	.endm
	.macro leave
	lwz 0, 20(1)
	mtlr 0
	addi 1, 1, 16
	blr
	.endm
# The stub of an import counts from r30, which each function that calls one sets
# to the address of the table.
	.macro enter_got
	stwu 1, -16(1)
	mflr 0
	bcl 20, 31, 0f
0:	stw 30, 8(1)
	mflr 30
	stw 0, 20(1)
	addis 30, 30, _GLOBAL_OFFSET_TABLE_-0b@ha
	addi 30, 30, _GLOBAL_OFFSET_TABLE_-0b@l
	.endm
	.macro leave_got
	lwz 0, 20(1)
	lwz 30, 8(1)
	mtlr 0
	addi 1, 1, 16
	blr
	.endm
fn frees_field
	enter_got
	lwz 3, 0(3)
	bl free@plt
	leave_got
done frees_field
fn calls_it
	enter
	li 9, 0
	stw 9, 4(3)
	bl frees_field
	leave
done calls_it
fn picks
	enter_got
	cmpwi 4, 0
	beq 1f
	li 3, 7
	b 2f
1:	bl free@plt
2:	leave_got
done picks

# The callee does not touch r3.
fn clears_second
	li 9, 0
	stw 9, 0(4)
	blr
done clears_second
fn number_behind
	enter
	li 3, 5
	bl clears_second
	leave
done number_behind
fn stores_own
	enter
	stw 31, 12(1)
	mr 31, 4
	bl clears_second
	stw 3, 4(31)
	lwz 31, 12(1)
	leave
done stores_own

# A value of the function stays in r3 over the call of a function that does not
# touch it.
fn counted
	lwz 3, 0(3)
	addi 3, 3, 7
	blr
done counted
fn sets_shared
	mflr 0
	bcl 20, 31, 0f
0:	mflr 9
	mtlr 0
	li 10, 0
	addis 9, 9, shared-0b@ha
	stw 10, shared-0b@l(9)
	blr
done sets_shared
fn counts_then_sets
	enter
	bl counted
	bl sets_shared
	leave
done counts_then_sets
fn sets_if_none
	enter
	bl counted
	cmpwi 3, 0
	bne 1f
	bl sets_shared
1:	leave
done sets_if_none
# Nothing of its own is there.
fn only_sets
	enter
	li 9, 0
	stw 9, 0(3)
	bl sets_shared
	leave
done only_sets

	.bss
	.p2align 3
shared:
	.zero 8
