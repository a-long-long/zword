# Calls of functions without a result, and what is in a0 behind them. See
# README.md.
	.option norvc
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
	addi sp, sp, -16
	sd ra, 8(sp)
	.endm
	.macro leave
	ld ra, 8(sp)
	addi sp, sp, 16
	ret
	.endm
fn frees_field
	enter
	ld a0, 0(a0)
	call free
	leave
done frees_field
fn calls_it
	enter
	sd zero, 8(a0)
	call frees_field
	leave
done calls_it
fn jumps_there
	ld a0, 8(a0)
	tail free
done jumps_there
fn picks
	enter
	beqz a1, 1f
	li a0, 7
	j 2f
1:	call free
2:	leave
done picks

# The callee does not touch a0.
fn clears_second
	sd zero, 0(a1)
	ret
done clears_second
fn number_behind
	enter
	li a0, 5
	call clears_second
	leave
done number_behind
fn stores_own
	enter
	sd s0, 0(sp)
	mv s0, a1
	call clears_second
	sd a0, 8(s0)
	ld s0, 0(sp)
	leave
done stores_own

# A value of the function stays in a0 over the call of a function that does not
# touch it.
fn counted
	lw a0, 0(a0)
	addiw a0, a0, 7
	ret
done counted
fn sets_shared
	lla a5, shared
	sw zero, 0(a5)
	ret
done sets_shared
fn counts_then_sets
	enter
	call counted
	call sets_shared
	leave
done counts_then_sets
fn sets_if_none
	enter
	call counted
	bnez a0, 1f
	call sets_shared
1:	leave
done sets_if_none
# Nothing of its own is there.
fn only_sets
	enter
	sw zero, 0(a0)
	call sets_shared
	leave
done only_sets

	.bss
	.p2align 3
shared:
	.zero 8
