# Results of which a function sets the second register alone, and a function that
# has the name of one in the C library. See README.md.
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
fn sets_second
	lwz 4, 0(4)
	blr
done sets_second

fn passes_five
	enter
	mr 4, 3
	li 3, 5
	bl sets_second
	leave
done passes_five

fn jumps_to_it
	addi 4, 4, 8
	b sets_second
done jumps_to_it

fn counted
	lwz 3, 0(3)
	addi 3, 3, 7
	blr
done counted

fn sync
	li 9, 1
	stw 9, 0(5)
	blr
done sync

fn sets_shared
	li 9, 2
	stw 9, 0(5)
	blr
done sets_shared

fn counts_then_sync
	enter
	bl counted
	bl sync
	leave
done counts_then_sync

fn counts_then_sets
	enter
	bl counted
	bl sets_shared
	leave
done counts_then_sets
