// Results of which a function sets the second register alone, and a function that
// has the name of one in the C library. See README.md.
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
	.macro enter
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	.endm
	.macro leave
	ldp x29, x30, [sp], #16
	ret
	.endm
fn sets_second
	ldr x1, [x1]
	ret
done sets_second

fn passes_five
	enter
	mov x1, x0
	mov x0, #5
	bl sets_second
	leave
done passes_five

fn jumps_to_it
	add x1, x1, #8
	b sets_second
done jumps_to_it

fn counted
	ldr x0, [x0]
	add x0, x0, #7
	ret
done counted

fn sync
	adrp x1, shared
	mov w2, #1
	str w2, [x1, :lo12:shared]
	ret
done sync

fn sets_shared
	adrp x1, shared
	mov w2, #2
	str w2, [x1, :lo12:shared]
	ret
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

	.bss
	.p2align 3
shared:
	.zero 8
