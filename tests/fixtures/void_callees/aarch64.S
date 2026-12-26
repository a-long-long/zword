// Calls of functions without a result, and what is in x0 behind them. See
// README.md.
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
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	.endm
	.macro leave
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
	.endm

// The same four in each file.

fn frees_field
	enter
	ldr x0, [x0]
	bl free
	leave
done frees_field
fn calls_it
	enter
	str xzr, [x0, #8]
	bl frees_field
	leave
done calls_it
fn jumps_there
	ldr x0, [x0, #8]
	b free
done jumps_there
fn picks
	enter
	cbz w1, 1f
	mov w0, #7
	b 2f
1:	bl free
2:	leave
done picks

// Each jumps to the next, down to free.
	.macro link number, next
fn link_\number
	add x0, x0, #8
	b link_\next
done link_\number
	.endm
	.altmacro
	.macro links from, to
	.set at, \from
	.rept \to - \from
	link %at, %(at + 1)
	.set at, at + 1
	.endr
	.endm
	links 0, 70
	.noaltmacro
fn link_70
	ldr x0, [x0]
	b free
done link_70

// Two that only call each other last.
fn ping
	enter
	str xzr, [x0]
	bl pong
	leave
done ping
fn pong
	enter
	str xzr, [x0, #8]
	bl ping
	leave
done pong

// Each ends in a call, and that is all these say.
fn calls_filler
	enter
	mov x2, x1
	bl fills
	leave
done calls_filler
fn fills
	str x2, [x0]
	str x2, [x0, #8]
	ret
done fills
fn calls_mover
	enter
	mov x2, x1
	bl moves_and_frees
	leave
done calls_mover
fn moves_and_frees
	str xzr, [x0]
	mov x0, x2
	b free
done moves_and_frees

// Two returns, one with a value.
fn takes_number
	ldr w8, [x0]
	cbz w8, 1f
	mov w0, w8
	ret
1:	stp x29, x30, [sp, #-16]!
	mov x29, sp
	bl frees_field
	ldp x29, x30, [sp], #16
	ret
done takes_number

// What is in x0 is stored.
fn stores_it
	enter
	mov x19, x0
	bl free
	str x0, [x19]
	mov w0, #0
	leave
done stores_it
// The same behind a function whose code alone says that it has no result.
fn stores_what_is_there
	enter
	mov x19, x0
	bl frees_second
	str x0, [x19]
	mov w0, #0
	leave
done stores_what_is_there
fn frees_second
	enter
	mov x0, x1
	bl free
	leave
done frees_second

// A call behind it.
fn then_asks
	enter
	bl free
	bl reads_none
	leave
done then_asks
fn then_calls_out
	enter
	mov x19, x0
	bl free
	bl from_outside
	str x0, [x19]
	leave
done then_calls_out
fn then_passes_second
	enter
	bl free
	mov x1, #5
	bl from_outside
	leave
done then_passes_second
fn then_passes_one
	enter
	bl free
	bl reads_one
	leave
done then_passes_one
// On one path it sets the argument.
fn may_pass
	enter
	cbz x1, 1f
	mov x0, #3
	b 2f
1:	bl free
2:	bl from_outside
	leave
done may_pass
fn may_pass_to_none
	enter
	cbz x1, 1f
	mov x0, #3
	b 2f
1:	bl free
2:	bl reads_none
	leave
done may_pass_to_none
fn may_pass_to_many
	enter
	cbz x1, 1f
	mov x0, #3
	b 2f
1:	bl free
2:	bl reads_many
	leave
done may_pass_to_many
fn reads_none
	adrp x8, shared
	ldr x0, [x8, :lo12:shared]
	ret
done reads_none
fn reads_one
	ldr x0, [x0]
	ret
done reads_one
// As a function with a variable number of arguments does.
fn reads_many
	sub sp, sp, #64
	stp x0, x1, [sp]
	stp x2, x3, [sp, #16]
	stp x4, x5, [sp, #32]
	stp x6, x7, [sp, #48]
	mov x0, sp
	stp x29, x30, [sp, #-16]!
	bl from_outside
	ldp x29, x30, [sp], #16
	add sp, sp, #64
	ret
done reads_many

// The callee does not touch x0, which stays the argument.
fn passes_it_on
	enter
	bl sets_flag
	bl free
	leave
done passes_it_on
	.p2align 2
	.type sets_flag, %function
sets_flag:
	adrp x8, shared
	str wzr, [x8, :lo12:shared]
	ret
done sets_flag

// The result is a pair of doubles.
fn polar
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str d8, [sp, #16]
	fmov d8, d0
	fmov d0, d1
	add x0, sp, #32
	add x1, sp, #40
	bl sincos
	ldp d1, d0, [sp, #32]
	fmul d0, d0, d8
	fmul d1, d1, d8
	ldr d8, [sp, #16]
	ldp x29, x30, [sp], #48
	ret
done polar

// C++ declares it without a result.
fn deletes
	enter
	mov w1, #24
	bl _ZdlPvm
	leave
done deletes

// The callee does not touch x0, and behind the call it holds what it did
// before.
fn clears_second
	str xzr, [x1]
	ret
done clears_second
fn number_behind
	enter
	mov w0, #5
	bl clears_second
	leave
done number_behind
fn stores_own
	enter
	mov x19, x1
	bl clears_second
	str x0, [x19, #8]
	leave
done stores_own
fn jumps_to_it
	add x1, x1, #8
	b clears_second
done jumps_to_it
fn stores_behind_jump
	enter
	mov x19, x1
	bl jumps_to_it
	str x0, [x19]
	leave
done stores_behind_jump
// It writes x0 and puts the argument back, which is a result.
fn puts_back
	enter
	mov x19, x0
	bl free
	mov x0, x19
	leave
done puts_back
fn takes_back
	enter
	mov x19, x1
	bl puts_back
	str x0, [x19]
	leave
done takes_back
// The path that writes x0 has no return.
fn stops_or_keeps
	cbz x1, 1f
	mov w0, #1
	brk #1
1:	str xzr, [x0, #8]
	ret
done stops_or_keeps
fn stores_behind_stop
	enter
	mov x19, x1
	bl stops_or_keeps
	str x0, [x19]
	leave
done stores_behind_stop
// One path leaves the argument, and the other one what free left.
fn frees_if
	cbz x0, 1f
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	bl free
	ldp x29, x30, [sp], #16
1:	ret
done frees_if
fn calls_frees_if
	enter
	ldr x0, [x0]
	bl frees_if
	leave
done calls_frees_if
// It calls itself, which says nothing.
fn counts_down
	cbz x1, 1f
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	str xzr, [x0, x1, lsl #3]
	sub x1, x1, #1
	bl counts_down
	ldp x29, x30, [sp], #16
1:	ret
done counts_down

// A value of the function stays in x0 over the call of a function that does not
// touch it.
fn counted
	ldr w0, [x0]
	add w0, w0, #7
	ret
done counted
fn sets_shared
	adrp x8, shared
	str wzr, [x8, :lo12:shared]
	ret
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
	cbnz w0, 1f
	bl sets_shared
1:	leave
done sets_if_none
// Nothing of its own is there.
fn only_sets
	enter
	str wzr, [x0]
	bl sets_shared
	leave
done only_sets

	.bss
	.p2align 3
shared:
	.zero 8
