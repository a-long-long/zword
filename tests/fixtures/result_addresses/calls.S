// Calls with an address of the own stack in x8, the register AAPCS64 passes
// the address of a large result in. See README.md.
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

// What a call can reach.

// Writes three words through x8.
fn by_number
	add x1, x0, x0, lsl #1
	stp x0, x1, [x8]
	mov x1, #1
	str x1, [x8, #16]
	ret
done by_number
// Writes the first word only.
fn by_first
	str x0, [x8]
	ret
done by_first
// x8 is a scratch register here.
fn by_scratch
	mov x8, #3
	mul x0, x0, x8
	ret
done by_scratch
// Clears x8, whatever it holds.
fn by_cleared
	eor x8, x8, x8
	add x0, x0, x8
	ret
done by_cleared
// The same behind a call.
fn by_scratch_later
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	bl by_scratch
	mov x8, #5
	add x0, x0, x8
	ldp x29, x30, [sp], #16
	ret
done by_scratch_later
// Hands x8 on, to a function that reads it.
fn by_jump
	add x0, x0, #1
	b by_number
done by_jump
fn by_call
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	bl by_jump
	ldp x29, x30, [sp], #16
	ret
done by_call
// Hands x8 on to code that is not here.
fn by_import
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	bl from_outside
	ldp x29, x30, [sp], #16
	ret
done by_import
fn stores_then_jumps
	str x1, [x8]
	mov x0, x1
	br x2
done stores_then_jumps
fn stores_then_calls
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	str x1, [x8]
	mov x0, x1
	blr x2
	ldp x29, x30, [sp], #16
	ret
done stores_then_calls
fn by_pointer
	br x1
done by_pointer
// Reads x8 behind the instructions a callee is examined to.
fn by_length
	.rept 700
	add x0, x0, #1
	.endr
	str x0, [x8]
	ret
done by_length
// Writes x8 first and is as long.
fn by_length_scratch
	mov x8, #3
	.rept 700
	add x0, x0, x8
	.endr
	ret
done by_length_scratch
// Has a word that is no instruction, with x8 untouched on the way to it.
fn by_hole
	cbz x0, 1f
	.inst 0x02000000
1:	mov x8, #1
	add x0, x0, x8
	ret
done by_hole
// The same with x8 written on every path to it.
fn by_hole_behind
	mov x8, #1
	cbz x0, 1f
	.inst 0x02000000
1:	add x0, x0, x8
	ret
done by_hole_behind
// Loads its argument and jumps to a function that writes through x8.
fn by_load_and_jump
	ldr x0, [x0]
	b by_number
done by_load_and_jump
// Touches the stack below and leaves x8 alone, as a stack probe does.
fn keeps
	lsl x16, x15, #4
	sub x17, sp, x16
	ldr xzr, [x17]
	ret
done keeps
// Reads x8 behind such a call.
fn by_probe
	stp x29, x30, [sp, #-16]!
	mov x15, #2
	bl keeps
	mov x9, x8
	stp x0, x0, [x9]
	ldp x29, x30, [sp], #16
	ret
done by_probe
// Hands x8 on behind such a call.
fn by_probe_and_call
	stp x29, x30, [sp, #-16]!
	mov x15, #2
	bl keeps
	bl by_number
	ldp x29, x30, [sp], #16
	ret
done by_probe_and_call
// Has such a call and never reads x8.
fn by_probe_alone
	stp x29, x30, [sp, #-16]!
	mov x15, #2
	bl keeps
	ldp x29, x30, [sp], #16
	ret
done by_probe_alone
// Reads what a function that writes x8 left there.
fn by_written
	stp x29, x30, [sp, #-16]!
	bl by_scratch
	add x0, x0, x8
	ldp x29, x30, [sp], #16
	ret
done by_written
// Reads x8 behind a call whose code is not in the file.
fn by_import_before
	stp x29, x30, [sp, #-16]!
	bl from_outside
	str x0, [x8]
	ldp x29, x30, [sp], #16
	ret
done by_import_before
// Two that jump to each other, x8 untouched.
fn by_ring
	cbz x0, 1f
	sub x0, x0, #1
	b by_ring_back
1:	ret
done by_ring
fn by_ring_back
	cbz x0, 1f
	sub x0, x0, #2
	b by_ring
1:	ret
done by_ring_back
// Reads x8 behind more jumps than one body holds blocks (64).
	.macro step number next
fn by_steps_\number
	add x0, x0, #1
	b by_steps_\next
done by_steps_\number
	.endm
	.altmacro
	.set at, 0
	.rept 80
	.set next, at + 1
	step %at, %next
	.set at, next
	.endr
	.noaltmacro
fn by_steps_80
	str x0, [x8]
	ret
done by_steps_80

// What a function does with the x8 it receives.

// Keeps the address over a call. What it returns with in x0 is left over.
	.macro keeps_address name
fn \name
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x8
	bl from_outside
	stp x0, x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done \name
	.endm
	keeps_address gets_saved
// The same for functions whose x0 a caller reads, or hands on.
	keeps_address gets_read_too
	keeps_address gets_read_on_a_path
	keeps_address gets_handed_on
	keeps_address gets_passed_on
	keeps_address gets_jumped_to
fn reads_x0_too
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	bl gets_read_too
	ldr x1, [sp, #24]
	add x0, x0, x1
	ldp x29, x30, [sp], #48
	ret
done reads_x0_too
fn gets_spilled
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x8, [sp, #24]
	bl from_outside
	ldr x8, [sp, #24]
	str x0, [x8]
	ldp x29, x30, [sp], #32
	ret
done gets_spilled
// Hands the address on as an argument.
fn fills
	stp x1, x1, [x0]
	ret
done fills
fn fills_second
	str x0, [x1]
	ret
done fills_second
fn fills_through
	mov x0, x1
	mov x1, #4
	b fills
done fills_through
fn gets_by_first
	stp x29, x30, [sp, #-16]!
	mov x0, x8
	mov x1, #3
	bl fills
	ldp x29, x30, [sp], #16
	ret
done gets_by_first
fn gets_by_second
	mov x1, x8
	b fills_second
done gets_by_second
fn gets_by_two
	mov x1, x8
	b fills_through
done gets_by_two
fn gets_by_copy
	stp x29, x30, [sp, #-16]!
	mov x1, x0
	mov x0, x8
	mov x2, #24
	bl memcpy
	ldp x29, x30, [sp], #16
	ret
done gets_by_copy
// The same to a function that is not here.
fn hands_unknown
	stp x29, x30, [sp, #-16]!
	mov x0, x8
	bl from_outside
	ldp x29, x30, [sp], #16
	ret
done hands_unknown
// Writes through every address of a row.
fn gets_row
1:	str x0, [x8], #8
	subs x0, x0, #1
	b.ne 1b
	ret
done gets_row
// Makes a value for its return as well.
fn gets_and_makes
	str x0, [x8]
	add x0, x1, #1
	ret
done gets_and_makes
// Has an object in x0, as a C++ member function.
fn gets_member
	ldr x9, [x0]
	stp x9, x1, [x8]
	ret
done gets_member
fn gets_float
	str d0, [x8]
	ret
done gets_float
fn gets_float_twice
	fadd d0, d0, d0
	str d0, [x8]
	ret
done gets_float_twice
// Makes a value in v0 on one path that nothing uses.
fn gets_float_on_a_path
	str x0, [x8]
	cbz x0, 1f
	fadd d0, d1, d1
1:	ret
done gets_float_on_a_path
fn gets_variadic
	sub sp, sp, #64
	stp x1, x2, [sp, #8]
	stp x3, x4, [sp, #24]
	stp x5, x6, [sp, #40]
	str x7, [sp, #56]
	ldr x9, [sp, #8]
	stp x0, x9, [x8]
	add sp, sp, #64
	ret
done gets_variadic
// These read x8 and store nothing through it.
fn loads_only
	ldr x9, [x8]
	add x0, x0, x9
	ret
done loads_only
fn compares_only
	cmp x8, #0
	cset x0, ne
	ret
done compares_only
// A fragment that LLVM's outliner moved out: x8 is what the code around it had.
fn OUTLINED_FUNCTION_0
	str x0, [x8]
	ret
done OUTLINED_FUNCTION_0
// Such fragments without the name: each uses a register as the code around it
// left it, or reads what x8 points to.
	.arch armv8-a+lse
fn moved_temporary
	rev x11, x11
	str x11, [x8]
	ret
done moved_temporary
fn moved_saved
	str x23, [x8]
	ret
done moved_saved
fn moved_unsaved
	mov x23, x0
	str x0, [x8]
	ret
done moved_unsaved
fn moved_count
	mov x9, #-1
	ldaddl x9, x8, [x8]
	cmp x8, #1
	cset x0, eq
	ret
done moved_count
// No fragment: it saves the register it uses.
fn gets_behind_saves
	stp x19, x20, [sp, #-16]!
	mov x19, x0
	str x19, [x8]
	ldp x19, x20, [sp], #16
	ret
done gets_behind_saves
// No fragment: Swift passes the object of a method in x20.
fn gets_from_object
	ldr q0, [x20]
	str q0, [x8]
	ret
done gets_from_object
// A function of Swift, main.both() -> (), which can return a word in x0 as
// well: x0 is what it received. Then one with a name as Swift 4.0 made it, and
// the same in C, the second time under a name that begins like that one.
fn _$s4main4bothyyF
	add x0, x1, #1
	str x0, [x8]
	ret
done _$s4main4bothyyF
fn _T04main3oldyyF
	add x0, x1, #1
	str x0, [x8]
	ret
done _T04main3oldyyF
fn gets_in_c
	add x0, x1, #1
	str x0, [x8]
	ret
done gets_in_c
fn T0_gets_in_c
	add x0, x1, #1
	str x0, [x8]
	ret
done T0_gets_in_c
// Hands the x8 it received to a function that reads it.
fn hands_loaded
	stp x29, x30, [sp, #-16]!
	bl loads_only
	add x0, x0, #1
	ldp x29, x30, [sp], #16
	ret
done hands_loaded
// Two words come back in x0 and x1.
fn small
	add x1, x0, #1
	ret
done small
fn over_small
	stp x29, x30, [sp, #-16]!
	bl small
	add x0, x0, x1
	ldp x29, x30, [sp], #16
	ret
done over_small
// Reads x0 on one of two paths, not on the one that goes straight on.
fn reads_on_a_path
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	bl gets_read_on_a_path
	ldr x9, [sp, #24]
	cbz x9, 1f
	mov x0, #1
	b 2f
1:	add x0, x0, #2
2:	ldp x29, x30, [sp], #48
	ret
done reads_on_a_path
// Returns with what the callee left in x0. The next one ignores it, and the
// one behind it ignores what this one returns.
fn hands_result_on
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	bl gets_handed_on
	ldp x29, x30, [sp], #48
	ret
done hands_result_on
fn ignores_result
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	bl gets_handed_on
	mov x0, #0
	ldp x29, x30, [sp], #48
	ret
done ignores_result
fn ignores_wrapper
	stp x29, x30, [sp, #-16]!
	mov x29, sp
	bl hands_result_on
	mov x0, #0
	ldp x29, x30, [sp], #16
	ret
done ignores_wrapper
// Goes on to another call with it.
fn passes_result_on
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	bl gets_passed_on
	bl from_outside
	mov x0, #0
	ldp x29, x30, [sp], #48
	ret
done passes_result_on
// Leaves it to its own callers.
fn jumps_on
	mov x1, #1
	b gets_jumped_to
done jumps_on

// The calls: two words of an object are stored, the call gets the address of
// the object in x8, and both words are read again.

	.macro over name callee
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
	over number by_number
	over first by_first
	over jump by_jump
	over call by_call
	over scratch by_scratch
	over scratch_later by_scratch_later
	over length_scratch by_length_scratch
	over import from_outside
	over known_import strlen
	over handed_import by_import
	over handed_pointer by_pointer
	over length by_length
	over hole by_hole
	over steps by_steps_0
	over hole_behind by_hole_behind
	over ring by_ring
	over ring_back by_ring_back
	over allocation malloc
	over probe by_probe
	over probe_and_call by_probe_and_call
	over probe_alone by_probe_alone
	over written by_written
	over import_before by_import_before
	over kept gets_saved
	over copied gets_by_copy
	over first_argument gets_by_first
	over loaded loads_only
	over outlined OUTLINED_FUNCTION_0
	over handed_unknown hands_unknown
	over moved_temporary moved_temporary
	over moved_saved moved_saved
	over moved_unsaved moved_unsaved
	over moved_count moved_count
// A number for a function that compares x8.
fn over_number_compared
	stp x29, x30, [sp, #-16]!
	mov x8, #3
	bl compares_only
	add x0, x0, #1
	ldp x29, x30, [sp], #16
	ret
done over_number_compared
// What the call in front left in x8 is not known.
fn over_unknown_loaded
	stp x29, x30, [sp, #-16]!
	bl from_outside
	bl loads_only
	add x0, x0, #1
	ldp x29, x30, [sp], #16
	ret
done over_unknown_loaded
// The same, or an address of the own stack.
fn over_slot_or_unknown
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	stp x0, x1, [sp, #24]
	add x8, sp, #24
	cbz x1, 1f
	bl from_outside
1:	bl loads_only
	ldr x0, [sp, #24]
	ldp x29, x30, [sp], #48
	ret
done over_slot_or_unknown
// The address is one the function received.
fn over_parameter
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x8, x1
	bl by_number
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done over_parameter
// Through a pointer.
fn over_pointer
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x0, [sp, #24]
	mov x9, #5
	str x9, [sp, #32]
	add x8, sp, #24
	blr x1
	ldr x0, [sp, #24]
	ldr x1, [sp, #32]
	add x0, x0, x1
	ldp x29, x30, [sp], #48
	ret
done over_pointer
// The value of before the call would decide the branch.
fn over_branch
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str wzr, [sp, #24]
	add x8, sp, #24
	bl by_number
	ldr w1, [sp, #24]
	cbz w1, 1f
	ldr x0, [sp, #32]
	ldp x29, x30, [sp], #48
	ret
1:	mov x0, #7
	ldp x29, x30, [sp], #48
	ret
done over_branch
// The address stays in a callee-saved register. The slot holds a parameter.
fn over_saved
	stp x29, x30, [sp, #-64]!
	mov x29, sp
	str x19, [sp, #16]
	add x19, sp, #32
	str x0, [x19]
	mov x8, x19
	bl by_number
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #64
	ret
done over_saved
// The same with an address from outside, which any call may write.
fn over_outside
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	str x0, [x19]
	mov x8, x19
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done over_outside
// The slot is used again in every round.
fn over_loop
	stp x29, x30, [sp, #-64]!
	mov x29, sp
	stp x19, x20, [sp, #16]
	mov x19, x0
	mov x20, #0
1:	str x20, [sp, #40]
	add x8, sp, #40
	mov x0, x19
	bl by_number
	ldr x0, [sp, #40]
	add x20, x20, x0
	subs x19, x19, #1
	b.ne 1b
	mov x0, x20
	ldp x19, x20, [sp, #16]
	ldp x29, x30, [sp], #64
	ret
done over_loop
// The call is on one path only.
fn over_one_path
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x1, [sp, #24]
	cbz x0, 1f
	add x8, sp, #24
	bl by_number
1:	ldr x0, [sp, #24]
	ldp x29, x30, [sp], #48
	ret
done over_one_path
// One of two slots, chosen by a branch.
fn over_either
	stp x29, x30, [sp, #-96]!
	mov x29, sp
	str x1, [sp, #24]
	str x1, [sp, #56]
	add x8, sp, #24
	cbz x0, 1f
	add x8, sp, #56
1:	bl by_number
	ldr x0, [sp, #24]
	ldr x1, [sp, #56]
	add x0, x0, x1
	ldp x29, x30, [sp], #96
	ret
done over_either
// The same through seventy choices.
fn over_many
	stp x29, x30, [sp, #-96]!
	mov x29, sp
	str x1, [sp, #24]
	str x1, [sp, #56]
	add x8, sp, #24
	add x9, sp, #56
	.set at, 0
	.rept 70
	cmp x0, #at
	csel x8, x9, x8, eq
	.set at, at + 1
	.endr
	bl by_number
	ldr x0, [sp, #24]
	ldr x1, [sp, #56]
	add x0, x0, x1
	ldp x29, x30, [sp], #96
	ret
done over_many
// An element of an array on the stack, chosen by the argument.
fn over_element
	stp x29, x30, [sp, #-128]!
	mov x29, sp
	str x1, [sp, #32]
	mov x9, #24
	add x10, sp, #32
	madd x8, x0, x9, x10
	bl by_number
	ldr x0, [sp, #32]
	ldp x29, x30, [sp], #128
	ret
done over_element
// One slot goes out in x8. The other holds a parameter and lies behind it.
fn over_beside
	stp x29, x30, [sp, #-64]!
	mov x29, sp
	str x0, [sp, #56]
	str x0, [sp, #24]
	add x8, sp, #24
	bl by_number
	ldr x0, [sp, #56]
	ldr x1, [sp, #24]
	add x0, x0, x1
	ldp x29, x30, [sp], #64
	ret
done over_beside
// One slot goes out in x0, one in x8.
fn over_both
	stp x29, x30, [sp, #-80]!
	mov x29, sp
	str x0, [sp, #56]
	str x0, [sp, #24]
	add x0, sp, #56
	add x8, sp, #24
	bl from_outside
	ldr x0, [sp, #56]
	ldr x1, [sp, #24]
	add x0, x0, x1
	ldp x29, x30, [sp], #80
	ret
done over_both
// Nothing reads the object behind the call.
fn over_unread
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x0, [sp, #24]
	add x8, sp, #24
	bl by_number
	mov x0, #3
	ldp x29, x30, [sp], #48
	ret
done over_unread
fn over_unread_import
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x0, [sp, #24]
	add x8, sp, #24
	bl from_outside
	mov x0, #3
	ldp x29, x30, [sp], #48
	ret
done over_unread_import
// A jump out of the function with an address of its own stack.
fn over_and_out
	str x0, [sp, #-32]
	sub x8, sp, #32
	b by_number
done over_and_out
// Three words are filled, a function that hands x8 on gets their address, and
// the first word is tested.
fn over_filled
	stp x29, x30, [sp, #-64]!
	mov x29, sp
	mov x8, #-0x5555555555555556
	stp x8, x8, [sp, #24]
	str x8, [sp, #40]
	add x8, sp, #24
	bl by_load_and_jump
	ldr x0, [sp, #24]
	cbz x0, 1f
	bl from_outside
	ldp x29, x30, [sp], #64
	ret
1:	mov x0, #9
	ldp x29, x30, [sp], #64
	ret
done over_filled

// The object is a part of a larger one, whose address another call gets, so
// that the text prints it as fields of a structure.
fn over_part_of_structure
	stp x29, x30, [sp, #-112]!
	mov x29, sp
	mov x9, #-0x5555555555555556
	stp x0, x1, [sp, #32]
	stp x9, x9, [sp, #48]
	str x9, [sp, #64]
	str w2, [sp, #72]
	add x8, sp, #48
	bl by_load_and_jump
	ldr x9, [sp, #48]
	cbz x9, 1f
	add x0, sp, #32
	bl from_outside
	ldr w1, [sp, #72]
	add x0, x0, x1
	ldr x1, [sp, #48]
	add x0, x0, x1
	ldp x29, x30, [sp], #112
	ret
1:	mov x0, #9
	ldp x29, x30, [sp], #112
	ret
done over_part_of_structure

// What counts as a read of the object behind a call into the unknown.

	.macro behind name
fn behind_\name
	stp x29, x30, [sp, #-80]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	str x0, [sp, #32]
	add x8, sp, #32
	bl from_outside
	.endm
	.macro behind_done name
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #80
	ret
done behind_\name
	.endm
	behind part
	ldr x0, [sp, #48]
	behind_done part
	behind from_below
	ldp x1, x0, [sp, #24]
	add x0, x0, x1
	behind_done from_below
	behind rewritten
	str xzr, [sp, #32]
	ldr x0, [sp, #40]
	behind_done rewritten
	behind handed
	add x0, sp, #32
	bl from_outside
	mov x0, #1
	behind_done handed
	behind part_handed
	add x0, sp, #40
	bl from_outside
	mov x0, #1
	behind_done part_handed
	behind stored
	add x9, sp, #32
	str x9, [x19]
	mov x0, #1
	behind_done stored
	behind returned
	add x0, sp, #32
	behind_done returned
	behind nothing
	mov x0, #1
	behind_done nothing
// Round a loop: the read stands in front of the call.
fn behind_round
	stp x29, x30, [sp, #-64]!
	mov x29, sp
	stp x19, x20, [sp, #16]
	mov x19, x0
	mov x20, #0
	str xzr, [sp, #40]
1:	ldr x9, [sp, #40]
	add x20, x20, x9
	add x8, sp, #40
	bl from_outside
	subs x19, x19, #1
	b.ne 1b
	mov x0, x20
	ldp x19, x20, [sp, #16]
	ldp x29, x30, [sp], #64
	ret
done behind_round
// Round a loop with nothing that reads it: the call names the place again.
fn behind_round_unread
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x0
	str x0, [sp, #24]
1:	add x8, sp, #24
	bl from_outside
	subs x19, x19, #1
	b.ne 1b
	mov x0, #1
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #48
	ret
done behind_round_unread
// Two calls write their result to the same place, and nothing reads it.
fn behind_named_again
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x0, [sp, #24]
	add x8, sp, #24
	bl from_outside
	add x8, sp, #24
	bl from_outside
	mov x0, #1
	ldp x29, x30, [sp], #48
	ret
done behind_named_again
// Another object starts above, known from a call before: only that is read.
fn behind_other
	stp x29, x30, [sp, #-64]!
	mov x29, sp
	str x0, [sp, #48]
	add x0, sp, #48
	bl from_outside
	str x0, [sp, #32]
	add x8, sp, #32
	bl from_outside
	ldr x0, [sp, #48]
	ldp x29, x30, [sp], #64
	ret
done behind_other

// Leftovers: the address was put in x8 for something else.

fn left_used
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	stp x0, x1, [x8]
	bl from_outside
	ldr x1, [sp, #24]
	add x0, x0, x1
	ldp x29, x30, [sp], #48
	ret
done left_used
fn left_from_above
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	str x0, [sp, #24]
	add x8, sp, #24
	cbz x1, 1f
	bl from_outside
1:	ldr x0, [sp, #24]
	ldp x29, x30, [sp], #48
	ret
done left_from_above
// Nothing reads the object behind the call.
fn left_unread
	stp x29, x30, [sp, #-48]!
	mov x29, sp
	add x8, sp, #24
	stp x0, x1, [x8]
	bl from_outside
	mov x0, #3
	ldp x29, x30, [sp], #48
	ret
done left_unread

// Something else than an address of the own stack in x8, at calls into the
// unknown. Set by a copy of a register, or by one and a constant:

fn sets_copy
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	mov x8, x19
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_copy
fn sets_member
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	add x8, x19, #24
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_member
fn sets_for_pointer
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	mov x8, x19
	blr x2
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_for_pointer
// In front of a jump out of the function.
fn sets_and_jumps
	mov x8, x1
	mov x1, #2
	b from_outside
done sets_and_jumps

// Set in another way, or an argument as well:

fn sets_number
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	mov x8, #3
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_number
fn sets_loaded
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	ldr x8, [x19]
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_loaded
fn sets_low
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	mov w8, w19
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_low
fn sets_counted
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	subs x8, x19, #1
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_counted
fn sets_twice
	stp x29, x30, [sp, #-32]!
	mov x29, sp
	str x19, [sp, #16]
	mov x19, x1
	mov x1, #2
	mov x0, x19
	mov x8, x19
	bl from_outside
	ldr x0, [x19]
	ldr x19, [sp, #16]
	ldp x29, x30, [sp], #32
	ret
done sets_twice
// Set for a call into the unknown to what a call in front left in x9.
fn sets_unknown
	stp x29, x30, [sp, #-16]!
	bl from_outside
	mov x8, x9
	bl from_outside
	ldp x29, x30, [sp], #16
	ret
done sets_unknown
// Keeps every register for whoever looks at them later, as getcontext does.
fn dumps_all
	stp x8, x9, [x0, #64]
	stp x10, x11, [x0, #80]
	stp x12, x13, [x0, #96]
	stp x14, x15, [x0, #112]
	stp x16, x17, [x0, #128]
	str x30, [x0, #144]
	mov x0, #0
	ret
done dumps_all
// Not a dump alone: x8 is used behind it.
fn dumps_and_loads
	stp x8, x9, [x0]
	stp x10, x11, [x0, #16]
	stp x12, x13, [x0, #32]
	stp x14, x15, [x0, #48]
	stp x16, x17, [x0, #64]
	ldr x0, [x8]
	ret
done dumps_and_loads
// Nor this one: it brings x8 back, for whoever runs next.
fn dumps_and_restores
	stp x8, x9, [x0]
	stp x10, x11, [x0, #16]
	stp x12, x13, [x0, #32]
	stp x14, x15, [x0, #48]
	stp x16, x17, [x0, #64]
	ldr x8, [x0]
	br x1
done dumps_and_restores
// Stores x9 to x17 with x8, but one of them is its own.
fn dumps_own
	mov x17, x1
	stp x8, x9, [x0]
	stp x10, x11, [x0, #16]
	stp x12, x13, [x0, #32]
	stp x14, x15, [x0, #48]
	stp x16, x17, [x0, #64]
	ret
done dumps_own
// A fragment: the code around it has two values there.
fn stores_two
	stp x8, x9, [x0]
	ret
done stores_two
// Code that is not optimized keeps the address on its stack and loads it again.
fn saves_and_loads
	sub sp, sp, #32
	str x8, [sp, #8]
	str x0, [sp, #16]
	ldr x9, [sp, #8]
	ldr x0, [x9]
	add sp, sp, #32
	ret
done saves_and_loads
// What the call in front left in x8 is not known, and the dump does not ask.
fn over_unknown_dumped
	stp x29, x30, [sp, #-16]!
	bl from_outside
	bl dumps_all
	ldp x29, x30, [sp], #16
	ret
done over_unknown_dumped
fn over_unknown_stored
	stp x29, x30, [sp, #-16]!
	bl from_outside
	bl stores_two
	ldp x29, x30, [sp], #16
	ret
done over_unknown_stored
// The address that the call in front got is made again, for the first argument.
fn left_made_again
	stp x29, x30, [sp, #-64]!
	mov x29, sp
	stp x0, x1, [sp, #32]
	add x8, sp, #32
	bl by_load_and_jump
	add x8, sp, #32
	add x0, x8, #8
	bl from_outside
	ldr x1, [sp, #32]
	add x0, x0, x1
	ldp x29, x30, [sp], #64
	ret
done left_made_again
