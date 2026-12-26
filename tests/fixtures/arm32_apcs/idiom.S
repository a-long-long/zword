@ Hand-written companions of idiom.c: calls to the profiling entries that
@ do not stand where the compiler puts them, a read of the word a frame
@ push stores for the PC, and frame loads without a frame push.
	.arch armv7-a
	.syntax divided
	.arm
	.text

	.globl __gnu_mcount_nc
	.type __gnu_mcount_nc, %function
__gnu_mcount_nc:
	push {r0, r1, r2, r3, lr}
	pop {r0, r1, r2, r3, ip, lr}
	bx ip
	.size __gnu_mcount_nc, .-__gnu_mcount_nc

	.globl ext_sink
	.type ext_sink, %function
ext_sink:
	add r0, r0, r1
	bx lr
	.size ext_sink, .-ext_sink

@ The first call of the entry block, but with a condition.
	.globl cond_plain
	.type cond_plain, %function
cond_plain:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	cmp r1, #0
	blne mcount
	add r0, r0, #1
	ldmdb fp, {fp, sp, pc}
	.size cond_plain, .-cond_plain

@ After push {lr}, but with a condition.
	.globl cond_nc
	.type cond_nc, %function
cond_nc:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	cmp r1, #0
	push {lr}
	blne __gnu_mcount_nc
	add r0, r0, #1
	ldmdb fp, {fp, sp, pc}
	.size cond_nc, .-cond_nc

@ Without push {lr} before it.
	.globl bare_nc
	.type bare_nc, %function
bare_nc:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	bl __gnu_mcount_nc
	add r0, r0, #1
	ldmdb fp, {fp, sp, pc}
	.size bare_nc, .-bare_nc

@ The idiom itself, to compare.
	.globl with_nc
	.type with_nc, %function
with_nc:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	push {lr}
	bl __gnu_mcount_nc
	add r0, r0, #1
	ldmdb fp, {fp, sp, pc}
	.size with_nc, .-with_nc

@ Reads back the word the push stored for the PC.
	.globl reads_pc_word
	.type reads_pc_word, %function
reads_pc_word:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	ldr r0, [fp]
	ldmdb fp, {fp, sp, pc}
	.size reads_pc_word, .-reads_pc_word

@ Stores IP after the profiling call, which may have changed it.
	.globl reads_ip
	.type reads_ip, %function
reads_ip:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	push {lr}
	bl __gnu_mcount_nc
	str ip, [r0]
	ldmdb fp, {fp, sp, pc}
	.size reads_ip, .-reads_ip

@ Stores LR after a call that stands where the older profiling call does
@ (the first call of the entry block), which may have changed it.
	.globl reads_lr
	.type reads_lr, %function
reads_lr:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	mov ip, lr
	bl mcount
	str lr, [r0]
	ldmdb fp, {fp, sp, pc}
	.size reads_lr, .-reads_lr

@ A load of FP, SP and the PC in a function that made no frame.
	.globl bare_return
	.type bare_return, %function
bare_return:
	add r0, r0, #1
	ldm sp, {fp, sp, pc}
	.size bare_return, .-bare_return

@ A load of FP, SP and LR in a function that made no frame.
	.globl bare_restore
	.type bare_restore, %function
bare_restore:
	ldm sp, {fp, sp, lr}
	b ext_sink
	.size bare_restore, .-bare_restore

	.globl _start
	.type _start, %function
_start:
	mov r0, #0
	mov r1, #2
	bl counts
	mov r7, #1
	svc #0
	.size _start, .-_start
	.section .note.GNU-stack,"",%progbits
