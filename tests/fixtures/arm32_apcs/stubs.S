@ Hand-written companions of apcs.c: the routines it calls, and two
@ functions in the frame style of GCC before 4.4, which current GCC no
@ longer emits.
	.arch armv7-a
	.syntax divided
	.arm
	.text

@ The profiling entry of -pg under the EABI: called after push {lr}, it
@ returns with that word popped into LR (the Linux kernel's and glibc's).
	.globl __gnu_mcount_nc
	.type __gnu_mcount_nc, %function
__gnu_mcount_nc:
	push {r0, r1, r2, r3, lr}
	pop {r0, r1, r2, r3, ip, lr}
	bx ip
	.size __gnu_mcount_nc, .-__gnu_mcount_nc

@ The older profiling entry: called with the frame made, it returns to LR.
	.globl mcount
	.type mcount, %function
mcount:
	push {r0, r1, r2, r3, lr}
	pop {r0, r1, r2, r3, pc}
	.size mcount, .-mcount

	.globl ext_sink
	.type ext_sink, %function
ext_sink:
	add r0, r0, r1
	bx lr
	.size ext_sink, .-ext_sink

@ int old_frame(int a, int b) { return ext_sink(a, b) + b; }
@ The epilogue loads the frame from below FP: ldmdb fp, {r4, fp, sp, pc}.
	.globl old_frame
	.type old_frame, %function
old_frame:
	mov ip, sp
	push {r4, fp, ip, lr, pc}
	sub fp, ip, #4
	mov r4, r1
	bl ext_sink
	add r0, r0, r4
	ldmdb fp, {r4, fp, sp, pc}
	.size old_frame, .-old_frame

@ int old_profiled(int a, int b) { return a ? a - b : 7; } with the
@ profiling call of GCC before 4.4 (mov ip, lr; bl mcount) and a
@ conditional frame return.
	.globl old_profiled
	.type old_profiled, %function
old_profiled:
	mov ip, sp
	push {fp, ip, lr, pc}
	sub fp, ip, #4
	mov ip, lr
	bl mcount
	cmp r0, #0
	subne r0, r0, r1
	ldmnedb fp, {fp, sp, pc}
	mov r0, #7
	ldmdb fp, {fp, sp, pc}
	.size old_profiled, .-old_profiled

	.globl _start
	.type _start, %function
_start:
	mov r0, #1
	mov r1, #2
	mov r2, #3
	bl add3
	mov r7, #1
	svc #0
	.size _start, .-_start
	.section .note.GNU-stack,"",%progbits
