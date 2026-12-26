# What functions leave in XMM0 and RAX, as GCC 13, clang 20 and rustc write it.
	.intel_syntax noprefix
	.text
	.macro function name
	.globl	\name
	.type	\name, @function
	.p2align 4
\name:
	.endm

# struct { double x; long n; }
	function with_count
	lea	rax, [rdi + 1]
	addsd	xmm0, xmm0
	ret

# Option<f64>: the tag in RAX.
	function some_root
	xorpd	xmm1, xmm1
	xor	eax, eax
	ucomisd	xmm0, xmm1
	setae	al
	sqrtsd	xmm0, xmm0
	ret

# (f64, i32) with an addition whose flags nothing reads.
	function with_exponent
	movq	rax, xmm0
	shr	rax, 52
	mulsd	xmm0, xmm0
	add	eax, -1022
	ret

# struct { double x; long n; } where the compiler saves space.
	function with_two
	addsd	xmm0, xmm0
	push	2
	pop	rax
	ret

# One return with a number of its own in RAX, one without.
	function sometimes
	ucomisd	xmm0, xmm1
	jbe	1f
	mov	eax, 3
	addsd	xmm0, xmm0
	ret
1:	mulsd	xmm0, xmm1
	ret

# float _Complex and struct { float x, y; }
	function two_singles
	movaps	xmm2, xmm0
	subss	xmm0, xmm1
	addss	xmm2, xmm1
	movss	dword ptr [rsp - 4], xmm0
	movss	dword ptr [rsp - 8], xmm2
	movq	xmm0, qword ptr [rsp - 8]
	ret

# double, moved through RAX.
	function moved
	addsd	xmm0, xmm0
	movsd	qword ptr [rsp - 8], xmm0
	mov	rax, qword ptr [rsp - 8]
	movq	xmm0, rax
	ret

# double, from a float.
	function widened
	movss	dword ptr [rsp - 4], xmm0
	cvtss2sd	xmm0, dword ptr [rsp - 4]
	movsd	qword ptr [rsp - 16], xmm0
	movsd	xmm0, qword ptr [rsp - 16]
	ret

# double, with a stack canary.
	function guarded
	sub	rsp, 24
	mov	rax, qword ptr fs:[40]
	mov	qword ptr [rsp + 8], rax
	xor	eax, eax
	addsd	xmm0, xmm0
	mov	rax, qword ptr [rsp + 8]
	sub	rax, qword ptr fs:[40]
	jne	1f
	add	rsp, 24
	ret
1:	jmp	1b

# double, with a loop that counts in RAX.
	function counted
	mov	eax, 4
1:	addsd	xmm0, xmm0
	dec	eax
	jne	1b
	ret

# double, with a stack slot for the alignment.
	function aligned
	push	rax
	call	moved
	addsd	xmm0, xmm0
	pop	rax
	ret

	.section .note.GNU-stack, "", @progbits
