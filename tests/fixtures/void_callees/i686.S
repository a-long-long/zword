# Calls of functions without a result, and what is in eax behind them. See
# README.md.
	.att_syntax
	.text
	.macro fn name
	.globl \name
	.type \name, @function
	.p2align 4
\name:
	.endm
	.macro done name
	.size \name, .-\name
	.endm
fn frees_field
	subl $12, %esp
	movl 16(%esp), %eax
	subl $12, %esp
	pushl (%eax)
	call free@PLT
	addl $28, %esp
	ret
done frees_field
fn calls_it
	subl $12, %esp
	movl 16(%esp), %eax
	movl $0, 4(%eax)
	subl $12, %esp
	pushl %eax
	call frees_field
	addl $28, %esp
	ret
done calls_it
fn jumps_there
	jmp free@PLT
done jumps_there
fn picks
	subl $12, %esp
	cmpl $0, 20(%esp)
	je 1f
	movl $7, %eax
	addl $12, %esp
	ret
1:	subl $12, %esp
	pushl 28(%esp)
	call free@PLT
	addl $28, %esp
	ret
done picks
# The result is on the x87 stack.
fn loads_number
	subl $24, %esp
	pushl 28(%esp)
	call free@PLT
	addl $16, %esp
	fldl 20(%esp)
	addl $12, %esp
	ret
done loads_number
