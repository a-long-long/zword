# Calls of functions without a result, and what is in rax behind them. See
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
	subq $8, %rsp
	movq (%rdi), %rdi
	call free@PLT
	addq $8, %rsp
	ret
done frees_field
fn calls_it
	subq $8, %rsp
	movq $0, 8(%rdi)
	call frees_field
	addq $8, %rsp
	ret
done calls_it
fn jumps_there
	movq 8(%rdi), %rdi
	jmp free@PLT
done jumps_there
fn picks
	subq $8, %rsp
	testl %esi, %esi
	je 1f
	movl $7, %eax
	jmp 2f
1:	call free@PLT
2:	addq $8, %rsp
	ret
done picks
# The low byte is the result.
fn says_yes
	subq $8, %rsp
	call free@PLT
	movb $1, %al
	addq $8, %rsp
	ret
done says_yes

# A value of the function stays in rax over the call of a function that does not
# touch it.
fn counted
	movl (%rdi), %eax
	addl $7, %eax
	ret
done counted
fn sets_shared
	movl $0, shared(%rip)
	ret
done sets_shared
fn counts_then_sets
	subq $8, %rsp
	call counted
	call sets_shared
	addq $8, %rsp
	ret
done counts_then_sets
fn sets_if_none
	subq $8, %rsp
	call counted
	testl %eax, %eax
	jne 1f
	call sets_shared
1:	addq $8, %rsp
	ret
done sets_if_none
# Another path ends in a jump to a function with a result.
fn sets_or_counts
	testq %rsi, %rsi
	jne 1f
	subq $8, %rsp
	call counted
	call sets_shared
	addq $8, %rsp
	ret
1:	movq %rsi, %rdi
	jmp counted
done sets_or_counts
# Nothing of its own is there.
fn only_sets
	subq $8, %rsp
	movl $0, (%rdi)
	call sets_shared
	addq $8, %rsp
	ret
done only_sets

	.bss
	.p2align 3
shared:
	.zero 8
