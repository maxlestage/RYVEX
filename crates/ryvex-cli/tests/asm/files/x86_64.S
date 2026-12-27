/* Functions for main.c and unwind.cpp, in the syntax of GNU as. */
#include "names.h"
#define CONCAT(a, b) a ## b
#define LOCAL(name) CONCAT(.L, name)

# It isn't C: this comment has a quote.
	.text
	.p2align 4
FUNCTION(asm_sum):
	xorl	%eax, %eax	// the sum
	testq	%rsi, %rsi
	jle	2f
1:	movslq	(%rdi), %rdx
	addq	%rdx, %rax
	addq	$4, %rdi
	decq	%rsi
	jnz	1b
2:	ret
END(asm_sum)

	/* Two calls through the table of the linker. */
FUNCTION(asm_abs_sum):
	pushq	%rbx
	pushq	%r12
	subq	$8, %rsp
	movl	%esi, %ebx
	call	abs@PLT
	movl	%eax, %r12d
	movl	%ebx, %edi
	call	*abs@GOTPCREL(%rip)
	addl	%r12d, %eax
	addq	$8, %rsp
	popq	%r12
	popq	%rbx
	ret
END(asm_abs_sum)

FUNCTION(asm_count):
	movq	asm_slot@GOTTPOFF(%rip), %rdx
	movl	%fs:(%rdx), %eax
	incl	%eax
	movl	%eax, %fs:(%rdx)
	ret
END(asm_count)

FUNCTION(asm_name):
	cmpl	$2, %edi
	ja	LOCAL(none)
	leaq	LOCAL(names)(%rip), %rdx
	movslq	(%rdx, %rdi, 4), %rax
	addq	%rdx, %rax
	jmp	*LOCAL(done)(%rip)
LOCAL(none):
	xorl	%eax, %eax
9:	ret
END(asm_name)

FUNCTION(asm_of_c):
	subq	$8, %rsp
	movl	$FIRST, %edi
	call	c_square@PLT
	movq	c_value@GOTPCREL(%rip), %rdx
	addl	(%rdx), %eax
	addq	$8, %rsp
	ret
END(asm_of_c)

	.weak	asm_weak
	.type	asm_weak, @function
asm_weak:
	movl	$asm_weak_end - asm_weak - 3, %eax
	ret
asm_weak_end:
	END(asm_weak)

FUNCTION(asm_through):
	.cfi_startproc
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset %rbp, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register %rbp
	pushq	%rbx
	.cfi_offset %rbx, -24
	subq	$24, %rsp
	movq	%rdi, %rax
	movl	%esi, %edi
	/* What the caller keeps there must come back. */
	xorl	%ebx, %ebx
	call	*%rax
	movq	-8(%rbp), %rbx
	leave
	.cfi_def_cfa %rsp, 8
	ret
	.cfi_endproc
	.globl	asm_through_end
asm_through_end:
END(asm_through)

	.section .text.start, "ax", @progbits
LOCAL(start):
	movl	$1, asm_started(%rip)
	ret
	.section .init_array, "aw"
	.balign	8
	.quad	LOCAL(start)

	.section .data.rel.ro, "aw"
	.balign	8
LOCAL(done): .quad 9b

	.section .rodata
	.balign	4
LOCAL(names):
	.irp	name, zero, one, many
	.long	.Lname_\name - LOCAL(names)
	.endr
	.section .rodata.str1.1, "aMS", @progbits, 1
.Lname_zero: .string "zero"
.Lname_one: .asciz "one"
.Lname_many: .string "many; # of them"

	.macro	squares from, to
	.long	\from * \from
	.if	\to - \from
	squares	"(\from + 1)", \to
	.endif
	.endm
	.data
	.globl	asm_table, asm_size
	.type	asm_table, @object
	.balign	4
asm_table:
	squares	1, 3
1:	.long	99
	.size	asm_table, . - asm_table
asm_size: .byte	1b - asm_table

	.section .tdata, "awT", @progbits
	.globl	asm_slot
	.type	asm_slot, @object
	.size	asm_slot, 4
	.balign	4
asm_slot: .long	FIRST

	.comm	asm_started, 4, 4
	.section .note.GNU-stack, "", @progbits
