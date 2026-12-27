/* Functions for main.c and unwind.cpp, in the syntax of GNU as. */
#include "names.h"
#define CONCAT(a, b) a ## b
#define LOCAL(name) CONCAT(.L, name)

/* The address of the table of the linker. */
	.macro	table reg
	call	1f
1:	popl	%\reg
	addl	$_GLOBAL_OFFSET_TABLE_ + (. - 1b), %\reg
	.endm

# It isn't C: this comment has a quote.
	.text
	.p2align 4
FUNCTION(asm_sum):
	pushl	%ebx
	movl	8(%esp), %edx
	movl	12(%esp), %ecx
	xorl	%eax, %eax	// the sum
	testl	%ecx, %ecx
	jle	2f
1:	addl	(%edx), %eax
	leal	4(%edx), %edx
	decl	%ecx
	jnz	1b
2:	popl	%ebx
	ret
END(asm_sum)

	/* Two calls through the table of the linker. */
FUNCTION(asm_abs_sum):
	pushl	%ebx
	pushl	%esi
	subl	$4, %esp
	table	ebx
	pushl	16(%esp)
	call	abs@PLT
	movl	%eax, %esi
	movl	24(%esp), %eax
	movl	%eax, (%esp)
	call	*abs@GOT(%ebx)
	addl	%esi, %eax
	addl	$8, %esp
	popl	%esi
	popl	%ebx
	ret
END(asm_abs_sum)

FUNCTION(asm_count):
	table	ecx
	movl	asm_slot@GOTNTPOFF(%ecx), %edx
	movl	%gs:(%edx), %eax
	incl	%eax
	movl	%eax, %gs:(%edx)
	ret
END(asm_count)

FUNCTION(asm_name):
	movl	4(%esp), %edx
	table	ecx
	cmpl	$2, %edx
	ja	LOCAL(none)
	leal	LOCAL(names)@GOTOFF(%ecx), %eax
	addl	(%eax, %edx, 4), %eax
	movl	LOCAL(done)@GOTOFF(%ecx), %ecx
	jmp	*%ecx
LOCAL(none):
	xorl	%eax, %eax
9:	ret
END(asm_name)

FUNCTION(asm_of_c):
	pushl	%ebx
	subl	$8, %esp
	table	ebx
	pushl	$0
	movl	$FIRST, (%esp)
	call	c_square@PLT
	movl	c_value@GOT(%ebx), %edx
	addl	(%edx), %eax
	addl	$12, %esp
	popl	%ebx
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
	pushl	%ebp
	.cfi_def_cfa_offset 8
	.cfi_offset %ebp, -8
	movl	%esp, %ebp
	.cfi_def_cfa_register %ebp
	pushl	%ebx
	.cfi_offset %ebx, -12
	subl	$16, %esp
	movl	12(%ebp), %eax
	movl	%eax, (%esp)
	/* What the caller keeps there must come back. */
	xorl	%ebx, %ebx
	call	*8(%ebp)
	movl	-4(%ebp), %ebx
	leave
	.cfi_def_cfa %esp, 4
	ret
	.cfi_endproc
	.globl	asm_through_end
asm_through_end:
END(asm_through)

	.section .text.start, "ax", @progbits
LOCAL(start):
	table	ecx
	movl	asm_started@GOT(%ecx), %eax
	movl	$1, (%eax)
	ret
	.section .init_array, "aw"
	.balign	4
	.long	LOCAL(start)

	.section .data.rel.ro, "aw"
	.balign	4
LOCAL(done): .long 9b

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
