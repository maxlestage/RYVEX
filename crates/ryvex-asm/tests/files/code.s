# Code: symbols of every binding, jumps, and what the linker does.
	.file	"code.s"
	.text
	.globl	here, both
	.type	here, @function
here:
both:	jmp	near
	call	near
	call	here
	jmp	here
	jmp	away
	call	away@PLT
	jmp	soft
	je	hidden
	call	hidden
	jne	other
	jmp	*away@GOTPCREL(%rip)
	call	*away@GOTPCREL(%rip)
	movq	away@GOTPCREL(%rip), %rax
	addq	away@GOTPCREL(%rip), %r9
	movl	away@GOTPCREL+4(%rip), %eax
	leaq	near(%rip), %rcx
	leaq	datum(%rip), %rcx
	leaq	datum+8(%rip), %rdx
	leaq	open(%rip), %rdx
	leaq	text(%rip), %rdx
	leaq	_GLOBAL_OFFSET_TABLE_(%rip), %r11
	movl	$1, open(%rip)
	cmpb	$1, datum(%rip)
	movq	$datum, %rax
	movl	$datum, %eax
	movabsq	$datum, %rax
	movabsq	$here - near, %rax
	addq	$datum, %rax
	pushq	$datum
	movq	datum(,%rax,8), %rax
	movq	%fs:slot@TPOFF, %rax
	movq	slot@GOTTPOFF(%rip), %rax
	leaq	slot@TLSGD(%rip), %rdi
	leaq	slot@TLSLD(%rip), %rdi
	leaq	slot@DTPOFF(%rax), %rdi
	leaq	slot@TLSDESC(%rip), %rax
	call	*slot@TLSCALL(%rax)
	movabsq	$datum@GOTOFF, %rax
	movl	$number, %eax
	movl	$number - 2, 4(%rsp)
	leaq	near-here(%rax), %rax
	.p2align 4,,10
	.p2align 3
near:
	ret
	.size	here, .-here
	.type	near, @function
	.size	near, .-near
	.weak	soft
soft:	nop
	.hidden	hidden
	.globl	hidden
hidden:	nop
	.set	number, 0x1234
alias = near + 1
	jmp	alias
	.set	also, near
	.globl	also
	jmp	also
	call	also
	jmp	.+2
	jmp	. + 300
	.skip	120
	jne	near
	jrcxz	1f
	loop	1f
1:	jmp	1b
	jmp	1f
	.fill	3, 2, 0x9090
1:	jmp	1b
	.section .text.other, "ax", @progbits
	jmp	near
	call	hidden
other:	ret
	.data
	.balign 8
datum:	.quad	near, here, datum, away + 4
	.long	near - ., datum - ., away - ., number
	.long	near@GOTPCREL, away@PLT, away@SIZE
	.quad	away@GOT, slot@DTPOFF, slot@TPOFF
	.byte	near - here - 200, 1f - datum - 200
1:	.word	number
	.globl	open
open:	.long	open - .
	.section .rodata.str1.1, "aMS", @progbits, 1
text:	.string	"text"
	.section .tbss, "awT", @nobits
slot:	.zero	8
	.ident	"code"
	.section .note.GNU-stack, "", @progbits
