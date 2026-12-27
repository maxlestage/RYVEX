# 32 bits: relocations whose bytes hold what is added, and frames.
	.text
	.globl	here
	.type	here, @function
here:	jmp	near
	call	near
	call	here
	jmp	away
	call	away@PLT
	call	away
	je	hidden
	call	hidden
	jmp	*away@GOT(%ebx)
	call	*away@GOT(%ebx)
	movl	away@GOT(%ebx), %eax
	movl	away@GOT, %eax
	addl	away@GOT(%ebx), %ecx
	leal	datum@GOTOFF(%ebx), %eax
	leal	near@GOTOFF+4(%ebx,%ecx,2), %eax
	movl	$datum, %eax
	movl	datum+4, %eax
	movl	datum(,%eax,4), %eax
	pushl	$datum
	movl	$1, datum
	cmpb	$1, datum
	movb	$1, %al
	call	1f
1:	popl	%ebx
	addl	$_GLOBAL_OFFSET_TABLE_+(.-1b), %ebx
	addl	$_GLOBAL_OFFSET_TABLE_, %ebx
	movl	%gs:slot@NTPOFF, %eax
	movl	slot@INDNTPOFF, %eax
	movl	slot@GOTNTPOFF(%ebx), %eax
	movl	slot@GOTTPOFF(%ebx), %eax
	leal	slot@TLSGD(,%ebx,1), %eax
	leal	slot@TLSLDM(%ebx), %eax
	leal	slot@DTPOFF(%eax), %eax
	leal	slot@TPOFF(%eax), %eax
	leal	slot@TLSDESC(%ebx), %eax
	call	*slot@TLSCALL(%eax)
	jmp	*%eax
	.p2align 4,,15
near:	ret
	.size	here, . - here
	.globl	hidden
	.hidden	hidden
hidden:	ret
	.balign	32
	.byte	1
	.balign	16
	nop
	.data
	.balign	4
datum:	.long	near, here, datum + 8, away - 4, near - ., away - .
	.long	datum - here_too, slot@DTPOFF, slot@NTPOFF, near@GOTOFF
here_too: .word	away, 5
	.byte	away
	.byte	2
	.section .tbss, "awT", @nobits
slot:	.zero	4
	.text
framed:	.cfi_startproc
	pushl	%ebp
	.cfi_def_cfa_offset 8
	.cfi_offset 5, -8
	movl	%esp, %ebp
	.cfi_def_cfa_register %ebp
	pushl	%ebx
	.cfi_offset %ebx, -12
	leave
	.cfi_restore 5
	.cfi_def_cfa %esp, 4
	ret
	.cfi_endproc
	# The bytes there hold what is added.
	.reloc ., R_386_PLT32, away
	.byte	0xfc, 0xff, 0xff, 0xff
	.reloc .+1, R_386_PC32, elsewhere
	.reloc .+5, R_386_32, .data
	.byte	0xe8, 0xfc, 0xff, 0xff, 0xff
	.long	4
