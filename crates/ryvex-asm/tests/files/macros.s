# Macros, repetitions and conditions.
	.macro	store	from, to=rax, more:vararg
	movq	%\from, %\to
	.ifnb	\more
	store	\more
	.endif
	.endm
	store	rbx
	store	rbx, rcx
	store	rbx, rcx, rdx, rsi, rdi
	store	from=r8, to=r9
	.macro	unused x
	.endm
	.macro	bytes first:req, rest:vararg
	.byte	\first
	.ifnc	"\rest",""
	bytes	\rest
	.endif
	.endm
	bytes	1, 2, 3, 4
	.macro	unique
label\@:	jmp	label\@
.Lx\()y\@:	jmp	.Lx\()y\@
	.endm
	unique
	unique
	.rept	3
	.byte	9
	.rept	2
	.byte	8
	.endr
	.endr
	.irp	reg, rax, rbx, r10
	pushq	%\reg
	.endr
	.irpc	digit, 0123
	.byte	\digit, 0x\digit\digit
	.endr
	.macro	countdown n
	.long	\n
	.if	\n
	countdown "(\n - 1)"
	.endif
	.endm
	countdown 4
	.macro	leaves n
	.byte	\n
	.if	\n > 2
	.exitm
	.endif
	.byte	0xff
	.endm
	leaves	1
	leaves	3
	.set	i, 0
	.rept	4
	.byte	i
	.set	i, i + 1
	.endr
	.ifdef	i
	.byte	0x11
	.else
	.byte	0x22
	.endif
	.ifndef	nothing
	.byte	0x33
	.elseif 1
	.byte	0x44
	.endif
	.if	0
	.byte	0x55
	unknown words here
	.if	1
	.byte	0x66
	.endif
	.elseif	i == 4
	.byte	0x77
	.else
	.byte	0x88
	.endif
	.ifeq	i - 4
	.byte	1
	.endif
	.ifgt	i
	.byte	2
	.endif
	.iflt	i
	.byte	3
	.endif
	.ifc	a, a
	.byte	4
	.endif
	.ifeqs	"a", "b"
	.byte	5
	.endif
	.ifb
	.byte	6
	.endif
	.purgem	unique
	.macro	unique
	.byte	0xcc
	.endm
	unique
	.end
	what follows is not read
