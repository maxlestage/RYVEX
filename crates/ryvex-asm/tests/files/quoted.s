# Names in quotes: of any characters, and those of numbers and registers.
	.text
	.globl	"a b"
	.type	"a b", @function
"a b":
	movl	"d$x"(%rip), %eax
	movq	"operator()(int, char)"@GOTPCREL(%rip), %rcx
	leaq	"%rax"+4(%rip), %rdx
	movq	$"%rax", %rbx
	call	"h+1"@PLT
	call	*"d$x"+8(,%rbx,8)
	jmp	"12"
	jmp	".Lmy label"
"h+1": "12": nop
".Lmy label":
	ret
	.size	"a b", . - "a b"
	.reloc	"h+1", R_X86_64_NONE, "%rax"
	.set	"a = b", "a b" + 1
	"seven" = 7
"semi;colon": nop
	.data
"d$x":	.long	"seven" * 2, "12" - "h+1"
	.quad	"%rax", "a = b", "say \"it\\\""
"%rax":	.byte	1
	.ifdef	"d$x"
	.byte	2
	.endif
