# Data, sections, symbols and expressions.
	.data
	.byte	1, -1, 0x7f, 0377, 0b101, 'a', '\n', '\\, 255
	.word	1, -2, 65535
	.2byte	3
	.hword	4
	.short	5
	.long	1 + 2 * 3, (1 + 2) * 3, 7 / 2, 7 % 4, 1 << 4 | 1, 6 & ~2, 5 ^ 1, !0, !3
	.int	1 == 1, 1 != 1, 2 < 3, 2 <= 1, 3 > 1, 1 && 0, 1 || 0, 5 ! 2, - 2 + 3
	.4byte	0xffffffff
	.quad	0x123456789abcdef0, -1
	.8byte	1
	.octa	0x0123456789abcdef0011223344556677, 5
	.float	1.5, -2, 1e3, 0f2.5
	.single	0.1
	.double	0.1, -1.25e-3
	.ascii	"a\tb\"\\\101\x41\0", "c" "d"
	.asciz	"one", "two"
	.string	"# no comment /* here */ ; or here"
	.p2align 3
	.balign	16, 0x55
	.byte	1
	.align	8, 0xff, 3
	.balign 4
	.byte 1, 2
	.balignw 4, 0x1234
	.balign 4
	.long 1
	.balignl 8, 7
	.fill	3, 4, 0x01020304
	.fill	2, 8, 0x01020304
	.fill	2
	.skip	3
	.space	4, 0xaa
	.zero	2
	.uleb128 0, 127, 128, 0x12345678, 2f - 1f
	.sleb128 -1, 63, 64, -64, -65, 1f - 2f
1:	.skip	200
2:	.org	2b + 16, 0xee
	.org	. + 4
	.byte	2b - 1b - 200
	.data	1
	.long	0x11111111
	.data
	.long	0
	.subsection 2
	.long	0x22222222
	.data
	.long	0x33333333
	.section .rodata, "a"
	.long	1
	.pushsection .rodata.cst8, "aM", @progbits, 8
	.quad	8
	.popsection
	.long	2
	.previous
	.long	3
	.section .init_array, "aw"
	.quad	start
	.section .mine
	.long	1
	.section "with-a.name", "awx"
start:	.long	2
	.section .text.group, "axG", @progbits, group, comdat
group:	.weak	group
	.long	4
	.section .data.group, "awG", @progbits, group, comdat
	.long	5
	.section .bss.zero, "aw", @nobits
	.zero	100
	.section .text.a, "ax", @progbits, unique, 1
	.long	1
	.section .text.a, "ax", @progbits, unique, 2
	.long	2
	.bss
	.balign 32
	.type	zeros, @object
	.size	zeros, 40
zeros:	.skip	40
	.lcomm	room, 24
	.comm	common, 100, 32
	.comm	small, 4
	.local	mine
	.comm	mine, 8, 8
	.globl	one
one = 1
	.globl	unused
	.protected	kept
	.internal	inside
	.text
kept:	nop
inside:	nop
	.symver	kept, called@@V2
	.symver	older, old@V1
	.quad	older
	.weak	unseen
	.type	picked, @gnu_indirect_function
picked:	ret
	.size	picked, . - picked
	jmp	picked
	.section ".note.own", #alloc
	.long	1
	.section .data.own,
	.long	2

# A common symbol of the file alone, by a name that no table keeps.
	.text
	leaq	.Lmerged+4(%rip), %rax
	.local	.Lmerged
	.comm	.Lmerged,16,8
	.globl	other
other = .Lmerged+4

# One in the whole process, and a group whose name is no symbol.
	.weak	single
	.type	single,@gnu_unique_object
	.section .bss.single,"awG",@nobits,single,comdat
single:	.zero	4
	.section .text.made,"axG",@progbits,both,comdat
	ret
	.section .text.gone,"axG",@progbits,both,comdat
	data16
	data16
	rex64
	callq	__tls_get_addr@PLT
	rex64 jmp	other@PLT
