# What fills the code before an alignment, after code and after data.
	.text
	.irp	n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
	.balign	16
	.skip	\n, 0xcc
	.balign	16
	nop
	.balign	16
	.rept	\n
	nop
	.endr
	.balign	16
	.endr
	nop
	.balign	128
	nop
	.balign	256
	.byte	0xf3, 0xc3
	.balign	64
	nop
	.p2align 5,,30
	nop
	.p2align 5, 0x90
	nop
	.p2align 5, 0xcc, 31
