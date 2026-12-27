# Relocations asked by their names, as the listings of RYVEX have them.
	.text
	nop
.Lx:	nop
a:	.reloc ., R_X86_64_PLT32, .Lx
	.long	0
	.reloc ., R_X86_64_32, .Lstr
	.long	0
	.reloc .+4, R_X86_64_PC32, away-0x4
	.reloc ., R_X86_64_32, .rodata.str1.1+2
	.quad	0
	.reloc 1f, R_X86_64_32, 1f
1:	.long	0
	.reloc 0, R_X86_64_NONE, a
	.reloc 1b+4, R_X86_64_NONE
	.reloc ., R_X86_64_32, a+2
	.long	.data+4, 7
	.section .rodata.str1.1,"aMS",@progbits,1
	.string	"a"
.Lstr:	.string	"b"
	.data
	.quad	a
