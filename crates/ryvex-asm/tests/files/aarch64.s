// AArch64: what the linker does, names of registers, literals, frames.
	.arch	armv8-a+crc
	.arch_extension crypto
	.file	"aarch64.s"
	.text
	.globl	here
	.type	here, %function
here:	b	near
	bl	near
	bl	here
	b	away
	bl	away
	b.eq	near
	b.ne	away
	cbz	x0, near
	cbnz	w1, away
	tbz	x3, #40, near
	tbnz	w3, 4, away
	adr	x0, near
	adr	x0, datum
	adrp	x0, near
	adrp	x0, datum
	adrp	x0, :pg_hi21:away+8
	adrp	x0, :pg_hi21_nc:away
	add	x0, x0, :lo12:near
	add	x0, x0, #:lo12:datum
	add	w0, w1, :lo12:away
	ldrb	w0, [x1, :lo12:datum]
	ldrsb	x0, [x1, #:lo12:away]
	ldrh	w0, [x1, #:lo12:away]
	strh	w0, [x1, #:lo12:away]
	ldr	w0, [x1, #:lo12:away+4]
	ldrsw	x0, [x1, #:lo12:away]
	ldr	x0, [x1, #:lo12:away]
	str	d0, [x1, #:lo12:away]
	ldr	s0, [x1, #:lo12:away]
	ldr	h0, [x1, #:lo12:away]
	ldr	b0, [x1, #:lo12:away]
	ldr	q0, [x1, #:lo12:away]
	str	q0, [x1, #:lo12:datum]
	prfm	pldl1keep, [x1, #:lo12:away]
	adrp	x1, :got:away
	ldr	x1, [x1, :got_lo12:away]
	ldr	x1, [x1, :gotpage_lo15:away]
	adrp	x1, :gottprel:slot
	ldr	x1, [x1, :gottprel_lo12:slot]
	mrs	x2, tpidr_el0
	add	x1, x1, #:tprel_hi12:slot, lsl #12
	add	x1, x1, #:tprel_hi12:slot
	add	x1, x1, #:tprel_lo12_nc:slot
	add	x1, x1, #:tprel_lo12:slot, lsl #0
	add	x1, x1, #:dtprel_hi12:slot, lsl #12
	add	x1, x1, #:dtprel_lo12_nc:slot
	ldr	w1, [x1, #:tprel_lo12_nc:slot]
	ldr	x1, [x1, #:tprel_lo12:slot]
	str	w1, [x1, #:dtprel_lo12_nc:slot]
	adrp	x0, :tlsgd:slot
	add	x0, x0, #:tlsgd_lo12:slot
	adrp	x0, :tlsldm:slot
	add	x0, x0, #:tlsldm_lo12_nc:slot
	adrp	x0, :tlsdesc:slot
	ldr	x1, [x0, #:tlsdesc_lo12:slot]
	add	x0, x0, #:tlsdesc_lo12:slot
	.tlsdesccall slot
	blr	x1
	movz	x0, #:abs_g3:away
	movk	x0, #:abs_g2_nc:away
	movk	x0, #:abs_g1_nc:away
	movk	x0, #:abs_g0_nc:away
	movz	w0, #:abs_g1:datum
	movz	x8, :abs_g3:0x3320646e61707865
	movk	x8, :abs_g2_nc:0x3320646e61707865
	movk	x8, #:abs_g1_nc:0x3320646e61707865
	movk	x8, #:abs_g0_nc:0x3320646e61707865
	movz	w8, #:abs_g1:0x20646e61
	movn	x0, #:abs_g0_s:away
	movz	x0, #:prel_g1:away
	movz	x0, #:tprel_g1:slot
	movk	x0, #:tprel_g0_nc:slot
	movz	x0, #:tprel_g2:slot
	mov	x0, #(1f - 0f)
	add	x0, sp, #1f - 0f
	ldr	x0, 1f
	ldr	w0, away
	ldrsw	x0, 1f
	ldr	q1, 1f
	ldr	x0, :got:away
	.p2align 3
0:	.word	1
1:	.xword	near, away+4
	.word	near - ., away - ., near
	.hword	1, 2
	.byte	1
	.balign	8
near:	ret
	.size	near, . - near
	.byte	1, 2, 3
	.align	4
	nop
counter	.req	x19
lanes	.req	v7
half	.req	w20
	add	counter, counter, #1
	mov	half, w1
	ldr	counter, [counter, half, uxtw #3]
	add	lanes.4s, lanes.4s, v1.4s
	mov	lanes.d[1], counter
	ld1	{lanes.16b}, [counter], #16
	.unreq	half
	.unreq	counter
	ldr	x0, =1
	ldr	x1, =0x123456789abcdef0
	ldr	w2, =0x12345678
	ldr	x3, =away
	ldr	x4, =away
	ldr	x5, =datum + 8
	ldr	d1, =0x3ff0000000000000
	ldrsw	x6, =0x12345678
	b	.
	.ltorg
	ldr	w2, =0x12345678
	ldr	x3, =away
	.section .text.more, "ax", %progbits
	ldr	x3, =away
	b	near
	.data
	.word	1
	.align	3
datum:	.xword	here, datum, near
	.dword	1
	.section .tbss, "awT", %nobits
slot:	.zero	8
	.text
	.balign	16
framed:	.cfi_startproc
	stp	x29, x30, [sp, #-32]!
	.cfi_def_cfa_offset 32
	.cfi_offset x29, -32
	.cfi_offset 30, -24
	mov	x29, sp
	.cfi_def_cfa_register x29
	stp	d8, d9, [sp, #16]
	.cfi_offset d8, -16
	.cfi_offset d9, -8
	.cfi_remember_state
	ldp	x29, x30, [sp], #32
	.cfi_restore x30
	.cfi_restore x29
	.cfi_def_cfa sp, 0
	ret
	.cfi_restore_state
	.skip	400
	.cfi_negate_ra_state
	nop
	.cfi_endproc
	.variant_pcs here
	.variant_pcs beyond
	.inst	0xd503201f, 0xd65f03c0
	.section .note.GNU-stack, "", %progbits

// Strings the linker shares: a place beside one names its symbol.
	.text
	adrp	x0, .Lshared
	add	x0, x0, :lo12:.Lshared
	adrp	x0, .Lshared+1
	add	x0, x0, :lo12:.Lshared+1
	.section .rodata.shared,"aMS",@progbits,1
	.string	"ab"
.Lshared:	.string	"cd"

// The system: every register has its name, and the instructions of the
// caches, of the translations and of the processor's guesses theirs.
	.arch	armv8.9-a+memtag+sve
	.text
	mrs	x1, mdscr_el1
	msr	vbar_el2, x2
	mrs	x3, ID_AA64ISAR2_EL1
	msr	hcr_el2, xzr
	mrs	x4, s3_0_c15_c2_7
	tlbi	vaae1, x5
	tlbi	alle2
	tlbi	rvae1is, x6
	tlbi	vmalle1is
	tlbi	vmalle1osnxs
	at	s1e1r, x7
	at	s12e0w, x8
	dc	cvap, x9
	dc	cgdvadp, x10
	cfp	rctx, x11
	cpp	rctx, x12
	sys	#3, c7, c5, #1, x13
	sys	#0, C8, C7, #0
	sysl	x14, #3, c7, c7, #1
	ldtr	w9, [x9]
	ldtr	x9, [x10, #-256]
	ldtrsw	x9, [x10, #255]
	ldtrsb	w9, [x10]
	sttr	x9, [x10, #8]
	sttrh	w9, [sp, #2]
	.inst(0xd503201f | 3 << 5)
0:	.inst (0xd503201f)
	movz	x0, :abs_g1_s:0xbadca11
	movz	x0, :abs_g1_s:-5
	movk	x0, :abs_g0_nc:-5
	movz	x0, :abs_g0:0xffff
// A distance over an alignment that the place before it settles.
	.p2align 11
vectors:
	.rept 3
	.p2align 7
1:	nop
	b	away + (1b - vectors + 2 * 4)
	prfm	plil1strm, [x30, #(1b - vectors)]
	.endr
// A distance over the two ways of an alternative.
	.p2align 7
0:	nop
661:	nop
662:	.subsection 1
663:	nop
664:	.org	. - (664b-663b) + (662b-661b)
	.org	. - (662b-661b) + (664b-663b)
	.previous
	.p2align 5
1:	b	away + (1b - 0b + 8)
	rdvl	x1, #-1
// A label before a condition.
2:	.if	1 == 0
	udf	#1
	.else
	b	2b
4:	.endif
	b	4b
