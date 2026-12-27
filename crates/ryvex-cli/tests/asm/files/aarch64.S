/* Functions for main.c and unwind.cpp, in the syntax of GNU as. */
#include "names.h"
#define CONCAT(a, b) a ## b
#define LOCAL(name) CONCAT(.L, name)

# It isn't C: this comment has a quote.
	.text
	.p2align 4
FUNCTION(asm_sum):
	mov	x2, xzr		// the sum
	cmp	x1, #0
	b.le	2f
1:	ldrsw	x3, [x0], #4
	add	x2, x2, x3
	subs	x1, x1, #1
	b.ne	1b
2:	mov	x0, x2
	ret
END(asm_sum)

	/* A call through the table of the linker, and one of an address. */
FUNCTION(asm_abs_sum):
	stp	x29, x30, [sp, #-32]!
	stp	x19, x20, [sp, #16]
	mov	w19, w1
	bl	abs
	mov	w20, w0
	mov	w0, w19
	adrp	x8, :got:abs
	ldr	x8, [x8, #:got_lo12:abs]
	blr	x8
	add	w0, w0, w20
	ldp	x19, x20, [sp, #16]
	ldp	x29, x30, [sp], #32
	ret
END(asm_abs_sum)

place	.req	x8
FUNCTION(asm_count):
	mrs	x9, tpidr_el0
	adrp	place, :gottprel:asm_slot
	ldr	place, [place, #:gottprel_lo12:asm_slot]
	ldr	w0, [x9, place]
	add	w0, w0, #1
	str	w0, [x9, place]
	ret
END(asm_count)
	.unreq	place

FUNCTION(asm_name):
	cmp	w0, #2
	b.hi	LOCAL(none)
	adrp	x1, LOCAL(names)
	add	x1, x1, #:lo12:LOCAL(names)
	ldrsw	x0, [x1, w0, uxtw #2]
	add	x0, x0, x1
	adrp	x2, LOCAL(done)
	ldr	x2, [x2, #:lo12:LOCAL(done)]
	br	x2
LOCAL(none):
	mov	x0, #0
9:	ret
END(asm_name)

FUNCTION(asm_of_c):
	stp	x29, x30, [sp, #-16]!
	mov	w0, #FIRST
	bl	c_square
	adrp	x1, :got:c_value
	ldr	x1, [x1, :got_lo12:c_value]
	ldr	w1, [x1]
	add	w0, w0, w1
	ldr	w2, =0x12345678
	ldr	w3, LOCAL(number)
	sub	w2, w2, w3
	add	w0, w0, w2
	ldp	x29, x30, [sp], #16
	ret
	.ltorg
LOCAL(number): .word 0x12345678
END(asm_of_c)

	.weak	asm_weak
	.type	asm_weak, %function
asm_weak:
	mov	w0, #(asm_weak_end - asm_weak - 5)
	ret
asm_weak_end:
	END(asm_weak)

FUNCTION(asm_through):
	.cfi_startproc
	stp	x29, x30, [sp, #-32]!
	.cfi_def_cfa_offset 32
	.cfi_offset x29, -32
	.cfi_offset x30, -24
	str	x19, [sp, #16]
	.cfi_offset x19, -16
	mov	x29, sp
	.cfi_def_cfa_register x29
	mov	x8, x0
	mov	w0, w1
	/* What the caller keeps there must come back. */
	mov	x19, xzr
	blr	x8
	ldr	x19, [sp, #16]
	ldp	x29, x30, [sp], #32
	.cfi_restore x19
	.cfi_restore x30
	.cfi_restore x29
	.cfi_def_cfa sp, 0
	ret
	.cfi_endproc
	.globl	asm_through_end
asm_through_end:
END(asm_through)

	.section .text.start, "ax", %progbits
LOCAL(start):
	adrp	x0, :got:asm_started
	ldr	x0, [x0, #:got_lo12:asm_started]
	mov	w1, #1
	str	w1, [x0]
	ret
	.section .init_array, "aw"
	.balign	8
	.xword	LOCAL(start)

	.section .data.rel.ro, "aw"
	.balign	8
LOCAL(done): .xword 9b

	.section .rodata
	.balign	4
LOCAL(names):
	.irp	name, zero, one, many
	.word	.Lname_\name - LOCAL(names)
	.endr
	.section .rodata.str1.1, "aMS", %progbits, 1
.Lname_zero: .string "zero"
.Lname_one: .asciz "one"
.Lname_many: .string "many; # of them"

	.macro	squares from, to
	.word	\from * \from
	.if	\to - \from
	squares	"(\from + 1)", \to
	.endif
	.endm
	.data
	.globl	asm_table, asm_size
	.type	asm_table, %object
	.balign	4
asm_table:
	squares	1, 3
1:	.word	99
	.size	asm_table, . - asm_table
asm_size: .byte	1b - asm_table

	.section .tdata, "awT", %progbits
	.globl	asm_slot
	.type	asm_slot, %object
	.size	asm_slot, 4
	.balign	4
asm_slot: .word	FIRST

	.comm	asm_started, 4, 4
	.section .note.GNU-stack, "", %progbits
