/* Functions for main.c and unwind.cpp, in the syntax of GNU as. */
#include "names.h"
#define CONCAT(a, b) a ## b
#define LOCAL(name) CONCAT(.L, name)

# It isn't C: this comment has a quote.
	.text
	.p2align 4
FUNCTION(asm_sum):
	li	a2, 0		# the sum
	blez	a1, 2f
1:	lw	a3, 0(a0)
	add	a2, a2, a3
	addi	a0, a0, 4
	addi	a1, a1, -1
	bnez	a1, 1b
2:	mv	a0, a2
	ret
END(asm_sum)

	/* A call through the table of the linker, and one of an address. */
FUNCTION(asm_abs_sum):
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s0, 16(sp)
	sd	s1, 8(sp)
	mv	s0, a1
	call	abs@plt
	mv	s1, a0
	mv	a0, s0
	la	t0, abs
	jalr	t0
	addw	a0, a0, s1
	ld	ra, 24(sp)
	ld	s0, 16(sp)
	ld	s1, 8(sp)
	addi	sp, sp, 32
	ret
END(asm_abs_sum)

FUNCTION(asm_count):
	la.tls.ie t0, asm_slot
	add	t0, t0, tp
	lw	a0, (t0)
	addiw	a0, a0, 1
	sw	a0, 0(t0)
	ret
END(asm_count)

FUNCTION(asm_name):
	li	t0, 2
	bgtu	a0, t0, LOCAL(none)
	lla	a1, LOCAL(names)
	slli	a0, a0, 2
	add	a0, a0, a1
	.option	push
	.option	norelax
0:	auipc	a2, %pcrel_hi(LOCAL(done))
	ld	a2, %pcrel_lo(0b)(a2)
	.option	pop
	lw	a0, 0(a0)
	add	a0, a0, a1
	jr	a2
LOCAL(none):
	li	a0, 0
9:	ret
END(asm_name)

FUNCTION(asm_of_c):
	addi	sp, sp, -16
	sd	ra, 0(sp)
	li	a0, FIRST
	jal	c_square
	la	a1, c_value
	lw	a1, 0(a1)
	addw	a0, a0, a1
	li	a2, 0x12345678
	lw	a3, LOCAL(number)
	subw	a2, a2, a3
	add	a0, a0, a2
	ld	ra, 0(sp)
	addi	sp, sp, 16
	ret
	.balign	4
LOCAL(number): .word 0x12345678
END(asm_of_c)

	.equ	asm_weak_size, 4
	.weak	asm_weak
	.type	asm_weak, %function
asm_weak:
	li	a0, (asm_weak_size - 1)
	ret
asm_weak_end:
	.if	asm_weak_end - asm_weak != asm_weak_size
	.error	"two instructions of 16 bits"
	.endif
	END(asm_weak)

FUNCTION(asm_through):
	.cfi_startproc
	addi	sp, sp, -32
	.cfi_def_cfa_offset 32
	sd	ra, 24(sp)
	.cfi_offset ra, -8
	sd	s0, 16(sp)
	.cfi_offset s0, -16
	sd	s1, 8(sp)
	.cfi_offset s1, -24
	addi	s0, sp, 32
	.cfi_def_cfa s0, 0
	mv	t0, a0
	mv	a0, a1
	/* What the caller keeps there must come back. */
	li	s1, 0
	jalr	t0
	.cfi_remember_state
	ld	ra, 24(sp)
	ld	s0, 16(sp)
	.cfi_restore s0
	.cfi_def_cfa sp, 32
	ld	s1, 8(sp)
	.cfi_restore s1
	.cfi_restore ra
	addi	sp, sp, 32
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
	.globl	asm_through_end
asm_through_end:
END(asm_through)

	.section .text.start, "ax", %progbits
LOCAL(start):
	la	a0, asm_started
	li	a1, 1
	sw	a1, (a0)
	ret
	.section .init_array, "aw"
	.balign	8
	.dword	LOCAL(start)

	.section .data.rel.ro, "aw"
	.balign	8
LOCAL(done): .quad 9b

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
