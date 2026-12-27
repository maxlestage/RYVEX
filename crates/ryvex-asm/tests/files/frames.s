# The tables that unwind the stack.
	.text
plain:	.cfi_startproc
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movq	%rsp, %rbp
	.cfi_def_cfa_register 6
	.skip	70, 0x90
	.cfi_remember_state
	popq	%rbp
	.cfi_def_cfa 7, 8
	.cfi_restore 6
	ret
	.cfi_restore_state
	.skip	300, 0x90
	.cfi_adjust_cfa_offset 8
	.cfi_rel_offset %rbx, 0
	nop
	.cfi_undefined rip
	.cfi_same_value %r12
	.cfi_register %r13, %r14
	.cfi_escape 0x0f, 3, 0x77, 8, 6
	nop
	.cfi_endproc
	.globl	thrower
thrower:
	.cfi_startproc
	.cfi_personality 0x9b, DW.ref.__gxx_personality_v0
	.cfi_lsda 0x1b, .Ltable
	subq	$8, %rsp
	.cfi_adjust_cfa_offset 8
	call	throw@PLT
	.cfi_endproc
signal:	.cfi_startproc
	.cfi_signal_frame
	nop
	.cfi_endproc
bare:	.cfi_startproc simple
	.cfi_def_cfa %rsp, 16
	nop
	.cfi_endproc
	.section .text.cold, "ax", @progbits
cold:	.cfi_startproc
	nop
	.cfi_def_cfa_offset 0x12340
	nop
	.cfi_val_offset 3, 16
	.cfi_endproc
	.section .gcc_except_table, "a", @progbits
.Ltable: .byte	0xff, 0xff, 1, 0
	.cfi_sections .eh_frame
