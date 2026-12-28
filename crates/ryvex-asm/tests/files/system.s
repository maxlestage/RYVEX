	.set a, %rax
	b = %rdx
	x0 = %xmm3
	.macro R d s
	movq \s, \d
	.endm
f:	addq a, b
	movq 8(a,b,2), a
	movdqa x0, %xmm1
	R a, b
	b = %rcx
	addq $a1, b
	.if %rsp == %rsp
	nop
	.endif
	.if a != %rax
	hlt
	.endif
a1 = 5
	verw (%rax)
	verw %ax
	verr %cx
	sldt 4096(%rsp)
	sldt %eax
	strl %eax
	str %ax
	ltr %ax
	lldt %ax
	lldt (%rax)
	smsw %eax
	lmsw %ax
	lar %ax, %eax
	lar %eax, %eax
	lsl %eax,%eax
	rdpid %rax
	invpcid 4096(%rsp), %rax
	invept (%rdi), %r9
	invvpid (%rdi), %rsi
	vmread %rax, (%rdi)
	vmread %rax, %r9
	vmwrite (%rdi), %rax
	vmwrite %r9, %rax
	ud1 (%edx), %rdi
	ud1 %eax, %ecx
	ud1 (%eax), %eax
	ljmp *24(%rax)
	ljmpl *24(%rax)
	lcall *24(%rax)
	ljmpw *(%rax)
	lretq
	lret
	iret
	iretl
	xsaves64 (%rcx)
	xrstors64 (%r9)
	xrstors (%rcx)
	monitorx
	mwaitx
	rdsspq %rax
	rdsspd %eax
	incsspq %rax
	wrssq %rax, (%rdi)
	wrussq %rax, (%rdi)
	movdiri %rax, (%rdi)
	movdir64b (%rdi), %rax
	enqcmds (%rdi), %rax
	enqcmd (%rdi), %rax
	umwait %ecx
	tpause %ecx
	umonitor %rcx
	vmptrld (%rax)
	vmclear (%rax)
	vmxon (%rax)
	vmlaunch
	vmresume
	vmxoff
	vmcall
	vmmcall
	serialize
	wbnoinvd
	clzero
	saveprevssp
	setssbsy
	rstorssp (%rax)
	clrssbsy (%rax)
	cldemote (%rax)
	encls
	enclu
	pconfig
	lgdtq (%rax)
	sidtq (%rax)
	leaq foo (% rip), %rax
	pushq $1f
1:	.code32
2:	movl %cr0, %eax
	movl %edi, %cr3
	pushl %eax
	jc 2b
	ljmpl $16, $(2b - f)
	ljmpl $16, $2b
	lgdtl 4(%eax)
	movl foo, %eax
	incl %eax
	.code64
	incl %eax
	.section .init.ramfs,"a"
	.byte 1
