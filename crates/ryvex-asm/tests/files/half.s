	.text
	.code16
start:
	cli
	mov %cs, %ax
	mov %ax, %ds
	movw %ax, %ss
	movl $foo, %esp
	lock btsl $0, foo
	jnc 2f
	jmp start
2:	call start
	calll start
	call ext
	jne ext
	testl %eax, %eax
	lidtl foo
	lgdtl foo
	lidt foo
	lgdtw foo
	sgdt (%ebx)
	movw $0x18, %dx
	movl %eax, %cr0
	ljmpl $0x10, $foo
	ljmpw $0x10, $1234
	ljmp $0x10, $1234
	ljmp *foo
	ljmpl *foo
	lcallw *(%bx)
	andb $0x10, %dl
	andw %ax, %ax
	int $0x15
	pushw %ax
	pushl %eax
	push %cx
	push $5
	pushl $5
	pushl $500
	pushw $500
	pushfl
	pushf
	popf
	popfl
	popal
	popaw
	pusha
	pushal
	push %ds
	pushw %ds
	pushl %ds
	popw %gs
	pop %es
	rep; movsl
	rep movsw
	rep movsb
	rep stosl
	movzwl %sp, %esp
	movzbl %al, %ecx
	movzbw %al, %cx
	movw 68(%esp), %di
	movl %eax, foo
	movw foo, %ax
	movb %al, foo
	movb foo, %bl
	movw foo+2, %cx
	ret
	retl
	retw
	lret
	lretl
	lretw
	iret
	iretl
	leave
	leavel
	movw (%bx), %ax
	movw (%bx,%si), %ax
	movl 4(%bp,%di), %eax
	movl (%bp), %ecx
	movl 300(%si), %ecx
	movl %fs:(%di), %ecx
	movb %fs:foo(%bx), %cl
	leal 4(%eax,%ecx,2), %edx
	leaw 4(%bx), %dx
	incl %eax
	incw foo
	decb foo
	addl $0x12345, %ebx
	addw $0x1234, %bx
	addl $1, foo
	cmpw $0x1234, foo
	outb %al, $0x80
	inl %dx, %eax
	inw %dx, %ax
	xchgl %eax, %ecx
	shll $4, %eax
	shrw $1, %ax
	imull $100, %ecx, %edx
	movl %cr4, %eax
	rdmsr
	wrmsr
	cpuid
	hlt
	smsw %ax
	lmsw %ax
	bsfl %eax, %ecx
	sete %al
	cmovel %eax, %ecx
	jmp *%ax
	jmpl *%eax
	call *%bx
	calll *foo
	enter $4, $0
	nop
	fninit
	fnstcw foo
	movswl foo, %eax
	testb $1, foo
	testl $0x100, foo
	mull %ecx
	cwtl
	cltd
	cbtw
	cwtd
	xaddl %eax, foo
9:	loop 9b
	bswap %eax
	btl $5, %eax
	movdqa %xmm0, (%bx)
	paddb %xmm1, %xmm2
	.code16gcc
	call start
	call ext
	ret
	push %eax
	push %cx
	push $5
	pushf
	pusha
	lret
	leave
	je start
	movl foo, %ecx
	movw (%eax), %cx
	pop %ds
	jmp *%eax
	.code32
	ljmpw $8, $foo
	ljmpl $8, $foo
	movl %edx, %ss
	movw (%bx), %cx
	movl foo, %eax
	call start
	.bss
foo:	.space 16
