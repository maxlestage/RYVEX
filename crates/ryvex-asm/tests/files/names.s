.set A, %eax
.set B, %ebx
.set V, %ymm3
.macro SW a, b
 .set _T, \a
 .set \a, \b
 .set \b, _T
.endm
.macro add2 x, y
 addl \x, \y
.endm
 mov A, B
 SW A, B
 mov A, B
 add2 A, B
 vpaddq V, V, V
 vpaddq (%rsi), V, V
.macro cn n
 .set W\n, %zmm\n
.endm
 cn 5
 vpaddq W5, W5, W5
 vpaddq 1*64(%rsi), W5, W5
 .data
aa: .quad 0
bb: .quad 0
 .text
ff:
 nop
cc: lea ff(%rip), %rax
 leaq bb-aa(%rax), %rcx
 subq $cc-ff, %rax
 pushq $aa
 lea xx-cc(%rax), %rcx
 mov bb-aa(%rax), %ecx
 mov $zz-yy, %eax
 cmp $zz-yy, %rcx
 .long xx-cc
 .section .q,"aw"
 .long 1
yy: .quad 2
xx: .long 3
zz:
 .long (zz - .) / 8, -(ww - zz) * 3
 .byte (ww - zz) >> 1, (. - yy) & 7
 .short (ww - zz) != 4
ww:
