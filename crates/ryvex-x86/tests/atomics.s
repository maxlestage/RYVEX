.text
load_1:
movl 4(%esp),%ecx
movzbl (%ecx),%eax
xorl %edx,%edx
ret
store_1:
movl 4(%esp),%ecx
movl 8(%esp),%eax
xchgb %al,(%ecx)
ret
swap_1:
movl 4(%esp),%ecx
movl 8(%esp),%eax
xchgb %al,(%ecx)
movzbl %al,%eax
xorl %edx,%edx
ret
add_1:
movl 4(%esp),%ecx
movl 8(%esp),%eax
lock xaddb %al,(%ecx)
movzbl %al,%eax
xorl %edx,%edx
ret
cas_1:
movl 4(%esp),%ecx
movl 8(%esp),%eax
movl 16(%esp),%edx
lock cmpxchgb %dl,(%ecx)
sete %cl
movzbl %cl,%ecx
movzbl %al,%eax
xorl %edx,%edx
ret
load_2:
movl 4(%esp),%ecx
movzwl (%ecx),%eax
xorl %edx,%edx
ret
store_2:
movl 4(%esp),%ecx
movl 8(%esp),%eax
xchgw %ax,(%ecx)
ret
swap_2:
movl 4(%esp),%ecx
movl 8(%esp),%eax
xchgw %ax,(%ecx)
movzwl %ax,%eax
xorl %edx,%edx
ret
add_2:
movl 4(%esp),%ecx
movl 8(%esp),%eax
lock xaddw %ax,(%ecx)
movzwl %ax,%eax
xorl %edx,%edx
ret
cas_2:
movl 4(%esp),%ecx
movl 8(%esp),%eax
movl 16(%esp),%edx
lock cmpxchgw %dx,(%ecx)
sete %cl
movzbl %cl,%ecx
movzwl %ax,%eax
xorl %edx,%edx
ret
load_4:
movl 4(%esp),%ecx
movl (%ecx),%eax
xorl %edx,%edx
ret
store_4:
movl 4(%esp),%ecx
movl 8(%esp),%eax
xchgl %eax,(%ecx)
ret
swap_4:
movl 4(%esp),%ecx
movl 8(%esp),%eax
xchgl %eax,(%ecx)
xorl %edx,%edx
ret
add_4:
movl 4(%esp),%ecx
movl 8(%esp),%eax
lock xaddl %eax,(%ecx)
xorl %edx,%edx
ret
cas_4:
movl 4(%esp),%ecx
movl 8(%esp),%eax
movl 16(%esp),%edx
lock cmpxchgl %edx,(%ecx)
sete %cl
movzbl %cl,%ecx
xorl %edx,%edx
ret
load_8:
movl 4(%esp),%ecx
testb $7,%cl
jne 1f
subl $12,%esp
fildll (%ecx)
fistpll (%esp)
movl (%esp),%eax
movl 4(%esp),%edx
addl $12,%esp
ret
1: pushl %ebx
pushl %esi
movl %ecx,%esi
xorl %eax,%eax
xorl %edx,%edx
xorl %ebx,%ebx
xorl %ecx,%ecx
lock cmpxchg8b (%esi)
popl %esi
popl %ebx
ret
store_8:
pushl %ebx
pushl %esi
movl 12(%esp),%esi
movl 16(%esp),%ebx
movl 20(%esp),%ecx
movl (%esi),%eax
movl 4(%esi),%edx
1: lock cmpxchg8b (%esi)
jne 1b
popl %esi
popl %ebx
ret
swap_8:
pushl %ebx
pushl %esi
movl 12(%esp),%esi
movl 16(%esp),%ebx
movl 20(%esp),%ecx
movl (%esi),%eax
movl 4(%esi),%edx
1: lock cmpxchg8b (%esi)
jne 1b
popl %esi
popl %ebx
ret
add_8:
pushl %ebx
pushl %esi
movl 12(%esp),%esi
movl (%esi),%eax
movl 4(%esi),%edx
1: movl %eax,%ebx
movl %edx,%ecx
addl 16(%esp),%ebx
adcl 20(%esp),%ecx
lock cmpxchg8b (%esi)
jne 1b
popl %esi
popl %ebx
ret
cas_8:
pushl %ebx
pushl %esi
movl 12(%esp),%esi
movl 16(%esp),%eax
movl 20(%esp),%edx
movl 24(%esp),%ebx
movl 28(%esp),%ecx
lock cmpxchg8b (%esi)
sete %cl
movzbl %cl,%ecx
popl %esi
popl %ebx
ret
fence:
lock orl $0,(%esp)
ret
