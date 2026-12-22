.syntax unified
.arch armv7-a
.arm
.text
load_1:
ldrb r0,[r0]
dmb ish
mov r1,#0
bx lr
store_1:
dmb ish
strb r2,[r0]
dmb ish
bx lr
swap_1:
dmb ish
1: ldrexb r3,[r0]
strexb r1,r2,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r3
mov r1,#0
bx lr
add_1:
dmb ish
1: ldrexb r3,[r0]
add r12,r3,r2
strexb r1,r12,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r3
mov r1,#0
bx lr
cas_1:
uxtb r2,r2
ldr r12,[sp]
dmb ish
1: ldrexb r3,[r0]
cmp r3,r2
bne 2f
strexb r1,r12,[r0]
cmp r1,#0
bne 1b
2: clrex
dmb ish
mov r0,r3
mov r1,#0
moveq r2,#1
movne r2,#0
bx lr
load_2:
ldrh r0,[r0]
dmb ish
mov r1,#0
bx lr
store_2:
dmb ish
strh r2,[r0]
dmb ish
bx lr
swap_2:
dmb ish
1: ldrexh r3,[r0]
strexh r1,r2,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r3
mov r1,#0
bx lr
add_2:
dmb ish
1: ldrexh r3,[r0]
add r12,r3,r2
strexh r1,r12,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r3
mov r1,#0
bx lr
cas_2:
uxth r2,r2
ldr r12,[sp]
dmb ish
1: ldrexh r3,[r0]
cmp r3,r2
bne 2f
strexh r1,r12,[r0]
cmp r1,#0
bne 1b
2: clrex
dmb ish
mov r0,r3
mov r1,#0
moveq r2,#1
movne r2,#0
bx lr
load_4:
ldr r0,[r0]
dmb ish
mov r1,#0
bx lr
store_4:
dmb ish
str r2,[r0]
dmb ish
bx lr
swap_4:
dmb ish
1: ldrex r3,[r0]
strex r1,r2,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r3
mov r1,#0
bx lr
add_4:
dmb ish
1: ldrex r3,[r0]
add r12,r3,r2
strex r1,r12,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r3
mov r1,#0
bx lr
cas_4:
ldr r12,[sp]
dmb ish
1: ldrex r3,[r0]
cmp r3,r2
bne 2f
strex r1,r12,[r0]
cmp r1,#0
bne 1b
2: clrex
dmb ish
mov r0,r3
mov r1,#0
moveq r2,#1
movne r2,#0
bx lr
load_8:
ldrexd r2,r3,[r0]
clrex
dmb ish
mov r0,r2
mov r1,r3
bx lr
store_8:
push {r4,r5}
dmb ish
1: ldrexd r4,r5,[r0]
strexd r1,r2,r3,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r4
mov r1,r5
pop {r4,r5}
bx lr
swap_8:
push {r4,r5}
dmb ish
1: ldrexd r4,r5,[r0]
strexd r1,r2,r3,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r4
mov r1,r5
pop {r4,r5}
bx lr
add_8:
push {r4,r5,r6,r7}
dmb ish
1: ldrexd r4,r5,[r0]
adds r6,r4,r2
adc r7,r5,r3
strexd r1,r6,r7,[r0]
cmp r1,#0
bne 1b
dmb ish
mov r0,r4
mov r1,r5
pop {r4,r5,r6,r7}
bx lr
cas_8:
push {r4,r5,r6,r7}
ldrd r6,r7,[sp,#16]
dmb ish
1: ldrexd r4,r5,[r0]
cmp r4,r2
cmpeq r5,r3
bne 2f
strexd r1,r6,r7,[r0]
cmp r1,#0
bne 1b
2: clrex
dmb ish
mov r0,r4
mov r1,r5
moveq r2,#1
movne r2,#0
pop {r4,r5,r6,r7}
bx lr
fence:
dmb ish
bx lr
