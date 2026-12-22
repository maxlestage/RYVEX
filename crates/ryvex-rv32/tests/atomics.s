.option norvc
.option norelax
.text
load_1:
fence rw,rw
lbu a0,0(a0)
fence r,rw
li a1,0
ret
load_2:
fence rw,rw
lhu a0,0(a0)
fence r,rw
li a1,0
ret
load_4:
fence rw,rw
lw a0,0(a0)
fence r,rw
li a1,0
ret
store_1:
fence rw,w
sb a1,0(a0)
fence rw,rw
ret
store_2:
fence rw,w
sh a1,0(a0)
fence rw,rw
ret
store_4:
fence rw,w
sw a1,0(a0)
fence rw,rw
ret
swap_4:
amoswap.w.aqrl a0,a1,(a0)
li a1,0
ret
add_4:
amoadd.w.aqrl a0,a1,(a0)
li a1,0
ret
cas_4:
1: lr.w.aqrl t0,(a0)
bne t0,a1,2f
sc.w.rl t1,a3,(a0)
bnez t1,1b
li a2,1
j 3f
2: li a2,0
3: mv a0,t0
li a1,0
ret
swap_1:
andi t0,a0,3
andi a0,a0,-4
slli t0,t0,3
li t1,255
sll t1,t1,t0
xori t4,t1,-1
sll a1,a1,t0
and a1,a1,t1
1: lr.w.aqrl t2,(a0)
and t3,t2,t4
or t3,t3,a1
sc.w.rl t5,t3,(a0)
bnez t5,1b
and t2,t2,t1
srl a0,t2,t0
li a1,0
ret
add_1:
andi t0,a0,3
andi a0,a0,-4
slli t0,t0,3
li t1,255
sll t1,t1,t0
xori t4,t1,-1
sll a1,a1,t0
and a1,a1,t1
1: lr.w.aqrl t2,(a0)
add t3,t2,a1
and t3,t3,t1
and t6,t2,t4
or t3,t3,t6
sc.w.rl t5,t3,(a0)
bnez t5,1b
and t2,t2,t1
srl a0,t2,t0
li a1,0
ret
cas_1:
andi t0,a0,3
andi a0,a0,-4
slli t0,t0,3
li t1,255
sll t1,t1,t0
xori t4,t1,-1
sll a1,a1,t0
and a1,a1,t1
sll a3,a3,t0
and a3,a3,t1
1: lr.w.aqrl t2,(a0)
and t3,t2,t1
bne t3,a1,2f
and t6,t2,t4
or t6,t6,a3
sc.w.rl t5,t6,(a0)
bnez t5,1b
li a2,1
j 3f
2: li a2,0
3: srl a0,t3,t0
li a1,0
ret
swap_2:
andi t0,a0,3
andi a0,a0,-4
slli t0,t0,3
lui t1,16
addi t1,t1,-1
sll t1,t1,t0
xori t4,t1,-1
sll a1,a1,t0
and a1,a1,t1
1: lr.w.aqrl t2,(a0)
and t3,t2,t4
or t3,t3,a1
sc.w.rl t5,t3,(a0)
bnez t5,1b
and t2,t2,t1
srl a0,t2,t0
li a1,0
ret
add_2:
andi t0,a0,3
andi a0,a0,-4
slli t0,t0,3
lui t1,16
addi t1,t1,-1
sll t1,t1,t0
xori t4,t1,-1
sll a1,a1,t0
and a1,a1,t1
1: lr.w.aqrl t2,(a0)
add t3,t2,a1
and t3,t3,t1
and t6,t2,t4
or t3,t3,t6
sc.w.rl t5,t3,(a0)
bnez t5,1b
and t2,t2,t1
srl a0,t2,t0
li a1,0
ret
cas_2:
andi t0,a0,3
andi a0,a0,-4
slli t0,t0,3
lui t1,16
addi t1,t1,-1
sll t1,t1,t0
xori t4,t1,-1
sll a1,a1,t0
and a1,a1,t1
sll a3,a3,t0
and a3,a3,t1
1: lr.w.aqrl t2,(a0)
and t3,t2,t1
bne t3,a1,2f
and t6,t2,t4
or t6,t6,a3
sc.w.rl t5,t6,(a0)
bnez t5,1b
li a2,1
j 3f
2: li a2,0
3: srl a0,t3,t0
li a1,0
ret
fence:
fence rw,rw
ret
