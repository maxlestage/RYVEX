// The extensions of AArch64 that a system uses (compared with clang 21).
	.text
	cpyp	[x1]!, [x2]!, x3!
	cpyfmwtrn	[x1]!, [x2]!, x3!
	cpyetn	[x4]!, [x5]!, x6!
	cpypwn	[x0]!, [x1]!, x2!
	cpymrt	[x0]!, [x1]!, x2!
	setp	[x1]!, x2!, x3
	setmtn	[x1]!, x2!, xzr
	seten	[x1]!, x2!, x3
	setgpt	[x1]!, x2!, x3
	setge	[x1]!, x2!, x3
	ldtadd	x1, x2, [x3]
	ldtaddal	w1, w2, [sp]
	ldtclra	x1, x2, [x3]
	ldtsetl	x1, x2, [x3]
	swpt	x1, x2, [x3]
	cast	x1, x2, [x3]
	casat	x1, x2, [x3]
	caslt	x1, x2, [x3]
	casalt	x1, x2, [x3]
	caspalt	x2, x3, x4, x5, [x6]
	ldtxr	x1, [x2]
	sttxr	w1, x2, [x3]
	ldatxr	w1, [x2]
	stltxr	w1, w2, [x3]
	ldclrpa	x1, x2, [x3]
	swppl	x1, x2, [x3]
	ldsetpal	x1, x2, [x3]
	ldr	z3, [x4, #-256, mul vl]
	ldr	z31, [sp, #9, MUL VL]
	str	z3, [x4]
	ldr	p3, [x4, #1, mul vl]
	str	p15, [x4, #-1, mul vl]
	pfalse	p3.b
	wrffr	p3.b
	rdffr	p3.b
	setffr
	ptrue	p3.b
	ptrue	p3.d
	addvl	x1, x2, #3
	addpl	x1, sp, #-3
	rdvl	x1, #-32
	rdsvl	x1, #1
	irg	x1, x2
	irg	sp, x2, x3
	gmi	x1, x2, x3
	ldg	x1, [x2, #-16]
	stg	x1, [x2, #16]
	stg	sp, [x2], #16
	stg	x1, [x2, #-4096]!
	stzg	x1, [x2]
	st2g	x1, [x2]
	stz2g	x1, [x2, #4080]
	stgp	x1, x2, [x3, #16]
	stgp	x1, x2, [x3], #-16
	ldgm	x1, [x2]
	stgm	x1, [x2]
	stzgm	x1, [x2]
	addg	x1, x2, #1008, #3
	subg	sp, x2, #16, #3
	subp	x1, x2, x3
	subps	x1, sp, x3
	cmpp	x1, x2
	smstart
	smstart	sm
	smstart	za
	smstop
	smstop	sm
	smstop	za
	wfet	x1
	wfit	x1
	ld64b	x0, [x1]
	st64b	x22, [x1]
	st64bv	x1, x0, [x2]
	st64bv0	x1, x0, [x2]
	rmif	x1, #3, #4
	setf8	w1
	setf16	w1
	cfinv
	axflag
	xaflag
	retaa
	retab
	eretaa
	eretab
	braa	x1, sp
	brab	x1, x2
	braaz	x1
	brabz	x1
	blraa	x1, x2
	blrab	x1, x2
	blraaz	x1
	blrabz	x1
	pacia	x1, x2
	pacib	x1, sp
	pacda	x1, x2
	pacdb	x1, x2
	autia	x1, x2
	autib	x1, x2
	autda	x1, x2
	autdb	x1, x2
	paciza	x1
	pacizb	x1
	pacdza	x1
	pacdzb	x1
	autiza	x1
	autizb	x1
	autdza	x1
	autdzb	x1
	xpaci	x1
	xpacd	x1
	pacga	x1, x2, x3
	ldraa	x1, [x2]
	ldraa	x1, [x2, #8]
	ldrab	x1, [x2, #-8]!
	dgh
	psb	csync
	tsb	csync
	gcsb	dsync
	chkfeat	x16
	clrbhb
	autibz
	pssbb
	ssbb
	dsb	ishnxs
	dsb	synxs
	dsb	nshnxs
	dsb	oshnxs
	msr	allint, #1
	msr	pan, #1
	msr	uao, #1
	msr	dit, #1
	msr	tco, #1
	msr	ssbs, #1
	mrs	x1, tco
	msr	spsel, #1
	dcps1
	dcps3	#4
	drps
	str	za[w12, #0], [x9]
	ldr	za[w15, #3], [x9, #3, mul vl]
	msr	s0_3_c1_c0_0, x9
	msr	s1_3_c7_c0_0, x9
	mrs	x1, s1_3_c7_c0_0
	mrs	x1, s0_3_c1_c0_0
