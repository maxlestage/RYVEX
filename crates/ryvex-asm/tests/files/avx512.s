# AVX-512, AVX-IFMA and VAES: forms drawn at random. The bytes are those of
# GNU as, but for the loads of vmovq, which have those of clang.
	vprolvq	-4234(%rip), %xmm31, %xmm2
	vbroadcasti64x2	0(%rip), %ymm13
	kmovb	%k7, -102(,%r9,1)
	vpclmulqdq	$246, (%r15), %xmm6, %xmm16
	kmovw	%r15d, %k7
	vptestmd	%ymm4, %ymm6, %k4
	vpermi2d	%xmm3, %xmm1, %xmm2
	vpcmpneqw	%xmm0, %xmm7, %k1
	kmovd	%k4, 39(%r11)
	vshuff64x2	$4, %zmm31, %zmm1, %zmm18{%k5}{z}
	vpcmpeqq	%xmm2, %xmm6, %k0{%k3}
	vptestnmd	%zmm23, %zmm22, %k1
	vinsertf64x4	$5, 0x31fccb1(%rdx), %zmm14, %zmm1{%k1}{z}
	vpunpckhqdq	-3648(,%rdi,4), %ymm3, %ymm7{%k1}
	vpcmpgtd	%zmm3, %zmm4, %k7
	vpandnd	%xmm3, %xmm14, %xmm19{%k1}
	vpsrad	$247, %ymm2, %ymm5
	kshiftrd	$14, %k5, %k4
	vpermi2d	0x22d3ce95(%rip){1to4}, %xmm8, %xmm2
	vprolvq	0x330a0c0f(%rax), %zmm12, %zmm6
	vpcmpnltub	%zmm8, %zmm0, %k4
	vaesdeclast	%ymm2, %ymm19, %ymm19
	vpermt2d	%xmm18, %xmm4, %xmm5
	vshuff32x4	$6, %ymm10, %ymm25, %ymm6{%k3}{z}
	vprorvd	%ymm5, %ymm6, %ymm27{%k7}{z}
	vpblendmq	%xmm11, %xmm23, %xmm10
	vpbroadcastd	%r15d, %xmm7{%k4}{z}
	vmovq	%xmm19, %r15
	vpaddq	%ymm7, %ymm7, %ymm19
	kmovq	%rsp, %k0
	vpalignr	$190, %xmm0, %xmm22, %xmm2{%k6}
	vinsertf32x8	$131, 0x8069b5f(%r15,%r15,4), %zmm2, %zmm7{%k5}
	vpermq	$7, %zmm2, %zmm20{%k3}
	vptestmd	%zmm0, %zmm7, %k6
	vpmullq	6569(%r11), %ymm7, %ymm4{%k4}
	vinserti32x8	$19, %ymm17, %zmm17, %zmm5{%k2}
	vpshufd	$223, %xmm1, %xmm1{%k2}{z}
	vinsertf32x8	$7, %ymm4, %zmm9, %zmm6
	vbroadcasti32x8	(%r14,%rdx,2), %zmm8{%k6}{z}
	vptestmq	%ymm6, %ymm14, %k0{%k2}
	kmovw	%k2, %r8d
	vpslldq	$244, %xmm4, %xmm29
	kmovd	%k4, %eax
	kmovw	%k6, -7038(%rip)
	vpblendmb	-2208(%rip), %ymm5, %ymm9
	vpcmpq	$168, -194(,%rax,8), %zmm14, %k7{%k6}
	kmovd	%eax, %k5
	vptestnmb	%xmm16, %xmm0, %k2
	vpaddw	%ymm24, %ymm0, %ymm10{%k4}
	vbroadcastf64x2	0xf70f51a(%r12), %zmm1
	vpermt2d	0(%rip){1to4}, %xmm1, %xmm6{%k4}{z}
	vbroadcasti32x4	384(%rsp), %zmm1
	vprolq	$2, -5466(%rbp,%rax,8){1to2}, %xmm4{%k6}{z}
	vpcmpeqb	864(%r9), %ymm4, %k6{%k3}
	vpermt2d	(%r15){1to4}, %xmm7, %xmm6{%k5}{z}
	vpandnq	-752(%rdi), %xmm27, %xmm17{%k7}
	vpsrldq	$1, %ymm21, %ymm4
	vinserti64x4	$1, -7280(%rax), %zmm6, %zmm30
	vpmulld	-7669(%rbx,%rsi,2), %zmm26, %zmm7
	vmovq	1584(%rbp), %xmm23
	vpcmpnequd	156(%rip){1to4}, %xmm3, %k2
	vprold	$5, 288(%rdi,%r12,1){1to8}, %ymm4{%k2}
	vbroadcastf64x4	-2048(%r8,%r11,8), %zmm2
	vextractf64x4	$154, %zmm6, %ymm4
	vpcmpltb	1512(%r8), %zmm3, %k5{%k4}
	vmovaps	%ymm5, 0x2164d13a(%r9,%r10,1){%k4}
	vpsrld	%xmm5, %zmm31, %zmm10{%k7}{z}
	vpandd	%xmm0, %xmm5, %xmm3{%k4}{z}
	kmovd	%esp, %k0
	vpmulld	%ymm5, %ymm7, %ymm6
	vpunpckldq	%ymm6, %ymm0, %ymm4{%k2}
	vptestmw	%ymm3, %ymm1, %k0
	vpunpckldq	0(%rip){1to16}, %zmm0, %zmm2{%k4}{z}
	vpcmpuq	$2, %zmm4, %zmm25, %k4{%k4}
	vpcmpeqb	%ymm5, %ymm0, %k0{%k4}
	vprorvq	0(%rip), %xmm1, %xmm2
	kmovd	%k3, %k1
	vinsertf32x8	$3, %ymm6, %zmm11, %zmm6{%k4}
	kortestq	%k0, %k7
	vmovd	%xmm16, (%r14)
	vpunpckldq	0(%rip){1to16}, %zmm0, %zmm1{%k6}
	vpunpckhqdq	%ymm4, %ymm6, %ymm4{%k1}
	vpcmpeqq	104(%rip){1to2}, %xmm12, %k6
	vpternlogd	$78, -160(%rax){1to8}, %ymm2, %ymm3{%k5}
	vptestmb	(%rsi), %xmm26, %k6{%k4}
	vmovq	%xmm19, 0x1a158d76(%r8)
	vpandd	-4295(%r11){1to4}, %xmm26, %xmm14
	vpcmpnleb	3296(%r11), %ymm2, %k1
	vpsubd	0x20a1e469(%rip){1to4}, %xmm3, %xmm29{%k2}{z}
	vptestmb	%ymm21, %ymm7, %k2
	vinsertf32x4	$120, (%r8), %zmm29, %zmm2
	vpmuldq	%ymm5, %ymm4, %ymm16
	vpmuldq	%ymm2, %ymm5, %ymm6
	vpermq	$31, (%r15), %zmm1
	vmovd	%xmm23, 7400(%rip)
	vextracti32x8	$2, %zmm4, 0x3d1af245(%r12){%k5}
	vpcmpeqd	%ymm0, %ymm2, %k3
	vpsubq	%xmm4, %xmm0, %xmm1
	vextractf32x8	$103, %zmm3, (%r13,%r14,8)
	ktestq	%k6, %k6
	vpmadd52huq	%zmm2, %zmm20, %zmm2
	vmovq	%xmm31, 1055(,%r9,4)
	kmovq	%k3, -7121(%rbp)
	kmovd	%k6, %r15d
	vpslld	$4, %ymm1, %ymm23
	vmovdqa32	%zmm29, %zmm27
	vinserti64x4	$7, 7235(%rsp), %zmm2, %zmm1
	vpslld	$5, %zmm2, %zmm27{%k3}
	vpbroadcastb	%r8d, %zmm30
	vbroadcastf32x8	-6506(,%rcx,8), %zmm5
	vpclmulqdq	$6, 1264(%rbx), %xmm2, %xmm10
	vinserti64x4	$9, %ymm1, %zmm1, %zmm26
	vmovd	%eax, %xmm26
	vpshufd	$221, %zmm13, %zmm4
	vpmulld	%xmm4, %xmm4, %xmm31{%k6}
	vpclmulqdq	$162, 4683(%rbp), %zmm10, %zmm12
	vshuff32x4	$1, %zmm7, %zmm13, %zmm3
	vpandd	%ymm3, %ymm3, %ymm19{%k6}{z}
	kunpckdq	%k5, %k0, %k3
	vpermt2d	%ymm0, %ymm16, %ymm7
	vptestnmb	3168(%rcx), %ymm15, %k4{%k7}
	vpaddb	%xmm0, %xmm6, %xmm3
	vpermq	%ymm4, %ymm31, %ymm31{%k2}{z}
	vpblendmb	3969(%r13), %ymm10, %ymm30
	vpaddw	0xb0c710c(,%r11,2), %ymm20, %ymm7{%k6}{z}
	kmovw	%ebx, %k7
	kmovb	%k4, 0x1572c1c7(%rbp,%r12,1)
	vpclmulqdq	$1, %xmm6, %xmm17, %xmm1
	vpcmpuq	$63, 136(%r9,%r15,1){1to8}, %zmm3, %k3{%k3}
	vprold	$191, %ymm3, %ymm13
	vpcmpeqd	%zmm6, %zmm0, %k3
	kmovw	%r15d, %k1
	vaesdeclast	-256(,%r10,2), %xmm2, %xmm27
	vpmuldq	-448(%rip), %ymm24, %ymm3
	vpaddq	-2304(%rbx), %ymm6, %ymm1{%k4}
	vpermi2d	%zmm1, %zmm22, %zmm20{%k4}
	vpsubd	-4096(%r13), %ymm3, %ymm31{%k1}{z}
	vmovdqu64	%ymm21, -433(%r8)
	vpermt2q	0x31cae3f6(%r11,%rsi,8), %xmm4, %xmm23{%k6}
	vpsrld	$62, -2541(%rdi), %ymm20{%k1}
	vpmulld	0x19621606(%r10,%r14,2), %xmm1, %xmm4
	kmovb	-102(%r10,%rbp,2), %k4
	vpbroadcastw	%xmm13, %zmm6{%k1}
	vpslld	$207, %xmm3, %xmm0
	vprorvd	%xmm4, %xmm29, %xmm0
	vpermt2q	(%rsi), %ymm6, %ymm30
	vprolvd	(%r9){1to16}, %zmm2, %zmm20
	vpandq	%xmm6, %xmm1, %xmm3
	vpcmpeqb	%ymm7, %ymm2, %k0
	vpsllvd	3456(%rdi,%rbx,8), %ymm3, %ymm16{%k3}
	vpcmpgtw	384(%rbp), %ymm4, %k2{%k5}
	kunpckwd	%k6, %k0, %k0
	kmovq	110(%rdx), %k2
	vshuff64x2	$59, (%r9), %zmm11, %zmm1{%k6}
	vshuff64x2	$201, %zmm25, %zmm4, %zmm11
	vpsrld	%xmm6, %ymm0, %ymm13{%k4}
	vpsravq	5680(,%rdx,4){1to4}, %ymm10, %ymm5{%k7}
	vpcmpgtw	-6912(%rdx), %zmm6, %k1{%k3}
	vpshufd	$0, %zmm14, %zmm4{%k6}
	vpcmpgtw	0x3f333ce9(%r15), %zmm3, %k5{%k5}
	vmovd	%xmm17, %r9d
	vpmuludq	-4096(%rdx), %ymm9, %ymm6{%k5}{z}
	vpmadd52luq	%xmm5, %xmm15, %xmm7
	vpsllq	0x14743c44(,%rbp,2), %xmm1, %xmm16
	vptestnmd	4276(%r12){1to16}, %zmm4, %k2{%k6}
	vbroadcastf64x4	5694(%r14,%rcx,1), %zmm3
	vpord	-152(%r10){1to4}, %xmm17, %xmm3
	vpbroadcastb	%xmm7, %zmm2{%k1}
	vpandnq	(%r13), %zmm2, %zmm14
	vinserti64x2	$29, -6995(,%r14,2), %ymm6, %ymm6
	vbroadcasti64x4	928(%rax), %zmm2
	vpaddq	8649(%r14,%r14,1), %ymm31, %ymm5
	vmovdqa64	1072(%rsi), %xmm29
	vinserti32x4	$106, %xmm4, %zmm4, %zmm19
	vptestnmq	0x17141350(%rbx,%r15,8){1to8}, %zmm17, %k5{%k4}
	vpslld	$30, 0xfb9f256(%rip), %ymm4{%k6}{z}
	vpblendmb	2475(%rdx), %ymm0, %ymm5
	vinserti32x8	$135, %ymm1, %zmm8, %zmm6{%k2}
	vmovupd	%zmm11, 6976(%rsi,%rbx,8){%k3}
	vpbroadcastq	0(%rip), %zmm0
	vpcmpuw	$5, -2656(%rdi), %ymm1, %k1{%k1}
	vpaddd	(,%rdi,1){1to16}, %zmm1, %zmm2{%k4}{z}
	vpcmpud	$47, -76(%r8,%r14,4){1to4}, %xmm0, %k7
	vpshufd	$6, %zmm16, %zmm7{%k1}{z}
	kmovw	%k3, %eax
	vmovd	%xmm16, -7461(,%rsi,4)
	vmovq	%xmm3, %xmm21
	vinserti32x4	$212, %xmm0, %zmm30, %zmm0{%k2}
	vmovdqu8	%xmm23, -6215(%rip){%k6}
	vpxord	(,%r12,1), %zmm7, %zmm7{%k1}{z}
	vpsubw	%zmm0, %zmm2, %zmm5{%k1}
	vmovq	%xmm3, %xmm22
	vpermq	$3, %ymm29, %ymm7
	vpaddd	%xmm1, %xmm6, %xmm5{%k6}{z}
	vpsrlq	-1664(%rip), %xmm17, %xmm6
	vpsrad	%xmm30, %ymm6, %ymm5
	vpandd	%xmm3, %xmm28, %xmm21{%k4}{z}
	vmovd	%esp, %xmm24
	vmovaps	%zmm6, %zmm6{%k7}{z}
	vshufi64x2	$3, %zmm3, %zmm2, %zmm4{%k4}{z}
	kunpckdq	%k0, %k0, %k1
	vpsravq	6709(%rip), %zmm0, %zmm6{%k6}
	vbroadcasti64x4	0x3c255d2b(%r14,%r14,8), %zmm7{%k5}
	vinsertf32x4	$180, %xmm3, %ymm5, %ymm16{%k2}{z}
	vmovdqu64	%ymm27, %ymm22
	vpandq	%ymm1, %ymm19, %ymm3
	vpslldq	$197, %ymm13, %ymm23
	kunpckbw	%k5, %k3, %k0
	vptestnmq	(%r10){1to8}, %zmm15, %k1
	kmovw	%k4, %r15d
	kunpckdq	%k4, %k5, %k1
	vpxorq	%xmm0, %xmm7, %xmm1
	vextractf64x2	$1, %zmm17, (%r11)
	vpsrlq	%xmm6, %xmm28, %xmm22{%k6}
	kortestb	%k2, %k6
	vpermi2q	0x1c9f954d(,%r11,1), %ymm9, %ymm7
	vpcmpb	$4, -1648(%rsp), %xmm19, %k5{%k1}
	vmovd	%xmm28, 0x27ca785d(%r13)
	vpermt2q	%ymm7, %ymm2, %ymm4{%k2}
	vmovupd	%xmm5, (,%r14,8)
	vpermi2d	%ymm21, %ymm9, %ymm8{%k3}
	vpclmulqdq	$1, -6656(%rip), %zmm2, %zmm2
	vbroadcasti32x8	-956(%rcx,%r13,8), %zmm7{%k7}
	vshufi32x4	$185, 0(%rip), %zmm0, %zmm4
	vprord	$185, 0x2396d78b(%rdx,%r8,8), %zmm6{%k2}
	valignd	$131, %xmm1, %xmm6, %xmm16{%k1}
	vpcmpnleub	(,%r14,8), %ymm6, %k1{%k6}
	vpaddw	%ymm4, %ymm4, %ymm29
	kaddb	%k5, %k2, %k5
	vpcmpeqb	%xmm18, %xmm23, %k1{%k4}
	vmovaps	%ymm5, 3008(,%r13,4){%k5}
	vpaddq	%xmm18, %xmm18, %xmm26
	vpsraq	$224, -1936(%r11,%r9,2), %xmm31{%k6}{z}
	vpcmpnltq	(%r15,%rcx,2){1to8}, %zmm3, %k4{%k6}
	vpbroadcastb	%xmm7, %xmm2{%k4}{z}
	vpslld	$3, %xmm9, %xmm1{%k1}
	vpord	(%rax){1to4}, %xmm4, %xmm6{%k4}{z}
	vpaddq	(,%r8,4), %xmm0, %xmm2{%k4}{z}
	vpsrlvq	0x1df3779d(,%r11,1), %xmm6, %xmm12
	kmovb	%k0, %ebx
	vpsrlq	$79, -1000(%r12){1to2}, %xmm17
	vmovd	%xmm31, %eax
	vpslldq	$178, (%r9), %xmm4
	vpcmpub	$63, %ymm0, %ymm2, %k1{%k3}
	vpsrlvq	%xmm12, %xmm7, %xmm3
	vmovdqu32	%xmm3, 0x3e645c26(%rip)
	vpcmpgtd	(%rcx){1to8}, %ymm21, %k3{%k7}
	vprolvd	%xmm6, %xmm3, %xmm2{%k1}{z}
	vpslld	%xmm0, %ymm3, %ymm0{%k4}{z}
	vpcmpeqb	(,%r11,4), %zmm31, %k2
	vpandd	%zmm31, %zmm4, %zmm3{%k2}{z}
	ktestw	%k1, %k5
	vpcmpud	$223, %xmm7, %xmm1, %k0
	vmovups	%ymm23, 0x53df96(,%r10,1){%k7}
	vpsrlvd	(%r10,%rcx,4), %ymm3, %ymm5{%k6}{z}
	vpcmpgtb	%ymm19, %ymm30, %k7{%k6}
	vpsrlvq	0x29cbe7f2(%rax){1to2}, %xmm2, %xmm6{%k6}{z}
	vinsertf32x4	$136, (,%rax,2), %zmm26, %zmm0{%k1}
	vinsertf64x2	$1, (%rbp), %zmm7, %zmm9{%k3}
	vpbroadcastd	%eax, %xmm0{%k6}{z}
	vpsrld	-1301(%r10,%r13,1), %xmm4, %xmm6
	vpmadd52luq	0(%rip){1to8}, %zmm6, %zmm5{%k5}
	vpalignr	$5, %xmm1, %xmm14, %xmm6{%k6}
	kunpckwd	%k3, %k5, %k5
	vpternlogd	$7, %zmm4, %zmm16, %zmm13
	vpermt2d	%xmm16, %xmm6, %xmm25{%k2}
	vaesenclast	%ymm2, %ymm29, %ymm17
	kortestb	%k7, %k6
	vpermq	%zmm1, %zmm9, %zmm0
	vbroadcasti64x4	3616(%rdi), %zmm2
	vaesenc	%ymm18, %ymm13, %ymm3
	vpermt2d	%zmm26, %zmm29, %zmm1{%k3}{z}
	vpsllvd	(%r8){1to16}, %zmm0, %zmm5{%k7}{z}
	vpcmpud	$191, 0x2b2bbc19(%r13,%r10,2){1to16}, %zmm1, %k2{%k4}
	vpbroadcastq	%rax, %xmm23
	vpcmpeqb	1664(%r12), %ymm12, %k5
	vpermt2d	0(%rip){1to4}, %xmm21, %xmm6
	vpbroadcastb	%r15d, %ymm11{%k7}
	vprolvd	0x19ca8c6a(%rcx), %zmm16, %zmm2
	vinsertf64x4	$155, 1024(%rip), %zmm1, %zmm5{%k2}{z}
	vpermt2q	-184(%rsi){1to2}, %xmm5, %xmm3{%k4}
	vmovd	%xmm21, %r9d
	vpshufd	$94, %xmm4, %xmm3
	vmovd	2847(%rip), %xmm30
	vpblendmd	%zmm9, %zmm4, %zmm24{%k5}{z}
	vpcmpeqd	%xmm24, %xmm3, %k4{%k1}
	vbroadcastf32x4	736(%rcx,%rbx,4), %zmm0
	vpermt2q	%zmm6, %zmm6, %zmm5{%k7}{z}
	vshuff32x4	$39, (,%r14,2){1to8}, %ymm5, %ymm5
	vextractf64x4	$251, %zmm8, (,%rdx,1)
	vprorq	$12, -7298(%r13), %ymm7{%k3}
	vpsubq	-3419(%rip), %xmm25, %xmm6{%k3}{z}
	kmovw	%k1, %k5
	vpsrlq	$69, %zmm16, %zmm8{%k3}{z}
	vpcmplew	%xmm2, %xmm26, %k6{%k3}
	vpcmpub	$7, %xmm4, %xmm22, %k7
	kmovq	%k4, %k5
	vprorq	$175, 0(%rip){1to8}, %zmm11
	vprolq	$6, %zmm20, %zmm22{%k2}{z}
	vpcmpub	$6, 0x23c30d77(%rsp,%rbp,2), %ymm3, %k7
	vinserti64x2	$7, %xmm10, %zmm17, %zmm5
	vpandq	%zmm18, %zmm3, %zmm13{%k2}
	vmovups	%xmm7, %xmm6{%k4}
	kmovw	(,%r10,4), %k4
	vpunpckhdq	%ymm6, %ymm6, %ymm25{%k2}{z}
	vpblendmw	%zmm6, %zmm3, %zmm9{%k3}{z}
	vpord	(%rsp){1to16}, %zmm16, %zmm5
	kmovq	%k5, %k3
	vporq	%zmm5, %zmm4, %zmm7
	knotd	%k6, %k4
	vshuff32x4	$3, %zmm19, %zmm4, %zmm24
	vmovd	%xmm28, (%r10)
	vprolvq	2026(%rip){1to2}, %xmm2, %xmm18{%k5}
	vaesdeclast	(%rbx,%rsi,8), %ymm1, %ymm27
	vpunpckhdq	(%rdi){1to16}, %zmm3, %zmm3{%k4}
	vpsrlq	$2, (%r10){1to8}, %zmm1{%k2}
	vptestnmq	0x13fe7de(%rip){1to8}, %zmm3, %k3{%k1}
	vpslld	1136(%r14,%r11,8), %xmm6, %xmm17
	vaesdeclast	0x16f8ae23(%rip), %ymm2, %ymm5
	vbroadcastf64x2	-1696(%r13), %ymm11{%k3}
	vprolq	$6, %xmm17, %xmm17{%k1}
	vpblendmb	%zmm27, %zmm2, %zmm10{%k5}
	vinsertf32x8	$2, -6416(%r8,%rdi,1), %zmm13, %zmm8{%k4}
	vpsrad	$3, %ymm18, %ymm6{%k3}
	vinsertf32x8	$66, (%r8,%r12,1), %zmm7, %zmm0
	kmovd	%k7, 0x17a89f01(%r13)
	vpmulld	%zmm4, %zmm20, %zmm12{%k5}
	vprorq	$5, %ymm23, %ymm6{%k6}
	valignd	$57, %zmm1, %zmm25, %zmm3{%k1}{z}
	vpcmpuw	$2, %ymm3, %ymm10, %k0
	vprorq	$181, %zmm7, %zmm0
	vinsertf32x4	$3, 0x30b20df0(%r14), %zmm24, %zmm24{%k2}{z}
	vpermi2d	-8601(%rsp), %ymm5, %ymm0{%k1}
	vpternlogd	$149, %xmm31, %xmm7, %xmm0
	vpcmpub	$84, %ymm7, %ymm28, %k5
	kmovd	%r15d, %k6
	vpsravq	%zmm2, %zmm0, %zmm0
	vmovd	-416(%r9,%r13,2), %xmm19
	vinserti32x4	$0, %xmm3, %zmm23, %zmm16
	vpandnq	5504(%rip), %zmm3, %zmm1{%k1}
	vprorvd	%xmm7, %xmm26, %xmm0
	vpcmpeqw	%zmm20, %zmm3, %k6
	vpslld	$1, %zmm3, %zmm1
	vpsravq	0(%rip), %xmm8, %xmm4
	vshuff64x2	$2, %ymm3, %ymm3, %ymm1{%k5}
	vpsrld	-1216(%r8), %xmm7, %xmm15
	vpsrldq	$2, %zmm6, %zmm21
	vpxord	%ymm3, %ymm27, %ymm7{%k3}{z}
	valignd	$6, -6371(%rbx), %ymm0, %ymm0{%k4}{z}
	vpcmpequb	%zmm6, %zmm17, %k0
	vinserti64x2	$67, 7618(%rip), %ymm3, %ymm6{%k3}
	vbroadcastf64x2	-416(,%r11,8), %ymm1
	vpblendmd	%ymm16, %ymm10, %ymm5{%k2}
	vextractf64x4	$1, %zmm1, %ymm7{%k7}{z}
	vpsrlq	$180, (%rdi){1to2}, %xmm26{%k1}
	vpcmpnltd	%zmm2, %zmm4, %k0
	vaesenc	0x17cb2147(%r12), %zmm30, %zmm4
	vpsubq	0x2d6933b7(%rip){1to8}, %zmm12, %zmm26{%k6}
	kmovq	(%r9,%r13,8), %k3
	kmovw	0x205a1c79(%rip), %k7
	kmovb	%k4, %esp
	vextractf64x2	$21, %ymm7, %xmm5
	vpandd	3712(%rdi), %ymm2, %ymm5{%k2}{z}
	vpbroadcastq	%xmm26, %zmm21
	vpsrad	$56, -5047(%rbx,%r12,8), %ymm21
	vpsubd	-7277(%r13,%rbp,1), %ymm7, %ymm4
	vpermt2q	-6997(%rip){1to4}, %ymm4, %ymm2{%k3}{z}
	vpmuldq	(%r13,%rbp,2){1to4}, %ymm4, %ymm3
	kmovq	%k2, 3039(%r13)
	vbroadcasti64x2	(,%r10,2), %zmm3
	vpandq	%ymm29, %ymm3, %ymm22{%k3}{z}
	vextracti32x8	$202, %zmm13, 4381(,%rdx,8){%k5}
	vpaddd	%ymm0, %ymm28, %ymm12{%k1}{z}
	vprolvd	-3840(%r10), %ymm12, %ymm6
	vprolvq	%zmm3, %zmm17, %zmm8{%k2}{z}
	vpsrlq	1776(%rip), %zmm17, %zmm21{%k6}
	vbroadcasti64x2	(,%r13,4), %zmm4
	vinserti32x4	$35, (,%r11,8), %ymm0, %ymm25{%k2}{z}
	vmovd	%eax, %xmm16
	vpaddd	%xmm0, %xmm7, %xmm19
	vpsrlvd	0(%rip){1to8}, %ymm1, %ymm30
	kmovd	%k5, %r15d
	vprolvq	-2179(%rip){1to2}, %xmm2, %xmm6
	vinsertf32x8	$6, %ymm31, %zmm14, %zmm0
	vpbroadcastq	%r12, %xmm7{%k5}
	valignd	$2, -312(%r8){1to8}, %ymm1, %ymm23
	vpsrlvd	%zmm7, %zmm7, %zmm2
	vmovdqu32	%xmm16, %xmm18
	vpsubq	%ymm4, %ymm4, %ymm2{%k6}{z}
	vptestmw	0xfe6e86e(%rdx), %xmm6, %k4
	vpxord	%ymm7, %ymm4, %ymm2{%k7}{z}
	vpcmpeqw	(%rbp), %zmm2, %k1{%k3}
	vpsrld	%xmm3, %ymm26, %ymm25
	vptestmw	-1760(%r12), %ymm0, %k5
	vpalignr	$154, %zmm3, %zmm2, %zmm2{%k5}
	vpsraq	$75, -5940(%r9), %zmm7{%k4}
	kmovb	%k4, 0x1f796f7b(%r10,%rbx,1)
	vprold	$233, (%rsi), %xmm5{%k3}{z}
	vextracti32x8	$140, %zmm0, -1088(%rip)
	vpmuludq	%ymm1, %ymm7, %ymm24
	vpcmpq	$0, 1536(%rsi), %zmm1, %k2
	vpshufb	%ymm14, %ymm8, %ymm14{%k4}
	vmovdqu32	%zmm7, 681(%rcx){%k6}
	vmovq	%xmm3, %xmm17
	vptestmq	0x18dd45e3(,%rdx,2), %xmm24, %k2
	vprolq	$0, %xmm20, %xmm10
	vbroadcasti32x4	0x216e198a(%r12,%r13,8), %zmm28{%k5}{z}
	vpsubw	%xmm17, %xmm31, %xmm0
	vpandnq	(%r11), %xmm13, %xmm22
	vpsllvd	%xmm13, %xmm27, %xmm20
	vpbroadcastb	0x1aa155ec(,%rcx,1), %zmm28
	kunpckbw	%k4, %k5, %k6
	vpsllq	0xe81cce7(%rip), %ymm11, %ymm3{%k7}{z}
	vpmullq	%xmm6, %xmm6, %xmm0{%k2}
