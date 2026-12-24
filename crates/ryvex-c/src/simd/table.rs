//! The functions of `<immintrin.h>` and of the headers it includes: a line
//! for each, read at the first one a program names (see [`super`]).
//!
//! `[EXTENSIONS]` starts those that need extensions of the processor
//! (`[sse4.1]`, `[avx2]`; `[sse2 x86-64]` for those that only x86-64
//! has, `[windows]` for those of `<intrin.h>` alone, which need none: a
//! program for Windows asks the processor itself). Then on each line the name, the types and what computes it.
//!
//! The types are letters, the result first: `v` nothing; `f`, `d`, `x`
//! `__m128`, `__m128d`, `__m128i`; `F`, `D`, `X` `__m256`, `__m256d`,
//! `__m256i`; `m` `__m64`; `i`, `u` `int`, `unsigned`; `l`, `U` `long long`,
//! `unsigned long long`; `s`, `w` `short`, `unsigned short`; `c`, `t`
//! `char`, `unsigned char`; `g`, `h` `float`, `double`; `z` `size_t`; `p`,
//! `P` a pointer to memory that is read, or written; `n7` a constant from 0
//! to 7 (`n` alone from 0 to 255: every byte that the instruction takes, whose
//! bits without a meaning programs set too, as `_MM_FROUND_NO_EXC` for
//! `_mm_cvtps_ph`).
//!
//! What computes it is one of:
//!
//! - an instruction, whose sources are the parameters in order (`addss`:
//!   the first is also the destination), or those that letters after it
//!   name (`cmpltps ba`: the second, then the first). In a function for
//!   AVX, it is its encoding of VEX (`vaddss`, whose destination is
//!   apart). `!` after the name says that its only source is also its
//!   destination in the encoding of SSE, or that the first source is in
//!   that of VEX too; `~` before it that it has no encoding of VEX.
//! - `:` and an operation of [`super::Verb`], on lanes of the type after
//!   it.
//! - `=` and an expression of other functions of the table, `a` to `h`
//!   being the parameters.

pub(super) const TABLE: &str = r#"
[sse]
_mm_add_ps fff :fadd f32
_mm_sub_ps fff :fsub f32
_mm_mul_ps fff :fmul f32
_mm_div_ps fff :fdiv f32
_mm_add_ss fff addss
_mm_sub_ss fff subss
_mm_mul_ss fff mulss
_mm_div_ss fff divss
_mm_sqrt_ps ff sqrtps
_mm_sqrt_ss ff sqrtss aa
_mm_rcp_ps ff rcpps
_mm_rcp_ss ff rcpss aa
_mm_rsqrt_ps ff rsqrtps
_mm_rsqrt_ss ff rsqrtss aa
_mm_min_ps fff minps
_mm_min_ss fff minss
_mm_max_ps fff maxps
_mm_max_ss fff maxss
_mm_and_ps fff :and i64
_mm_or_ps fff :or i64
_mm_xor_ps fff :xor i64
_mm_andnot_ps fff andnps
_mm_cmpeq_ps fff cmpeqps
_mm_cmplt_ps fff cmpltps
_mm_cmple_ps fff cmpleps
_mm_cmpgt_ps fff cmpltps ba
_mm_cmpge_ps fff cmpleps ba
_mm_cmpneq_ps fff cmpneqps
_mm_cmpnlt_ps fff cmpnltps
_mm_cmpnle_ps fff cmpnleps
_mm_cmpngt_ps fff cmpnltps ba
_mm_cmpnge_ps fff cmpnleps ba
_mm_cmpord_ps fff cmpordps
_mm_cmpunord_ps fff cmpunordps
_mm_cmpeq_ss fff cmpeqss
_mm_cmplt_ss fff cmpltss
_mm_cmple_ss fff cmpless
_mm_cmpgt_ss fff =_mm_move_ss(a,_mm_cmplt_ss(b,a))
_mm_cmpge_ss fff =_mm_move_ss(a,_mm_cmple_ss(b,a))
_mm_cmpneq_ss fff cmpneqss
_mm_cmpnlt_ss fff cmpnltss
_mm_cmpnle_ss fff cmpnless
_mm_cmpngt_ss fff =_mm_move_ss(a,_mm_cmpnlt_ss(b,a))
_mm_cmpnge_ss fff =_mm_move_ss(a,_mm_cmpnle_ss(b,a))
_mm_cmpord_ss fff cmpordss
_mm_cmpunord_ss fff cmpunordss
_mm_comieq_ss iff :comi comiss eq
_mm_comilt_ss iff :comi comiss lt
_mm_comile_ss iff :comi comiss le
_mm_comigt_ss iff :comi comiss gt
_mm_comige_ss iff :comi comiss ge
_mm_comineq_ss iff :comi comiss ne
_mm_ucomieq_ss iff :comi ucomiss eq
_mm_ucomilt_ss iff :comi ucomiss lt
_mm_ucomile_ss iff :comi ucomiss le
_mm_ucomigt_ss iff :comi ucomiss gt
_mm_ucomige_ss iff :comi ucomiss ge
_mm_ucomineq_ss iff :comi ucomiss ne
_mm_cvtss_si32 if cvtss2si
_mm_cvt_ss2si if cvtss2si
_mm_cvttss_si32 if cvttss2si
_mm_cvtt_ss2si if cvttss2si
_mm_cvtsi32_ss ffi cvtsi2ssl
_mm_cvt_si2ss ffi cvtsi2ssl
_mm_cvtss_f32 gf :low f32
_mm_shuffle_ps fffn shufps
_mm_unpackhi_ps fff unpckhps
_mm_unpacklo_ps fff unpcklps
_mm_movehl_ps fff movhlps
_mm_movelh_ps fff movlhps
_mm_move_ss fff movss
_mm_movemask_ps if movmskps
_mm_loadh_pi ffp :loadinto i64 1
_mm_loadl_pi ffp :loadinto i64 0
_mm_storeh_pi vPf :storelane i64 1
_mm_storel_pi vPf :storelane i64 0
_mm_load_ss fp :loadlane f32
_mm_load1_ps fp :load1 f32
_mm_load_ps1 fp :load1 f32
_mm_load_ps fp :load
_mm_loadu_ps fp :loadu
_mm_loadr_ps fp =_mm_shuffle_ps(_mm_load_ps(a),_mm_load_ps(a),27)
_mm_store_ss vPf :storelane f32 0
_mm_store_ps vPf :store
_mm_storeu_ps vPf :storeu
_mm_store1_ps vPf =_mm_store_ps(a,_mm_shuffle_ps(b,b,0))
_mm_store_ps1 vPf =_mm_store_ps(a,_mm_shuffle_ps(b,b,0))
_mm_storer_ps vPf =_mm_store_ps(a,_mm_shuffle_ps(b,b,27))
_mm_set_ss fg :first f32
_mm_set1_ps fg :set1 f32
_mm_set_ps1 fg :set1 f32
_mm_set_ps fgggg :set f32
_mm_setr_ps fgggg :setr f32
_mm_setzero_ps f :zero
_mm_undefined_ps f :zero
_mm_stream_ps vPf movntps
_mm_sfence v ~sfence
_mm_getcsr u :getcsr
_mm_setcsr vu :setcsr
_mm_prefetch vpn7 :prefetch
_mm_pause v ~pause
[sse x86-64]
_mm_cvtss_si64 lf cvtss2siq
_mm_cvtss_si64x lf cvtss2siq
_mm_cvttss_si64 lf cvttss2siq
_mm_cvttss_si64x lf cvttss2siq
_mm_cvtsi64_ss ffl cvtsi2ssq
_mm_cvtsi64x_ss ffl cvtsi2ssq
[sse2]
_mm_add_pd ddd :fadd f64
_mm_sub_pd ddd :fsub f64
_mm_mul_pd ddd :fmul f64
_mm_div_pd ddd :fdiv f64
_mm_add_sd ddd addsd
_mm_sub_sd ddd subsd
_mm_mul_sd ddd mulsd
_mm_div_sd ddd divsd
_mm_sqrt_pd dd sqrtpd
_mm_sqrt_sd ddd sqrtsd
_mm_min_pd ddd minpd
_mm_min_sd ddd minsd
_mm_max_pd ddd maxpd
_mm_max_sd ddd maxsd
_mm_and_pd ddd :and i64
_mm_or_pd ddd :or i64
_mm_xor_pd ddd :xor i64
_mm_andnot_pd ddd andnpd
_mm_cmpeq_pd ddd cmpeqpd
_mm_cmplt_pd ddd cmpltpd
_mm_cmple_pd ddd cmplepd
_mm_cmpgt_pd ddd cmpltpd ba
_mm_cmpge_pd ddd cmplepd ba
_mm_cmpneq_pd ddd cmpneqpd
_mm_cmpnlt_pd ddd cmpnltpd
_mm_cmpnle_pd ddd cmpnlepd
_mm_cmpngt_pd ddd cmpnltpd ba
_mm_cmpnge_pd ddd cmpnlepd ba
_mm_cmpord_pd ddd cmpordpd
_mm_cmpunord_pd ddd cmpunordpd
_mm_cmpeq_sd ddd cmpeqsd
_mm_cmplt_sd ddd cmpltsd
_mm_cmple_sd ddd cmplesd
_mm_cmpgt_sd ddd =_mm_move_sd(a,_mm_cmplt_sd(b,a))
_mm_cmpge_sd ddd =_mm_move_sd(a,_mm_cmple_sd(b,a))
_mm_cmpneq_sd ddd cmpneqsd
_mm_cmpnlt_sd ddd cmpnltsd
_mm_cmpnle_sd ddd cmpnlesd
_mm_cmpngt_sd ddd =_mm_move_sd(a,_mm_cmpnlt_sd(b,a))
_mm_cmpnge_sd ddd =_mm_move_sd(a,_mm_cmpnle_sd(b,a))
_mm_cmpord_sd ddd cmpordsd
_mm_cmpunord_sd ddd cmpunordsd
_mm_comieq_sd idd :comi comisd eq
_mm_comilt_sd idd :comi comisd lt
_mm_comile_sd idd :comi comisd le
_mm_comigt_sd idd :comi comisd gt
_mm_comige_sd idd :comi comisd ge
_mm_comineq_sd idd :comi comisd ne
_mm_ucomieq_sd idd :comi ucomisd eq
_mm_ucomilt_sd idd :comi ucomisd lt
_mm_ucomile_sd idd :comi ucomisd le
_mm_ucomigt_sd idd :comi ucomisd gt
_mm_ucomige_sd idd :comi ucomisd ge
_mm_ucomineq_sd idd :comi ucomisd ne
_mm_cvtpd_ps fd cvtpd2ps
_mm_cvtps_pd df cvtps2pd
_mm_cvtepi32_pd dx cvtdq2pd
_mm_cvtepi32_ps fx cvtdq2ps
_mm_cvtpd_epi32 xd cvtpd2dq
_mm_cvttpd_epi32 xd cvttpd2dq
_mm_cvtps_epi32 xf cvtps2dq
_mm_cvttps_epi32 xf cvttps2dq
_mm_cvtsd_si32 id cvtsd2si
_mm_cvttsd_si32 id cvttsd2si
_mm_cvtsd_ss ffd cvtsd2ss
_mm_cvtss_sd ddf cvtss2sd
_mm_cvtsi32_sd ddi cvtsi2sdl
_mm_cvtsd_f64 hd :low f64
_mm_load_pd dp :load
_mm_loadu_pd dp :loadu
_mm_load1_pd dp :load1 f64
_mm_load_pd1 dp :load1 f64
_mm_loadr_pd dp =_mm_shuffle_pd(_mm_load_pd(a),_mm_load_pd(a),1)
_mm_load_sd dp :loadlane f64
_mm_loadh_pd ddp :loadinto f64 1
_mm_loadl_pd ddp :loadinto f64 0
_mm_store_sd vPd :storelane f64 0
_mm_storel_pd vPd :storelane f64 0
_mm_storeh_pd vPd :storelane f64 1
_mm_store_pd vPd :store
_mm_storeu_pd vPd :storeu
_mm_store1_pd vPd =_mm_store_pd(a,_mm_shuffle_pd(b,b,0))
_mm_store_pd1 vPd =_mm_store_pd(a,_mm_shuffle_pd(b,b,0))
_mm_storer_pd vPd =_mm_store_pd(a,_mm_shuffle_pd(b,b,1))
_mm_stream_pd vPd movntpd
_mm_set_sd dh :first f64
_mm_set1_pd dh :set1 f64
_mm_set_pd1 dh :set1 f64
_mm_set_pd dhh :set f64
_mm_setr_pd dhh :setr f64
_mm_setzero_pd d :zero
_mm_undefined_pd d :zero
_mm_move_sd ddd movsd
_mm_shuffle_pd dddn3 shufpd
_mm_unpackhi_pd ddd unpckhpd
_mm_unpacklo_pd ddd unpcklpd
_mm_movemask_pd id movmskpd
_mm_castpd_ps fd :cast
_mm_castpd_si128 xd :cast
_mm_castps_pd df :cast
_mm_castps_si128 xf :cast
_mm_castsi128_pd dx :cast
_mm_castsi128_ps fx :cast
_mm_add_epi8 xxx :add i8
_mm_add_epi16 xxx :add i16
_mm_add_epi32 xxx :add i32
_mm_add_epi64 xxx :add i64
_mm_adds_epi8 xxx paddsb
_mm_adds_epi16 xxx paddsw
_mm_adds_epu8 xxx paddusb
_mm_adds_epu16 xxx paddusw
_mm_sub_epi8 xxx :sub i8
_mm_sub_epi16 xxx :sub i16
_mm_sub_epi32 xxx :sub i32
_mm_sub_epi64 xxx :sub i64
_mm_subs_epi8 xxx psubsb
_mm_subs_epi16 xxx psubsw
_mm_subs_epu8 xxx psubusb
_mm_subs_epu16 xxx psubusw
_mm_avg_epu8 xxx pavgb
_mm_avg_epu16 xxx pavgw
_mm_madd_epi16 xxx pmaddwd
_mm_max_epi16 xxx pmaxsw
_mm_max_epu8 xxx pmaxub
_mm_min_epi16 xxx pminsw
_mm_min_epu8 xxx pminub
_mm_mulhi_epi16 xxx pmulhw
_mm_mulhi_epu16 xxx pmulhuw
_mm_mullo_epi16 xxx :mul i16
_mm_mul_epu32 xxx pmuludq
_mm_sad_epu8 xxx psadbw
_mm_slli_si128 xxn pslldq!
_mm_bslli_si128 xxn pslldq!
_mm_srli_si128 xxn psrldq!
_mm_bsrli_si128 xxn psrldq!
_mm_slli_epi16 xxi :shift psllw
_mm_slli_epi32 xxi :shift pslld
_mm_slli_epi64 xxi :shift psllq
_mm_srli_epi16 xxi :shift psrlw
_mm_srli_epi32 xxi :shift psrld
_mm_srli_epi64 xxi :shift psrlq
_mm_srai_epi16 xxi :shift psraw
_mm_srai_epi32 xxi :shift psrad
_mm_sll_epi16 xxx psllw
_mm_sll_epi32 xxx pslld
_mm_sll_epi64 xxx psllq
_mm_srl_epi16 xxx psrlw
_mm_srl_epi32 xxx psrld
_mm_srl_epi64 xxx psrlq
_mm_sra_epi16 xxx psraw
_mm_sra_epi32 xxx psrad
_mm_and_si128 xxx :and i64
_mm_or_si128 xxx :or i64
_mm_xor_si128 xxx :xor i64
_mm_andnot_si128 xxx pandn
_mm_cmpeq_epi8 xxx :cmpeq i8
_mm_cmpeq_epi16 xxx :cmpeq i16
_mm_cmpeq_epi32 xxx :cmpeq i32
_mm_cmpgt_epi8 xxx :cmpgt i8
_mm_cmpgt_epi16 xxx :cmpgt i16
_mm_cmpgt_epi32 xxx :cmpgt i32
_mm_cmplt_epi8 xxx =_mm_cmpgt_epi8(b,a)
_mm_cmplt_epi16 xxx =_mm_cmpgt_epi16(b,a)
_mm_cmplt_epi32 xxx =_mm_cmpgt_epi32(b,a)
_mm_cvtsi32_si128 xi :first i32
_mm_cvtsi128_si32 ix :low i32
_mm_set_epi64 xmm :set i64
_mm_set_epi64x xll :set i64
_mm_set_epi32 xiiii :set i32
_mm_set_epi16 xssssssss :set i16
_mm_set_epi8 xcccccccccccccccc :set i8
_mm_setr_epi64 xmm :setr i64
_mm_setr_epi32 xiiii :setr i32
_mm_setr_epi16 xssssssss :setr i16
_mm_setr_epi8 xcccccccccccccccc :setr i8
_mm_set1_epi64 xm :set1 i64
_mm_set1_epi64x xl :set1 i64
_mm_set1_epi32 xi :set1 i32
_mm_set1_epi16 xs :set1 i16
_mm_set1_epi8 xc :set1 i8
_mm_setzero_si128 x :zero
_mm_undefined_si128 x :zero
_mm_loadl_epi64 xp :loadlane i64
_mm_load_si128 xp :load
_mm_loadu_si128 xp :loadu
_mm_loadu_si16 xp :loadlane i16
_mm_loadu_si32 xp :loadlane i32
_mm_loadu_si64 xp :loadlane i64
_mm_storel_epi64 vPx :storelane i64 0
_mm_store_si128 vPx :store
_mm_storeu_si128 vPx :storeu
_mm_storeu_si16 vPx :storelane i16 0
_mm_storeu_si32 vPx :storelane i32 0
_mm_storeu_si64 vPx :storelane i64 0
_mm_maskmoveu_si128 vxxP :maskmove
_mm_stream_si128 vPx movntdq
_mm_stream_si32 vPi ~movntil
_mm_clflush vp ~clflush
_mm_lfence v ~lfence
_mm_mfence v ~mfence
_mm_movepi64_pi64 mx :low i64
_mm_movpi64_epi64 xm :first i64
_mm_move_epi64 xx movq
_mm_extract_epi16 ixn7 :extract i16
_mm_insert_epi16 xxin7 :insert i16
_mm_movemask_epi8 ix pmovmskb
_mm_shuffle_epi32 xxn pshufd
_mm_shufflehi_epi16 xxn pshufhw
_mm_shufflelo_epi16 xxn pshuflw
_mm_packs_epi16 xxx packsswb
_mm_packs_epi32 xxx packssdw
_mm_packus_epi16 xxx packuswb
_mm_unpackhi_epi8 xxx punpckhbw
_mm_unpackhi_epi16 xxx punpckhwd
_mm_unpackhi_epi32 xxx punpckhdq
_mm_unpackhi_epi64 xxx punpckhqdq
_mm_unpacklo_epi8 xxx punpcklbw
_mm_unpacklo_epi16 xxx punpcklwd
_mm_unpacklo_epi32 xxx punpckldq
_mm_unpacklo_epi64 xxx punpcklqdq
[sse2 x86-64]
_mm_cvtsd_si64 ld cvtsd2siq
_mm_cvtsd_si64x ld cvtsd2siq
_mm_cvttsd_si64 ld cvttsd2siq
_mm_cvttsd_si64x ld cvttsd2siq
_mm_cvtsi64_sd ddl cvtsi2sdq
_mm_cvtsi64x_sd ddl cvtsi2sdq
_mm_cvtsi64_si128 xl :first i64
_mm_cvtsi64x_si128 xl :first i64
_mm_cvtsi128_si64 lx :low i64
_mm_cvtsi128_si64x lx :low i64
_mm_stream_si64 vPl ~movntiq
[sse3]
_mm_addsub_ps fff addsubps
_mm_addsub_pd ddd addsubpd
_mm_hadd_ps fff haddps
_mm_hadd_pd ddd haddpd
_mm_hsub_ps fff hsubps
_mm_hsub_pd ddd hsubpd
_mm_lddqu_si128 xp :loadu
_mm_loaddup_pd dp :load1 f64
_mm_movedup_pd dd movddup
_mm_movehdup_ps ff movshdup
_mm_moveldup_ps ff movsldup
_mm_monitor vpuu :monitor
_mm_mwait vuu :mwait
[ssse3]
_mm_abs_epi8 xx pabsb
_mm_abs_epi16 xx pabsw
_mm_abs_epi32 xx pabsd
_mm_alignr_epi8 xxxn palignr
_mm_hadd_epi16 xxx phaddw
_mm_hadd_epi32 xxx phaddd
_mm_hadds_epi16 xxx phaddsw
_mm_hsub_epi16 xxx phsubw
_mm_hsub_epi32 xxx phsubd
_mm_hsubs_epi16 xxx phsubsw
_mm_maddubs_epi16 xxx pmaddubsw
_mm_mulhrs_epi16 xxx pmulhrsw
_mm_shuffle_epi8 xxx pshufb
_mm_sign_epi8 xxx psignb
_mm_sign_epi16 xxx psignw
_mm_sign_epi32 xxx psignd
[sse4.1]
_mm_blend_epi16 xxxn pblendw
_mm_blend_ps fffn15 blendps
_mm_blend_pd dddn3 blendpd
_mm_blendv_epi8 xxxx :xmm0 pblendvb
_mm_blendv_ps ffff :xmm0 blendvps
_mm_blendv_pd dddd :xmm0 blendvpd
_mm_ceil_ps ff =_mm_round_ps(a,2)
_mm_ceil_pd dd =_mm_round_pd(a,2)
_mm_ceil_ss fff =_mm_round_ss(a,b,2)
_mm_ceil_sd ddd =_mm_round_sd(a,b,2)
_mm_floor_ps ff =_mm_round_ps(a,1)
_mm_floor_pd dd =_mm_round_pd(a,1)
_mm_floor_ss fff =_mm_round_ss(a,b,1)
_mm_floor_sd ddd =_mm_round_sd(a,b,1)
_mm_round_ps ffn15 roundps
_mm_round_pd ddn15 roundpd
_mm_round_ss fffn15 roundss
_mm_round_sd dddn15 roundsd
_mm_cmpeq_epi64 xxx pcmpeqq
_mm_cvtepi8_epi16 xx pmovsxbw
_mm_cvtepi8_epi32 xx pmovsxbd
_mm_cvtepi8_epi64 xx pmovsxbq
_mm_cvtepi16_epi32 xx pmovsxwd
_mm_cvtepi16_epi64 xx pmovsxwq
_mm_cvtepi32_epi64 xx pmovsxdq
_mm_cvtepu8_epi16 xx pmovzxbw
_mm_cvtepu8_epi32 xx pmovzxbd
_mm_cvtepu8_epi64 xx pmovzxbq
_mm_cvtepu16_epi32 xx pmovzxwd
_mm_cvtepu16_epi64 xx pmovzxwq
_mm_cvtepu32_epi64 xx pmovzxdq
_mm_dp_ps fffn dpps
_mm_dp_pd dddn dppd
_mm_extract_epi8 ixn15 :extract i8
_mm_extract_epi32 ixn3 :extract i32
_mm_extract_ps ifn3 :extract i32
_mm_insert_epi8 xxin15 :insert i8
_mm_insert_epi32 xxin3 :insert i32
_mm_insert_ps fffn insertps
_mm_max_epi8 xxx pmaxsb
_mm_max_epi32 xxx pmaxsd
_mm_max_epu16 xxx pmaxuw
_mm_max_epu32 xxx pmaxud
_mm_min_epi8 xxx pminsb
_mm_min_epi32 xxx pminsd
_mm_min_epu16 xxx pminuw
_mm_min_epu32 xxx pminud
_mm_minpos_epu16 xx phminposuw
_mm_mpsadbw_epu8 xxxn mpsadbw
_mm_mul_epi32 xxx pmuldq
_mm_mullo_epi32 xxx :mul i32
_mm_packus_epi32 xxx packusdw
_mm_stream_load_si128 xp movntdqa
_mm_testc_si128 ixx :test ptest b
_mm_testz_si128 ixx :test ptest e
_mm_testnzc_si128 ixx :test ptest a
_mm_test_all_zeros ixx :test ptest e
_mm_test_mix_ones_zeros ixx :test ptest a
_mm_test_all_ones ix =_mm_testc_si128(a,_mm_cmpeq_epi32(a,a))
[sse4.1 x86-64]
_mm_extract_epi64 lxn1 :extract i64
_mm_insert_epi64 xxln1 :insert i64
[sse4.2]
_mm_cmpgt_epi64 xxx pcmpgtq
_mm_cmpistri ixxn :str pcmpistri ecx
_mm_cmpistrm xxxn :str pcmpistrm xmm0
_mm_cmpistra ixxn :str pcmpistri a
_mm_cmpistrc ixxn :str pcmpistri b
_mm_cmpistro ixxn :str pcmpistri o
_mm_cmpistrs ixxn :str pcmpistri s
_mm_cmpistrz ixxn :str pcmpistri e
_mm_cmpestri ixixin :str pcmpestri ecx
_mm_cmpestrm xxixin :str pcmpestrm xmm0
_mm_cmpestra ixixin :str pcmpestri a
_mm_cmpestrc ixixin :str pcmpestri b
_mm_cmpestro ixixin :str pcmpestri o
_mm_cmpestrs ixixin :str pcmpestri s
_mm_cmpestrz ixixin :str pcmpestri e
[crc32]
_mm_crc32_u8 uut ~crc32b!
_mm_crc32_u16 uuw ~crc32w!
_mm_crc32_u32 uuu ~crc32l!
__crc32b uut ~crc32b!
__crc32w uuw ~crc32w!
__crc32d uuu ~crc32l!
[crc32 x86-64]
_mm_crc32_u64 UUU ~crc32q!
__crc32q UUU ~crc32q!
[aes]
_mm_aesenc_si128 xxx aesenc
_mm_aesenclast_si128 xxx aesenclast
_mm_aesdec_si128 xxx aesdec
_mm_aesdeclast_si128 xxx aesdeclast
_mm_aesimc_si128 xx aesimc
_mm_aeskeygenassist_si128 xxn aeskeygenassist
[pclmul]
_mm_clmulepi64_si128 xxxn pclmulqdq
[sha]
_mm_sha1msg1_epu32 xxx ~sha1msg1
_mm_sha1msg2_epu32 xxx ~sha1msg2
_mm_sha1nexte_epu32 xxx ~sha1nexte
_mm_sha1rnds4_epu32 xxxn3 ~sha1rnds4
_mm_sha256msg1_epu32 xxx ~sha256msg1
_mm_sha256msg2_epu32 xxx ~sha256msg2
_mm_sha256rnds2_epu32 xxxx :xmm0 sha256rnds2
[popcnt]
_mm_popcnt_u32 iu popcntl
_popcnt32 ii popcntl
__popcntd iu popcntl
[popcnt x86-64]
_mm_popcnt_u64 lU popcntq
_popcnt64 il popcntq
__popcntq lU popcntq
[lzcnt]
_lzcnt_u32 uu lzcntl
__lzcnt32 uu lzcntl
__lzcnt16 ww lzcntw
[lzcnt x86-64]
_lzcnt_u64 UU lzcntq
__lzcnt64 UU lzcntq
[bmi]
_andn_u32 uuu andnl
__andn_u32 uuu andnl
_bextr2_u32 uuu bextrl
__bextr_u32 uuu bextrl
_bextr_u32 uuuu =_bextr2_u32(a,:bextr(b,c))
_blsi_u32 uu blsil
__blsi_u32 uu blsil
_blsmsk_u32 uu blsmskl
__blsmsk_u32 uu blsmskl
_blsr_u32 uu blsrl
__blsr_u32 uu blsrl
_tzcnt_u32 uu tzcntl
__tzcnt_u32 uu tzcntl
_mm_tzcnt_32 iu tzcntl
_tzcnt_u16 ww tzcntw
__tzcnt_u16 ww tzcntw
[bmi x86-64]
_andn_u64 UUU andnq
__andn_u64 UUU andnq
_bextr2_u64 UUU bextrq
__bextr_u64 UUU bextrq
_bextr_u64 UUuu =_bextr2_u64(a,:bextr(b,c))
_blsi_u64 UU blsiq
__blsi_u64 UU blsiq
_blsmsk_u64 UU blsmskq
__blsmsk_u64 UU blsmskq
_blsr_u64 UU blsrq
__blsr_u64 UU blsrq
_tzcnt_u64 UU tzcntq
__tzcnt_u64 UU tzcntq
_mm_tzcnt_64 lU tzcntq
[bmi2]
_bzhi_u32 uuu bzhil
_pdep_u32 uuu pdepl
_pext_u32 uuu pextl
_mulx_u32 uuuP :mulx mulxl
[bmi2 x86-64]
_bzhi_u64 UUU bzhiq
_pdep_u64 UUU pdepq
_pext_u64 UUU pextq
_mulx_u64 UUUP :mulx mulxq
[adx]
_addcarryx_u32 ttuuP :carry adcl
[adx x86-64]
_addcarryx_u64 ttUUP :carry adcq
[rdrnd]
_rdrand16_step iP :random rdrandw
_rdrand32_step iP :random rdrandl
[rdrnd x86-64]
_rdrand64_step iP :random rdrandq
[rdseed]
_rdseed16_step iP :random rdseedw
_rdseed32_step iP :random rdseedl
[rdseed x86-64]
_rdseed64_step iP :random rdseedq
[fsgsbase x86-64]
_readfsbase_u32 u :readreg rdfsbasel
_readfsbase_u64 U :readreg rdfsbaseq
_readgsbase_u32 u :readreg rdgsbasel
_readgsbase_u64 U :readreg rdgsbaseq
_writefsbase_u32 vu ~wrfsbasel
_writefsbase_u64 vU ~wrfsbaseq
_writegsbase_u32 vu ~wrgsbasel
_writegsbase_u64 vU ~wrgsbaseq
[movbe]
_loadbe_i16 sp ~movbew
_loadbe_i32 ip ~movbel
_storebe_i16 vPs ~movbew
_storebe_i32 vPi ~movbel
[movbe x86-64]
_loadbe_i64 lp ~movbeq
_storebe_i64 vPl ~movbeq
[]
_addcarry_u32 ttuuP :carry adcl
_subborrow_u32 ttuuP :carry sbbl
_bswap ii :bswap
_bit_scan_forward ii ~bsfl
_bit_scan_reverse ii ~bsrl
__bsfd ii ~bsfl
__bsrd ii ~bsrl
__bswapd ii :bswap
__rolb ttt :rotate l
__rorb ttt :rotate r
__rolw wwt :rotate l
__rorw wwt :rotate r
__rold uut :rotate l
__rord uut :rotate r
_rotwl wwi :rotate l
_rotwr wwi :rotate r
_rotl uui :rotate l
_rotr uui :rotate r
__rdtsc U :rdtsc
__rdtscp UP :rdtscp
__rdpmc Ui :rdpmc
__pause v ~pause
_mm_empty v ~emms
_m_empty v ~emms
[ x86-64]
_addcarry_u64 ttUUP :carry adcq
_subborrow_u64 ttUUP :carry sbbq
_bswap64 ll :bswap
__bsfq il ~bsfq
__bsrq il ~bsrq
__bswapq ll :bswap
__rolq UUt :rotate l
__rorq UUt :rotate r
[xsave]
_xgetbv Uu :xgetbv
_xsetbv vuU :xsetbv
[avx]
_mm256_add_ps FFF :fadd f32
_mm256_add_pd DDD :fadd f64
_mm256_sub_ps FFF :fsub f32
_mm256_sub_pd DDD :fsub f64
_mm256_mul_ps FFF :fmul f32
_mm256_mul_pd DDD :fmul f64
_mm256_div_ps FFF :fdiv f32
_mm256_div_pd DDD :fdiv f64
_mm256_addsub_ps FFF vaddsubps
_mm256_addsub_pd DDD vaddsubpd
_mm256_and_ps FFF :and i64
_mm256_and_pd DDD :and i64
_mm256_or_ps FFF :or i64
_mm256_or_pd DDD :or i64
_mm256_xor_ps FFF :xor i64
_mm256_xor_pd DDD :xor i64
_mm256_andnot_ps FFF vandnps
_mm256_andnot_pd DDD vandnpd
_mm256_blend_ps FFFn vblendps
_mm256_blend_pd DDDn15 vblendpd
_mm256_blendv_ps FFFF vblendvps
_mm256_blendv_pd DDDD vblendvpd
_mm256_ceil_ps FF =_mm256_round_ps(a,2)
_mm256_ceil_pd DD =_mm256_round_pd(a,2)
_mm256_floor_ps FF =_mm256_round_ps(a,1)
_mm256_floor_pd DD =_mm256_round_pd(a,1)
_mm256_round_ps FFn15 vroundps
_mm256_round_pd DDn15 vroundpd
_mm_cmp_ps fffn31 vcmpps
_mm_cmp_pd dddn31 vcmppd
_mm_cmp_ss fffn31 vcmpss
_mm_cmp_sd dddn31 vcmpsd
_mm256_cmp_ps FFFn31 vcmpps
_mm256_cmp_pd DDDn31 vcmppd
_mm256_cvtepi32_ps FX vcvtdq2ps
_mm256_cvtepi32_pd Dx vcvtdq2pd
_mm256_cvtpd_ps fD vcvtpd2psy
_mm256_cvtps_pd Df vcvtps2pd
_mm256_cvtpd_epi32 xD vcvtpd2dqy
_mm256_cvttpd_epi32 xD vcvttpd2dqy
_mm256_cvtps_epi32 XF vcvtps2dq
_mm256_cvttps_epi32 XF vcvttps2dq
_mm256_cvtss_f32 gF :low f32
_mm256_cvtsd_f64 hD :low f64
_mm256_cvtsi256_si32 iX :low i32
_mm256_dp_ps FFFn vdpps
_mm256_extractf128_ps fFn1 vextractf128
_mm256_extractf128_pd dDn1 vextractf128
_mm256_extractf128_si256 xXn1 vextractf128
_mm256_insertf128_ps FFfn1 vinsertf128
_mm256_insertf128_pd DDdn1 vinsertf128
_mm256_insertf128_si256 XXxn1 vinsertf128
_mm256_extract_epi8 iXn31 :extract i8
_mm256_extract_epi16 iXn15 :extract i16
_mm256_extract_epi32 iXn7 :extract i32
_mm256_insert_epi8 XXin31 :insert i8
_mm256_insert_epi16 XXin15 :insert i16
_mm256_insert_epi32 XXin7 :insert i32
_mm256_hadd_ps FFF vhaddps
_mm256_hadd_pd DDD vhaddpd
_mm256_hsub_ps FFF vhsubps
_mm256_hsub_pd DDD vhsubpd
_mm256_max_ps FFF vmaxps
_mm256_max_pd DDD vmaxpd
_mm256_min_ps FFF vminps
_mm256_min_pd DDD vminpd
_mm256_sqrt_ps FF vsqrtps
_mm256_sqrt_pd DD vsqrtpd
_mm256_rcp_ps FF vrcpps
_mm256_rsqrt_ps FF vrsqrtps
_mm256_movedup_pd DD vmovddup
_mm256_movehdup_ps FF vmovshdup
_mm256_moveldup_ps FF vmovsldup
_mm256_movemask_ps iF vmovmskps
_mm256_movemask_pd iD vmovmskpd
_mm_permute_ps ffn vpermilps
_mm_permute_pd ddn3 vpermilpd
_mm256_permute_ps FFn vpermilps
_mm256_permute_pd DDn15 vpermilpd
_mm_permutevar_ps ffx vpermilps
_mm_permutevar_pd ddx vpermilpd
_mm256_permutevar_ps FFX vpermilps
_mm256_permutevar_pd DDX vpermilpd
_mm256_permute2f128_ps FFFn vperm2f128
_mm256_permute2f128_pd DDDn vperm2f128
_mm256_permute2f128_si256 XXXn vperm2f128
_mm256_shuffle_ps FFFn vshufps
_mm256_shuffle_pd DDDn15 vshufpd
_mm256_unpackhi_ps FFF vunpckhps
_mm256_unpackhi_pd DDD vunpckhpd
_mm256_unpacklo_ps FFF vunpcklps
_mm256_unpacklo_pd DDD vunpcklpd
_mm_testc_ps iff :test vtestps b
_mm_testz_ps iff :test vtestps e
_mm_testnzc_ps iff :test vtestps a
_mm_testc_pd idd :test vtestpd b
_mm_testz_pd idd :test vtestpd e
_mm_testnzc_pd idd :test vtestpd a
_mm256_testc_ps iFF :test vtestps b
_mm256_testz_ps iFF :test vtestps e
_mm256_testnzc_ps iFF :test vtestps a
_mm256_testc_pd iDD :test vtestpd b
_mm256_testz_pd iDD :test vtestpd e
_mm256_testnzc_pd iDD :test vtestpd a
_mm256_testc_si256 iXX :test vptest b
_mm256_testz_si256 iXX :test vptest e
_mm256_testnzc_si256 iXX :test vptest a
_mm256_zeroall v :zeroall
_mm256_zeroupper v :zeroupper
_mm_broadcast_ss fp :load1 f32
_mm256_broadcast_ss Fp :load1 f32
_mm256_broadcast_sd Dp :load1 f64
_mm256_broadcast_ps Fp =_mm256_setr_m128(_mm_loadu_ps(a),_mm_loadu_ps(a))
_mm256_broadcast_pd Dp =_mm256_setr_m128d(_mm_loadu_pd(a),_mm_loadu_pd(a))
_mm256_load_ps Fp :load
_mm256_load_pd Dp :load
_mm256_load_si256 Xp :load
_mm256_loadu_ps Fp :loadu
_mm256_loadu_pd Dp :loadu
_mm256_loadu_si256 Xp :loadu
_mm256_lddqu_si256 Xp :loadu
_mm256_store_ps vPF :store
_mm256_store_pd vPD :store
_mm256_store_si256 vPX :store
_mm256_storeu_ps vPF :storeu
_mm256_storeu_pd vPD :storeu
_mm256_storeu_si256 vPX :storeu
_mm256_loadu2_m128 Fpp =_mm256_set_m128(_mm_loadu_ps(a),_mm_loadu_ps(b))
_mm256_loadu2_m128d Dpp =_mm256_set_m128d(_mm_loadu_pd(a),_mm_loadu_pd(b))
_mm256_loadu2_m128i Xpp =_mm256_set_m128i(_mm_loadu_si128(a),_mm_loadu_si128(b))
_mm256_storeu2_m128 vPPF :store2
_mm256_storeu2_m128d vPPD :store2
_mm256_storeu2_m128i vPPX :store2
_mm_maskload_ps fpx vmaskmovps ba
_mm_maskload_pd dpx vmaskmovpd ba
_mm256_maskload_ps FpX vmaskmovps ba
_mm256_maskload_pd DpX vmaskmovpd ba
_mm_maskstore_ps vPxf vmaskmovps
_mm_maskstore_pd vPxd vmaskmovpd
_mm256_maskstore_ps vPXF vmaskmovps
_mm256_maskstore_pd vPXD vmaskmovpd
_mm256_stream_ps vPF vmovntps
_mm256_stream_pd vPD vmovntpd
_mm256_stream_si256 vPX vmovntdq
_mm256_set_ps Fgggggggg :set f32
_mm256_setr_ps Fgggggggg :setr f32
_mm256_set_pd Dhhhh :set f64
_mm256_setr_pd Dhhhh :setr f64
_mm256_set_epi8 Xcccccccccccccccccccccccccccccccc :set i8
_mm256_setr_epi8 Xcccccccccccccccccccccccccccccccc :setr i8
_mm256_set_epi16 Xssssssssssssssss :set i16
_mm256_setr_epi16 Xssssssssssssssss :setr i16
_mm256_set_epi32 Xiiiiiiii :set i32
_mm256_setr_epi32 Xiiiiiiii :setr i32
_mm256_set_epi64x Xllll :set i64
_mm256_setr_epi64x Xllll :setr i64
_mm256_set1_ps Fg :set1 f32
_mm256_set1_pd Dh :set1 f64
_mm256_set1_epi8 Xc :set1 i8
_mm256_set1_epi16 Xs :set1 i16
_mm256_set1_epi32 Xi :set1 i32
_mm256_set1_epi64x Xl :set1 i64
_mm256_set_m128 Fff :concat ba
_mm256_set_m128d Ddd :concat ba
_mm256_set_m128i Xxx :concat ba
_mm256_setr_m128 Fff :concat ab
_mm256_setr_m128d Ddd :concat ab
_mm256_setr_m128i Xxx :concat ab
_mm256_setzero_ps F :zero
_mm256_setzero_pd D :zero
_mm256_setzero_si256 X :zero
_mm256_undefined_ps F :zero
_mm256_undefined_pd D :zero
_mm256_undefined_si256 X :zero
_mm256_castpd_ps FD :cast
_mm256_castpd_si256 XD :cast
_mm256_castps_pd DF :cast
_mm256_castps_si256 XF :cast
_mm256_castsi256_pd DX :cast
_mm256_castsi256_ps FX :cast
_mm256_castps256_ps128 fF :half
_mm256_castpd256_pd128 dD :half
_mm256_castsi256_si128 xX :half
_mm256_castps128_ps256 Ff :widen
_mm256_castpd128_pd256 Dd :widen
_mm256_castsi128_si256 Xx :widen
_mm256_zextps128_ps256 Ff :widen
_mm256_zextpd128_pd256 Dd :widen
_mm256_zextsi128_si256 Xx :widen
[avx x86-64]
_mm256_extract_epi64 lXn3 :extract i64
_mm256_insert_epi64 XXln3 :insert i64
[f16c]
_mm_cvtph_ps fx vcvtph2ps
_mm256_cvtph_ps Fx vcvtph2ps
_mm_cvtps_ph xfn vcvtps2ph
_mm256_cvtps_ph xFn vcvtps2ph
_cvtsh_ss gw =_mm_cvtss_f32(_mm_cvtph_ps(_mm_cvtsi32_si128(a)))
_cvtss_sh wgn =_mm_extract_epi16(_mm_cvtps_ph(_mm_set_ss(a),b),0)
[avx2]
_mm256_abs_epi8 XX vpabsb
_mm256_abs_epi16 XX vpabsw
_mm256_abs_epi32 XX vpabsd
_mm256_add_epi8 XXX :add i8
_mm256_add_epi16 XXX :add i16
_mm256_add_epi32 XXX :add i32
_mm256_add_epi64 XXX :add i64
_mm256_adds_epi8 XXX vpaddsb
_mm256_adds_epi16 XXX vpaddsw
_mm256_adds_epu8 XXX vpaddusb
_mm256_adds_epu16 XXX vpaddusw
_mm256_sub_epi8 XXX :sub i8
_mm256_sub_epi16 XXX :sub i16
_mm256_sub_epi32 XXX :sub i32
_mm256_sub_epi64 XXX :sub i64
_mm256_subs_epi8 XXX vpsubsb
_mm256_subs_epi16 XXX vpsubsw
_mm256_subs_epu8 XXX vpsubusb
_mm256_subs_epu16 XXX vpsubusw
_mm256_alignr_epi8 XXXn vpalignr
_mm256_and_si256 XXX :and i64
_mm256_or_si256 XXX :or i64
_mm256_xor_si256 XXX :xor i64
_mm256_andnot_si256 XXX vpandn
_mm256_avg_epu8 XXX vpavgb
_mm256_avg_epu16 XXX vpavgw
_mm_blend_epi32 xxxn15 vpblendd
_mm256_blend_epi32 XXXn vpblendd
_mm256_blend_epi16 XXXn vpblendw
_mm256_blendv_epi8 XXXX vpblendvb
_mm_broadcastb_epi8 xx vpbroadcastb
_mm_broadcastw_epi16 xx vpbroadcastw
_mm_broadcastd_epi32 xx vpbroadcastd
_mm_broadcastq_epi64 xx vpbroadcastq
_mm256_broadcastb_epi8 Xx vpbroadcastb
_mm256_broadcastw_epi16 Xx vpbroadcastw
_mm256_broadcastd_epi32 Xx vpbroadcastd
_mm256_broadcastq_epi64 Xx vpbroadcastq
_mm_broadcastss_ps ff vbroadcastss
_mm256_broadcastss_ps Ff vbroadcastss
_mm_broadcastsd_pd dd vmovddup
_mm256_broadcastsd_pd Dd vbroadcastsd
_mm_broadcastsi128_si256 Xx :concat aa
_mm256_broadcastsi128_si256 Xx :concat aa
_mm256_bslli_epi128 XXn vpslldq
_mm256_slli_si256 XXn vpslldq
_mm256_bsrli_epi128 XXn vpsrldq
_mm256_srli_si256 XXn vpsrldq
_mm256_cmpeq_epi8 XXX :cmpeq i8
_mm256_cmpeq_epi16 XXX :cmpeq i16
_mm256_cmpeq_epi32 XXX :cmpeq i32
_mm256_cmpeq_epi64 XXX vpcmpeqq
_mm256_cmpgt_epi8 XXX :cmpgt i8
_mm256_cmpgt_epi16 XXX :cmpgt i16
_mm256_cmpgt_epi32 XXX :cmpgt i32
_mm256_cmpgt_epi64 XXX vpcmpgtq
_mm256_cvtepi8_epi16 Xx vpmovsxbw
_mm256_cvtepi8_epi32 Xx vpmovsxbd
_mm256_cvtepi8_epi64 Xx vpmovsxbq
_mm256_cvtepi16_epi32 Xx vpmovsxwd
_mm256_cvtepi16_epi64 Xx vpmovsxwq
_mm256_cvtepi32_epi64 Xx vpmovsxdq
_mm256_cvtepu8_epi16 Xx vpmovzxbw
_mm256_cvtepu8_epi32 Xx vpmovzxbd
_mm256_cvtepu8_epi64 Xx vpmovzxbq
_mm256_cvtepu16_epi32 Xx vpmovzxwd
_mm256_cvtepu16_epi64 Xx vpmovzxwq
_mm256_cvtepu32_epi64 Xx vpmovzxdq
_mm256_extracti128_si256 xXn1 vextracti128
_mm256_inserti128_si256 XXxn1 vinserti128
_mm256_hadd_epi16 XXX vphaddw
_mm256_hadd_epi32 XXX vphaddd
_mm256_hadds_epi16 XXX vphaddsw
_mm256_hsub_epi16 XXX vphsubw
_mm256_hsub_epi32 XXX vphsubd
_mm256_hsubs_epi16 XXX vphsubsw
_mm_i32gather_epi32 xpxi :gather vpgatherdd
_mm256_i32gather_epi32 XpXi :gather vpgatherdd
_mm_i32gather_epi64 xpxi :gather vpgatherdq
_mm256_i32gather_epi64 Xpxi :gather vpgatherdq
_mm_i32gather_ps fpxi :gather vgatherdps
_mm256_i32gather_ps FpXi :gather vgatherdps
_mm_i32gather_pd dpxi :gather vgatherdpd
_mm256_i32gather_pd Dpxi :gather vgatherdpd
_mm_i64gather_epi32 xpxi :gather vpgatherqd
_mm256_i64gather_epi32 xpXi :gather vpgatherqd
_mm_i64gather_epi64 xpxi :gather vpgatherqq
_mm256_i64gather_epi64 XpXi :gather vpgatherqq
_mm_i64gather_ps fpxi :gather vgatherqps
_mm256_i64gather_ps fpXi :gather vgatherqps
_mm_i64gather_pd dpxi :gather vgatherqpd
_mm256_i64gather_pd DpXi :gather vgatherqpd
_mm_mask_i32gather_epi32 xxpxxi :gather vpgatherdd
_mm256_mask_i32gather_epi32 XXpXXi :gather vpgatherdd
_mm_mask_i32gather_epi64 xxpxxi :gather vpgatherdq
_mm256_mask_i32gather_epi64 XXpxXi :gather vpgatherdq
_mm_mask_i32gather_ps ffpxfi :gather vgatherdps
_mm256_mask_i32gather_ps FFpXFi :gather vgatherdps
_mm_mask_i32gather_pd ddpxdi :gather vgatherdpd
_mm256_mask_i32gather_pd DDpxDi :gather vgatherdpd
_mm_mask_i64gather_epi32 xxpxxi :gather vpgatherqd
_mm256_mask_i64gather_epi32 xxpXxi :gather vpgatherqd
_mm_mask_i64gather_epi64 xxpxxi :gather vpgatherqq
_mm256_mask_i64gather_epi64 XXpXXi :gather vpgatherqq
_mm_mask_i64gather_ps ffpxfi :gather vgatherqps
_mm256_mask_i64gather_ps ffpXfi :gather vgatherqps
_mm_mask_i64gather_pd ddpxdi :gather vgatherqpd
_mm256_mask_i64gather_pd DDpXDi :gather vgatherqpd
_mm256_madd_epi16 XXX vpmaddwd
_mm256_maddubs_epi16 XXX vpmaddubsw
_mm_maskload_epi32 xpx vpmaskmovd ba
_mm_maskload_epi64 xpx vpmaskmovq ba
_mm256_maskload_epi32 XpX vpmaskmovd ba
_mm256_maskload_epi64 XpX vpmaskmovq ba
_mm_maskstore_epi32 vPxx vpmaskmovd
_mm_maskstore_epi64 vPxx vpmaskmovq
_mm256_maskstore_epi32 vPXX vpmaskmovd
_mm256_maskstore_epi64 vPXX vpmaskmovq
_mm256_max_epi8 XXX vpmaxsb
_mm256_max_epi16 XXX vpmaxsw
_mm256_max_epi32 XXX vpmaxsd
_mm256_max_epu8 XXX vpmaxub
_mm256_max_epu16 XXX vpmaxuw
_mm256_max_epu32 XXX vpmaxud
_mm256_min_epi8 XXX vpminsb
_mm256_min_epi16 XXX vpminsw
_mm256_min_epi32 XXX vpminsd
_mm256_min_epu8 XXX vpminub
_mm256_min_epu16 XXX vpminuw
_mm256_min_epu32 XXX vpminud
_mm256_movemask_epi8 iX vpmovmskb
_mm256_mpsadbw_epu8 XXXn vmpsadbw
_mm256_mul_epi32 XXX vpmuldq
_mm256_mul_epu32 XXX vpmuludq
_mm256_mulhi_epi16 XXX vpmulhw
_mm256_mulhi_epu16 XXX vpmulhuw
_mm256_mulhrs_epi16 XXX vpmulhrsw
_mm256_mullo_epi16 XXX :mul i16
_mm256_mullo_epi32 XXX :mul i32
_mm256_packs_epi16 XXX vpacksswb
_mm256_packs_epi32 XXX vpackssdw
_mm256_packus_epi16 XXX vpackuswb
_mm256_packus_epi32 XXX vpackusdw
_mm256_permute2x128_si256 XXXn vperm2i128
_mm256_permute4x64_epi64 XXn vpermq
_mm256_permute4x64_pd DDn vpermpd
_mm256_permutevar8x32_epi32 XXX vpermd ba
_mm256_permutevar8x32_ps FFX vpermps ba
_mm256_sad_epu8 XXX vpsadbw
_mm256_shuffle_epi8 XXX vpshufb
_mm256_shuffle_epi32 XXn vpshufd
_mm256_shufflehi_epi16 XXn vpshufhw
_mm256_shufflelo_epi16 XXn vpshuflw
_mm256_sign_epi8 XXX vpsignb
_mm256_sign_epi16 XXX vpsignw
_mm256_sign_epi32 XXX vpsignd
_mm256_slli_epi16 XXi :shift vpsllw
_mm256_slli_epi32 XXi :shift vpslld
_mm256_slli_epi64 XXi :shift vpsllq
_mm256_srli_epi16 XXi :shift vpsrlw
_mm256_srli_epi32 XXi :shift vpsrld
_mm256_srli_epi64 XXi :shift vpsrlq
_mm256_srai_epi16 XXi :shift vpsraw
_mm256_srai_epi32 XXi :shift vpsrad
_mm256_sll_epi16 XXx vpsllw
_mm256_sll_epi32 XXx vpslld
_mm256_sll_epi64 XXx vpsllq
_mm256_srl_epi16 XXx vpsrlw
_mm256_srl_epi32 XXx vpsrld
_mm256_srl_epi64 XXx vpsrlq
_mm256_sra_epi16 XXx vpsraw
_mm256_sra_epi32 XXx vpsrad
_mm_sllv_epi32 xxx vpsllvd
_mm_sllv_epi64 xxx vpsllvq
_mm_srlv_epi32 xxx vpsrlvd
_mm_srlv_epi64 xxx vpsrlvq
_mm_srav_epi32 xxx vpsravd
_mm256_sllv_epi32 XXX vpsllvd
_mm256_sllv_epi64 XXX vpsllvq
_mm256_srlv_epi32 XXX vpsrlvd
_mm256_srlv_epi64 XXX vpsrlvq
_mm256_srav_epi32 XXX vpsravd
_mm256_stream_load_si256 Xp vmovntdqa
_mm256_unpackhi_epi8 XXX vpunpckhbw
_mm256_unpackhi_epi16 XXX vpunpckhwd
_mm256_unpackhi_epi32 XXX vpunpckhdq
_mm256_unpackhi_epi64 XXX vpunpckhqdq
_mm256_unpacklo_epi8 XXX vpunpcklbw
_mm256_unpacklo_epi16 XXX vpunpcklwd
_mm256_unpacklo_epi32 XXX vpunpckldq
_mm256_unpacklo_epi64 XXX vpunpcklqdq
[fma]
_mm_fmadd_ps ffff vfmadd213ps!
_mm_fmadd_pd dddd vfmadd213pd!
_mm_fmadd_ss ffff vfmadd213ss!
_mm_fmadd_sd dddd vfmadd213sd!
_mm_fmsub_ps ffff vfmsub213ps!
_mm_fmsub_pd dddd vfmsub213pd!
_mm_fmsub_ss ffff vfmsub213ss!
_mm_fmsub_sd dddd vfmsub213sd!
_mm_fnmadd_ps ffff vfnmadd213ps!
_mm_fnmadd_pd dddd vfnmadd213pd!
_mm_fnmadd_ss ffff vfnmadd213ss!
_mm_fnmadd_sd dddd vfnmadd213sd!
_mm_fnmsub_ps ffff vfnmsub213ps!
_mm_fnmsub_pd dddd vfnmsub213pd!
_mm_fnmsub_ss ffff vfnmsub213ss!
_mm_fnmsub_sd dddd vfnmsub213sd!
_mm_fmaddsub_ps ffff vfmaddsub213ps!
_mm_fmaddsub_pd dddd vfmaddsub213pd!
_mm_fmsubadd_ps ffff vfmsubadd213ps!
_mm_fmsubadd_pd dddd vfmsubadd213pd!
_mm256_fmadd_ps FFFF vfmadd213ps!
_mm256_fmadd_pd DDDD vfmadd213pd!
_mm256_fmsub_ps FFFF vfmsub213ps!
_mm256_fmsub_pd DDDD vfmsub213pd!
_mm256_fnmadd_ps FFFF vfnmadd213ps!
_mm256_fnmadd_pd DDDD vfnmadd213pd!
_mm256_fnmsub_ps FFFF vfnmsub213ps!
_mm256_fnmsub_pd DDDD vfnmsub213pd!
_mm256_fmaddsub_ps FFFF vfmaddsub213ps!
_mm256_fmaddsub_pd DDDD vfmaddsub213pd!
_mm256_fmsubadd_ps FFFF vfmsubadd213ps!
_mm256_fmsubadd_pd DDDD vfmsubadd213pd!
[windows]
_xgetbv Uu :xgetbv
_xsetbv vuU :xsetbv
__cpuid vPi :cpuid
__cpuidex vPii :cpuid
_BitScanForward tPu :scan bsfl
_BitScanReverse tPu :scan bsrl
_byteswap_ushort ww :bswap
_byteswap_ulong uu :bswap
_byteswap_uint64 UU :bswap
_rotl8 ttt :rotate l
_rotr8 ttt :rotate r
_rotl16 wwt :rotate l
_rotr16 wwt :rotate r
_rotl64 UUi :rotate l
_rotr64 UUi :rotate r
__popcnt16 ww ~popcntw
__popcnt uu ~popcntl
__lzcnt16 ww ~lzcntw
__lzcnt uu ~lzcntl
__emul lii :widemul s
__emulu Uuu :widemul u
_ReadWriteBarrier v :barrier
_ReadBarrier v :barrier
_WriteBarrier v :barrier
__nop v ~nop
__debugbreak v ~int3
__movsb vPpz :string movsb
__movsw vPpz :string movsw
__movsd vPpz :string movsl
__stosb vPtz :string stosb
__stosw vPwz :string stosw
__stosd vPuz :string stosl
[windows x86-64]
_BitScanForward64 tPU :scan bsfq
_BitScanReverse64 tPU :scan bsrq
__popcnt64 UU ~popcntq
_umul128 UUUP :mul128 mulq
_mul128 lllP :mul128 imulq
__umulh UUU :mul128 mulq high
__mulh lll :mul128 imulq high
__shiftleft128 UUUt :shift128 l
__shiftright128 UUUt :shift128 r
_udiv128 UUUUP :div128 divq
_div128 llllP :div128 idivq
__movsq vPpz :string movsq
__stosq vPUz :string stosq
__readgsbyte tu :segment movb
__readgsword wu :segment movw
__readgsdword uu :segment movl
__readgsqword Uu :segment movq
"#;
