//! The table of the functions of `<arm_neon.h>` and `<arm_acle.h>`, one
//! family a line.
//!
//! A line has its names, the types of its elements, its result with its
//! parameters, and what computes it, between `|`; a last column is the
//! extension of the processor it needs, or two with a `+` between them.
//!
//! In a name, `*` is nothing for vectors of 8 bytes and `q` for those of
//! 16; `.` is `_` and the type; `%` the letter of a scalar of the size of the
//! type (`b`, `h`, `s`, `d`); `+` is nothing for vectors of 8 bytes and
//! `_high` for the high halves of vectors of 16. `[l]` stands for `_lane`
//! and `_laneq`, `[n]` for these and `_n`.
//!
//! `i8-64` are the integers of 8 to 64 bits, signed and unsigned.
//!
//! The result and the parameters are vectors: `d` of 8 bytes, `q` of 16, `v`
//! of what `*` says, `h` of what `+` says, with a digit after it for a
//! structure of as many; or `t`, a scalar. Letters before change the type:
//! `u`, `s`, `p` and `f` its kind, `w` and `n` its size to twice and to
//! half; `=s8` gives another one. `&t` is a pointer to constant elements,
//! `*t` to others, `-` nothing. `l` is the number of a lane of the vector
//! before it, `#a:b` a constant from `a` to `b` (`B` the bits of the type,
//! `H` half of them, `N` the lanes of the vector). `[l]` and `[n]` are the
//! vector and its lane, or the scalar.
//!
//! What computes it is an instruction, whose operands are the parameters in
//! their order: `~` is `s`, `u` or `f` for the type, `^` is `f` for floats;
//! `?eq`, `?ge`, `?gt`, `?le` and `?lt` the comparison of the type, with `0`
//! after it that with zero. After the instruction, `*` says that the first
//! parameter is where the result goes, `<` that the last two change places.
//! A `2` is added for the high halves. A word after `@` is one of the verbs
//! of the generator of code.

pub const TABLE: &str = "
vadd*. | i8-64 | v v v | add
vadd*. | f32 f64 | v v v | fadd
vadd*. | p8 p16 p64 | v v v | eor
vsub*. | i8-64 | v v v | sub
vsub*. | f32 f64 | v v v | fsub
vadd%. | i64 | t t t | add
vsub%. | i64 | t t t | sub
vmul*. | i8-32 | v v v | mul
vmul*. | f32 f64 | v v v | fmul
vmul*. | p8 | v v v | pmul
vdiv*. | f32 f64 | v v v | fdiv
vneg*. | s8-64 | v v | neg
vneg*. | f32 f64 | v v | fneg
vneg%. | s64 | t t | neg
vabs*. | s8-64 | v v | abs
vabs*. | f32 f64 | v v | fabs
vabs%. | s64 | t t | abs
vabd*. | i8-32 f32 f64 | v v v | ~abd
vabd%. | f32 f64 | t t t | fabd
vaba*. | i8-32 | v v v v | ~aba*
vabdl+. | i8-32 | wq h h | ~abdl
vabal+. | i8-32 | wq wq h h | ~abal*
vaddl+. | i8-32 | wq h h | ~addl
vsubl+. | i8-32 | wq h h | ~subl
vaddw+. | i8-32 | wq wq h | ~addw
vsubw+. | i8-32 | wq wq h | ~subw
vhadd*. | i8-32 | v v v | ~hadd
vrhadd*. | i8-32 | v v v | ~rhadd
vhsub*. | i8-32 | v v v | ~hsub
vqadd*. | i8-64 | v v v | ~qadd
vqsub*. | i8-64 | v v v | ~qsub
vqadd%. | i8-64 | t t t | ~qadd
vqsub%. | i8-64 | t t t | ~qsub
vaddhn. | i16-64 | nd q q | addhn
vraddhn. | i16-64 | nd q q | raddhn
vsubhn. | i16-64 | nd q q | subhn
vrsubhn. | i16-64 | nd q q | rsubhn
vaddhn_high. | i16-64 | nq nd q q | addhn*
vraddhn_high. | i16-64 | nq nd q q | raddhn*
vsubhn_high. | i16-64 | nq nd q q | subhn*
vrsubhn_high. | i16-64 | nq nd q q | rsubhn*
vuqadd*. | s8-64 | v v uv | suqadd*
vsqadd*. | u8-64 | v v sv | usqadd*
vuqadd%. | s8-64 | t t ut | suqadd*
vsqadd%. | u8-64 | t t st | usqadd*
vqabs*. | s8-64 | v v | sqabs
vqneg*. | s8-64 | v v | sqneg
vqabs%. | s8-64 | t t | sqabs
vqneg%. | s8-64 | t t | sqneg

vmla*. | i8-32 | v v v v | mla*
vmls*. | i8-32 | v v v v | mls*
vmla*. | f32 f64 | v v v v | @fmla
vmls*. | f32 f64 | v v v v | @fmls
vmla*[n]. | i16-32 | v v v [n] | mla*
vmls*[n]. | i16-32 | v v v [n] | mls*
vmla*[n]. | f32 | v v v [n] | @fmla
vmls*[n]. | f32 | v v v [n] | @fmls
vmlal+. | i8-32 | wq wq h h | ~mlal*
vmlsl+. | i8-32 | wq wq h h | ~mlsl*
vmlal+[n]. | i16-32 | wq wq h [n] | ~mlal*
vmlsl+[n]. | i16-32 | wq wq h [n] | ~mlsl*
vmull+. | i8-32 | wq h h | ~mull
vmull+. | p8 | wq h h | pmull
vmull+[n]. | i16-32 | wq h [n] | ~mull
vmul*[n]. | i16-32 | v v [n] | mul
vmul*[n]. | f32 f64 | v v [n] | fmul
vmul%[l]. | f32 f64 | t t [l] | fmul
vqdmull+. | s16-32 | wq h h | sqdmull
vqdmlal+. | s16-32 | wq wq h h | sqdmlal*
vqdmlsl+. | s16-32 | wq wq h h | sqdmlsl*
vqdmull+[n]. | s16-32 | wq h [n] | sqdmull
vqdmlal+[n]. | s16-32 | wq wq h [n] | sqdmlal*
vqdmlsl+[n]. | s16-32 | wq wq h [n] | sqdmlsl*
vqdmull%. | s16-32 | wt t t | sqdmull
vqdmlal%. | s16-32 | wt wt t t | sqdmlal*
vqdmlsl%. | s16-32 | wt wt t t | sqdmlsl*
vqdmull%[l]. | s16-32 | wt t [l] | sqdmull
vqdmlal%[l]. | s16-32 | wt wt t [l] | sqdmlal*
vqdmlsl%[l]. | s16-32 | wt wt t [l] | sqdmlsl*
vqdmulh*. | s16-32 | v v v | sqdmulh
vqrdmulh*. | s16-32 | v v v | sqrdmulh
vqdmulh*[n]. | s16-32 | v v [n] | sqdmulh
vqrdmulh*[n]. | s16-32 | v v [n] | sqrdmulh
vqdmulh%. | s16-32 | t t t | sqdmulh
vqrdmulh%. | s16-32 | t t t | sqrdmulh
vqdmulh%[l]. | s16-32 | t t [l] | sqdmulh
vqrdmulh%[l]. | s16-32 | t t [l] | sqrdmulh
vqrdmlah*. | s16-32 | v v v v | sqrdmlah* | rdm
vqrdmlsh*. | s16-32 | v v v v | sqrdmlsh* | rdm
vqrdmlah*[l]. | s16-32 | v v v [l] | sqrdmlah* | rdm
vqrdmlsh*[l]. | s16-32 | v v v [l] | sqrdmlsh* | rdm
vqrdmlah%. | s16-32 | t t t t | sqrdmlah* | rdm
vqrdmlsh%. | s16-32 | t t t t | sqrdmlsh* | rdm
vqrdmlah%[l]. | s16-32 | t t t [l] | sqrdmlah* | rdm
vqrdmlsh%[l]. | s16-32 | t t t [l] | sqrdmlsh* | rdm
vmulx*. | f32 f64 | v v v | fmulx
vmulx*[l]. | f32 f64 | v v [l] | fmulx
vmulx%. | f32 f64 | t t t | fmulx
vmulx%[l]. | f32 f64 | t t [l] | fmulx
vfma*. | f32 f64 | v v v v | fmla*
vfms*. | f32 f64 | v v v v | fmls*
vfma*[n]. | f32 f64 | v v v [n] | fmla*
vfms*[n]. | f32 f64 | v v v [n] | fmls*
vfma%[l]. | f32 f64 | t t t [l] | fmla*
vfms%[l]. | f32 f64 | t t t [l] | fmls*

vceq*. | i8-64 p8 p64 f32 f64 | uv v v | ?eq
vceqz*. | i8-64 p8 p64 f32 f64 | uv v | ?eq0
vcge*. | i8-64 f32 f64 | uv v v | ?ge
vcgt*. | i8-64 f32 f64 | uv v v | ?gt
vcle*. | i8-64 f32 f64 | uv v v | ?ge<
vclt*. | i8-64 f32 f64 | uv v v | ?gt<
vcgez*. | s8-64 f32 f64 | uv v | ?ge0
vcgtz*. | s8-64 f32 f64 | uv v | ?gt0
vclez*. | s8-64 f32 f64 | uv v | ?le0
vcltz*. | s8-64 f32 f64 | uv v | ?lt0
vceq%. | i64 f32 f64 | ut t t | ?eq
vceqz%. | i64 f32 f64 | ut t | ?eq0
vcge%. | i64 f32 f64 | ut t t | ?ge
vcgt%. | i64 f32 f64 | ut t t | ?gt
vcle%. | i64 f32 f64 | ut t t | ?ge<
vclt%. | i64 f32 f64 | ut t t | ?gt<
vcgez%. | s64 f32 f64 | ut t | ?ge0
vcgtz%. | s64 f32 f64 | ut t | ?gt0
vclez%. | s64 f32 f64 | ut t | ?le0
vcltz%. | s64 f32 f64 | ut t | ?lt0
vtst*. | i8-64 p8 p16 p64 | uv v v | cmtst
vtst%. | i64 | ut t t | cmtst
vcage*. | f32 f64 | uv v v | facge
vcagt*. | f32 f64 | uv v v | facgt
vcale*. | f32 f64 | uv v v | facge<
vcalt*. | f32 f64 | uv v v | facgt<
vcage%. | f32 f64 | ut t t | facge
vcagt%. | f32 f64 | ut t t | facgt
vcale%. | f32 f64 | ut t t | facge<
vcalt%. | f32 f64 | ut t t | facgt<

vmax*. | i8-32 f32 f64 | v v v | ~max
vmin*. | i8-32 f32 f64 | v v v | ~min
vmaxnm*. | f32 f64 | v v v | fmaxnm
vminnm*. | f32 f64 | v v v | fminnm
vpmax*. | i8-32 f32 | v v v | ~maxp
vpmin*. | i8-32 f32 | v v v | ~minp
vpmaxq. | f64 | q q q | fmaxp
vpminq. | f64 | q q q | fminp
vpmaxnm*. | f32 | v v v | fmaxnmp
vpminnm*. | f32 | v v v | fminnmp
vpmaxnmq. | f64 | q q q | fmaxnmp
vpminnmq. | f64 | q q q | fminnmp
vpadd*. | i8-32 f32 | v v v | ^addp
vpaddq. | i64 f64 | q q q | ^addp
vpaddl*. | i8-32 | wv v | ~addlp
vpadal*. | i8-32 | wv wv v | ~adalp*
vpaddd. | i64 f64 | t q | ^addp
vpadds. | f32 | t d | faddp
vpmaxs. | f32 | t d | fmaxp
vpmins. | f32 | t d | fminp
vpmaxqd. | f64 | t q | fmaxp
vpminqd. | f64 | t q | fminp
vpmaxnms. | f32 | t d | fmaxnmp
vpminnms. | f32 | t d | fminnmp
vpmaxnmqd. | f64 | t q | fmaxnmp
vpminnmqd. | f64 | t q | fminnmp
vaddv*. | i8-16 | t v | addv
vaddvq. | i32 | t q | addv
vaddvq. | i64 f64 | t q | ^addp
vaddv. | i32 | t d | @pair addp
vaddv. | f32 | t d | faddp
vaddvq. | f32 | t q | @four faddp
vmaxv*. | i8-16 | t v | ~maxv
vminv*. | i8-16 | t v | ~minv
vmaxvq. | i32 f32 | t q | ~maxv
vminvq. | i32 f32 | t q | ~minv
vmaxvq. | f64 | t q | fmaxp
vminvq. | f64 | t q | fminp
vmaxv. | i32 | t d | @pair ~maxp
vminv. | i32 | t d | @pair ~minp
vmaxv. | f32 | t d | fmaxp
vminv. | f32 | t d | fminp
vmaxnmv. | f32 | t d | fmaxnmp
vminnmv. | f32 | t d | fminnmp
vmaxnmvq. | f32 | t q | fmaxnmv
vminnmvq. | f32 | t q | fminnmv
vmaxnmvq. | f64 | t q | fmaxnmp
vminnmvq. | f64 | t q | fminnmp
vaddlv*. | i8-16 | wt v | ~addlv
vaddlvq. | i32 | wt q | ~addlv
vaddlv. | i32 | wt d | ~addlp

vshl*. | i8-64 | v v sv | ~shl
vqshl*. | i8-64 | v v sv | ~qshl
vrshl*. | i8-64 | v v sv | ~rshl
vqrshl*. | i8-64 | v v sv | ~qrshl
vshl%. | i64 | t t st | ~shl
vqshl%. | i8-64 | t t st | ~qshl
vrshl%. | i64 | t t st | ~rshl
vqrshl%. | i8-64 | t t st | ~qrshl
vshl*_n. | i8-64 | v v #0:B-1 | shl
vqshl*_n. | i8-64 | v v #0:B-1 | ~qshl
vqshlu*_n. | s8-64 | uv v #0:B-1 | sqshlu
vshr*_n. | i8-64 | v v #1:B | ~shr
vrshr*_n. | i8-64 | v v #1:B | ~rshr
vsra*_n. | i8-64 | v v v #1:B | ~sra*
vrsra*_n. | i8-64 | v v v #1:B | ~rsra*
vsri*_n. | i8-64 p8 p16 p64 | v v v #1:B | sri*
vsli*_n. | i8-64 p8 p16 p64 | v v v #0:B-1 | sli*
vshl%_n. | i64 | t t #0:B-1 | shl
vqshl%_n. | i8-64 | t t #0:B-1 | ~qshl
vqshlu%_n. | s8-64 | ut t #0:B-1 | sqshlu
vshr%_n. | i64 | t t #1:B | ~shr
vrshr%_n. | i64 | t t #1:B | ~rshr
vsra%_n. | i64 | t t t #1:B | ~sra*
vrsra%_n. | i64 | t t t #1:B | ~rsra*
vsri%_n. | i64 | t t t #1:B | sri*
vsli%_n. | i64 | t t t #0:B-1 | sli*
vshrn_n. | i16-64 | nd q #1:H | shrn
vrshrn_n. | i16-64 | nd q #1:H | rshrn
vqshrn_n. | i16-64 | nd q #1:H | ~qshrn
vqrshrn_n. | i16-64 | nd q #1:H | ~qrshrn
vqshrun_n. | s16-64 | nud q #1:H | sqshrun
vqrshrun_n. | s16-64 | nud q #1:H | sqrshrun
vshrn_high_n. | i16-64 | nq nd q #1:H | shrn*
vrshrn_high_n. | i16-64 | nq nd q #1:H | rshrn*
vqshrn_high_n. | i16-64 | nq nd q #1:H | ~qshrn*
vqrshrn_high_n. | i16-64 | nq nd q #1:H | ~qrshrn*
vqshrun_high_n. | s16-64 | nuq nud q #1:H | sqshrun*
vqrshrun_high_n. | s16-64 | nuq nud q #1:H | sqrshrun*
vqshrn%_n. | i16-64 | nt t #1:H | ~qshrn
vqrshrn%_n. | i16-64 | nt t #1:H | ~qrshrn
vqshrun%_n. | s16-64 | nut t #1:H | sqshrun
vqrshrun%_n. | s16-64 | nut t #1:H | sqrshrun
vshll+_n. | i8-32 | wq h #0:B-1 | ~shll

vmovl+. | i8-32 | wq h | ~xtl
vmovn. | i16-64 | nd q | xtn
vqmovn. | i16-64 | nd q | ~qxtn
vqmovun. | s16-64 | nud q | sqxtun
vmovn_high. | i16-64 | nq nd q | xtn*
vqmovn_high. | i16-64 | nq nd q | ~qxtn*
vqmovun_high. | s16-64 | nuq nud q | sqxtun*
vqmovn%. | i16-64 | nt t | ~qxtn
vqmovun%. | s16-64 | nut t | sqxtun
vmvn*. | i8-32 p8 | v v | not
vand*. | i8-64 | v v v | and
vorr*. | i8-64 | v v v | orr
veor*. | i8-64 | v v v | eor
vbic*. | i8-64 | v v v | bic
vorn*. | i8-64 | v v v | orn
vbsl*. | i8-64 p8 p16 p64 f16 f32 f64 | v uv v v | bsl*
vcls*. | i8-32 | sv v | cls
vclz*. | i8-32 | v v | clz
vcnt*. | i8 p8 | v v | cnt
vrbit*. | i8 p8 | v v | rbit
vrev64*. | i8-32 p8 p16 f16 f32 | v v | rev64
vrev32*. | i8-16 p8 p16 | v v | rev32
vrev16*. | i8 p8 | v v | rev16

vrecpe*. | u32 | v v | urecpe
vrecpe*. | f32 f64 | v v | frecpe
vrecpe%. | f32 f64 | t t | frecpe
vrecps*. | f32 f64 | v v v | frecps
vrecps%. | f32 f64 | t t t | frecps
vrecpx%. | f32 f64 | t t | frecpx
vrsqrte*. | u32 | v v | ursqrte
vrsqrte*. | f32 f64 | v v | frsqrte
vrsqrte%. | f32 f64 | t t | frsqrte
vrsqrts*. | f32 f64 | v v v | frsqrts
vrsqrts%. | f32 f64 | t t t | frsqrts
vsqrt*. | f32 f64 | v v | fsqrt
vrnd*. | f32 f64 | v v | frintz
vrnda*. | f32 f64 | v v | frinta
vrndi*. | f32 f64 | v v | frinti
vrndm*. | f32 f64 | v v | frintm
vrndn*. | f32 f64 | v v | frintn
vrndp*. | f32 f64 | v v | frintp
vrndx*. | f32 f64 | v v | frintx
vrndns. | f32 | t t | frintn
vrnd32x*. | f32 f64 | v v | frint32x | frint
vrnd32z*. | f32 f64 | v v | frint32z | frint
vrnd64x*. | f32 f64 | v v | frint64x | frint
vrnd64z*. | f32 f64 | v v | frint64z | frint

vcvt*_f32. | i32 | fv v | ~cvtf
vcvt*_f64. | i64 | fv v | ~cvtf
vcvt*._f32 | i32 | v fv | fcvtz~
vcvt*._f64 | i64 | v fv | fcvtz~
vcvta*._f32 | i32 | v fv | fcvta~
vcvta*._f64 | i64 | v fv | fcvta~
vcvtm*._f32 | i32 | v fv | fcvtm~
vcvtm*._f64 | i64 | v fv | fcvtm~
vcvtn*._f32 | i32 | v fv | fcvtn~
vcvtn*._f64 | i64 | v fv | fcvtn~
vcvtp*._f32 | i32 | v fv | fcvtp~
vcvtp*._f64 | i64 | v fv | fcvtp~
vcvt%_f32. | i32 | ft t | ~cvtf
vcvt%_f64. | i64 | ft t | ~cvtf
vcvt%._f32 | i32 | t ft | fcvtz~
vcvt%._f64 | i64 | t ft | fcvtz~
vcvta%._f32 | i32 | t ft | fcvta~
vcvta%._f64 | i64 | t ft | fcvta~
vcvtm%._f32 | i32 | t ft | fcvtm~
vcvtm%._f64 | i64 | t ft | fcvtm~
vcvtn%._f32 | i32 | t ft | fcvtn~
vcvtn%._f64 | i64 | t ft | fcvtn~
vcvtp%._f32 | i32 | t ft | fcvtp~
vcvtp%._f64 | i64 | t ft | fcvtp~
vcvt*_n_f32. | i32 | fv v #1:B | ~cvtf
vcvt*_n_f64. | i64 | fv v #1:B | ~cvtf
vcvt*_n._f32 | i32 | v fv #1:B | fcvtz~
vcvt*_n._f64 | i64 | v fv #1:B | fcvtz~
vcvt%_n_f32. | i32 | ft t #1:B | ~cvtf
vcvt%_n_f64. | i64 | ft t #1:B | ~cvtf
vcvt%_n._f32 | i32 | t ft #1:B | fcvtz~
vcvt%_n._f64 | i64 | t ft #1:B | fcvtz~
vcvt+_f64. | f32 | wq h | fcvtl
vcvt_f32. | f64 | nd q | fcvtn
vcvt_high_f32. | f64 | nq nd q | fcvtn*
vcvt+_f32. | f16 | wq h | fcvtl
vcvt_f16. | f32 | nd q | fcvtn
vcvt_high_f16. | f32 | nq nd q | fcvtn*
vcvtx_f32. | f64 | nd q | fcvtxn
vcvtx_high_f32. | f64 | nq nd q | fcvtxn*
vcvtxd_f32. | f64 | nt t | fcvtxn

vext*. | i8-64 p8 p16 p64 f16 f32 f64 | v v v #0:N-1 | @ext
vzip1*. | i8-32 p8 p16 f16 f32 | v v v | zip1
vzip2*. | i8-32 p8 p16 f16 f32 | v v v | zip2
vuzp1*. | i8-32 p8 p16 f16 f32 | v v v | uzp1
vuzp2*. | i8-32 p8 p16 f16 f32 | v v v | uzp2
vtrn1*. | i8-32 p8 p16 f16 f32 | v v v | trn1
vtrn2*. | i8-32 p8 p16 f16 f32 | v v v | trn2
vzip1q. | i64 p64 f64 | q q q | zip1
vzip2q. | i64 p64 f64 | q q q | zip2
vuzp1q. | i64 p64 f64 | q q q | uzp1
vuzp2q. | i64 p64 f64 | q q q | uzp2
vtrn1q. | i64 p64 f64 | q q q | trn1
vtrn2q. | i64 p64 f64 | q q q | trn2
vzip*. | i8-32 p8 p16 f16 f32 | v2 v v | @both zip
vuzp*. | i8-32 p8 p16 f16 f32 | v2 v v | @both uzp
vtrn*. | i8-32 p8 p16 f16 f32 | v2 v v | @both trn
vtbl1. | i8 | d d d | @tbl
vtbl2. | i8 | d d2 d | @tbl
vtbl3. | i8 | d d3 d | @tbl
vtbl4. | i8 | d d4 d | @tbl
vtbl1. | p8 | d d ud | @tbl
vtbl2. | p8 | d d2 ud | @tbl
vtbl3. | p8 | d d3 ud | @tbl
vtbl4. | p8 | d d4 ud | @tbl
vtbx1. | i8 | d d d d | @tbx
vtbx2. | i8 | d d d2 d | @tbx
vtbx3. | i8 | d d d3 d | @tbx
vtbx4. | i8 | d d d4 d | @tbx
vtbx1. | p8 | d d d ud | @tbx
vtbx2. | p8 | d d d2 ud | @tbx
vtbx3. | p8 | d d d3 ud | @tbx
vtbx4. | p8 | d d d4 ud | @tbx
vqtbl1*. | i8 p8 | v q uv | @tbl
vqtbl2*. | i8 p8 | v q2 uv | @tbl
vqtbl3*. | i8 p8 | v q3 uv | @tbl
vqtbl4*. | i8 p8 | v q4 uv | @tbl
vqtbx1*. | i8 p8 | v v q uv | @tbx
vqtbx2*. | i8 p8 | v v q2 uv | @tbx
vqtbx3*. | i8 p8 | v v q3 uv | @tbx
vqtbx4*. | i8 p8 | v v q4 uv | @tbx
vcombine. | i8-64 p8 p16 p64 f16 f32 f64 | q d d | @combine
vget_low. | i8-64 p8 p16 p64 f16 f32 f64 | d q | @half 0
vget_high. | i8-64 p8 p16 p64 f16 f32 f64 | d q | @half 1
vget*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | t v l | @get
vset*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | v t v l | @set
vcopy*_lane. | i8-64 p8 p16 p64 f32 f64 | v v l d l | @copy
vcopy*_laneq. | i8-64 p8 p16 p64 f32 f64 | v v l q l | @copy
vdup*_n. | i8-64 p8 p16 p64 f16 f32 f64 | v t | @dup
vmov*_n. | i8-64 p8 p16 p64 f16 f32 f64 | v t | @dup
vdup*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | v d l | @splat
vdup*_laneq. | i8-64 p8 p16 p64 f16 f32 f64 | v q l | @splat
vdup%_lane. | i8-64 p8 p16 f16 f32 f64 | t d l | @get
vdup%_laneq. | i8-64 p8 p16 f16 f32 f64 | t q l | @get
vcreate. | i8-64 p8 p16 p64 f16 f32 f64 | d =u64t | @cast

vld1*. | i8-64 p8 p16 p64 f16 f32 f64 | v &t | @load
vst1*. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v | @store
vaddq. | p128 | t t t | @text eor %0.16b, %1.16b, %2.16b
vldrq. | p128 | t &t | @load
vstrq. | p128 | - *t t | @store
vld1*._x2 | i8-64 p8 p16 p64 f16 f32 f64 | v2 &t | @read ld1
vld1*._x3 | i8-64 p8 p16 p64 f16 f32 f64 | v3 &t | @read ld1
vld1*._x4 | i8-64 p8 p16 p64 f16 f32 f64 | v4 &t | @read ld1
vld2*. | i8-64 p8 p16 p64 f16 f32 f64 | v2 &t | @read ld2
vld3*. | i8-64 p8 p16 p64 f16 f32 f64 | v3 &t | @read ld3
vld4*. | i8-64 p8 p16 p64 f16 f32 f64 | v4 &t | @read ld4
vst1*._x2 | i8-64 p8 p16 p64 f16 f32 f64 | - *t v2 | @write st1
vst1*._x3 | i8-64 p8 p16 p64 f16 f32 f64 | - *t v3 | @write st1
vst1*._x4 | i8-64 p8 p16 p64 f16 f32 f64 | - *t v4 | @write st1
vst2*. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v2 | @write st2
vst3*. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v3 | @write st3
vst4*. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v4 | @write st4
vld1*_dup. | i8-64 p8 p16 p64 f16 f32 f64 | v &t | @load1
vld2*_dup. | i8-64 p8 p16 p64 f16 f32 f64 | v2 &t | @read ld2r
vld3*_dup. | i8-64 p8 p16 p64 f16 f32 f64 | v3 &t | @read ld3r
vld4*_dup. | i8-64 p8 p16 p64 f16 f32 f64 | v4 &t | @read ld4r
vld1*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | v &t v l | @loadlane
vst1*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v l | @storelane
vld2*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | v2 &t v2 l | @read ld2
vld3*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | v3 &t v3 l | @read ld3
vld4*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | v4 &t v4 l | @read ld4
vst2*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v2 l | @write st2
vst3*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v3 l | @write st3
vst4*_lane. | i8-64 p8 p16 p64 f16 f32 f64 | - *t v4 l | @write st4

vdot*. | i32 | v v nnv nnv | ~dot* | dotprod
vdot*_lane. | i32 | v v nnv nnd #0:1 | ~dot* | dotprod
vdot*_laneq. | i32 | v v nnv nnq #0:3 | ~dot* | dotprod
vusdot*. | s32 | v v nnuv nnv | usdot* | i8mm
vusdot*_lane. | s32 | v v nnuv nnd #0:1 | usdot* | i8mm
vusdot*_laneq. | s32 | v v nnuv nnq #0:3 | usdot* | i8mm
vsudot*_lane. | s32 | v v nnv nnud #0:1 | sudot* | i8mm
vsudot*_laneq. | s32 | v v nnv nnuq #0:3 | sudot* | i8mm
vmmlaq. | i32 | q q nnq nnq | ~mmla* | i8mm
vusmmlaq. | s32 | q q nnuq nnq | usmmla* | i8mm
vcadd*_rot90. | f32 | v v v | @turn fcadd 90 | fcma
vcadd*_rot270. | f32 | v v v | @turn fcadd 270 | fcma
vcaddq_rot90. | f64 | q q q | @turn fcadd 90 | fcma
vcaddq_rot270. | f64 | q q q | @turn fcadd 270 | fcma
vcmla*. | f32 | v v v v | @turn fcmla 0 | fcma
vcmla*_rot90. | f32 | v v v v | @turn fcmla 90 | fcma
vcmla*_rot180. | f32 | v v v v | @turn fcmla 180 | fcma
vcmla*_rot270. | f32 | v v v v | @turn fcmla 270 | fcma
vcmlaq. | f64 | q q q q | @turn fcmla 0 | fcma
vcmlaq_rot90. | f64 | q q q q | @turn fcmla 90 | fcma
vcmlaq_rot180. | f64 | q q q q | @turn fcmla 180 | fcma
vcmlaq_rot270. | f64 | q q q q | @turn fcmla 270 | fcma
vcmla*_lane. | f32 | v v v d #0:0 | @turn fcmla 0 | fcma
vcmla*_rot90_lane. | f32 | v v v d #0:0 | @turn fcmla 90 | fcma
vcmla*_rot180_lane. | f32 | v v v d #0:0 | @turn fcmla 180 | fcma
vcmla*_rot270_lane. | f32 | v v v d #0:0 | @turn fcmla 270 | fcma
vcmla*_laneq. | f32 | v v v q #0:1 | @turn fcmla 0 | fcma
vcmla*_rot90_laneq. | f32 | v v v q #0:1 | @turn fcmla 90 | fcma
vcmla*_rot180_laneq. | f32 | v v v q #0:1 | @turn fcmla 180 | fcma
vcmla*_rot270_laneq. | f32 | v v v q #0:1 | @turn fcmla 270 | fcma

vadd*. | f16 | v v v | fadd | fp16
vsub*. | f16 | v v v | fsub | fp16
vmul*. | f16 | v v v | fmul | fp16
vdiv*. | f16 | v v v | fdiv | fp16
vneg*. | f16 | v v | fneg | fp16
vabs*. | f16 | v v | fabs | fp16
vabd*. | f16 | v v v | fabd | fp16
vmul*[n]. | f16 | v v [n] | fmul | fp16
vmulx*. | f16 | v v v | fmulx | fp16
vmulx*[n]. | f16 | v v [n] | fmulx | fp16
vfma*. | f16 | v v v v | fmla* | fp16
vfms*. | f16 | v v v v | fmls* | fp16
vfma*[n]. | f16 | v v v [n] | fmla* | fp16
vfms*[n]. | f16 | v v v [n] | fmls* | fp16
vceq*. | f16 | uv v v | ?eq | fp16
vceqz*. | f16 | uv v | ?eq0 | fp16
vcge*. | f16 | uv v v | ?ge | fp16
vcgt*. | f16 | uv v v | ?gt | fp16
vcle*. | f16 | uv v v | ?ge< | fp16
vclt*. | f16 | uv v v | ?gt< | fp16
vcgez*. | f16 | uv v | ?ge0 | fp16
vcgtz*. | f16 | uv v | ?gt0 | fp16
vclez*. | f16 | uv v | ?le0 | fp16
vcltz*. | f16 | uv v | ?lt0 | fp16
vcage*. | f16 | uv v v | facge | fp16
vcagt*. | f16 | uv v v | facgt | fp16
vcale*. | f16 | uv v v | facge< | fp16
vcalt*. | f16 | uv v v | facgt< | fp16
vmax*. | f16 | v v v | fmax | fp16
vmin*. | f16 | v v v | fmin | fp16
vmaxnm*. | f16 | v v v | fmaxnm | fp16
vminnm*. | f16 | v v v | fminnm | fp16
vpmax*. | f16 | v v v | fmaxp | fp16
vpmin*. | f16 | v v v | fminp | fp16
vpmaxnm*. | f16 | v v v | fmaxnmp | fp16
vpminnm*. | f16 | v v v | fminnmp | fp16
vpadd*. | f16 | v v v | faddp | fp16
vmaxv*. | f16 | t v | fmaxv | fp16
vminv*. | f16 | t v | fminv | fp16
vmaxnmv*. | f16 | t v | fmaxnmv | fp16
vminnmv*. | f16 | t v | fminnmv | fp16
vrecpe*. | f16 | v v | frecpe | fp16
vrecps*. | f16 | v v v | frecps | fp16
vrsqrte*. | f16 | v v | frsqrte | fp16
vrsqrts*. | f16 | v v v | frsqrts | fp16
vsqrt*. | f16 | v v | fsqrt | fp16
vrnd*. | f16 | v v | frintz | fp16
vrnda*. | f16 | v v | frinta | fp16
vrndi*. | f16 | v v | frinti | fp16
vrndm*. | f16 | v v | frintm | fp16
vrndn*. | f16 | v v | frintn | fp16
vrndp*. | f16 | v v | frintp | fp16
vrndx*. | f16 | v v | frintx | fp16
vcvt*_f16. | i16 | fv v | ~cvtf | fp16
vcvt*._f16 | i16 | v fv | fcvtz~ | fp16
vcvta*._f16 | i16 | v fv | fcvta~ | fp16
vcvtm*._f16 | i16 | v fv | fcvtm~ | fp16
vcvtn*._f16 | i16 | v fv | fcvtn~ | fp16
vcvtp*._f16 | i16 | v fv | fcvtp~ | fp16
vcvt*_n_f16. | i16 | fv v #1:B | ~cvtf | fp16
vcvt*_n._f16 | i16 | v fv #1:B | fcvtz~ | fp16
vcadd*_rot90. | f16 | v v v | @turn fcadd 90 | fp16+fcma
vcadd*_rot270. | f16 | v v v | @turn fcadd 270 | fp16+fcma
vcmla*. | f16 | v v v v | @turn fcmla 0 | fp16+fcma
vcmla*_lane. | f16 | v v v d #0:1 | @turn fcmla 0 | fp16+fcma
vcmla*_laneq. | f16 | v v v q #0:3 | @turn fcmla 0 | fp16+fcma
vcmla*_rot90. | f16 | v v v v | @turn fcmla 90 | fp16+fcma
vcmla*_rot90_lane. | f16 | v v v d #0:1 | @turn fcmla 90 | fp16+fcma
vcmla*_rot90_laneq. | f16 | v v v q #0:3 | @turn fcmla 90 | fp16+fcma
vcmla*_rot180. | f16 | v v v v | @turn fcmla 180 | fp16+fcma
vcmla*_rot180_lane. | f16 | v v v d #0:1 | @turn fcmla 180 | fp16+fcma
vcmla*_rot180_laneq. | f16 | v v v q #0:3 | @turn fcmla 180 | fp16+fcma
vcmla*_rot270. | f16 | v v v v | @turn fcmla 270 | fp16+fcma
vcmla*_rot270_lane. | f16 | v v v d #0:1 | @turn fcmla 270 | fp16+fcma
vcmla*_rot270_laneq. | f16 | v v v q #0:3 | @turn fcmla 270 | fp16+fcma
vadd%. | f16 | t t t | fadd | fp16
vsub%. | f16 | t t t | fsub | fp16
vmul%. | f16 | t t t | fmul | fp16
vdiv%. | f16 | t t t | fdiv | fp16
vneg%. | f16 | t t | fneg | fp16
vabs%. | f16 | t t | fabs | fp16
vabd%. | f16 | t t t | fabd | fp16
vmul%[l]. | f16 | t t [l] | fmul | fp16
vmulx%. | f16 | t t t | fmulx | fp16
vmulx%[l]. | f16 | t t [l] | fmulx | fp16
vfma%. | f16 | t t t t | @text fmadd %h0, %h2, %h3, %h1 | fp16
vfms%. | f16 | t t t t | @text fmsub %h0, %h2, %h3, %h1 | fp16
vfma%[l]. | f16 | t t t [l] | fmla* | fp16
vfms%[l]. | f16 | t t t [l] | fmls* | fp16
vceq%. | f16 | ut t t | ?eq | fp16
vceqz%. | f16 | ut t | ?eq0 | fp16
vcge%. | f16 | ut t t | ?ge | fp16
vcgt%. | f16 | ut t t | ?gt | fp16
vcle%. | f16 | ut t t | ?ge< | fp16
vclt%. | f16 | ut t t | ?gt< | fp16
vcgez%. | f16 | ut t | ?ge0 | fp16
vcgtz%. | f16 | ut t | ?gt0 | fp16
vclez%. | f16 | ut t | ?le0 | fp16
vcltz%. | f16 | ut t | ?lt0 | fp16
vcage%. | f16 | ut t t | facge | fp16
vcagt%. | f16 | ut t t | facgt | fp16
vcale%. | f16 | ut t t | facge< | fp16
vcalt%. | f16 | ut t t | facgt< | fp16
vmax%. | f16 | t t t | fmax | fp16
vmin%. | f16 | t t t | fmin | fp16
vmaxnm%. | f16 | t t t | fmaxnm | fp16
vminnm%. | f16 | t t t | fminnm | fp16
vrecpe%. | f16 | t t | frecpe | fp16
vrecps%. | f16 | t t t | frecps | fp16
vrecpx%. | f16 | t t | frecpx | fp16
vrsqrte%. | f16 | t t | frsqrte | fp16
vrsqrts%. | f16 | t t t | frsqrts | fp16
vsqrt%. | f16 | t t | fsqrt | fp16
vrnd%. | f16 | t t | frintz | fp16
vrnda%. | f16 | t t | frinta | fp16
vrndi%. | f16 | t t | frinti | fp16
vrndm%. | f16 | t t | frintm | fp16
vrndn%. | f16 | t t | frintn | fp16
vrndp%. | f16 | t t | frintp | fp16
vrndx%. | f16 | t t | frintx | fp16
vcvt%_f16. | i16 | ft t | ~cvtf | fp16
vcvth_f16. | i32 | =f16t t | @general ~cvtf %h0, %w1 | fp16
vcvth_f16. | i64 | =f16t t | @general ~cvtf %h0, %x1 | fp16
vcvt%_n_f16. | i16 | ft t #1:B | ~cvtf | fp16
vcvth_n_f16. | i32 | =f16t t #1:16 | @general ~cvtf %h0, %w1 | fp16
vcvth_n_f16. | i64 | =f16t t #1:16 | @general ~cvtf %h0, %x1 | fp16
vcvt%_n._f16 | i16 | t ft #1:B | fcvtz~ | fp16
vcvth_n._f16 | i32 | t =f16t #1:16 | @general fcvtz~ %w0, %h1 | fp16
vcvth_n._f16 | i64 | t =f16t #1:16 | @general fcvtz~ %x0, %h1 | fp16
vcvt%._f16 | i16 | t ft | fcvtz~ | fp16
vcvth._f16 | i32 | t =f16t | @general fcvtz~ %w0, %h1 | fp16
vcvth._f16 | i64 | t =f16t | @general fcvtz~ %x0, %h1 | fp16
vcvta%._f16 | i16 | t ft | fcvta~ | fp16
vcvtah._f16 | i32 | t =f16t | @general fcvta~ %w0, %h1 | fp16
vcvtah._f16 | i64 | t =f16t | @general fcvta~ %x0, %h1 | fp16
vcvtm%._f16 | i16 | t ft | fcvtm~ | fp16
vcvtmh._f16 | i32 | t =f16t | @general fcvtm~ %w0, %h1 | fp16
vcvtmh._f16 | i64 | t =f16t | @general fcvtm~ %x0, %h1 | fp16
vcvtn%._f16 | i16 | t ft | fcvtn~ | fp16
vcvtnh._f16 | i32 | t =f16t | @general fcvtn~ %w0, %h1 | fp16
vcvtnh._f16 | i64 | t =f16t | @general fcvtn~ %x0, %h1 | fp16
vcvtp%._f16 | i16 | t ft | fcvtp~ | fp16
vcvtph._f16 | i32 | t =f16t | @general fcvtp~ %w0, %h1 | fp16
vcvtph._f16 | i64 | t =f16t | @general fcvtp~ %x0, %h1 | fp16

vaeseq. | u8 | q q q | aese* | aes
vaesdq. | u8 | q q q | aesd* | aes
vaesmcq. | u8 | q q | aesmc | aes
vaesimcq. | u8 | q q | aesimc | aes
vmull. | p64 | wt t t | pmull | aes
vmull_high. | p64 | wt q q | pmull | aes
vsha1cq. | u32 | q q t q | @text* sha1c %q0, %s2, %3.4s | sha2
vsha1pq. | u32 | q q t q | @text* sha1p %q0, %s2, %3.4s | sha2
vsha1mq. | u32 | q q t q | @text* sha1m %q0, %s2, %3.4s | sha2
vsha1h. | u32 | t t | sha1h | sha2
vsha1su0q. | u32 | q q q q | sha1su0* | sha2
vsha1su1q. | u32 | q q q | sha1su1* | sha2
vsha256hq. | u32 | q q q q | @text* sha256h %q0, %q2, %3.4s | sha2
vsha256h2q. | u32 | q q q q | @text* sha256h2 %q0, %q2, %3.4s | sha2
vsha256su0q. | u32 | q q q | sha256su0* | sha2
vsha256su1q. | u32 | q q q q | sha256su1* | sha2
vsha512hq. | u64 | q q q q | @text* sha512h %q0, %q2, %3.2d | sha3
vsha512h2q. | u64 | q q q q | @text* sha512h2 %q0, %q2, %3.2d | sha3
vsha512su0q. | u64 | q q q | sha512su0* | sha3
vsha512su1q. | u64 | q q q q | sha512su1* | sha3
veor3q. | i8-64 | q q q q | eor3 | sha3
vbcaxq. | i8-64 | q q q q | bcax | sha3
vrax1q. | u64 | q q q | rax1 | sha3
vxarq. | u64 | q q q #0:63 | xar | sha3

__crc32b | u32 | t t =u8t | @general crc32b %w0, %w1, %w2 | crc
__crc32h | u32 | t t =u16t | @general crc32h %w0, %w1, %w2 | crc
__crc32w | u32 | t t t | @general crc32w %w0, %w1, %w2 | crc
__crc32d | u32 | t t =u64t | @general crc32x %w0, %w1, %x2 | crc
__crc32cb | u32 | t t =u8t | @general crc32cb %w0, %w1, %w2 | crc
__crc32ch | u32 | t t =u16t | @general crc32ch %w0, %w1, %w2 | crc
__crc32cw | u32 | t t t | @general crc32cw %w0, %w1, %w2 | crc
__crc32cd | u32 | t t =u64t | @general crc32cx %w0, %w1, %x2 | crc
__jcvt | s32 | t =f64t | @general fjcvtzs %w0, %d1 | jscvt
__rint32zf | f32 | t t | frint32z | frint
__rint32z | f64 | t t | frint32z | frint
__rint64zf | f32 | t t | frint64z | frint
__rint64z | f64 | t t | frint64z | frint
__rint32xf | f32 | t t | frint32x | frint
__rint32x | f64 | t t | frint32x | frint
__rint64xf | f32 | t t | frint64x | frint
__rint64x | f64 | t t | frint64x | frint
";
