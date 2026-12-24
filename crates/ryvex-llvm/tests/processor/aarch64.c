/* The functions of <arm_neon.h> and <arm_acle.h> that clang writes as an
   intrinsic of the processor (llvm.aarch64.neon.sqrdmulh.v8i16). Every
   result goes to check(), of tests/linked/vectors16_support.c, which prints
   it: what RYVEX makes of the IR prints what clang's program does. */

#include <arm_acle.h>
#include <arm_neon.h>

void check(unsigned long long v);

/* The bytes of a result, eight at a time. */
static void show(const void *p, int n) {
    for (int i = 0; i < n; i += 8) {
        unsigned long long v = 0;
        for (int k = 7; k >= 0; k--)
            v = v << 8 | (i + k < n ? ((const unsigned char *)p)[i + k] : 0);
        check(v);
    }
}
#define X(e)                                                                                                            \
    do {                                                                                                               \
        __typeof__(e) r_ = (e);                                                                                        \
        show(&r_, sizeof r_);                                                                                          \
    } while (0)

static volatile unsigned long long seed;

static unsigned long long next(void) {
    seed = seed * 6364136223846793005ull + 1442695040888963407ull;
    return seed ^ seed >> 29;
}

static uint8x16_t bytes(void) {
    return vcombine_u8(vcreate_u8(next()), vcreate_u8(next()));
}

/* Floats of ordinary sizes, both signs. */
static float32x4_t floats(void) {
    return vmulq_n_f32(vcvtq_f32_s32(vshrq_n_s32(vreinterpretq_s32_u8(bytes()), 12)), 0.01f);
}
static float64x2_t doubles(void) {
    return vmulq_n_f64(vcvtq_f64_s64(vshrq_n_s64(vreinterpretq_s64_u8(bytes()), 30)), 0.01);
}

static void of_bytes(uint8x16_t a, uint8x16_t b) {
    int8x16_t s = vreinterpretq_s8_u8(a), t = vreinterpretq_s8_u8(b);
    uint8x8_t c = vget_low_u8(a), d = vget_high_u8(b);
    X(vpaddq_u8(a, b));
    X(vpadd_u8(c, d));
    X(vpmaxq_u8(a, b));
    X(vpminq_s8(s, t));
    X(vqaddq_u8(a, b));
    X(vqsubq_s8(s, t));
    X(vhaddq_u8(a, b));
    X(vrhaddq_s8(s, t));
    X(vhsubq_s8(s, t));
    X(vabdq_u8(a, b));
    X(vabdq_s8(s, t));
    X(vmulq_p8(vreinterpretq_p8_u8(a), vreinterpretq_p8_u8(b)));
    X(vmull_p8(vreinterpret_p8_u8(c), vreinterpret_p8_u8(d)));
    X(vmull_u8(c, d));
    X(vmull_s8(vget_low_s8(s), vget_high_s8(t)));
    X(vabdl_u8(c, d));
    X(vpaddlq_u8(a));
    X(vpaddl_s8(vget_low_s8(s)));
    X(vaddvq_u8(a));
    X(vaddvq_s8(s));
    X(vaddlvq_u8(a));
    X(vaddlvq_s8(s));
    X(vaddlv_s8(vget_low_s8(s)));
    X(vmaxvq_u8(a));
    X(vminvq_s8(s));
    X(vmaxv_s8(vget_low_s8(s)));
    X(vclsq_s8(s));
    X(vrshlq_u8(a, t));
    X(vqshlq_s8(s, t));
    X(vqrshlq_u8(a, vshrq_n_s8(t, 4)));
    X(vshlq_u8(a, vshrq_n_s8(t, 4)));
    X(vqshluq_n_s8(s, 3));
    X(vqshlq_n_u8(a, 2));
    X(vsriq_n_u8(a, b, 3));
    X(vsliq_n_u8(a, b, 5));
    X(vsri_n_u8(c, d, 1));
    X(vsqaddq_u8(a, t));
    X(vuqaddq_s8(s, b));
    X(vqabsq_s8(s));
    X(vqnegq_s8(s));
    X(vqtbl1q_u8(a, vandq_u8(b, vdupq_n_u8(31))));
    X(vqtbl1_u8(a, vand_u8(d, vdup_n_u8(15))));
    X(vtbl1_u8(c, vand_u8(d, vdup_n_u8(15))));
    X(vtbl3_u8((uint8x8x3_t){{c, d, vget_low_u8(b)}}, vand_u8(vget_high_u8(a), vdup_n_u8(31))));
    X(vqtbl2q_u8((uint8x16x2_t){{a, b}}, vandq_u8(vextq_u8(a, b, 3), vdupq_n_u8(63))));
    X(vqtbl3q_u8((uint8x16x3_t){{a, b, vextq_u8(a, b, 5)}}, vandq_u8(vextq_u8(a, b, 3), vdupq_n_u8(63))));
    X(vqtbl4q_u8((uint8x16x4_t){{a, b, vextq_u8(a, b, 5), a}}, vandq_u8(vextq_u8(a, b, 3), vdupq_n_u8(127))));
    X(vqtbx1q_u8(b, a, vandq_u8(vextq_u8(a, b, 3), vdupq_n_u8(31))));
    X(vqtbx4q_u8(b, (uint8x16x4_t){{a, b, vextq_u8(a, b, 5), a}}, vandq_u8(vextq_u8(a, b, 3), vdupq_n_u8(127))));
    X(vaesmcq_u8(vaeseq_u8(a, b)));
    X(vaesimcq_u8(vaesdq_u8(a, b)));
    X(vaeseq_u8(b, a));
    X(vdotq_u32(vreinterpretq_u32_u8(b), a, b));
    X(vdotq_s32(vreinterpretq_s32_u8(a), s, t));
    X(vdot_u32(vreinterpret_u32_u8(d), c, d));
    X(vusdotq_s32(vreinterpretq_s32_u8(a), a, t));
    X(vmmlaq_u32(vreinterpretq_u32_u8(b), a, b));
    X(vusmmlaq_s32(vreinterpretq_s32_u8(b), a, t));
    X(veor3q_u8(a, b, vextq_u8(a, b, 1)));
    X(vbcaxq_u8(a, b, vextq_u8(a, b, 1)));
}

static void of_integers(uint8x16_t a, uint8x16_t b) {
    int16x8_t h = vreinterpretq_s16_u8(a), i = vreinterpretq_s16_u8(b);
    int32x4_t w = vreinterpretq_s32_u8(a), x = vreinterpretq_s32_u8(b);
    int64x2_t l = vreinterpretq_s64_u8(a), m = vreinterpretq_s64_u8(b);
    uint16x8_t uh = vreinterpretq_u16_u8(a), ui = vreinterpretq_u16_u8(b);
    uint32x4_t uw = vreinterpretq_u32_u8(a), ux = vreinterpretq_u32_u8(b);
    uint64x2_t ul = vreinterpretq_u64_u8(a), um = vreinterpretq_u64_u8(b);
    X(vqdmulhq_s16(h, i));
    X(vqrdmulhq_s32(w, x));
    X(vqdmulhq_laneq_s16(h, i, 5));
    X(vqrdmulhq_lane_s32(w, vget_low_s32(x), 1));
    X(vqrdmlahq_s16(h, i, vextq_s16(h, i, 3)));
    X(vqrdmlshq_s32(w, x, vextq_s32(w, x, 3)));
    X(vqrdmlah_s16(vget_low_s16(h), vget_low_s16(i), vget_high_s16(h)));
    X(vqdmull_s16(vget_low_s16(h), vget_high_s16(i)));
    X(vqdmull_s32(vget_low_s32(w), vget_high_s32(x)));
    X(vqdmulls_s32(vgetq_lane_s32(w, 1), vgetq_lane_s32(x, 2)));
    X(vqdmlal_s16(w, vget_low_s16(h), vget_high_s16(i)));
    X(vmull_u32(vget_low_u32(uw), vget_low_u32(ux)));
    X(vmull_s16(vget_low_s16(h), vget_low_s16(i)));
    X(vqaddq_s64(l, m));
    X(vqaddq_u32(uw, ux));
    X(vqadds_s32(vgetq_lane_s32(w, 0), vgetq_lane_s32(x, 0)));
    X(vqsubd_u64(vgetq_lane_u64(ul, 0), vgetq_lane_u64(um, 1)));
    X(vqmovn_s16(h));
    X(vqmovn_u32(uw));
    X(vqmovun_s16(h));
    X(vqmovun_s64(l));
    X(vqmovnd_s64(vgetq_lane_s64(l, 0)));
    X(vqmovund_s64(vgetq_lane_s64(l, 1)));
    X(vrshrn_n_u16(uh, 5));
    X(vqrshrn_n_s16(h, 3));
    X(vqrshrn_n_u32(uw, 7));
    X(vqrshrun_n_s16(h, 6));
    X(vqshrn_n_s64(l, 20));
    X(vqshrun_n_s32(w, 9));
    X(vqshrnd_n_s64(vgetq_lane_s64(l, 1), 31));
    X(vaddhn_u16(uh, ui));
    X(vsubhn_s32(w, x));
    X(vraddhn_u64(ul, um));
    X(vrsubhn_s16(h, i));
    X(vrshlq_s16(h, vshrq_n_s16(i, 11)));
    X(vrshrq_n_s32(w, 11));
    X(vrsraq_n_u64(ul, um, 11));
    X(vrshld_s64(vgetq_lane_s64(l, 0), -9));
    X(vqshlq_u32(uw, vshrq_n_s32(x, 26)));
    X(vqrshlq_s64(l, vshrq_n_s64(m, 57)));
    X(vshlq_s16(h, vshrq_n_s16(i, 11)));
    X(vsriq_n_u32(uw, ux, 13));
    X(vsliq_n_s64(l, m, 40));
    X(vpaddlq_s16(h));
    X(vpaddlq_u32(uw));
    X(vpaddl_u32(vget_low_u32(uw)));
    X(vpadalq_u16(uw, ui));
    X(vpaddq_s64(l, m));
    X(vpmaxq_u16(uh, ui));
    X(vpmin_s32(vget_low_s32(w), vget_high_s32(x)));
    X(vaddvq_s16(h));
    X(vaddvq_u32(uw));
    X(vaddv_s32(vget_low_s32(w)));
    X(vaddvq_s64(l));
    X(vaddlvq_s16(h));
    X(vaddlvq_u32(uw));
    X(vaddlv_s32(vget_low_s32(w)));
    X(vaddlv_u32(vget_low_u32(uw)));
    X(vmaxvq_s16(h));
    X(vminvq_u32(uw));
    X(vmaxv_u32(vget_low_u32(uw)));
    X(vminv_s32(vget_low_s32(w)));
    X(vrecpeq_u32(uw));
    X(vrsqrteq_u32(uw));
    X(vmull_p64(vgetq_lane_u64(ul, 0), vgetq_lane_u64(um, 1)));
    X(vsha1cq_u32(uw, vgetq_lane_u32(ux, 0), ux));
    X(vsha1mq_u32(uw, vgetq_lane_u32(ux, 1), ux));
    X(vsha1pq_u32(uw, vgetq_lane_u32(ux, 2), ux));
    X(vsha1h_u32(vgetq_lane_u32(uw, 3)));
    X(vsha1su0q_u32(uw, ux, vextq_u32(uw, ux, 1)));
    X(vsha1su1q_u32(uw, ux));
    X(vsha256hq_u32(uw, ux, vextq_u32(uw, ux, 1)));
    X(vsha256h2q_u32(uw, ux, vextq_u32(uw, ux, 1)));
    X(vsha256su0q_u32(uw, ux));
    X(vsha256su1q_u32(uw, ux, vextq_u32(uw, ux, 1)));
    X(vsha512hq_u64(ul, um, vextq_u64(ul, um, 1)));
    X(vsha512h2q_u64(ul, um, vextq_u64(ul, um, 1)));
    X(vsha512su0q_u64(ul, um));
    X(vsha512su1q_u64(ul, um, vextq_u64(ul, um, 1)));
    X(vrax1q_u64(ul, um));
    X(vxarq_u64(ul, um, 19));
    X(__crc32b(next(), next()));
    X(__crc32h(next(), next()));
    X(__crc32w(next(), next()));
    X(__crc32d(next(), next()));
    X(__crc32cb(next(), next()));
    X(__crc32cd(next(), next()));
    X(__cls(next() >> 9));
    X(__clsll(next() >> 11));
}

static void of_floats(float32x4_t a, float32x4_t b, float64x2_t d, float64x2_t e) {
    float32x4_t n = vsetq_lane_f32(__builtin_nanf(""), a, 2), p = vabsq_f32(a);
    float32x2_t c = vget_low_f32(a);
    X(vmaxq_f32(n, b));
    X(vminq_f32(n, b));
    X(vmaxnmq_f32(n, b));
    X(vminnmq_f64(d, e));
    X(vpmaxq_f32(a, b));
    X(vpminnmq_f64(d, e));
    X(vpaddq_f32(a, b));
    X(vpadd_f32(c, vget_high_f32(b)));
    X(vabdq_f32(a, b));
    X(vabds_f32(vgetq_lane_f32(a, 0), vgetq_lane_f32(b, 0)));
    X(vabd_f64(vget_low_f64(d), vget_low_f64(e)));
    X(vcagtq_f32(a, b));
    X(vcaged_f64(vgetq_lane_f64(d, 0), vgetq_lane_f64(e, 0)));
    X(vmulxq_f32(n, b));
    X(vrecpeq_f32(p));
    X(vrecpsq_f32(a, b));
    X(vrecpxs_f32(vgetq_lane_f32(a, 1)));
    X(vrsqrteq_f64(vabsq_f64(d)));
    X(vrsqrtsq_f64(d, e));
    X(vcvtaq_s32_f32(n));
    X(vcvtaq_u32_f32(a));
    X(vcvtmq_s64_f64(d));
    X(vcvtn_s32_f32(c));
    X(vcvtpq_u64_f64(d));
    X(vcvtas_s32_f32(vgetq_lane_f32(a, 0)));
    X(vcvtmd_s64_f64(vgetq_lane_f64(d, 0)));
    X(vcvt_s64_f64(vget_low_f64(d)));
    X(vcvtq_n_s32_f32(a, 7));
    X(vcvtq_n_u64_f64(d, 9));
    X(vcvtq_n_f32_u32(vreinterpretq_u32_f32(a), 12));
    X(vcvtd_n_f64_s64(-12345, 5));
    X(vcvtx_f32_f64(d));
    X(vaddvq_f32(a));
    X(vaddv_f32(c));
    X(vaddvq_f64(d));
    X(vmaxvq_f32(a));
    X(vminvq_f32(n));
    X(vmaxnmvq_f32(n));
    X(vminnmvq_f64(d));
    X(vcaddq_rot90_f32(a, b));
    X(vcaddq_rot270_f64(d, e));
    X(vcmlaq_f32(a, b, vextq_f32(a, b, 1)));
    X(vcmlaq_rot90_f32(a, b, vextq_f32(a, b, 1)));
    X(vcmlaq_rot180_f64(d, e, vextq_f64(d, e, 1)));
    X(vcmla_rot270_f32(c, vget_low_f32(b), vget_high_f32(b)));
}

static void of_memory(void) {
    static unsigned char from[96], to[96];
    for (int i = 0; i < 96; i++)
        from[i] = next();
#define P(t) ((t *)(from + 5))
#define Q(t) ((t *)(to + 7))
    X(vld2q_u8(P(uint8_t)));
    X(vld3q_u8(P(uint8_t)));
    X(vld4q_u16(P(uint16_t)));
    X(vld3_f32(P(float)));
    X(vld2_u64(P(uint64_t)));
    X(vld1q_u8_x4(P(uint8_t)));
    X(vld1_s16_x3(P(int16_t)));
    X(vld2q_dup_f64(P(double)));
    X(vld3_dup_u8(P(uint8_t)));
    X(vld4q_lane_u32(P(uint32_t), vld4q_u32(P(uint32_t)), 2));
    X(vld2_lane_u8(P(uint8_t), vld2_u8(P(uint8_t)), 7));
    vst2q_u8(Q(uint8_t), vld2q_u8(P(uint8_t) + 1));
    show(to, 96);
    vst3q_u16(Q(uint16_t), vld1q_u16_x3(P(uint16_t)));
    show(to, 96);
    vst4_f32(Q(float), vld1_f32_x4(P(float)));
    show(to, 96);
    vst1q_s64_x2(Q(int64_t), vld1q_s64_x2(P(int64_t)));
    show(to, 96);
    vst2_u64(Q(uint64_t), vld1_u64_x2(P(uint64_t)));
    show(to, 96);
    vst3q_lane_u16(Q(uint16_t), vld3q_u16(P(uint16_t)), 6);
    show(to, 96);
}

void a_run(long long k) {
    seed = 77 * k + 5;
    uint8x16_t a = bytes(), b = bytes();
    of_bytes(a, b);
    of_integers(a, b);
    of_floats(floats(), floats(), doubles(), doubles());
    of_memory();
}

void b_run(long long k) {
}
