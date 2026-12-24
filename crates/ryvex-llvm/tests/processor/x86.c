// The functions of <immintrin.h> that clang has an intrinsic of the
// processor for, on numbers of every kind: what each gives is printed.
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t seed = 0x9e3779b97f4a7c15u;

static uint64_t next(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

static void show(const char *name, const void *p, int n) {
    const unsigned char *b = p;
    printf("%s ", name);
    for (int i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

typedef union {
    __m256i y;
    __m256 ps;
    __m256d pd;
    __m128i x[2];
    __m128 xs[2];
    __m128d xd[2];
    float f[8];
    double d[4];
    uint64_t q[4];
    uint32_t i[8];
} Any;

static Any bits(void) {
    Any a;
    for (int i = 0; i < 4; i++)
        a.q[i] = next();
    return a;
}

// Floats that conversions and estimates have a use for.
static Any floats(void) {
    Any a;
    for (int i = 0; i < 8; i++)
        a.f[i] = (float)((int64_t)next() >> 40) / 256.0f + 0.25f;
    return a;
}

static Any doubles(void) {
    Any a;
    for (int i = 0; i < 4; i++)
        a.d[i] = (double)((int64_t)next() >> 34) / 256.0 + 0.25;
    return a;
}

#define X(e)                                                                                                           \
    do {                                                                                                               \
        __m128i r = (e);                                                                                               \
        show(#e, &r, 16);                                                                                              \
    } while (0)
#define PS(e) X(_mm_castps_si128(e))
#define PD(e) X(_mm_castpd_si128(e))
#define Y(e)                                                                                                           \
    do {                                                                                                               \
        __m256i r = (e);                                                                                               \
        show(#e, &r, 32);                                                                                              \
    } while (0)
#define YS(e) Y(_mm256_castps_si256(e))
#define YD(e) Y(_mm256_castpd_si256(e))
#define N(e) printf("%s %llx\n", #e, (unsigned long long)(e))

__attribute__((noinline)) static void integers(__m128i a, __m128i b, __m128i few) {
    X(_mm_packs_epi32(a, b));
    X(_mm_packs_epi16(a, b));
    X(_mm_packus_epi16(a, b));
    X(_mm_avg_epu8(a, b));
    X(_mm_avg_epu16(a, b));
    X(_mm_madd_epi16(a, b));
    X(_mm_mulhi_epi16(a, b));
    X(_mm_mulhi_epu16(a, b));
    X(_mm_sad_epu8(a, b));
    X(_mm_sll_epi16(a, few));
    X(_mm_sll_epi32(a, few));
    X(_mm_sll_epi64(a, few));
    X(_mm_srl_epi16(a, few));
    X(_mm_srl_epi32(a, few));
    X(_mm_srl_epi64(a, few));
    X(_mm_sra_epi16(a, few));
    X(_mm_sra_epi32(a, few));
    X(_mm_slli_epi16(a, 3));
    X(_mm_srli_epi64(a, _mm_cvtsi128_si32(few)));
    X(_mm_srai_epi32(a, _mm_cvtsi128_si32(few)));
    X(_mm_srai_epi16(a, 200));
    X(_mm_adds_epi8(a, b));
    X(_mm_subs_epu16(a, b));
    N(_mm_movemask_epi8(a));
    N(_mm_movemask_ps(_mm_castsi128_ps(a)));
    X(_mm_maddubs_epi16(a, b));
    X(_mm_mulhrs_epi16(a, b));
    X(_mm_shuffle_epi8(a, b));
    X(_mm_sign_epi8(a, b));
    X(_mm_sign_epi16(a, b));
    X(_mm_sign_epi32(a, b));
    X(_mm_hadd_epi16(a, b));
    X(_mm_hadds_epi16(a, b));
    X(_mm_hsub_epi32(a, b));
    PS(_mm_hadd_ps(_mm_cvtepi32_ps(a), _mm_cvtepi32_ps(b)));
    PD(_mm_addsub_pd(_mm_cvtepi32_pd(a), _mm_cvtepi32_pd(b)));
}

__attribute__((noinline)) static void singles(__m128 a, __m128 b, __m128 bad) {
    PS(_mm_min_ps(a, b));
    PS(_mm_max_ps(a, bad));
    PS(_mm_min_ss(bad, b));
    PS(_mm_max_ss(a, b));
    PS(_mm_cmpunord_ps(a, bad));
    PS(_mm_cmpnlt_ss(a, bad));
    PS(_mm_rcp_ss(a));
    PS(_mm_rsqrt_ss(_mm_mul_ps(a, a)));
    N(_mm_cvtss_si32(a));
    N(_mm_cvttss_si32(b));
    N(_mm_cvtss_si64(b));
    N(_mm_cvttss_si64(a));
    X(_mm_cvtps_epi32(a));
    X(_mm_cvttps_epi32(bad));
    N(_mm_comieq_ss(a, a));
    N(_mm_comieq_ss(a, bad));
    N(_mm_comineq_ss(bad, bad));
    N(_mm_comilt_ss(a, b));
    N(_mm_comige_ss(a, b));
    N(_mm_ucomigt_ss(a, b));
    N(_mm_ucomile_ss(a, bad));
}

__attribute__((noinline)) static void pairs(__m128d a, __m128d b) {
    PD(_mm_min_pd(a, b));
    PD(_mm_max_pd(a, b));
    PD(_mm_min_sd(a, b));
    PD(_mm_max_sd(b, a));
    PD(_mm_cmplt_pd(a, b));
    PD(_mm_cmpeq_sd(a, a));
    PS(_mm_cvtpd_ps(a));
    PS(_mm_cvtsd_ss(_mm_castpd_ps(b), a));
    X(_mm_cvtpd_epi32(a));
    X(_mm_cvttpd_epi32(a));
    N(_mm_cvtsd_si32(a));
    N(_mm_cvtsd_si64(b));
    N(_mm_cvttsd_si32(b));
    N(_mm_cvttsd_si64(a));
    N(_mm_comilt_sd(a, b));
    N(_mm_ucomineq_sd(a, b));
    N(_mm_movemask_pd(a));
}

__attribute__((noinline)) static void fences(char *p) {
    _mm_mfence();
    _mm_lfence();
    _mm_sfence();
    _mm_pause();
    _mm_clflush(p);
    unsigned was = _mm_getcsr();
    _mm_setcsr(was);
    N(_mm_getcsr() == was);
    unsigned long long t = __rdtsc();
    N(__rdtsc() - t < 1ull << 40);
    unsigned long long sum;
    N(_addcarry_u64(1, ~0ull, seed, &sum));
    N(sum);
    N(_subborrow_u64(1, 5, 5, &sum));
    N(sum);
    unsigned low;
    N(_addcarry_u32(0, 7, 8, &low));
    N(low);
    _mm_maskmoveu_si128(_mm_set1_epi8(0x41), _mm_set_epi8(0, -1, 0, -1, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, -1), p);
    show("masked", p, 16);
}

#ifdef __AVX2__
__attribute__((noinline)) static void more(__m128i a, __m128i b, __m128 f, __m128 g, __m128d d) {
    X(_mm_packus_epi32(a, b));
    X(_mm_mpsadbw_epu8(a, b, 5));
    X(_mm_minpos_epu16(a));
    X(_mm_blendv_epi8(a, b, _mm_shuffle_epi32(a, 27)));
    PS(_mm_blendv_ps(f, g, _mm_castsi128_ps(a)));
    PD(_mm_blendv_pd(d, _mm_castps_pd(g), _mm_castsi128_pd(b)));
    PS(_mm_fmaddsub_ps(f, g, g));
    PS(_mm_round_ps(f, 9));
    PS(_mm_round_ss(f, g, 10));
    PD(_mm_round_pd(d, 11));
    PS(_mm_dp_ps(f, g, 0x71));
    PS(_mm_insert_ps(f, g, 0x9c));
    N(_mm_testz_si128(a, b));
    N(_mm_testc_si128(a, a));
    N(_mm_testnzc_si128(a, b));
    N(_mm_testz_ps(f, g));
    X(_mm_cmpistrm(a, b, 0x44));
    N(_mm_cmpistri(a, b, 0x0c));
    N(_mm_cmpestri(a, 9, b, 14, 0x18));
    X(_mm_cmpestrm(a, 5, b, 16, 0x40));
    N(_mm_cmpestrc(a, 9, b, 14, 0x18));
    N(_mm_cmpistrz(a, b, 0));
    N(_mm_crc32_u8(7, 200));
    N(_mm_crc32_u16(7, 0xabcd));
    N(_mm_crc32_u32(7, _mm_cvtsi128_si32(a)));
    N(_mm_crc32_u64(7, _mm_cvtsi128_si64(b)));
    X(_mm_aesenc_si128(a, b));
    X(_mm_aesenclast_si128(a, b));
    X(_mm_aesdec_si128(a, b));
    X(_mm_aesdeclast_si128(a, b));
    X(_mm_aesimc_si128(a));
    X(_mm_aeskeygenassist_si128(a, 0x1b));
    X(_mm_clmulepi64_si128(a, b, 0x10));
    X(_mm_clmulepi64_si128(a, b, 0x01));
    X(_mm_cvtps_ph(f, 0));
    PS(_mm_cvtph_ps(b));
    PS(_mm_permutevar_ps(f, a));
    PD(_mm_permutevar_pd(d, b));
    unsigned long long x = _mm_cvtsi128_si64(a), y = _mm_cvtsi128_si64(b);
    N(_pext_u32(x, y));
    N(_pdep_u32(x, y));
    N(_pext_u64(x, y));
    N(_pdep_u64(x, y));
    N(_bzhi_u32(x, 13));
    N(_bzhi_u64(x, 44));
    N(_bextr_u32(x, 5, 9));
    N(_bextr_u64(x, 21, 30));
    N(_xgetbv(0) & 7);
}

__attribute__((noinline)) static void wide(__m256i a, __m256i b, __m256 f, __m256 g, __m256d d, __m256d e) {
    __m128i few = _mm_cvtsi32_si128(5);
    Y(_mm256_packs_epi32(a, b));
    Y(_mm256_packs_epi16(a, b));
    Y(_mm256_packus_epi32(a, b));
    Y(_mm256_packus_epi16(a, b));
    Y(_mm256_avg_epu8(a, b));
    Y(_mm256_madd_epi16(a, b));
    Y(_mm256_maddubs_epi16(a, b));
    Y(_mm256_mulhrs_epi16(a, b));
    Y(_mm256_mulhi_epi16(a, b));
    Y(_mm256_mulhi_epu16(a, b));
    Y(_mm256_sad_epu8(a, b));
    Y(_mm256_mpsadbw_epu8(a, b, 0x15));
    Y(_mm256_shuffle_epi8(a, b));
    Y(_mm256_sign_epi8(a, b));
    Y(_mm256_sign_epi32(a, b));
    Y(_mm256_sll_epi16(a, few));
    Y(_mm256_srl_epi32(a, few));
    Y(_mm256_sra_epi16(a, few));
    Y(_mm256_srai_epi32(a, _mm_cvtsi128_si32(few)));
    Y(_mm256_slli_epi64(a, 65));
    Y(_mm256_sllv_epi32(a, _mm256_srli_epi32(b, 26)));
    Y(_mm256_srlv_epi64(a, _mm256_srli_epi64(b, 57)));
    Y(_mm256_srav_epi32(a, _mm256_srli_epi32(b, 26)));
    X(_mm_srlv_epi32(_mm256_castsi256_si128(a), few));
    Y(_mm256_permutevar8x32_epi32(a, b));
    YS(_mm256_permutevar8x32_ps(f, a));
    YS(_mm256_permutevar_ps(f, a));
    YD(_mm256_permutevar_pd(d, a));
    N(_mm256_movemask_epi8(a));
    N(_mm256_movemask_ps(f));
    YS(_mm256_min_ps(f, g));
    YS(_mm256_max_ps(f, g));
    YD(_mm256_min_pd(d, e));
    YD(_mm256_max_pd(d, e));
    YS(_mm256_cmp_ps(f, g, _CMP_NGE_UQ));
    YD(_mm256_cmp_pd(d, e, _CMP_LT_OQ));
    YS(_mm256_round_ps(f, 8));
    YD(_mm256_round_pd(d, 10));
    YS(_mm256_dp_ps(f, g, 0xf1));
    Y(_mm256_cvtps_epi32(f));
    Y(_mm256_cvttps_epi32(g));
    X(_mm256_cvtpd_epi32(d));
    X(_mm256_cvttpd_epi32(e));
    X(_mm256_cvtps_ph(f, 0));
    YS(_mm256_hadd_ps(f, g));
    Y(_mm256_hadd_epi32(a, b));
    YD(_mm256_addsub_pd(d, e));
    YD(_mm256_fmaddsub_pd(d, e, d));
    YS(_mm256_blendv_ps(f, g, _mm256_castsi256_ps(b)));
    Y(_mm256_blendv_epi8(a, b, _mm256_shuffle_epi32(a, 27)));
    N(_mm256_testz_si256(a, b));
    N(_mm256_testc_si256(a, a));
    N(_mm256_testnzc_ps(f, g));
    Any table[2] = {bits(), bits()}, to = bits();
    __m256i at = _mm256_srli_epi32(a, 30);
    Y(_mm256_i32gather_epi32((int *)table, at, 4));
    Y(_mm256_mask_i32gather_epi32(b, (int *)table, at, a, 8));
    Y(_mm256_i32gather_epi64((long long *)table, _mm256_castsi256_si128(at), 8));
    X(_mm256_i64gather_epi32((int *)table, _mm256_srli_epi64(a, 61), 4));
    YD(_mm256_i32gather_pd((double *)table, _mm256_castsi256_si128(at), 8));
    PS(_mm_mask_i32gather_ps(_mm256_castps256_ps128(f), (float *)table, _mm256_castsi256_si128(at),
                             _mm256_castps256_ps128(g), 4));
    Y(_mm256_maskload_epi32((int *)table, b));
    YD(_mm256_maskload_pd((double *)table, a));
    _mm256_maskstore_epi32((int *)&to, a, b);
    show("maskstore", &to, 32);
    _mm_maskstore_pd((double *)&to, _mm256_castsi256_si128(b), _mm256_castpd256_pd128(d));
    show("maskstore", &to, 32);
    Y(_mm256_lddqu_si256((const __m256i *)((const char *)table + 3)));
    _mm256_zeroupper();
}
#endif

int main(void) {
    char place[64] = {0};
    fences(place);
    for (int turn = 0; turn < 12; turn++) {
        Any a = bits(), b = bits(), f = floats(), g = floats(), d = doubles(), e = doubles();
        Any bad = f;
        bad.i[turn & 3] = 0x7fc00000;
        bad.f[(turn + 1) & 3] = 1e30f;
        if (turn == 3)
            b.x[0] = _mm_andnot_si128(a.x[0], b.x[0]);
        if (turn == 4)
            memset((char *)&a + 7, 0, 3);
        integers(a.x[0], b.x[0], _mm_cvtsi32_si128(turn * 3));
        singles(f.xs[0], g.xs[0], bad.xs[0]);
        pairs(d.xd[0], e.xd[0]);
#ifdef __AVX2__
        more(a.x[0], b.x[0], f.xs[0], g.xs[0], d.xd[0]);
        wide(a.y, b.y, f.ps, g.ps, d.pd, e.pd);
#endif
    }
    return 0;
}
