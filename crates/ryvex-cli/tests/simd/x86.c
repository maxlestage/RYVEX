/* What programs do with the headers of the vectors of x86 besides calling
   the functions one by one: it checks itself. */
#include <x86intrin.h>
#include <cpuid.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int bad;
#define CHECK(x) ((x) ? 0 : (bad++, printf("line %d: %s\n", __LINE__, #x)))

static int equal(__m128i a, __m128i b) { return _mm_movemask_epi8(_mm_cmpeq_epi8(a, b)) == 0xffff; }

/* A count that is a constant once the function is inlined, or not. */
static inline __attribute__((always_inline)) __m128i turned(__m128i x, const int n) {
    return _mm_or_si128(_mm_slli_epi32(x, n), _mm_srli_epi32(x, 32 - n));
}
/* An operand that must be a constant, and is one once the function is
   inlined: at -O0 it is refused, as gcc does (clang does it always). */
#if defined __OPTIMIZE__ && !defined __clang__
static inline __attribute__((always_inline)) __m128i moved(__m128i x, const int n) { return _mm_srli_si128(x, n); }
/* Vectors of 32 bytes, whose lanes are in two halves, in a loop: the function
   has more bytes of variables than what else is inlined in loops. */
static inline __attribute__((always_inline, target("avx2"))) __m256i lanes(__m256i a, __m256i b, const int n) {
    __m256i c = _mm256_blend_epi32(a, b, n), d = _mm256_add_epi32(c, b);
    d = _mm256_insert_epi32(d, _mm256_extract_epi32(a, n), 7 - n);
    d = _mm256_insert_epi8(d, _mm256_extract_epi8(b, 31 - n), 16 + n);
    return _mm256_insert_epi16(d, _mm256_extract_epi16(a, n + 6), n >> 2);
}
static inline __attribute__((always_inline, target("avx2"))) __m128i gathered(const int *p, __m128i i, const int by) {
    return _mm_i32gather_epi32(p, i, by);
}
__attribute__((target("avx2"), noinline)) static int in_a_loop(const int *p, int count) {
    int bad = 0;
    for (int k = 0; k < count; k++) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(p + k)), b = _mm256_loadu_si256((const __m256i *)(p + 8 - k));
        int x[8], y[8], z[8];
        _mm256_storeu_si256((__m256i *)x, a);
        _mm256_storeu_si256((__m256i *)y, b);
        _mm256_storeu_si256((__m256i *)z, lanes(a, b, 5));
        int t[8];
        for (int i = 0; i < 8; i++) t[i] = (5 >> i & 1 ? y[i] : x[i]) + y[i];
        t[2] = x[5];
        ((char *)t)[21] = ((char *)y)[26];
        ((short *)t)[1] = ((short *)x)[11];
        bad += memcmp(t, z, 32) != 0;
        _mm_storeu_si128((__m128i *)z, gathered(p, _mm_setr_epi32(0, 4, 8, 2 * k), 2));
        bad += z[0] != p[0] || z[1] != p[2] || z[2] != p[4] || z[3] != p[k];
    }
    return bad;
}
#endif

/* Memory of any type, aligned or not. */
__attribute__((noinline)) static uint32_t alias(uint32_t *p, __m128i *q) {
    p[1] = 5;
    *q = _mm_add_epi32(*q, _mm_set1_epi32(1));
    return p[1];
}
__attribute__((noinline)) static __m128i unaligned(const void *p) { return *(const __m128i_u *)p; }
struct __attribute__((packed)) apart { char c; __m128i_u v; };

typedef union { __m128i v; __m128 f; int32_t i[4]; uint8_t b[16]; } any;
struct pair { __m128d d; __m128i i; };
__attribute__((noinline)) static struct pair both(struct pair a, __m128 more) {
    a.d = _mm_add_pd(a.d, _mm_cvtps_pd(more));
    a.i = _mm_xor_si128(a.i, _mm_castps_si128(more));
    return a;
}

static const __m128i table[2] = {{1, 2}, {-1, 0x7fffffffffffffff}};
static const __m128 ones = {1, 1, 1, 1};

__attribute__((target("avx2"), noinline)) static int with_avx2(const int *p) {
    __m256i v = _mm256_loadu_si256((const __m256i *)p);
    v = _mm256_add_epi32(v, _mm256_set1_epi32(3));
    __m128i s = _mm_add_epi32(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, _MM_SHUFFLE(1, 0, 3, 2)));
    s = _mm_add_epi32(s, _mm_shuffle_epi32(s, 1));
    return _mm_cvtsi128_si32(s);
}
__attribute__((target("ssse3"))) static __m128i reversed(__m128i x) {
    return _mm_shuffle_epi8(x, _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
}
__attribute__((target("sse4.2,pclmul"))) static uint32_t crc(uint32_t c, const char *s) {
    while (*s) c = _mm_crc32_u8(c, (unsigned char)*s++);
    return c;
}

__attribute__((noinline)) static float quarter(volatile float x) { return x / 4; }

/* The registers that the system keeps: only code that may use XSAVE asks. */
__attribute__((target("xsave"))) static unsigned long long kept(void) { return _xgetbv(0); }

int main(void) {
    any a;
    for (int k = 0; k < 16; k++) a.b[k] = (uint8_t)(k * 17);

    CHECK(equal(turned(a.v, 8), _mm_or_si128(_mm_slli_epi32(a.v, 8), _mm_srli_epi32(a.v, 24))));
#if defined __OPTIMIZE__ && !defined __clang__
    CHECK(_mm_cvtsi128_si32(moved(a.v, 4)) == a.i[1]);
#endif
    /* A byte written as a negative `char`. */
    CHECK(equal(_mm_shuffle_epi32(a.v, (char)0x9c), _mm_shuffle_epi32(a.v, 0x9c)));

    _Alignas(16) uint32_t words[4] = {1, 2, 3, 4};
    CHECK(alias(words, (__m128i *)words) == 6);
    unsigned char bytes[40];
    for (int k = 0; k < 40; k++) bytes[k] = (unsigned char)k;
    CHECK(_mm_cvtsi128_si32(unaligned(bytes + 3)) == 0x06050403);
    struct apart in = {1, {2, 3}};
    in.v = _mm_add_epi64(in.v, in.v);
    CHECK(in.v[0] == 4 && in.v[1] == 6);

    struct pair two = both((struct pair){{1, 2}, {3, 4}}, _mm_set_ps(4, 3, 2.5f, 0.5f));
    CHECK(_mm_cvtsd_f64(two.d) == 1.5 && two.d[1] == 4.5);
    CHECK(two.i[0] == (3 ^ 0x402000003f000000));

    /* The operators of the vectors, and initializers. */
    __m128 f = _mm_set1_ps(3) * ones + ones;
    CHECK(_mm_movemask_ps(_mm_cmpeq_ps(f, _mm_set1_ps(4))) == 15);
    CHECK(equal(table[1] ^ table[1], _mm_setzero_si128()) && table[1][1] > table[0][1]);

    __m128 m0 = _mm_setr_ps(0, 1, 2, 3), m1 = _mm_setr_ps(4, 5, 6, 7), m2 = _mm_setr_ps(8, 9, 10, 11),
           m3 = _mm_setr_ps(12, 13, 14, 15);
    _MM_TRANSPOSE4_PS(m0, m1, m2, m3);
    CHECK(m0[1] == 4 && m1[0] == 1 && m2[3] == 14 && m3[2] == 11);

    /* The rounding of the processor, and the numbers it flushes. */
    volatile float x = 1.25f; /* two conversions, not one kept */
    unsigned csr = _mm_getcsr();
    _MM_SET_ROUNDING_MODE(_MM_ROUND_UP);
    CHECK(_MM_GET_ROUNDING_MODE() == _MM_ROUND_UP);
    CHECK(_mm_cvtss_si32(_mm_set_ss(x)) == 2);
    _mm_setcsr(csr);
    CHECK(_mm_cvtss_si32(_mm_set_ss(x)) == 1);
    _MM_SET_FLUSH_ZERO_MODE(_MM_FLUSH_ZERO_ON);
    CHECK(quarter(1.5e-38f) == 0);
    _MM_SET_FLUSH_ZERO_MODE(_MM_FLUSH_ZERO_OFF);
    CHECK(quarter(1.5e-38f) != 0);
    _mm_setcsr(csr);

    for (size_t align = 1; align <= 4096; align *= 4) {
        char *p = _mm_malloc(100, align);
        CHECK(p && (uintptr_t)p % align == 0);
        memset(p, 1, 100);
        _mm_free(p);
    }

    unsigned aux;
    unsigned long long t0 = __rdtsc(), t1 = __rdtscp(&aux);
    CHECK(t1 > t0);
    _mm_pause();
    _mm_prefetch((const char *)&a, _MM_HINT_T0);
    _mm_prefetch((const char *)&a, _MM_HINT_NTA);
    _mm_stream_si128(&a.v, _mm_set1_epi8(7));
    _mm_sfence();
    _mm_mfence();
    _mm_lfence();
    CHECK(a.b[15] == 7);

    /* What this processor has, asked before it is used. */
    unsigned eax, ebx, ecx, edx;
    CHECK(__get_cpuid(1, &eax, &ebx, &ecx, &edx) && (edx & bit_SSE2));
    CHECK(__get_cpuid_max(0, &aux) >= 1);
    if (ecx & bit_SSSE3) {
        __m128i r = reversed(_mm_loadu_si128((const __m128i *)bytes));
        CHECK(((unsigned char *)&r)[0] == 15 && ((unsigned char *)&r)[15] == 0);
    }
    if (ecx & bit_SSE4_2) CHECK(~crc(~0u, "123456789") == 0xe3069283);
    int system = (ecx & bit_OSXSAVE) && (kept() & 6) == 6;
    if (system && __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) && (ebx & bit_AVX2)) {
#if defined __OPTIMIZE__ && !defined __clang__
        int numbers[16];
        for (int k = 0; k < 16; k++) numbers[k] = k * 0x01234567 - 0x09000000;
        CHECK(in_a_loop(numbers, 8) == 0);
#endif
        int eight[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        CHECK(with_avx2(eight) == 60);
    }

    printf("%d bad\n", bad);
    return 0;
}
