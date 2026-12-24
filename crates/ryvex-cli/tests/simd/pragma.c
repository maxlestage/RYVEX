/* Vector code after `#pragma GCC target`, as programs that pick it when they
 * run have it. No option gives the extensions. */
#include <immintrin.h>
#include <stdio.h>

#ifdef __AVX2__
#error "AVX2 before the pragma"
#endif

#pragma GCC push_options
#pragma GCC target("avx2")
#pragma GCC target("bmi", "bmi2,fma")
#if !defined __AVX2__ || !defined __AVX__ || !defined __BMI2__ || !defined __FMA__
#error "no macro of AVX2, BMI2 or FMA after the pragma"
#endif

typedef int v8 __attribute__((vector_size(32)));

static inline __attribute__((always_inline)) __m256i twice(__m256i a) { return _mm256_add_epi32(a, a); }

static long sum(const int *p, int n)
{
    __m256i all = _mm256_setzero_si256();
    for (int i = 0; i + 8 <= n; i += 8)
        all = _mm256_add_epi32(all, twice(_mm256_loadu_si256((const __m256i *)(p + i))));
    int out[8];
    _mm256_storeu_si256((__m256i *)out, all);
    long s = 0;
    for (int i = 0; i < 8; i++)
        s += out[i];
    return s;
}

/* With one more of its own. */
__attribute__((target("lzcnt"))) static unsigned bits(unsigned a) { return _pext_u32(a, 0xf0f0) + _lzcnt_u32(a); }

/* The strings of a `_Pragma` too, from a macro. */
#define START(text) _Pragma("GCC push_options") _Pragma(text)
#define STOP _Pragma("GCC pop_options")
START("GCC target(\"no-avx\")")
#if defined __AVX__ || defined __AVX2__ || !defined __BMI2__
#error "the macros of no-avx"
#endif
static int four(__m128i a) { return _mm_extract_epi16(a, 1); }
STOP
#ifndef __AVX2__
#error "AVX2 was not given back"
#endif
static double fused(double a, double b) { return _mm_cvtsd_f64(_mm_fmadd_sd(_mm_set_sd(a), _mm_set_sd(b), _mm_set_sd(1))); }
#pragma GCC pop_options

#if defined __AVX__ || defined __BMI2__ || defined __FMA__
#error "macros after pop_options"
#endif

#pragma GCC target "sse4.2,crc32"
static unsigned crc(unsigned a) { return _mm_crc32_u32(a, 7); }
#pragma GCC reset_options
#ifdef __SSE4_2__
#error "SSE4.2 after reset_options"
#endif

/* Left, as by GCC: nothing was saved, and these are not written well. */
#pragma GCC pop_options
#pragma GCC target avx2
#pragma GCC target()
#ifdef __AVX2__
#error "a pragma without a string"
#endif

int plain(int a) { return a + 1; }

int main(void)
{
    int v[32];
    for (int i = 0; i < 32; i++)
        v[i] = i * i - 7;
    printf("%ld %u %u %d %g %u %d\n", sum(v, 32), bits(0x1234567u), bits(3), four(_mm_set_epi32(1, 2, 3, 0x50004)), fused(3, 5),
           crc(99), plain(4));
    return 0;
}
