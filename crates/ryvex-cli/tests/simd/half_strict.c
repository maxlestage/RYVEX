/* The conversions of one float to 16 bits and back by F16C, which converts
   the four floats of a register: where the exceptions of floats are read, the
   three that the program does not convert raise none. Built with -mf16c;
   prints how many checks failed. */
#include <fenv.h>
#include <immintrin.h>
#include <stdio.h>

#pragma STDC FENV_ACCESS ON

__attribute__((noinline)) _Float16 narrow(__m128 v) { return (_Float16)v[0]; }
__attribute__((noinline)) float widen(__m128i v) { return *(_Float16 *)&v; }
__attribute__((noinline)) float widen_low(int bits) {
    union { unsigned short b; _Float16 h; } u = { (unsigned short)bits };
    return u.h;
}

static int errors;

static void expect(const char *what, float got, float wanted, int exceptions) {
    int raised = fetestexcept(FE_ALL_EXCEPT);
    if (got == wanted && raised == exceptions) return;
    errors++;
    printf("%s: %a (%x), not %a (%x)\n", what, got, raised, wanted, exceptions);
}

int main(void) {
    /* Signalling NaNs, numbers too large, too small, not exact. */
    static const unsigned others[] = { 0x7f800001, 0x7149f2ca, 0x00000001, 0x3f800001 };
    static const unsigned short halves[] = { 0x7c01, 0xfd55, 1, 0x3c01 };
    for (int i = 0; i < 4; i++) {
        int o = (int)others[i], h = halves[i] << 16 | halves[i];
        __m128 v = _mm_castsi128_ps(_mm_set_epi32(o, o, o, 0x3fc00000));
        feclearexcept(FE_ALL_EXCEPT);
        _Float16 n = narrow(v);
        expect("narrow", n, 1.5f, 0);
        v = _mm_castsi128_ps(_mm_set_epi32(o, o, o, 0x3f800001));
        feclearexcept(FE_ALL_EXCEPT);
        n = narrow(v);
        expect("narrow, not exact", n, 1, FE_INEXACT);
        __m128i w = _mm_set_epi32(h, h, h, halves[i] << 16 | 0x3e00);
        feclearexcept(FE_ALL_EXCEPT);
        float f = widen(w);
        expect("widen", f, 1.5f, 0);
        feclearexcept(FE_ALL_EXCEPT);
        f = widen_low(h & ~0xffff | 0x3e00);
        expect("widen of the low bits", f, 1.5f, 0);
    }
    printf("%d errors\n", errors);
    return errors != 0;
}
