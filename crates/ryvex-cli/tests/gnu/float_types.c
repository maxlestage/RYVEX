/* The types of TS 18661-3, which GCC has as words since its version 7, with
   the functions of glibc on them, and what its headers do for a recent GCC. */
#define _GNU_SOURCE 1
#include <complex.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tgmath.h>
#include <wchar.h>

int main(void) {
    char text[80];
    volatile _Float128 x = 2;
    strfromf128(text, 80, "%.30g", sqrtf128(x)), puts(text);
    volatile _Float64x y = 2;
    _Float32 f = 1.5f32;
    _Float64 d = 2.5f64;
    _Float32x e = 3.5f32x;
    printf("%Lg %g %g %g\n", (long double)sqrtf64x(y), (double)f, (double)d, (double)e);
    printf("%d %d %d\n", isnan(x), isinf(x), signbit(x) != 0);
    printf("%d %d\n", fpclassify(x) == FP_NORMAL, (int)isless(x, (_Float128)3));
    printf("%d %d %d\n", _Generic(f, _Float32: 2, default: 1), _Generic(d, _Float64: 2, default: 3), (int)sizeof y);
    _Complex _Float128 c = x + 1.0fi * x;
    strfromf128(text, 80, "%.30g", cabsf128(c)), puts(text);
    strfromf128(text, 80, "%.20g", HUGE_VAL_F128), puts(text);
    strfromf128(text, 80, "%.20g", fabsf128(-x) + __builtin_copysignf128(1, -x)), puts(text);
    strfromf128(text, 80, "%.30g", strtof128("0.1", 0)), puts(text);
    printf("%g %d\n", __builtin_sqrtf64(4) + __builtin_inff32() * 0 == 2, __builtin_isnan(__builtin_nanf64x("")));
    printf("%d %d\n", iseqsig(d, 2.5), issignaling(d));
    float g = 2;
    strfromf128(text, 80, "%.30g", pow(x, 0.5) + fmax(x, 1) + creal(csqrt(-c))), puts(text);
    printf("%d %d\n", (int)sizeof(sqrt(x)), (int)sizeof(fabs(c)));
    printf("%d %.9g %.9g\n", (int)sizeof(sqrt(g)), sqrt(g), (double)pow(g, 0.5));
    return 0;
}
