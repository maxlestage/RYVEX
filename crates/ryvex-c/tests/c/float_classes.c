/* The builtins that tell the class of a float, which the headers of the C
   library give as the macros of C99: fpclassify, signbit, isnan, isinf
   (with its sign, as glibc gives it), isfinite, isnormal, and the
   comparisons that raise no exception, for float, double and long double,
   of values the compiler does not know and of constants, in constant
   expressions too. Each operand is evaluated once. Needs no C library;
   math_macros.c is the same program with the macros of <math.h>. */
#include <float.h>
#include "free.h"

#ifndef signbit
enum { FP_NAN, FP_INFINITE, FP_ZERO, FP_SUBNORMAL, FP_NORMAL };
#define INFINITY __builtin_inff()
#define NAN __builtin_nanf("")
#define fpclassify(x) __builtin_fpclassify(FP_NAN, FP_INFINITE, FP_NORMAL, FP_SUBNORMAL, FP_ZERO, x)
#define signbit(x) __builtin_signbit(x)
#define isnan(x) __builtin_isnan(x)
#define isinf(x) __builtin_isinf_sign(x)
#define isfinite(x) __builtin_isfinite(x)
#define isnormal(x) __builtin_isnormal(x)
#define isgreater(x, y) __builtin_isgreater(x, y)
#define isgreaterequal(x, y) __builtin_isgreaterequal(x, y)
#define isless(x, y) __builtin_isless(x, y)
#define islessequal(x, y) __builtin_islessequal(x, y)
#define islessgreater(x, y) __builtin_islessgreater(x, y)
#define isunordered(x, y) __builtin_isunordered(x, y)
#endif

static volatile float fs[] = {
    0.0f, -0.0f, 1.0f, -1.5f, FLT_MIN, -FLT_MIN, FLT_MIN / 2, -FLT_MIN / 4, FLT_MAX, INFINITY, -INFINITY, NAN, -NAN,
};
static volatile double ds[] = {
    0.0, -0.0, 1.0, -1.5, DBL_MIN, -DBL_MIN, DBL_MIN / 2, -DBL_MIN / 4, DBL_MAX, INFINITY, -INFINITY, NAN, -NAN,
};
/* clang calls functions of the compiler for a `long double` of 128 bits on
   RISC-V 32, where there is no such library to run this program with. */
#if defined __riscv && __riscv_xlen == 32
typedef double widest;
#define LEAST DBL_MIN
#define MOST DBL_MAX
#else
typedef long double widest;
#define LEAST LDBL_MIN
#define MOST LDBL_MAX
#endif
static volatile widest ls[] = {
    0.0L, -0.0L, 1.0L, -1.5L, LEAST, -LEAST, LEAST / 2, -LEAST / 4, MOST, INFINITY, -INFINITY, NAN, -NAN,
};
enum { COUNT = sizeof(ds) / sizeof(ds[0]) };

/* 1 with the builtins of clang; any number but 0 in C, and with GCC. */
#if defined __GNUC__ && !defined __clang__
#define SIGN(x) (signbit(x) != 0)
#else
#define SIGN(x) signbit(x)
#endif
#define CLASS(x) \
    (fpclassify(x) == FP_NAN ? 'n' \
     : fpclassify(x) == FP_INFINITE ? 'i' \
     : fpclassify(x) == FP_NORMAL ? '1' \
     : fpclassify(x) == FP_SUBNORMAL ? 's' : '0')
#define TELL(x) \
    do { \
        put_char(CLASS(x)); \
        put_long(SIGN(x)); \
        put_char(' '); \
        put_long(isnan(x) * 1000 + isfinite(x) * 100 + isnormal(x) * 10); \
        put_long(isinf(x)); \
        put_char(' '); \
    } while (0)

/* Constant expressions, but with a header that has functions for them. */
#ifndef NOT_CONSTANT
static const int folded[] = {
    signbit(-1.0) != 0, signbit(0.0f) != 0, signbit(-0.0L) != 0, isnan(1.0), isinf(1.0) != 0, isfinite(DBL_MAX),
    isnormal(DBL_MIN / 2), fpclassify(0.0) == FP_ZERO, fpclassify(1.0f) == FP_NORMAL,
};
_Static_assert(signbit(-2.5), "a constant");
#else
static const int folded[] = { 1, 0, 1, 0, 0, 1, 0, 1, 1 };
#endif

static int reads;
static double next(double x) {
    reads++;
    return x;
}

int main(void) {
    for (int i = 0; i < COUNT; i++) {
        TELL(fs[i]);
        TELL(ds[i]);
        TELL(ls[i]);
        put_char('\n');
    }
    for (unsigned i = 0; i < sizeof folded / sizeof *folded; i++) put_long(folded[i]);
    put_char('\n');
    for (int i = 0; i < COUNT; i++) {
        for (int j = 0; j < COUNT; j++) {
            double x = ds[i], y = ds[j];
            float g = fs[j];
            put_hex((unsigned long)(isgreater(x, y) << 5 | isgreaterequal(x, y) << 4 | isless(x, y) << 3
                                    | islessequal(x, y) << 2 | islessgreater(x, y) << 1 | isunordered(x, y)));
            put_hex((unsigned long)(isgreater(x, g) << 2 | isless(g, x) << 1 | islessgreater(g, fs[i])));
        }
        put_char('\n');
    }
    int n = isgreater(next(2.0), next(1.0)) + isless(next(1.0), next(2.0)) + islessgreater(next(1.0), next(1.0));
    n += SIGN(next(-1.0));
    n += isnan(next(1.0)) + isfinite(next(1.0)) + isnormal(next(1.0)) + (fpclassify(next(1.0)) == FP_NORMAL);
    put_long(n * 100 + reads);
    put_char('\n');
    /* Signaling NaNs, by their bits: to compute with one makes it quiet. */
    static const union { double d; unsigned long long bits; } nans[] = {
        {__builtin_nans("")}, {__builtin_nans("0x12")}, {-__builtin_nans("9")},
    };
    for (unsigned i = 0; i < sizeof nans / sizeof *nans; i++) {
        put_hex((unsigned long)(nans[i].bits >> 32));
        put_hex((unsigned long)(nans[i].bits & 0xffffffff));
    }
    static const union { float f; unsigned bits; } singles[] = {{__builtin_nansf("")}, {.f = __builtin_nansf("5")}};
    static const float single = __builtin_nansf("");
    union { float f; unsigned bits; } local = {.f = __builtin_nansf("7")};
    float quiet = __builtin_nansf("") + 1;
    put_hex(singles[0].bits);
    put_hex(singles[1].bits);
    put_hex(local.bits);
    put_hex(*(const unsigned *)&single);
    put_long(isnan(quiet) + isnan(__builtin_nansf("")));
    static const long double big = __builtin_nansl("1");
    put_long(isnan(big) != 0);
    put_char('\n');
    flush();
    return 0;
}
