/* math.h for macOS: provided by RYVEX, for libSystem.

   On x86-64 the functions for long double are defined here over those for
   double: long double is double for RYVEX, and the functions of the library
   take the 80-bit type of that processor. On Apple Silicon the two types
   are the same, and the functions of the library are declared. */
#ifndef __RYVEX_MATH_H
#define __RYVEX_MATH_H

typedef float float_t;
typedef double double_t;

#define HUGE_VAL (__builtin_huge_val())
#define HUGE_VALF (__builtin_huge_valf())
#define HUGE_VALL ((long double)__builtin_huge_val())
#define INFINITY (__builtin_inff())
#define NAN (__builtin_nanf(""))

#define FP_NAN 1
#define FP_INFINITE 2
#define FP_ZERO 3
#define FP_NORMAL 4
#define FP_SUBNORMAL 5

#define FP_ILOGB0 (-2147483647 - 1)
#define FP_ILOGBNAN (-2147483647 - 1)

/* The library tells errors by floating-point exceptions. */
#define MATH_ERRNO 1
#define MATH_ERREXCEPT 2
#define math_errhandling MATH_ERREXCEPT

#define M_E 2.71828182845904523536
#define M_LOG2E 1.44269504088896340736
#define M_LOG10E 0.434294481903251827651
#define M_LN2 0.693147180559945309417
#define M_LN10 2.30258509299404568402
#define M_PI 3.14159265358979323846
#define M_PI_2 1.57079632679489661923
#define M_PI_4 0.785398163397448309616
#define M_1_PI 0.318309886183790671538
#define M_2_PI 0.636619772367581343076
#define M_2_SQRTPI 1.12837916709551257390
#define M_SQRT2 1.41421356237309504880
#define M_SQRT1_2 0.707106781186547524401

double acos(double);
double asin(double);
double atan(double);
double acosh(double);
double asinh(double);
double atanh(double);
double cos(double);
double sin(double);
double tan(double);
double cosh(double);
double sinh(double);
double tanh(double);
double exp(double);
double exp2(double);
double expm1(double);
double log(double);
double log10(double);
double log1p(double);
double log2(double);
double logb(double);
double cbrt(double);
double fabs(double);
double sqrt(double);
double erf(double);
double erfc(double);
double lgamma(double);
double tgamma(double);
double ceil(double);
double floor(double);
double nearbyint(double);
double rint(double);
double round(double);
double trunc(double);
double atan2(double, double);
double hypot(double, double);
double pow(double, double);
double fmod(double, double);
double remainder(double, double);
double copysign(double, double);
double nextafter(double, double);
double fdim(double, double);
double fmax(double, double);
double fmin(double, double);
double frexp(double, int *);
double ldexp(double, int);
double modf(double, double *);
double scalbn(double, int);
double scalbln(double, long);
int ilogb(double);
long lrint(double);
long long llrint(double);
long lround(double);
long long llround(double);
double remquo(double, double, int *);
double fma(double, double, double);
double nan(const char *);

float acosf(float);
float asinf(float);
float atanf(float);
float acoshf(float);
float asinhf(float);
float atanhf(float);
float cosf(float);
float sinf(float);
float tanf(float);
float coshf(float);
float sinhf(float);
float tanhf(float);
float expf(float);
float exp2f(float);
float expm1f(float);
float logf(float);
float log10f(float);
float log1pf(float);
float log2f(float);
float logbf(float);
float cbrtf(float);
float fabsf(float);
float sqrtf(float);
float erff(float);
float erfcf(float);
float lgammaf(float);
float tgammaf(float);
float ceilf(float);
float floorf(float);
float nearbyintf(float);
float rintf(float);
float roundf(float);
float truncf(float);
float atan2f(float, float);
float hypotf(float, float);
float powf(float, float);
float fmodf(float, float);
float remainderf(float, float);
float copysignf(float, float);
float nextafterf(float, float);
float fdimf(float, float);
float fmaxf(float, float);
float fminf(float, float);
float frexpf(float, int *);
float ldexpf(float, int);
float modff(float, float *);
float scalbnf(float, int);
float scalblnf(float, long);
int ilogbf(float);
long lrintf(float);
long long llrintf(float);
long lroundf(float);
long long llroundf(float);
float remquof(float, float, int *);
float fmaf(float, float, float);
float nanf(const char *);

#if defined __x86_64__
#define __RYVEX_LONG_1(name) \
    static inline long double name##l(long double x) { return name((double)x); }
#define __RYVEX_LONG_2(name) \
    static inline long double name##l(long double x, long double y) { return name((double)x, (double)y); }
__RYVEX_LONG_1(acos)
__RYVEX_LONG_1(asin)
__RYVEX_LONG_1(atan)
__RYVEX_LONG_1(acosh)
__RYVEX_LONG_1(asinh)
__RYVEX_LONG_1(atanh)
__RYVEX_LONG_1(cos)
__RYVEX_LONG_1(sin)
__RYVEX_LONG_1(tan)
__RYVEX_LONG_1(cosh)
__RYVEX_LONG_1(sinh)
__RYVEX_LONG_1(tanh)
__RYVEX_LONG_1(exp)
__RYVEX_LONG_1(exp2)
__RYVEX_LONG_1(expm1)
__RYVEX_LONG_1(log)
__RYVEX_LONG_1(log10)
__RYVEX_LONG_1(log1p)
__RYVEX_LONG_1(log2)
__RYVEX_LONG_1(logb)
__RYVEX_LONG_1(cbrt)
__RYVEX_LONG_1(fabs)
__RYVEX_LONG_1(sqrt)
__RYVEX_LONG_1(erf)
__RYVEX_LONG_1(erfc)
__RYVEX_LONG_1(lgamma)
__RYVEX_LONG_1(tgamma)
__RYVEX_LONG_1(ceil)
__RYVEX_LONG_1(floor)
__RYVEX_LONG_1(nearbyint)
__RYVEX_LONG_1(rint)
__RYVEX_LONG_1(round)
__RYVEX_LONG_1(trunc)
__RYVEX_LONG_2(atan2)
__RYVEX_LONG_2(hypot)
__RYVEX_LONG_2(pow)
__RYVEX_LONG_2(fmod)
__RYVEX_LONG_2(remainder)
__RYVEX_LONG_2(copysign)
__RYVEX_LONG_2(nextafter)
__RYVEX_LONG_2(fdim)
__RYVEX_LONG_2(fmax)
__RYVEX_LONG_2(fmin)
#undef __RYVEX_LONG_1
#undef __RYVEX_LONG_2

static inline long double frexpl(long double x, int *e) {
    return frexp((double)x, e);
}

static inline long double ldexpl(long double x, int n) {
    return ldexp((double)x, n);
}

static inline long double modfl(long double x, long double *whole) {
    double w, r = modf((double)x, &w);
    *whole = w;
    return r;
}

static inline long double scalbnl(long double x, int n) {
    return scalbn((double)x, n);
}

static inline long double scalblnl(long double x, long n) {
    return scalbln((double)x, n);
}

static inline int ilogbl(long double x) {
    return ilogb((double)x);
}

static inline long lrintl(long double x) {
    return lrint((double)x);
}

static inline long long llrintl(long double x) {
    return llrint((double)x);
}

static inline long lroundl(long double x) {
    return lround((double)x);
}

static inline long long llroundl(long double x) {
    return llround((double)x);
}

static inline long double remquol(long double x, long double y, int *quo) {
    return remquo((double)x, (double)y, quo);
}

static inline long double fmal(long double x, long double y, long double z) {
    return fma((double)x, (double)y, (double)z);
}

static inline long double nanl(const char *tag) {
    return nan(tag);
}

static inline long double nexttowardl(long double x, long double y) {
    return nextafter((double)x, (double)y);
}

/* The functions that take a long double beside another type. */
static inline double nexttoward(double x, long double y) {
    return nextafter(x, (double)y);
}

static inline float nexttowardf(float x, long double y) {
    if (__builtin_isnan(x) || __builtin_isnan(y)) return x + (float)y;
    if ((double)x == (double)y) return x;
    return nextafterf(x, (double)x < (double)y ? HUGE_VALF : -HUGE_VALF);
}
#else
long double acosl(long double);
long double asinl(long double);
long double atanl(long double);
long double acoshl(long double);
long double asinhl(long double);
long double atanhl(long double);
long double cosl(long double);
long double sinl(long double);
long double tanl(long double);
long double coshl(long double);
long double sinhl(long double);
long double tanhl(long double);
long double expl(long double);
long double exp2l(long double);
long double expm1l(long double);
long double logl(long double);
long double log10l(long double);
long double log1pl(long double);
long double log2l(long double);
long double logbl(long double);
long double cbrtl(long double);
long double fabsl(long double);
long double sqrtl(long double);
long double erfl(long double);
long double erfcl(long double);
long double lgammal(long double);
long double tgammal(long double);
long double ceill(long double);
long double floorl(long double);
long double nearbyintl(long double);
long double rintl(long double);
long double roundl(long double);
long double truncl(long double);
long double atan2l(long double, long double);
long double hypotl(long double, long double);
long double powl(long double, long double);
long double fmodl(long double, long double);
long double remainderl(long double, long double);
long double copysignl(long double, long double);
long double nextafterl(long double, long double);
long double fdiml(long double, long double);
long double fmaxl(long double, long double);
long double fminl(long double, long double);
long double frexpl(long double, int *);
long double ldexpl(long double, int);
long double modfl(long double, long double *);
long double scalbnl(long double, int);
long double scalblnl(long double, long);
int ilogbl(long double);
long lrintl(long double);
long long llrintl(long double);
long lroundl(long double);
long long llroundl(long double);
long double remquol(long double, long double, int *);
long double fmal(long double, long double, long double);
long double nanl(const char *);
double nexttoward(double, long double);
float nexttowardf(float, long double);
long double nexttowardl(long double, long double);
#endif

/* What a number is, read in its bits. */
static inline int __ryvex_fpclassify(double x) {
    union {
        double d;
        unsigned long long u;
    } v;
    v.d = x;
    v.u &= 0x7fffffffffffffffULL;
    if (v.u >> 52 == 0x7ff) return v.u == 0x7ff0000000000000ULL ? FP_INFINITE : FP_NAN;
    if (v.u >> 52 == 0) return v.u == 0 ? FP_ZERO : FP_SUBNORMAL;
    return FP_NORMAL;
}

static inline int __ryvex_fpclassifyf(float x) {
    union {
        float f;
        unsigned u;
    } v;
    v.f = x;
    v.u &= 0x7fffffffU;
    if (v.u >> 23 == 0xff) return v.u == 0x7f800000U ? FP_INFINITE : FP_NAN;
    if (v.u >> 23 == 0) return v.u == 0 ? FP_ZERO : FP_SUBNORMAL;
    return FP_NORMAL;
}

static inline int __ryvex_signbit(double x) {
    union {
        double d;
        unsigned long long u;
    } v;
    v.d = x;
    return (int)(v.u >> 63);
}

static inline int __ryvex_signbitf(float x) {
    union {
        float f;
        unsigned u;
    } v;
    v.f = x;
    return (int)(v.u >> 31);
}

/* The comparisons that are false, without an exception, when a number is
   not one. */
static inline int __ryvex_isgreater(double x, double y) {
    return !__builtin_isunordered(x, y) && x > y;
}

static inline int __ryvex_isgreaterequal(double x, double y) {
    return !__builtin_isunordered(x, y) && x >= y;
}

static inline int __ryvex_islessgreater(double x, double y) {
    return !__builtin_isunordered(x, y) && x != y;
}

#define fpclassify(x) _Generic((x), float: __ryvex_fpclassifyf, default: __ryvex_fpclassify)(x)
#define signbit(x) _Generic((x), float: __ryvex_signbitf, default: __ryvex_signbit)(x)
#define isfinite(x) __builtin_isfinite(x)
#define isinf(x) __builtin_isinf(x)
#define isnan(x) __builtin_isnan(x)
#define isnormal(x) (fpclassify(x) == FP_NORMAL)
#define isgreater(x, y) __ryvex_isgreater(x, y)
#define isgreaterequal(x, y) __ryvex_isgreaterequal(x, y)
#define isless(x, y) __ryvex_isgreater(y, x)
#define islessequal(x, y) __ryvex_isgreaterequal(y, x)
#define islessgreater(x, y) __ryvex_islessgreater(x, y)
#define isunordered(x, y) __builtin_isunordered(x, y)

#endif
