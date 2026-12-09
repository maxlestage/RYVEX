/* math.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.

   The library has the functions of C89 for double, and most of them for
   float. The functions C99 added are defined here over those, where C can
   compute them right: the rounding functions, the inverse hyperbolic ones,
   cbrt, exp2, expm1, log1p, log2, remainder, and the others below; so are
   the functions for float the library lacks and those for long double,
   which is double. Left out: fma, erf, erfc, lgamma, tgamma. */
#ifndef __RYVEX_MATH_H
#define __RYVEX_MATH_H

typedef float float_t;
typedef double double_t;

#define HUGE_VAL (__builtin_huge_val())
#define HUGE_VALF (__builtin_huge_valf())
#define HUGE_VALL ((long double)__builtin_huge_val())
#define INFINITY (__builtin_inff())
#define NAN (__builtin_nanf(""))

#define FP_INFINITE 1
#define FP_NAN 2
#define FP_NORMAL (-1)
#define FP_SUBNORMAL (-2)
#define FP_ZERO 0

#define FP_ILOGB0 (-2147483647 - 1)
#define FP_ILOGBNAN 2147483647

/* The library tells errors in errno. */
#define MATH_ERRNO 1
#define MATH_ERREXCEPT 2
#define math_errhandling MATH_ERRNO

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
double atan2(double, double);
double cos(double);
double sin(double);
double tan(double);
double cosh(double);
double sinh(double);
double tanh(double);
double exp(double);
double frexp(double, int *);
double ldexp(double, int);
double log(double);
double log10(double);
double modf(double, double *);
double fabs(double);
double pow(double, double);
double sqrt(double);
double ceil(double);
double floor(double);
double fmod(double, double);

float acosf(float);
float asinf(float);
float atanf(float);
float atan2f(float, float);
float cosf(float);
float sinf(float);
float tanf(float);
float coshf(float);
float sinhf(float);
float tanhf(float);
float expf(float);
float logf(float);
float log10f(float);
float modff(float, float *);
float powf(float, float);
float sqrtf(float);
float ceilf(float);
float floorf(float);
float fmodf(float, float);

/* Names of the library that are not of C. */
double _copysign(double, double);
double _hypot(double, double);
double _logb(double);
double _nextafter(double, double);
int _finite(double);
int _isnan(double);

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

static inline double copysign(double x, double y) {
    return _copysign(x, y);
}

static inline double hypot(double x, double y) {
    return _hypot(x, y);
}

static inline double nextafter(double x, double y) {
    return _nextafter(x, y);
}

static inline double logb(double x) {
    return _logb(x);
}

static inline int ilogb(double x) {
    if (x == 0) return FP_ILOGB0;
    if (__builtin_isnan(x)) return FP_ILOGBNAN;
    if (__builtin_isinf(x)) return 2147483647;
    return (int)_logb(x);
}

static inline double scalbn(double x, int n) {
    return ldexp(x, n);
}

static inline double scalbln(double x, long n) {
    return ldexp(x, (int)n);
}

static inline double nan(const char *tag) {
    (void)tag;
    return __builtin_nan("");
}

static inline double trunc(double x) {
    return x < 0 ? ceil(x) : floor(x);
}

/* To the nearest whole number, a half away from zero. The fraction of a
   number below 2^52 is computed exactly. */
static inline double round(double x) {
    double a = fabs(x), r = floor(a);
    if (r != a && a - r >= 0.5) r += 1.0;
    return _copysign(r, x);
}

static inline long lround(double x) {
    return (long)round(x);
}

static inline long long llround(double x) {
    return (long long)round(x);
}

/* To a whole number, in the rounding of the moment: adding 2^52 leaves no
   bit for a fraction, and is rounded as the processor is set. */
static inline double rint(double x) {
    double r;
    if (!(fabs(x) < 4503599627370496.0)) return x;
    if (__ryvex_signbit(x)) r = (x - 4503599627370496.0) + 4503599627370496.0;
    else r = (x + 4503599627370496.0) - 4503599627370496.0;
    return _copysign(r, x);
}

/* As rint: it may raise the inexact exception, which it should not. */
static inline double nearbyint(double x) {
    return rint(x);
}

static inline long lrint(double x) {
    return (long)rint(x);
}

static inline long long llrint(double x) {
    return (long long)rint(x);
}

static inline double fmax(double x, double y) {
    if (__builtin_isnan(x)) return y;
    if (__builtin_isnan(y)) return x;
    return x < y ? y : x;
}

static inline double fmin(double x, double y) {
    if (__builtin_isnan(x)) return y;
    if (__builtin_isnan(y)) return x;
    return y < x ? y : x;
}

static inline double fdim(double x, double y) {
    if (__builtin_isnan(x) || __builtin_isnan(y)) return x + y;
    return x > y ? x - y : 0.0;
}

static inline double exp2(double x) {
    return pow(2.0, x);
}

/* log(1 + x), exact to the rounding of 1 + x, which the quotient
   corrects. */
static inline double log1p(double x) {
    double u = 1.0 + x;
    if (u == 1.0) return x;
    if (u == HUGE_VAL) return u;
    return log(u) * (x / (u - 1.0));
}

/* exp(x) - 1, corrected the same way. */
static inline double expm1(double x) {
    double u = exp(x);
    if (u == 1.0) return x;
    if (u - 1.0 == -1.0) return -1.0;
    if (u == HUGE_VAL) return u;
    return (u - 1.0) * (x / log(u));
}

/* The exponent of the number, and the logarithm of what is left, which
   is taken near 1. */
static inline double log2(double x) {
    double m;
    int e;
    if (!(x > 0) || __builtin_isinf(x)) return log(x);
    m = frexp(x, &e);
    if (m == 0.5) return e - 1;
    if (m < 0.70710678118654752440) {
        m *= 2.0;
        e -= 1;
    }
    return e + log(m) * 1.44269504088896340736;
}

/* The exponent is divided by three; the root of what is left comes from
   pow, and one step of Newton makes it right to the last bits. A root
   that fits in a float and whose cube is the number is exact. */
static inline double cbrt(double x) {
    double a = fabs(x), m, y, f;
    int e, r;
    if (a == 0 || !__builtin_isfinite(a)) return x;
    m = frexp(a, &e);
    r = e % 3;
    if (r < 0) r += 3;
    m = ldexp(m, r);
    y = pow(m, 1.0 / 3.0);
    y -= (y * y * y - m) / (3.0 * y * y);
    f = (double)(float)y;
    if (f * f * f == m) y = f;
    return _copysign(ldexp(y, (e - r) / 3), x);
}

static inline double asinh(double x) {
    double a = fabs(x), r;
    if (!__builtin_isfinite(a)) return x;
    if (a > 1.0e150) r = log(a) + 0.693147180559945309417;
    else r = log1p(a + a * a / (1.0 + sqrt(1.0 + a * a)));
    return _copysign(r, x);
}

static inline double acosh(double x) {
    double t = x - 1.0;
    if (x < 1.0) return __builtin_nan("");
    if (x > 1.0e150) return log(x) + 0.693147180559945309417;
    return log1p(t + sqrt(t * (t + 2.0)));
}

static inline double atanh(double x) {
    double a = fabs(x);
    return _copysign(0.5 * log1p(2.0 * a / (1.0 - a)), x);
}

/* The remainder of x by y nearest to zero, and the sign and the low bits
   of the whole quotient. fmod is exact: it gives the remainder of the same
   sign as x, and what x leaves of 8 times y tells the low bits. */
static inline double remquo(double x, double y, int *quo) {
    double a = fabs(y), r = fmod(x, y), ar = fabs(r), scale;
    int q = 0;
    *quo = 0;
    if (__builtin_isnan(r) || __builtin_isinf(y)) return r;
    if (fabs(x) >= a) {
        /* 8 times y must be a number: large ones are divided first. */
        scale = a > 1.0e300 ? 0.0625 : 1.0;
        q = (int)((fabs(fmod(x * scale, 8.0 * a * scale)) - ar * scale) / (a * scale) + 0.5);
    }
    if (ar > a - ar || (ar == a - ar && (q & 1))) {
        r -= _copysign(a, r);
        q++;
    }
    if (r == 0) r = _copysign(0.0, x);
    *quo = (x < 0) != (y < 0) ? -q : q;
    return r;
}

static inline double remainder(double x, double y) {
    int q;
    return remquo(x, y, &q);
}

/* The functions for float the library lacks. Those computed in double are
   exact when the result of the double function is. */
static inline float fabsf(float x) {
    return __builtin_fabsf(x);
}

static inline float frexpf(float x, int *e) {
    return (float)frexp(x, e);
}

static inline float ldexpf(float x, int n) {
    return (float)ldexp(x, n);
}

static inline float scalbnf(float x, int n) {
    return (float)ldexp(x, n);
}

static inline float scalblnf(float x, long n) {
    return (float)ldexp(x, (int)n);
}

static inline int ilogbf(float x) {
    return ilogb(x);
}

static inline float nanf(const char *tag) {
    (void)tag;
    return __builtin_nanf("");
}

static inline long lroundf(float x) {
    return (long)round(x);
}

static inline long long llroundf(float x) {
    return (long long)round(x);
}

static inline long lrintf(float x) {
    return (long)rint(x);
}

static inline long long llrintf(float x) {
    return (long long)rint(x);
}

static inline float remquof(float x, float y, int *quo) {
    return (float)remquo(x, y, quo);
}

/* The next float is the next number in the order of the bits. */
static inline float nextafterf(float x, float y) {
    union {
        float f;
        unsigned u;
    } v;
    if (__builtin_isnan(x) || __builtin_isnan(y)) return x + y;
    if (x == y) return y;
    if (x == 0) {
        v.u = 1;
        return y > 0 ? v.f : -v.f;
    }
    v.f = x;
    if ((x < y) == (x > 0)) v.u++;
    else v.u--;
    return v.f;
}

#define __RYVEX_FLOAT_1(name) \
    static inline float name##f(float x) { return (float)name(x); }
#define __RYVEX_FLOAT_2(name) \
    static inline float name##f(float x, float y) { return (float)name(x, y); }
__RYVEX_FLOAT_1(acosh)
__RYVEX_FLOAT_1(asinh)
__RYVEX_FLOAT_1(atanh)
__RYVEX_FLOAT_1(exp2)
__RYVEX_FLOAT_1(expm1)
__RYVEX_FLOAT_1(log1p)
__RYVEX_FLOAT_1(log2)
__RYVEX_FLOAT_1(logb)
__RYVEX_FLOAT_1(cbrt)
__RYVEX_FLOAT_1(nearbyint)
__RYVEX_FLOAT_1(rint)
__RYVEX_FLOAT_1(round)
__RYVEX_FLOAT_1(trunc)
__RYVEX_FLOAT_2(hypot)
__RYVEX_FLOAT_2(copysign)
__RYVEX_FLOAT_2(fdim)
__RYVEX_FLOAT_2(fmax)
__RYVEX_FLOAT_2(fmin)
__RYVEX_FLOAT_2(remainder)
#undef __RYVEX_FLOAT_1
#undef __RYVEX_FLOAT_2

/* The functions for long double, which is double. */
#define __RYVEX_LONG_1(name) \
    static inline long double name##l(long double x) { return name((double)x); }
#define __RYVEX_LONG_2(name) \
    static inline long double name##l(long double x, long double y) { return name((double)x, (double)y); }
__RYVEX_LONG_1(acos)
__RYVEX_LONG_1(asin)
__RYVEX_LONG_1(atan)
__RYVEX_LONG_1(cos)
__RYVEX_LONG_1(sin)
__RYVEX_LONG_1(tan)
__RYVEX_LONG_1(acosh)
__RYVEX_LONG_1(asinh)
__RYVEX_LONG_1(atanh)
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

static inline long double scalbnl(long double x, int n) {
    return ldexp((double)x, n);
}

static inline long double scalblnl(long double x, long n) {
    return ldexp((double)x, (int)n);
}

static inline long double modfl(long double x, long double *whole) {
    double w, r = modf((double)x, &w);
    *whole = w;
    return r;
}

static inline int ilogbl(long double x) {
    return ilogb((double)x);
}

static inline long double nanl(const char *tag) {
    (void)tag;
    return __builtin_nan("");
}

static inline long lroundl(long double x) {
    return (long)round((double)x);
}

static inline long long llroundl(long double x) {
    return (long long)round((double)x);
}

static inline long lrintl(long double x) {
    return (long)rint((double)x);
}

static inline long long llrintl(long double x) {
    return (long long)rint((double)x);
}

static inline long double remquol(long double x, long double y, int *quo) {
    return remquo((double)x, (double)y, quo);
}

static inline double nexttoward(double x, long double y) {
    return _nextafter(x, (double)y);
}

static inline long double nexttowardl(long double x, long double y) {
    return _nextafter((double)x, (double)y);
}

static inline float nexttowardf(float x, long double y) {
    if (__builtin_isnan(x) || __builtin_isnan(y)) return x + (float)y;
    if ((double)x == (double)y) return x;
    return nextafterf(x, (double)x < (double)y ? HUGE_VALF : -HUGE_VALF);
}

#endif
