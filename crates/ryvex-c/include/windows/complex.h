/* complex.h of C17 for Windows, provided by RYVEX for its C front-end over
   msvcrt.dll.

   The library has no function on complex numbers. Those that are short in C
   are defined here, on double, those for float and for long double, which is
   double, over them: the parts, the conjugate, the projection, the modulus,
   the argument, the exponential, the logarithm, the square root and the
   power. The trigonometric and hyperbolic functions and their inverses are
   those of the libraries of MinGW-w64 (libmingwex), declared here: a program
   that calls one links with them, and not with msvcrt.dll alone. */
#ifndef _COMPLEX_H
#define _COMPLEX_H

#include <math.h>

#define complex _Complex
#define _Complex_I (__extension__ 1.0fi)
#define I _Complex_I

#if __STDC_VERSION__ >= 201112L
#define CMPLX(x, y) __builtin_complex((double)(x), (double)(y))
#define CMPLXF(x, y) __builtin_complex((float)(x), (float)(y))
#define CMPLXL(x, y) __builtin_complex((long double)(x), (long double)(y))
#endif

static inline double creal(double _Complex z) { return __real__ z; }
static inline double cimag(double _Complex z) { return __imag__ z; }
static inline double _Complex conj(double _Complex z) { return ~z; }

/* The infinite numbers are one point of the sphere. */
static inline double _Complex cproj(double _Complex z) {
    if (isinf(__real__ z) || isinf(__imag__ z))
        return __builtin_complex(__builtin_inf(), __builtin_copysign(0.0, __imag__ z));
    return z;
}

/* An infinite part makes the modulus infinite, whatever the other is. */
static inline double cabs(double _Complex z) {
    if (isinf(__real__ z) || isinf(__imag__ z))
        return __builtin_inf();
    return hypot(__real__ z, __imag__ z);
}

static inline double carg(double _Complex z) { return atan2(__imag__ z, __real__ z); }

/* The special cases are those of Annex G of C. */
static inline double _Complex cexp(double _Complex z) {
    double x = __real__ z, y = __imag__ z;
    if (y == 0)
        return __builtin_complex(exp(x), y);
    if (!isfinite(y)) {
        if (isinf(x) && x < 0)
            return __builtin_complex(0.0, 0.0);
        return __builtin_complex(isinf(x) ? x : __builtin_nan(""), __builtin_nan(""));
    }
    if (isnan(x))
        return __builtin_complex(x, x);
    double sine = sin(y), cosine = cos(y);
    /* exp(x) alone may overflow where its product does not. */
    if (isfinite(x) && x > 709) {
        double half = exp(x / 2);
        return __builtin_complex(half * cosine * half, half * sine * half);
    }
    double modulus = exp(x);
    return __builtin_complex(modulus * cosine, modulus * sine);
}

static inline double _Complex clog(double _Complex z) {
    return __builtin_complex(log(cabs(z)), carg(z));
}

static inline double _Complex csqrt(double _Complex z) {
    double x = __real__ z, y = __imag__ z;
    if (x == 0 && y == 0)
        return __builtin_complex(0.0, y);
    if (isinf(y))
        return __builtin_complex(__builtin_inf(), y);
    if (isinf(x)) {
        double other = isnan(y) ? y : 0.0;
        if (x > 0)
            return __builtin_complex(x, isnan(y) ? y : __builtin_copysign(0.0, y));
        return __builtin_complex(other, __builtin_copysign(__builtin_inf(), y));
    }
    /* The parts of a large number are made smaller first, those of a small
       one larger, so that their squares are in range. */
    double scale = 1;
    if (__builtin_fabs(x) > 0x1p1000 || __builtin_fabs(y) > 0x1p1000) {
        x *= 0x1p-1000;
        y *= 0x1p-1000;
        scale = 0x1p500;
    } else if (__builtin_fabs(x) < 0x1p-900 && __builtin_fabs(y) < 0x1p-900) {
        x *= 0x1p1000;
        y *= 0x1p1000;
        scale = 0x1p-500;
    }
    double t = sqrt((__builtin_fabs(x) + hypot(x, y)) / 2);
    double other = __builtin_fabs(y) / (2 * t);
    if (x >= 0)
        return __builtin_complex(t * scale, __builtin_copysign(other * scale, y));
    return __builtin_complex(other * scale, __builtin_copysign(t * scale, y));
}

static inline double _Complex cpow(double _Complex z, double _Complex power) { return cexp(power * clog(z)); }

#define __RYVEX_COMPLEX(part, suffix) \
    static inline part creal##suffix(part _Complex z) { return __real__ z; } \
    static inline part cimag##suffix(part _Complex z) { return __imag__ z; } \
    static inline part _Complex conj##suffix(part _Complex z) { return ~z; } \
    static inline part _Complex cproj##suffix(part _Complex z) { return cproj(z); } \
    static inline part cabs##suffix(part _Complex z) { return cabs(z); } \
    static inline part carg##suffix(part _Complex z) { return carg(z); } \
    static inline part _Complex cexp##suffix(part _Complex z) { return cexp(z); } \
    static inline part _Complex clog##suffix(part _Complex z) { return clog(z); } \
    static inline part _Complex csqrt##suffix(part _Complex z) { return csqrt(z); } \
    static inline part _Complex cpow##suffix(part _Complex z, part _Complex power) { return cpow(z, power); }
__RYVEX_COMPLEX(float, f)
__RYVEX_COMPLEX(long double, l)
#undef __RYVEX_COMPLEX

/* The long double of those libraries has 80 bits: not called, but the
   function on double, which is the long double here. */
#define __RYVEX_MINGW(name) \
    double _Complex name(double _Complex); \
    float _Complex name##f(float _Complex); \
    static inline long double _Complex name##l(long double _Complex z) { return name(z); }
__RYVEX_MINGW(cacos)
__RYVEX_MINGW(cacosh)
__RYVEX_MINGW(casin)
__RYVEX_MINGW(casinh)
__RYVEX_MINGW(catan)
__RYVEX_MINGW(catanh)
__RYVEX_MINGW(ccos)
__RYVEX_MINGW(ccosh)
__RYVEX_MINGW(csin)
__RYVEX_MINGW(csinh)
__RYVEX_MINGW(ctan)
__RYVEX_MINGW(ctanh)
#undef __RYVEX_MINGW

#endif
