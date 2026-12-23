/* complex.h of C17 for macOS, provided by RYVEX for its C front-end over
   libSystem.

   On x86-64 the functions for long double are defined here over those for
   double: long double is double for RYVEX, and the functions of the library
   have the 80-bit type of the processor. */
#ifndef _COMPLEX_H
#define _COMPLEX_H

#define complex _Complex
#define _Complex_I (__extension__ 1.0fi)
#define I _Complex_I

#if __STDC_VERSION__ >= 201112L
#define CMPLX(x, y) __builtin_complex((double)(x), (double)(y))
#define CMPLXF(x, y) __builtin_complex((float)(x), (float)(y))
#define CMPLXL(x, y) __builtin_complex((long double)(x), (long double)(y))
#endif

#if defined __x86_64__
#define __RYVEX_ONE(ret, name) \
    double ret name(double _Complex); \
    float ret name##f(float _Complex); \
    static inline long double ret name##l(long double _Complex z) { return name((double _Complex)z); }
#define __RYVEX_TWO(ret, name) \
    double ret name(double _Complex, double _Complex); \
    float ret name##f(float _Complex, float _Complex); \
    static inline long double ret name##l(long double _Complex x, long double _Complex y) { \
        return name((double _Complex)x, (double _Complex)y); \
    }
#else
#define __RYVEX_ONE(ret, name) \
    double ret name(double _Complex); \
    float ret name##f(float _Complex); \
    long double ret name##l(long double _Complex);
#define __RYVEX_TWO(ret, name) \
    double ret name(double _Complex, double _Complex); \
    float ret name##f(float _Complex, float _Complex); \
    long double ret name##l(long double _Complex, long double _Complex);
#endif

__RYVEX_ONE(, cabs)
__RYVEX_ONE(, carg)
__RYVEX_ONE(, cimag)
__RYVEX_ONE(, creal)
__RYVEX_ONE(_Complex, cacos)
__RYVEX_ONE(_Complex, cacosh)
__RYVEX_ONE(_Complex, casin)
__RYVEX_ONE(_Complex, casinh)
__RYVEX_ONE(_Complex, catan)
__RYVEX_ONE(_Complex, catanh)
__RYVEX_ONE(_Complex, ccos)
__RYVEX_ONE(_Complex, ccosh)
__RYVEX_ONE(_Complex, cexp)
__RYVEX_ONE(_Complex, clog)
__RYVEX_ONE(_Complex, conj)
__RYVEX_TWO(_Complex, cpow)
__RYVEX_ONE(_Complex, cproj)
__RYVEX_ONE(_Complex, csin)
__RYVEX_ONE(_Complex, csinh)
__RYVEX_ONE(_Complex, csqrt)
__RYVEX_ONE(_Complex, ctan)
__RYVEX_ONE(_Complex, ctanh)

#undef __RYVEX_ONE
#undef __RYVEX_TWO

#endif
