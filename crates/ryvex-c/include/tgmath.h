/* tgmath.h: provided by RYVEX for its C front-end, over the <math.h> of every
   C library, as clang provides its own: that of glibc refuses the compilers
   it does not know, that of FreeBSD names complex types, bionic has none.
   Each macro calls the function of the type of its arguments: the one for
   float when every argument is a float, the one for long double when one is,
   else the one for double. There are no complex numbers. */
#ifndef __RYVEX_TGMATH_H
#define __RYVEX_TGMATH_H

#include <math.h>

/* A zero of the type an argument selects: an integer selects double. */
#define __ryvex_tg(x) _Generic((x), float: (float)0, long double: (long double)0, default: (double)0)
#define __ryvex_tg1(x, name) _Generic(__ryvex_tg(x), float: name##f, long double: name##l, default: name)
#define __ryvex_tg2(x, y, name) \
    _Generic(__ryvex_tg(x) + __ryvex_tg(y), float: name##f, long double: name##l, default: name)
#define __ryvex_tg3(x, y, z, name) \
    _Generic(__ryvex_tg(x) + __ryvex_tg(y) + __ryvex_tg(z), float: name##f, long double: name##l, default: name)

#define acos(x) __ryvex_tg1(x, acos)(x)
#define asin(x) __ryvex_tg1(x, asin)(x)
#define atan(x) __ryvex_tg1(x, atan)(x)
#define acosh(x) __ryvex_tg1(x, acosh)(x)
#define asinh(x) __ryvex_tg1(x, asinh)(x)
#define atanh(x) __ryvex_tg1(x, atanh)(x)
#define cos(x) __ryvex_tg1(x, cos)(x)
#define sin(x) __ryvex_tg1(x, sin)(x)
#define tan(x) __ryvex_tg1(x, tan)(x)
#define cosh(x) __ryvex_tg1(x, cosh)(x)
#define sinh(x) __ryvex_tg1(x, sinh)(x)
#define tanh(x) __ryvex_tg1(x, tanh)(x)
#define exp(x) __ryvex_tg1(x, exp)(x)
#define log(x) __ryvex_tg1(x, log)(x)
#define sqrt(x) __ryvex_tg1(x, sqrt)(x)
#define fabs(x) __ryvex_tg1(x, fabs)(x)
#define cbrt(x) __ryvex_tg1(x, cbrt)(x)
#define ceil(x) __ryvex_tg1(x, ceil)(x)
#define exp2(x) __ryvex_tg1(x, exp2)(x)
#define expm1(x) __ryvex_tg1(x, expm1)(x)
#define floor(x) __ryvex_tg1(x, floor)(x)
#define ilogb(x) __ryvex_tg1(x, ilogb)(x)
#define llrint(x) __ryvex_tg1(x, llrint)(x)
#define llround(x) __ryvex_tg1(x, llround)(x)
#define log10(x) __ryvex_tg1(x, log10)(x)
#define log1p(x) __ryvex_tg1(x, log1p)(x)
#define log2(x) __ryvex_tg1(x, log2)(x)
#define logb(x) __ryvex_tg1(x, logb)(x)
#define lrint(x) __ryvex_tg1(x, lrint)(x)
#define lround(x) __ryvex_tg1(x, lround)(x)
#define nearbyint(x) __ryvex_tg1(x, nearbyint)(x)
#define rint(x) __ryvex_tg1(x, rint)(x)
#define round(x) __ryvex_tg1(x, round)(x)
#define trunc(x) __ryvex_tg1(x, trunc)(x)
#define atan2(x, y) __ryvex_tg2(x, y, atan2)(x, y)
#define copysign(x, y) __ryvex_tg2(x, y, copysign)(x, y)
#define fdim(x, y) __ryvex_tg2(x, y, fdim)(x, y)
#define fmax(x, y) __ryvex_tg2(x, y, fmax)(x, y)
#define fmin(x, y) __ryvex_tg2(x, y, fmin)(x, y)
#define fmod(x, y) __ryvex_tg2(x, y, fmod)(x, y)
#define hypot(x, y) __ryvex_tg2(x, y, hypot)(x, y)
#define nextafter(x, y) __ryvex_tg2(x, y, nextafter)(x, y)
#define pow(x, y) __ryvex_tg2(x, y, pow)(x, y)
#define remainder(x, y) __ryvex_tg2(x, y, remainder)(x, y)
#define frexp(x, e) __ryvex_tg1(x, frexp)(x, e)
#define ldexp(x, n) __ryvex_tg1(x, ldexp)(x, n)
#define scalbn(x, n) __ryvex_tg1(x, scalbn)(x, n)
#define scalbln(x, n) __ryvex_tg1(x, scalbln)(x, n)
#define nexttoward(x, y) __ryvex_tg1(x, nexttoward)(x, y)
#define remquo(x, y, q) __ryvex_tg2(x, y, remquo)(x, y, q)

/* What the C library of Windows does not have (the headers of MinGW-w64
   come with a library of theirs). */
#if !defined _WIN32 || defined __MINGW64_VERSION_MAJOR
#define erf(x) __ryvex_tg1(x, erf)(x)
#define erfc(x) __ryvex_tg1(x, erfc)(x)
#define lgamma(x) __ryvex_tg1(x, lgamma)(x)
#define tgamma(x) __ryvex_tg1(x, tgamma)(x)
#define fma(x, y, z) __ryvex_tg3(x, y, z, fma)(x, y, z)
#endif

/* The functions of C23, where the headers of glibc declare them: under the
   names its versions give the editions of C. */
#ifdef __GLIBC_USE
#if __GLIBC_USE(IEC_60559_BFP_EXT_C2X) || __GLIBC_USE(IEC_60559_BFP_EXT_C23)
#define roundeven(x) __ryvex_tg1(x, roundeven)(x)
#define nextup(x) __ryvex_tg1(x, nextup)(x)
#define nextdown(x) __ryvex_tg1(x, nextdown)(x)
#define llogb(x) __ryvex_tg1(x, llogb)(x)
#define fromfp(x, r, w) __ryvex_tg1(x, fromfp)(x, r, w)
#define ufromfp(x, r, w) __ryvex_tg1(x, ufromfp)(x, r, w)
#define fromfpx(x, r, w) __ryvex_tg1(x, fromfpx)(x, r, w)
#define ufromfpx(x, r, w) __ryvex_tg1(x, ufromfpx)(x, r, w)
#endif
#if __GLIBC_USE(ISOC2X) || __GLIBC_USE(ISOC23)
#define fmaximum(x, y) __ryvex_tg2(x, y, fmaximum)(x, y)
#define fminimum(x, y) __ryvex_tg2(x, y, fminimum)(x, y)
#define fmaximum_num(x, y) __ryvex_tg2(x, y, fmaximum_num)(x, y)
#define fminimum_num(x, y) __ryvex_tg2(x, y, fminimum_num)(x, y)
#define fmaximum_mag(x, y) __ryvex_tg2(x, y, fmaximum_mag)(x, y)
#define fminimum_mag(x, y) __ryvex_tg2(x, y, fminimum_mag)(x, y)
#define fmaximum_mag_num(x, y) __ryvex_tg2(x, y, fmaximum_mag_num)(x, y)
#define fminimum_mag_num(x, y) __ryvex_tg2(x, y, fminimum_mag_num)(x, y)
#endif
#if __GLIBC_USE(IEC_60559_FUNCS_EXT_C2X) || __GLIBC_USE(IEC_60559_FUNCS_EXT_C23)
#define exp10(x) __ryvex_tg1(x, exp10)(x)
#if __GLIBC_PREREQ(2, 42)
#define exp2m1(x) __ryvex_tg1(x, exp2m1)(x)
#define exp10m1(x) __ryvex_tg1(x, exp10m1)(x)
#define logp1(x) __ryvex_tg1(x, logp1)(x)
#define log2p1(x) __ryvex_tg1(x, log2p1)(x)
#define log10p1(x) __ryvex_tg1(x, log10p1)(x)
#define acospi(x) __ryvex_tg1(x, acospi)(x)
#define asinpi(x) __ryvex_tg1(x, asinpi)(x)
#define atanpi(x) __ryvex_tg1(x, atanpi)(x)
#define cospi(x) __ryvex_tg1(x, cospi)(x)
#define sinpi(x) __ryvex_tg1(x, sinpi)(x)
#define tanpi(x) __ryvex_tg1(x, tanpi)(x)
#define rsqrt(x) __ryvex_tg1(x, rsqrt)(x)
#define atan2pi(x, y) __ryvex_tg2(x, y, atan2pi)(x, y)
#define powr(x, y) __ryvex_tg2(x, y, powr)(x, y)
#define compoundn(x, n) __ryvex_tg1(x, compoundn)(x, n)
#define pown(x, n) __ryvex_tg1(x, pown)(x, n)
#define rootn(x, n) __ryvex_tg1(x, rootn)(x, n)
#endif
#endif
#endif

#endif
