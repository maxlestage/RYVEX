/* tgmath.h: provided by RYVEX for its C front-end, over the <math.h> of every
   C library, as clang provides its own: that of glibc refuses the compilers
   it does not know, that of FreeBSD names complex types, bionic has none.
   Each macro calls the function of the type of its arguments: the one for
   float when every argument is a float, the one for long double when one is,
   else the one for double; and that on complex numbers when one is complex
   (csin for sin). */
#ifndef __RYVEX_TGMATH_H
#define __RYVEX_TGMATH_H

#include <complex.h>
#include <math.h>

/* The functions on _Float128, where glibc declares them. */
#if defined __SIZEOF_FLOAT128__ && defined __HAVE_FLOAT128 && defined __GLIBC_USE
#if __HAVE_FLOAT128 && __GLIBC_USE(IEC_60559_TYPES_EXT)
#define __RYVEX_TG_QUAD 1
#endif
#endif
#ifdef __RYVEX_TG_QUAD
#define __ryvex_quad_zero _Float128: (_Float128)0, _Complex _Float128: (_Complex _Float128)0,
#define __ryvex_quad_real(name) _Float128: name##f128,
#define __ryvex_quad(name, cname) _Float128: name##f128, _Complex _Float128: cname##f128,
#else
#define __ryvex_quad_zero
#define __ryvex_quad_real(name)
#define __ryvex_quad(name, cname)
#endif

/* A zero of the type an argument selects: an integer selects double. */
#define __ryvex_tg(x) \
    _Generic((x), __ryvex_quad_zero float: (float)0, long double: (long double)0, float _Complex: (float _Complex)0, \
             double _Complex: (double _Complex)0, long double _Complex: (long double _Complex)0, default: (double)0)

/* The functions on real numbers alone: a complex one selects none. */
#define __ryvex_real(zero, name) \
    _Generic(zero, __ryvex_quad_real(name) float: name##f, long double: name##l, double: name)
#define __ryvex_tg1(x, name) __ryvex_real(__ryvex_tg(x), name)
#define __ryvex_tg2(x, y, name) __ryvex_real(__ryvex_tg(x) + __ryvex_tg(y), name)
#define __ryvex_tg3(x, y, z, name) __ryvex_real(__ryvex_tg(x) + __ryvex_tg(y) + __ryvex_tg(z), name)

/* The function name, or that named cname for the type of a complex zero. */
#define __ryvex_pick(zero, name, cname) \
    _Generic(zero, __ryvex_quad(name, cname) float: name##f, long double: name##l, float _Complex: cname##f, \
             double _Complex: cname, long double _Complex: cname##l, double: name)
/* The function on complex numbers, for real ones too. */
#define __ryvex_complex(x, name) __ryvex_pick(__ryvex_tg(x), name, name)

#if defined __FreeBSD__
/* The library declares its functions, and has not all of these. */
long double _Complex ccosl(long double _Complex);
long double _Complex ccoshl(long double _Complex);
long double _Complex csinl(long double _Complex);
long double _Complex csinhl(long double _Complex);
long double _Complex ctanl(long double _Complex);
long double _Complex ctanhl(long double _Complex);
#endif

#if defined __ANDROID__
/* The library declares those of the version of Android the program is for
   and the later ones: one that is not there is an error of the linker, for
   the programs that call it alone. */
#define __ryvex_declare(name) \
    float _Complex name##f(float _Complex); \
    double _Complex name(double _Complex); \
    long double _Complex name##l(long double _Complex);
#define __ryvex_declare_real(name) \
    float name##f(float _Complex); \
    double name(double _Complex); \
    long double name##l(long double _Complex);
__ryvex_declare(cacos)
__ryvex_declare(casin)
__ryvex_declare(catan)
__ryvex_declare(cacosh)
__ryvex_declare(casinh)
__ryvex_declare(catanh)
__ryvex_declare(ccos)
__ryvex_declare(csin)
__ryvex_declare(ctan)
__ryvex_declare(ccosh)
__ryvex_declare(csinh)
__ryvex_declare(ctanh)
__ryvex_declare(cexp)
__ryvex_declare(clog)
__ryvex_declare(csqrt)
__ryvex_declare(conj)
__ryvex_declare(cproj)
__ryvex_declare_real(cabs)
__ryvex_declare_real(carg)
__ryvex_declare_real(cimag)
__ryvex_declare_real(creal)
float _Complex cpowf(float _Complex, float _Complex);
double _Complex cpow(double _Complex, double _Complex);
long double _Complex cpowl(long double _Complex, long double _Complex);
#undef __ryvex_declare
#undef __ryvex_declare_real
#endif

#define acos(x) __ryvex_pick(__ryvex_tg(x), acos, cacos)(x)
#define asin(x) __ryvex_pick(__ryvex_tg(x), asin, casin)(x)
#define atan(x) __ryvex_pick(__ryvex_tg(x), atan, catan)(x)
#define acosh(x) __ryvex_pick(__ryvex_tg(x), acosh, cacosh)(x)
#define asinh(x) __ryvex_pick(__ryvex_tg(x), asinh, casinh)(x)
#define atanh(x) __ryvex_pick(__ryvex_tg(x), atanh, catanh)(x)
#define cos(x) __ryvex_pick(__ryvex_tg(x), cos, ccos)(x)
#define sin(x) __ryvex_pick(__ryvex_tg(x), sin, csin)(x)
#define tan(x) __ryvex_pick(__ryvex_tg(x), tan, ctan)(x)
#define cosh(x) __ryvex_pick(__ryvex_tg(x), cosh, ccosh)(x)
#define sinh(x) __ryvex_pick(__ryvex_tg(x), sinh, csinh)(x)
#define tanh(x) __ryvex_pick(__ryvex_tg(x), tanh, ctanh)(x)
#define exp(x) __ryvex_pick(__ryvex_tg(x), exp, cexp)(x)
#define log(x) __ryvex_pick(__ryvex_tg(x), log, clog)(x)
#define sqrt(x) __ryvex_pick(__ryvex_tg(x), sqrt, csqrt)(x)
#define fabs(x) __ryvex_pick(__ryvex_tg(x), fabs, cabs)(x)
#define pow(x, y) __ryvex_pick(__ryvex_tg(x) + __ryvex_tg(y), pow, cpow)(x, y)

/* The functions on complex numbers alone, which take real ones too. */
#define carg(x) __ryvex_complex(x, carg)(x)
#define cimag(x) __ryvex_complex(x, cimag)(x)
#define conj(x) __ryvex_complex(x, conj)(x)
#define cproj(x) __ryvex_complex(x, cproj)(x)
#define creal(x) __ryvex_complex(x, creal)(x)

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
#define remainder(x, y) __ryvex_tg2(x, y, remainder)(x, y)
#define frexp(x, e) __ryvex_tg1(x, frexp)(x, e)
#define ldexp(x, n) __ryvex_tg1(x, ldexp)(x, n)
#define scalbn(x, n) __ryvex_tg1(x, scalbn)(x, n)
#define scalbln(x, n) __ryvex_tg1(x, scalbln)(x, n)
/* The second is a long double: there is none on _Float128. */
#define nexttoward(x, y) \
    _Generic(__ryvex_tg(x), float: nexttowardf, long double: nexttowardl, double: nexttoward)(x, y)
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
