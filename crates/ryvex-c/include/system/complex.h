/* complex.h: provided by RYVEX for its C front-end, in front of the one of
   every C library: some give the imaginary unit, or the macros CMPLX of C11,
   to GCC and clang alone. */
#if (defined __FreeBSD__ || defined __ANDROID__) && !defined __RYVEX_COMPLEX_H
/* These name it themselves, as they write it for __GNUC__. */
#undef _Complex_I
#define _Complex_I ((float _Complex)1.0i)
#endif
#include_next <complex.h>

#ifndef __RYVEX_COMPLEX_H
#define __RYVEX_COMPLEX_H

#undef _Complex_I
#define _Complex_I (__extension__ 1.0fi)
#ifndef I
#define I _Complex_I
#endif

#if __STDC_VERSION__ >= 201112L
#undef CMPLX
#undef CMPLXF
#undef CMPLXL
#define CMPLX(x, y) __builtin_complex((double)(x), (double)(y))
#define CMPLXF(x, y) __builtin_complex((float)(x), (float)(y))
#define CMPLXL(x, y) __builtin_complex((long double)(x), (long double)(y))
#endif

#endif
