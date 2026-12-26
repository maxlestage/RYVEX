#ifndef __RYVEX_XMMINTRIN_H
#define __RYVEX_XMMINTRIN_H

#include <mmintrin.h>
#if __STDC_HOSTED__
#include <mm_malloc.h>
#endif

typedef float __m128 __attribute__((__vector_size__(16), __may_alias__));
typedef float __m128_u __attribute__((__vector_size__(16), __may_alias__, __aligned__(1)));
typedef float __v4sf __attribute__((__vector_size__(16)));

#define _MM_SHUFFLE(z, y, x, w) (((z) << 6) | ((y) << 4) | ((x) << 2) | (w))

#define _MM_HINT_NTA 0
#define _MM_HINT_T2 1
#define _MM_HINT_T1 2
#define _MM_HINT_T0 3
#define _MM_HINT_ET1 6
#define _MM_HINT_ET0 7

/* The register of control of the floats of SSE. */
#define _MM_EXCEPT_INVALID 0x0001
#define _MM_EXCEPT_DENORM 0x0002
#define _MM_EXCEPT_DIV_ZERO 0x0004
#define _MM_EXCEPT_OVERFLOW 0x0008
#define _MM_EXCEPT_UNDERFLOW 0x0010
#define _MM_EXCEPT_INEXACT 0x0020
#define _MM_EXCEPT_MASK 0x003f
#define _MM_MASK_INVALID 0x0080
#define _MM_MASK_DENORM 0x0100
#define _MM_MASK_DIV_ZERO 0x0200
#define _MM_MASK_OVERFLOW 0x0400
#define _MM_MASK_UNDERFLOW 0x0800
#define _MM_MASK_INEXACT 0x1000
#define _MM_MASK_MASK 0x1f80
#define _MM_ROUND_NEAREST 0x0000
#define _MM_ROUND_DOWN 0x2000
#define _MM_ROUND_UP 0x4000
#define _MM_ROUND_TOWARD_ZERO 0x6000
#define _MM_ROUND_MASK 0x6000
#define _MM_FLUSH_ZERO_OFF 0x0000
#define _MM_FLUSH_ZERO_ON 0x8000
#define _MM_FLUSH_ZERO_MASK 0x8000

#define _MM_GET_EXCEPTION_STATE() (_mm_getcsr() & _MM_EXCEPT_MASK)
#define _MM_GET_EXCEPTION_MASK() (_mm_getcsr() & _MM_MASK_MASK)
#define _MM_GET_ROUNDING_MODE() (_mm_getcsr() & _MM_ROUND_MASK)
#define _MM_GET_FLUSH_ZERO_MODE() (_mm_getcsr() & _MM_FLUSH_ZERO_MASK)
#define _MM_SET_EXCEPTION_STATE(x) (_mm_setcsr((_mm_getcsr() & ~_MM_EXCEPT_MASK) | (x)))
#define _MM_SET_EXCEPTION_MASK(x) (_mm_setcsr((_mm_getcsr() & ~_MM_MASK_MASK) | (x)))
#define _MM_SET_ROUNDING_MODE(x) (_mm_setcsr((_mm_getcsr() & ~_MM_ROUND_MASK) | (x)))
#define _MM_SET_FLUSH_ZERO_MODE(x) (_mm_setcsr((_mm_getcsr() & ~_MM_FLUSH_ZERO_MASK) | (x)))

/* The four rows of a matrix become its columns: the matrix is cut into four
   squares of two numbers by two, and a column is every other number of the
   two squares of its side. Each row is read once. */
#define _MM_TRANSPOSE4_PS(row0, row1, row2, row3)                                                               \
    do {                                                                                                        \
        const __m128 __row0 = (row0), __row1 = (row1), __row2 = (row2), __row3 = (row3);                        \
        const __m128 __up_left = _mm_movelh_ps(__row0, __row1), __up_right = _mm_movehl_ps(__row1, __row0);     \
        const __m128 __down_left = _mm_movelh_ps(__row2, __row3), __down_right = _mm_movehl_ps(__row3, __row2); \
        (row0) = _mm_shuffle_ps(__up_left, __down_left, _MM_SHUFFLE(2, 0, 2, 0));                               \
        (row1) = _mm_shuffle_ps(__up_left, __down_left, _MM_SHUFFLE(3, 1, 3, 1));                               \
        (row2) = _mm_shuffle_ps(__up_right, __down_right, _MM_SHUFFLE(2, 0, 2, 0));                             \
        (row3) = _mm_shuffle_ps(__up_right, __down_right, _MM_SHUFFLE(3, 1, 3, 1));                             \
    } while (0)

/* Those of GCC and clang have the functions of SSE2 too, which programs
   that include this header alone use. */
#ifdef __SSE2__
#include <emmintrin.h>
#endif

#endif
