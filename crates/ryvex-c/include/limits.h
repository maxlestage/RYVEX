/* limits.h: provided by RYVEX for its C front-end. long has the size of
   the target's data model, which the compiler names in predefined macros. */
#ifndef __RYVEX_LIMITS_H
#define __RYVEX_LIMITS_H

/* The limits of the system (PATH_MAX...), when the C library has them; its
   own limits of the integer types are replaced by those below. */
#if __has_include_next(<limits.h>)
#define _GCC_LIMITS_H_
#define _LIMITS_H 1
#include_next <limits.h>
#endif

#define CHAR_BIT 8
#define SCHAR_MIN (-128)
#define SCHAR_MAX 127
#define UCHAR_MAX 255
#ifdef __CHAR_UNSIGNED__
#define CHAR_MIN 0
#define CHAR_MAX UCHAR_MAX
#else
#define CHAR_MIN SCHAR_MIN
#define CHAR_MAX SCHAR_MAX
#endif
#define MB_LEN_MAX 16
#define SHRT_MIN (-32768)
#define SHRT_MAX 32767
#define USHRT_MAX 65535
#define INT_MIN (-INT_MAX - 1)
#define INT_MAX 2147483647
#define UINT_MAX 4294967295U
#define LONG_MAX __LONG_MAX__
#define LONG_MIN (-LONG_MAX - 1L)
#define ULONG_MAX (LONG_MAX * 2UL + 1UL)
#define LLONG_MAX 9223372036854775807LL
#define LLONG_MIN (-LLONG_MAX - 1LL)
#define ULLONG_MAX 18446744073709551615ULL
#define LONG_LONG_MAX LLONG_MAX
#define LONG_LONG_MIN LLONG_MIN
#define ULONG_LONG_MAX ULLONG_MAX
#define CHAR_WIDTH 8
#define SCHAR_WIDTH 8
#define UCHAR_WIDTH 8
#define SHRT_WIDTH 16
#define USHRT_WIDTH 16
#define INT_WIDTH 32
#define UINT_WIDTH 32
#define LONG_WIDTH (__SIZEOF_LONG__ * 8)
#define ULONG_WIDTH (__SIZEOF_LONG__ * 8)
#define LLONG_WIDTH 64
#define ULLONG_WIDTH 64
#if defined __STDC_VERSION__ && __STDC_VERSION__ >= 202311L
#define BOOL_MAX 1
#define BOOL_WIDTH 1
#define BITINT_MAXWIDTH __BITINT_MAXWIDTH__
#ifndef __STDC_VERSION_LIMITS_H__
#define __STDC_VERSION_LIMITS_H__ 202311L
#endif
#endif

#endif
