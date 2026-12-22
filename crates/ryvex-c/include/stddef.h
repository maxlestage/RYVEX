/* stddef.h: provided by RYVEX for its C front-end. */
#ifndef __RYVEX_STDDEF_H
#define __RYVEX_STDDEF_H

typedef __SIZE_TYPE__ size_t;
typedef __PTRDIFF_TYPE__ ptrdiff_t;
typedef __WCHAR_TYPE__ wchar_t;
#if defined _WIN32
typedef double max_align_t;
#elif defined __APPLE__
typedef long double max_align_t;
#elif defined __i386__
/* long long and double are aligned to 4 bytes in structures there. */
typedef struct {
    long long __max_align_ll __attribute__((__aligned__(8)));
    long double __max_align_ld __attribute__((__aligned__(8)));
} max_align_t;
#else
typedef struct {
    long long __max_align_ll;
    long double __max_align_ld;
} max_align_t;
#endif

#define offsetof(type, member) __builtin_offsetof(type, member)

#if defined __STDC_VERSION__ && __STDC_VERSION__ >= 202311L
#define __STDC_VERSION_STDDEF_H__ 202311L
typedef typeof(nullptr) nullptr_t;
#define unreachable() __builtin_unreachable()
#endif

#endif

/* The C library asks for parts of this header with __need_ macros; every
   part is always given, so they are only cleared. */
#ifndef __wint_t_defined_by_ryvex
#define __wint_t_defined_by_ryvex
#if defined __need_wint_t && !defined _WINT_T
#define _WINT_T 1
typedef __WINT_TYPE__ wint_t;
#endif
#endif

#undef NULL
#define NULL ((void *)0)

#undef __need_size_t
#undef __need_ptrdiff_t
#undef __need_wchar_t
#undef __need_wint_t
#undef __need_NULL
#undef __need_offsetof
#undef __need_max_align_t
