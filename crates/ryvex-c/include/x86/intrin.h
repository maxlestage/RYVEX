#ifndef __RYVEX_INTRIN_H
#define __RYVEX_INTRIN_H

/* The functions of the compiler of Windows that programs use are known to
   RYVEX: a program may declare them again, or alone, without this header. */

#include <immintrin.h>

typedef int __ryvex_windows_functions;

#define __assume(x) __builtin_assume(x)
#define __noop(...) ((void)0)

#endif
