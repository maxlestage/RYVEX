#ifndef __RYVEX_MMINTRIN_H
#define __RYVEX_MMINTRIN_H

/* The compiler knows the functions of these headers by itself, once this
   name is declared. Those of MMX, whose registers are those of the x87, are
   not among them: `__m64` is only the 8 bytes that some functions of SSE
   read or write. */
typedef int __ryvex_x86_functions;

typedef long long __m64 __attribute__((__vector_size__(8), __may_alias__));

#endif
