/* assert.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.
   Read again each time it is included: NDEBUG may have changed. */
#ifndef __RYVEX_ASSERT_H
#define __RYVEX_ASSERT_H

/* Prints the expression, the file and the line, then aborts. */
_Noreturn void _assert(const char *, const char *, unsigned);

#define static_assert _Static_assert

#endif

#undef assert
#ifdef NDEBUG
#define assert(e) ((void)0)
#else
#define assert(e) ((e) ? (void)0 : _assert(#e, __FILE__, __LINE__))
#endif
