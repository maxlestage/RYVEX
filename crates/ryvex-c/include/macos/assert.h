/* assert.h for macOS: provided by RYVEX, for libSystem. Read again each
   time it is included: NDEBUG may have changed. */
#ifndef __RYVEX_ASSERT_H
#define __RYVEX_ASSERT_H

/* Prints the function, the file, the line and the expression, then
   aborts. */
_Noreturn void __assert_rtn(const char *, const char *, int, const char *);

#define static_assert _Static_assert

#endif

#undef assert
#ifdef NDEBUG
#define assert(e) ((void)0)
#else
#define assert(e) ((e) ? (void)0 : __assert_rtn(__func__, __FILE__, __LINE__, #e))
#endif
