/* string.h for the GNU C library: the header of the library, and what it
   only gives GCC and clang: its checks of _FORTIFY_SOURCE (see
   <sys/cdefs.h>), strdupa and strndupa (provided by RYVEX). */
#include_next <string.h>

#if defined _STRING_H && defined __USE_GNU && defined __GLIBC__ && !defined strdupa
/* A copy of a string in memory of the stack, as alloca takes it. */
# define strdupa(s) \
  ({ const char *__old = (s); \
     size_t __len = strlen (__old) + 1; \
     char *__new = (char *) __builtin_alloca (__len); \
     (char *) memcpy (__new, __old, __len); })
# define strndupa(s, n) \
  ({ const char *__old = (s); \
     size_t __len = strnlen (__old, (n)); \
     char *__new = (char *) __builtin_alloca (__len + 1); \
     __new[__len] = '\0'; \
     (char *) memcpy (__new, __old, __len); })
#endif

#if defined _STRING_H && defined __RYVEX_GLIBC_FORTIFY && __USE_FORTIFY_LEVEL > 0 \
    && defined __fortify_function
# include <bits/string_fortified.h>
#endif
