/* strings.h for macOS: provided by RYVEX, for libSystem. Not of C: the
   functions of the system on texts and bytes that <string.h> does not
   have. */
#ifndef __RYVEX_STRINGS_H
#define __RYVEX_STRINGS_H

#include <stddef.h>

int strcasecmp(const char *, const char *);
int strncasecmp(const char *, const char *, size_t);
int bcmp(const void *, const void *, size_t);
void bcopy(const void *, void *, size_t);
void bzero(void *, size_t);
char *index(const char *, int);
char *rindex(const char *, int);
int ffs(int);

/* _FORTIFY_SOURCE, as the SDK has it (secure/_strings.h). */
/* What _FORTIFY_SOURCE asks, as the SDK has it (secure/_common.h): on by
   default (level 2) when the unit is optimized, -D_FORTIFY_SOURCE=0 or
   -U_FORTIFY_SOURCE turns it off; the builtins of the checking functions
   (__builtin___memcpy_chk...) call those of libSystem (__memcpy_chk)
   where the size of the object is known. In <string.h>, <strings.h> and
   <stdio.h>. */
#ifndef __RYVEX_FORTIFY_H
#define __RYVEX_FORTIFY_H

#if !defined(_FORTIFY_SOURCE) && defined(__OPTIMIZE__) && __OPTIMIZE__
#define _FORTIFY_SOURCE 2
#endif

#undef _USE_FORTIFY_LEVEL
#if defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0
#if _FORTIFY_SOURCE > 1
#define _USE_FORTIFY_LEVEL 2
#else
#define _USE_FORTIFY_LEVEL 1
#endif
#else
#define _USE_FORTIFY_LEVEL 0
#endif

#define __darwin_obsz0(object) __builtin_object_size(object, 0)
#define __darwin_obsz(object) __builtin_object_size(object, _USE_FORTIFY_LEVEL > 1 ? 1 : 0)

#endif
#if _USE_FORTIFY_LEVEL > 0
#undef bcopy
#define bcopy(src, dest, ...) __builtin___memmove_chk(dest, src, __VA_ARGS__, __darwin_obsz0(dest))
#undef bzero
#define bzero(dest, ...) __builtin___memset_chk(dest, 0, __VA_ARGS__, __darwin_obsz0(dest))
#endif

#endif
