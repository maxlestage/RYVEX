/* strings.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.
   Not of C: the comparisons that ignore case under the names programs written
   for other systems know them by. */
#ifndef __RYVEX_STRINGS_H
#define __RYVEX_STRINGS_H

#include <stddef.h>

int _stricmp(const char *, const char *);
int _strnicmp(const char *, const char *, size_t);

static inline int strcasecmp(const char *a, const char *b) {
    return _stricmp(a, b);
}

static inline int strncasecmp(const char *a, const char *b, size_t n) {
    return _strnicmp(a, b, n);
}

#endif
