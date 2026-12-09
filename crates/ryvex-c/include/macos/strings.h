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

#endif
