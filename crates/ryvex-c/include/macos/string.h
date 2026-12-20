/* string.h for macOS: provided by RYVEX, for libSystem. */
#ifndef __RYVEX_STRING_H
#define __RYVEX_STRING_H

#include <stddef.h>

void *memcpy(void *restrict, const void *restrict, size_t);
void *memmove(void *, const void *, size_t);
char *strcpy(char *restrict, const char *restrict);
char *strncpy(char *restrict, const char *restrict, size_t);
char *strcat(char *restrict, const char *restrict);
char *strncat(char *restrict, const char *restrict, size_t);
int memcmp(const void *, const void *, size_t);
int strcmp(const char *, const char *);
int strcoll(const char *, const char *);
int strncmp(const char *, const char *, size_t);
size_t strxfrm(char *restrict, const char *restrict, size_t);
void *memchr(const void *, int, size_t);
char *strchr(const char *, int);
size_t strcspn(const char *, const char *);
char *strpbrk(const char *, const char *);
char *strrchr(const char *, int);
size_t strspn(const char *, const char *);
char *strstr(const char *, const char *);
char *strtok(char *restrict, const char *restrict);
void *memset(void *, int, size_t);
char *strerror(int);
size_t strlen(const char *);

/* Of the system, not of C. */
char *strdup(const char *);
char *strndup(const char *, size_t);
size_t strnlen(const char *, size_t);
char *stpcpy(char *restrict, const char *restrict);
char *stpncpy(char *restrict, const char *restrict, size_t);
size_t strlcpy(char *restrict, const char *restrict, size_t);
size_t strlcat(char *restrict, const char *restrict, size_t);
char *strsep(char **restrict, const char *restrict);
char *strtok_r(char *restrict, const char *restrict, char **restrict);
char *strcasestr(const char *, const char *);
char *strsignal(int);
void *memccpy(void *restrict, const void *restrict, int, size_t);
void *memmem(const void *, size_t, const void *, size_t);

#include <strings.h>

/* _FORTIFY_SOURCE: the copies checked against the sizes of their objects,
   as the SDK has them (secure/_string.h). */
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
#undef memccpy
#define memccpy(dest, ...) __builtin___memccpy_chk(dest, __VA_ARGS__, __darwin_obsz0(dest))
#undef memcpy
#define memcpy(dest, ...) __builtin___memcpy_chk(dest, __VA_ARGS__, __darwin_obsz0(dest))
#undef memmove
#define memmove(dest, ...) __builtin___memmove_chk(dest, __VA_ARGS__, __darwin_obsz0(dest))
#undef memset
#define memset(dest, ...) __builtin___memset_chk(dest, __VA_ARGS__, __darwin_obsz0(dest))
#undef strcpy
#define strcpy(dest, ...) __builtin___strcpy_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#undef stpcpy
#define stpcpy(dest, ...) __builtin___stpcpy_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#undef stpncpy
#define stpncpy(dest, ...) __builtin___stpncpy_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#undef strlcpy
#define strlcpy(dest, ...) __builtin___strlcpy_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#undef strlcat
#define strlcat(dest, ...) __builtin___strlcat_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#undef strncpy
#define strncpy(dest, ...) __builtin___strncpy_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#undef strcat
#define strcat(dest, ...) __builtin___strcat_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#undef strncat
#define strncat(dest, ...) __builtin___strncat_chk(dest, __VA_ARGS__, __darwin_obsz(dest))
#endif

#endif
