/* string.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll. */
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

/* Names of the library that are not of C: comparisons that ignore case,
   copies in new memory, changes in place. */
int _stricmp(const char *, const char *);
int _strnicmp(const char *, const char *, size_t);
int _memicmp(const void *, const void *, size_t);
char *_strdup(const char *);
char *_strlwr(char *);
char *_strupr(char *);
char *_strrev(char *);
char *_strset(char *, int);
char *_strnset(char *, int, size_t);
void *_memccpy(void *, const void *, int, size_t);
size_t strnlen(const char *, size_t);
char *strtok_s(char *, const char *, char **);

/* The name programs written for other systems know it by. */
static inline char *strdup(const char *s) {
    return _strdup(s);
}

#endif
