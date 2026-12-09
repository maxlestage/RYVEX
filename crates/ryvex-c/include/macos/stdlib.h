/* stdlib.h for macOS: provided by RYVEX, for libSystem. Left out:
   quick_exit and at_quick_exit, which the library does not have. On x86-64
   strtold is strtod: long double is double for RYVEX, and the function of
   the library returns the 80-bit type of that processor. */
#ifndef __RYVEX_STDLIB_H
#define __RYVEX_STDLIB_H

#include <stddef.h>

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX 0x7fffffff

/* The most bytes a character has in the current locale. */
extern int __mb_cur_max;
#define MB_CUR_MAX ((size_t)__mb_cur_max)

typedef struct {
    int quot;
    int rem;
} div_t;
typedef struct {
    long quot;
    long rem;
} ldiv_t;
typedef struct {
    long long quot;
    long long rem;
} lldiv_t;

double atof(const char *);
int atoi(const char *);
long atol(const char *);
long long atoll(const char *);
double strtod(const char *restrict, char **restrict);
float strtof(const char *restrict, char **restrict);
long strtol(const char *restrict, char **restrict, int);
long long strtoll(const char *restrict, char **restrict, int);
unsigned long strtoul(const char *restrict, char **restrict, int);
unsigned long long strtoull(const char *restrict, char **restrict, int);
int rand(void);
void srand(unsigned);
void *aligned_alloc(size_t, size_t);
void *calloc(size_t, size_t);
void free(void *);
void *malloc(size_t);
void *realloc(void *, size_t);
_Noreturn void abort(void);
int atexit(void (*)(void));
_Noreturn void exit(int);
_Noreturn void _Exit(int);
char *getenv(const char *);
int system(const char *);
void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *));
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
int abs(int);
long labs(long);
long long llabs(long long);
div_t div(int, int);
ldiv_t ldiv(long, long);
lldiv_t lldiv(long long, long long);
int mblen(const char *, size_t);
int mbtowc(wchar_t *restrict, const char *restrict, size_t);
int wctomb(char *, wchar_t);
size_t mbstowcs(wchar_t *restrict, const char *restrict, size_t);
size_t wcstombs(char *restrict, const wchar_t *restrict, size_t);

#if defined __x86_64__
static inline long double strtold(const char *restrict s, char **restrict end) {
    return strtod(s, end);
}
#else
long double strtold(const char *restrict, char **restrict);
#endif

/* Of the system, not of C. */
int setenv(const char *, const char *, int);
int unsetenv(const char *);
int putenv(char *);
long random(void);
void srandom(unsigned);
unsigned arc4random(void);
unsigned arc4random_uniform(unsigned);

#endif
