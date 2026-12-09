/* stdlib.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.

   Defined here over what the library has: atoll, strtoll, strtoull, strtof,
   strtold, llabs, lldiv, _Exit. Left out: aligned_alloc (the memory of
   _aligned_malloc is not freed by free), quick_exit and at_quick_exit. */
#ifndef __RYVEX_STDLIB_H
#define __RYVEX_STDLIB_H

#include <stddef.h>

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX 0x7fff
#define _MAX_PATH 260

/* The most bytes a character has in the current locale. */
int ___mb_cur_max_func(void);
#define MB_CUR_MAX ((size_t)___mb_cur_max_func())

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
double strtod(const char *restrict, char **restrict);
long strtol(const char *restrict, char **restrict, int);
unsigned long strtoul(const char *restrict, char **restrict, int);
int rand(void);
void srand(unsigned);
void *calloc(size_t, size_t);
void free(void *);
void *malloc(size_t);
void *realloc(void *, size_t);
_Noreturn void abort(void);
int atexit(void (*)(void));
_Noreturn void exit(int);
char *getenv(const char *);
int system(const char *);
void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *));
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
int abs(int);
long labs(long);
div_t div(int, int);
ldiv_t ldiv(long, long);
int mblen(const char *, size_t);
int mbtowc(wchar_t *restrict, const char *restrict, size_t);
int wctomb(char *, wchar_t);
size_t mbstowcs(wchar_t *restrict, const char *restrict, size_t);
size_t wcstombs(char *restrict, const wchar_t *restrict, size_t);

/* Names of the library that are not of C. */
int *_errno(void);
long long _atoi64(const char *);
long long _strtoi64(const char *, char **, int);
unsigned long long _strtoui64(const char *, char **, int);
char *_itoa(int, char *, int);
char *_ltoa(long, char *, int);
char *_ultoa(unsigned long, char *, int);
char *_i64toa(long long, char *, int);
char *_ui64toa(unsigned long long, char *, int);
char *_ecvt(double, int, int *, int *);
char *_fcvt(double, int, int *, int *);
char *_gcvt(double, int, char *);
int _putenv(const char *);
char *_fullpath(char *, const char *, size_t);
void _splitpath(const char *, char *, char *, char *, char *);
void _makepath(char *, const char *, const char *, const char *, const char *);
void *_aligned_malloc(size_t, size_t);
void *_aligned_realloc(void *, size_t, size_t);
void _aligned_free(void *);
size_t _msize(void *);
_Noreturn void _exit(int);
unsigned _rotr(unsigned, int);

/* Of C99, over what the library has under other names. */
static inline long long atoll(const char *s) {
    return _atoi64(s);
}

static inline long long strtoll(const char *restrict s, char **restrict end, int base) {
    return _strtoi64(s, end, base);
}

static inline unsigned long long strtoull(const char *restrict s, char **restrict end, int base) {
    return _strtoui64(s, end, base);
}

/* The number is rounded to double, then to float: a text that is within a
   hair of the middle of two floats may go to the other one. */
static inline float strtof(const char *restrict s, char **restrict end) {
    double d = strtod(s, end);
    float f = (float)d;
    /* Too large for float alone: the error strtod did not see. */
    if (__builtin_isinf(f) && !__builtin_isinf(d)) *_errno() = 34;
    return f;
}

/* long double is double. */
static inline long double strtold(const char *restrict s, char **restrict end) {
    return strtod(s, end);
}

static inline long long llabs(long long v) {
    return v < 0 ? -v : v;
}

static inline lldiv_t lldiv(long long a, long long b) {
    lldiv_t r;
    r.quot = a / b;
    r.rem = a % b;
    return r;
}

static inline _Noreturn void _Exit(int status) {
    _exit(status);
}

#endif
