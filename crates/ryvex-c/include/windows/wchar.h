/* wchar.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.
   Wide characters are 16-bit units of UTF-16.

   Defined here over what the library has: swprintf and vswprintf (those of
   the library take no size), wcstok (the one of the library keeps its place
   itself), wcstoll, wcstoull, wcstof, wcstold, mbsinit, fwide and the
   wmem functions. Left out: vwscanf, vfwscanf, vswscanf.

   In the formats of the wide functions %s is a wide text; %ls is a wide
   text and %hs a narrow one in every function of the library. */
#ifndef __RYVEX_WCHAR_H
#define __RYVEX_WCHAR_H

#include <stdarg.h>
#include <stddef.h>

#ifndef __RYVEX_FILE
#define __RYVEX_FILE
typedef struct _iobuf {
    char *_ptr;
    int _cnt;
    char *_base;
    int _flag;
    int _file;
    int _charbuf;
    int _bufsiz;
    char *_tmpfname;
} FILE;
#endif

#ifndef __RYVEX_WINT_T
#define __RYVEX_WINT_T
typedef __WINT_TYPE__ wint_t;
#endif
typedef int mbstate_t;
struct tm;

#ifndef WEOF
#define WEOF ((wint_t)0xffff)
#endif
#ifndef WCHAR_MIN
#define WCHAR_MIN 0
#define WCHAR_MAX 0xffff
#endif

int fwprintf(FILE *restrict, const wchar_t *restrict, ...);
int fwscanf(FILE *restrict, const wchar_t *restrict, ...);
int swscanf(const wchar_t *restrict, const wchar_t *restrict, ...);
int vfwprintf(FILE *restrict, const wchar_t *restrict, va_list);
int vwprintf(const wchar_t *restrict, va_list);
int wprintf(const wchar_t *restrict, ...);
int wscanf(const wchar_t *restrict, ...);
wint_t fgetwc(FILE *);
wchar_t *fgetws(wchar_t *restrict, int, FILE *restrict);
wint_t fputwc(wchar_t, FILE *);
int fputws(const wchar_t *restrict, FILE *restrict);
wint_t getwc(FILE *);
wint_t getwchar(void);
wint_t putwc(wchar_t, FILE *);
wint_t putwchar(wchar_t);
wint_t ungetwc(wint_t, FILE *);
double wcstod(const wchar_t *restrict, wchar_t **restrict);
long wcstol(const wchar_t *restrict, wchar_t **restrict, int);
unsigned long wcstoul(const wchar_t *restrict, wchar_t **restrict, int);
wchar_t *wcscpy(wchar_t *restrict, const wchar_t *restrict);
wchar_t *wcsncpy(wchar_t *restrict, const wchar_t *restrict, size_t);
wchar_t *wcscat(wchar_t *restrict, const wchar_t *restrict);
wchar_t *wcsncat(wchar_t *restrict, const wchar_t *restrict, size_t);
int wcscmp(const wchar_t *, const wchar_t *);
int wcscoll(const wchar_t *, const wchar_t *);
int wcsncmp(const wchar_t *, const wchar_t *, size_t);
size_t wcsxfrm(wchar_t *restrict, const wchar_t *restrict, size_t);
wchar_t *wcschr(const wchar_t *, wchar_t);
size_t wcscspn(const wchar_t *, const wchar_t *);
wchar_t *wcspbrk(const wchar_t *, const wchar_t *);
wchar_t *wcsrchr(const wchar_t *, wchar_t);
size_t wcsspn(const wchar_t *, const wchar_t *);
wchar_t *wcsstr(const wchar_t *, const wchar_t *);
size_t wcslen(const wchar_t *);
size_t wcsftime(wchar_t *restrict, size_t, const wchar_t *restrict, const struct tm *restrict);
wint_t btowc(int);
int wctob(wint_t);
size_t mbrlen(const char *restrict, size_t, mbstate_t *restrict);
size_t mbrtowc(wchar_t *restrict, const char *restrict, size_t, mbstate_t *restrict);
size_t wcrtomb(char *restrict, wchar_t, mbstate_t *restrict);
size_t mbsrtowcs(wchar_t *restrict, const char **restrict, size_t, mbstate_t *restrict);
size_t wcsrtombs(char *restrict, const wchar_t **restrict, size_t, mbstate_t *restrict);

/* Names of the library that are not of C. _vsnwprintf does not end a text
   that fills the array, and returns -1 when it does not fit. */
int _snwprintf(wchar_t *, size_t, const wchar_t *, ...);
int _vsnwprintf(wchar_t *, size_t, const wchar_t *, va_list);
long long _wcstoi64(const wchar_t *, wchar_t **, int);
unsigned long long _wcstoui64(const wchar_t *, wchar_t **, int);
wchar_t *wcstok_s(wchar_t *, const wchar_t *, wchar_t **);
int _wcsicmp(const wchar_t *, const wchar_t *);
int _wcsnicmp(const wchar_t *, const wchar_t *, size_t);
wchar_t *_wcsdup(const wchar_t *);
wchar_t *_wcslwr(wchar_t *);
wchar_t *_wcsupr(wchar_t *);
wchar_t *_wcsrev(wchar_t *);
size_t wcsnlen(const wchar_t *, size_t);
FILE *_wfopen(const wchar_t *, const wchar_t *);

/* Of C99: a negative result when the text and its end do not fit. */
static inline int vswprintf(wchar_t *restrict s, size_t n, const wchar_t *restrict format, va_list ap) {
    int r;
    if (n == 0) return -1;
    r = _vsnwprintf(s, n, format, ap);
    if (r < 0 || (size_t)r >= n) {
        s[n - 1] = 0;
        return -1;
    }
    return r;
}

static inline int swprintf(wchar_t *restrict s, size_t n, const wchar_t *restrict format, ...) {
    va_list ap;
    int r;
    va_start(ap, format);
    r = vswprintf(s, n, format, ap);
    va_end(ap);
    return r;
}

static inline wchar_t *wcstok(wchar_t *restrict s, const wchar_t *restrict separators, wchar_t **restrict place) {
    return wcstok_s(s, separators, place);
}

static inline long long wcstoll(const wchar_t *restrict s, wchar_t **restrict end, int base) {
    return _wcstoi64(s, end, base);
}

static inline unsigned long long wcstoull(const wchar_t *restrict s, wchar_t **restrict end, int base) {
    return _wcstoui64(s, end, base);
}

static inline float wcstof(const wchar_t *restrict s, wchar_t **restrict end) {
    return (float)wcstod(s, end);
}

static inline long double wcstold(const wchar_t *restrict s, wchar_t **restrict end) {
    return wcstod(s, end);
}

/* The state of a conversion is the bytes of a character begun. */
static inline int mbsinit(const mbstate_t *state) {
    return state == 0 || *state == 0;
}

/* The streams of the library take bytes and wide characters alike. */
static inline int fwide(FILE *stream, int mode) {
    (void)stream;
    return mode;
}

static inline wchar_t *wmemchr(const wchar_t *s, wchar_t c, size_t n) {
    for (; n != 0; n--, s++) {
        if (*s == c) return (wchar_t *)s;
    }
    return 0;
}

static inline int wmemcmp(const wchar_t *a, const wchar_t *b, size_t n) {
    for (; n != 0; n--, a++, b++) {
        if (*a != *b) return *a < *b ? -1 : 1;
    }
    return 0;
}

static inline wchar_t *wmemmove(wchar_t *to, const wchar_t *from, size_t n) {
    size_t i;
    if (to < from) {
        for (i = 0; i < n; i++) to[i] = from[i];
    } else {
        for (i = n; i != 0; i--) to[i - 1] = from[i - 1];
    }
    return to;
}

static inline wchar_t *wmemcpy(wchar_t *restrict to, const wchar_t *restrict from, size_t n) {
    return wmemmove(to, from, n);
}

static inline wchar_t *wmemset(wchar_t *s, wchar_t c, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) s[i] = c;
    return s;
}

#endif
