/* What the tests use of <stdlib.h>, as msvcrt.dll has it. */
#ifndef TEST_STDLIB_H
#define TEST_STDLIB_H

#include <stddef.h>

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX 0x7fff

void *malloc(size_t);
void *calloc(size_t, size_t);
void *realloc(void *, size_t);
void free(void *);
void exit(int);
void abort(void);
int atexit(void (*)(void));
int atoi(const char *);
long atol(const char *);
double atof(const char *);
long strtol(const char *, char **, int);
unsigned long strtoul(const char *, char **, int);
double strtod(const char *, char **);
long long _strtoi64(const char *, char **, int);
unsigned long long _strtoui64(const char *, char **, int);
long long _atoi64(const char *);
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *));
typedef struct {
    int quot;
    int rem;
} div_t;
typedef struct {
    long quot;
    long rem;
} ldiv_t;
div_t div(int, int);
ldiv_t ldiv(long, long);
int abs(int);
long labs(long);
int rand(void);
void srand(unsigned);
char *getenv(const char *);

/* The names of C99 for what the library has under its own. */
#define strtoll _strtoi64
#define strtoull _strtoui64
#define atoll _atoi64
static long long llabs(long long v) { return v < 0 ? -v : v; }

#endif
