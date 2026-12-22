/* What a program may write in the place of what the language has: a word
   defined as its GNU spelling, a macro set aside and taken back, characters
   that are not of UTF-8 (this file is not), wide constants in `#if`, the
   modes of GCC. Needs no C library. */
#define restrict __restrict
#define inline __inline__
#include "free.h"

static inline int first(const char *restrict s) {
    return (unsigned char)*s;
}

static __inline__ int second(const char *__restrict s) {
    return (unsigned char)*s;
}

#define LEVEL 2
#pragma push_macro("LEVEL")
#undef LEVEL
#define LEVEL 1
static int inner = LEVEL;
#pragma pop_macro("LEVEL")
static int outer = LEVEL;
#pragma push_macro("GONE")
#define GONE 1
#pragma pop_macro("GONE")
#ifdef GONE
static int gone = 1;
#else
static int gone = 0;
#endif

/* Latin-1, in a comment too: é */
static const char latin[] = "café ÿ!";

#if L'\400' == 256 && L'\x1234' == 0x1234
static int wide = 1;
#else
static int wide = 0;
#endif

typedef int one_byte __attribute__((mode(QI)));
typedef unsigned eight_bytes __attribute__((__mode__(__DI__)));
typedef float a_double __attribute__((mode(DF)));
typedef int a_word __attribute__((mode(pointer)));

static void show(long v) {
    put_long(v);
    put_char(' ');
}

int main(void) {
    show(first("a") + second("b"));
    show(inner);
    show(outer);
    show(gone);
    show(sizeof latin);
    show((unsigned char)latin[3]);
    show((unsigned char)latin[5]);
    show(wide);
    show(sizeof(one_byte));
    show(sizeof(eight_bytes));
    show((eight_bytes)-1 >> 60);
    show(sizeof(a_double));
    show(sizeof(a_word) == sizeof(void *));
    put_char('\n');
    flush();
    return 0;
}
