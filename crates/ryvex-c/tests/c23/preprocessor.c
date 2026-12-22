/* The preprocessor of C23: #elifdef and #elifndef, #warning, #embed and
   its parameters, __has_embed, __has_include, __has_c_attribute, true and
   false in #if, __VA_OPT__, and __STDC_VERSION__. */
#include "../c/free.h"

#define DEFINED
#ifdef NOT_DEFINED
#define BRANCH 1
#elifndef DEFINED
#define BRANCH 2
#elifdef DEFINED
#define BRANCH 3
#else
#define BRANCH 4
#endif

#ifndef DEFINED
#define SECOND 1
#elifdef NOT_DEFINED
#define SECOND 2
#elifndef NOT_DEFINED
#define SECOND 3
#endif

#if 0
#elifdef DEFINED
#define THIRD 1
#endif

#if true && !false
#define TRUTH 1
#else
#define TRUTH 0
#endif

#warning "a warning, which does not stop the compilation"

#if __has_include("../c/free.h") && !__has_include("no/such/header.h")
#define INCLUDES 1
#else
#define INCLUDES 0
#endif

#if __has_embed("embed.txt") == __STDC_EMBED_FOUND__ && __has_embed("embed.txt" limit(0)) == __STDC_EMBED_EMPTY__ \
    && __has_embed("no/such/file") == __STDC_EMBED_NOT_FOUND__
#define EMBEDS 1
#else
#define EMBEDS 0
#endif

static const unsigned char whole[] = {
#embed "embed.txt"
};

static const char text[] = {
#embed "embed.txt" limit(9) suffix(, 0)
};

static const int empty[] = {
#embed "embed.txt" limit(0) prefix(1, ) if_empty(-1)
};

static const int framed[] = {
#embed "embed.txt" prefix(100, ) suffix(, 200) limit(3)
};

#define ATTRIBUTES                                                                                   \
    ((__has_c_attribute(nodiscard) > 0) + 2 * (__has_c_attribute(deprecated) > 0)                    \
     + 4 * (__has_c_attribute(fallthrough) > 0) + 8 * (__has_c_attribute(maybe_unused) > 0)         \
     + 16 * (__has_c_attribute(noreturn) > 0) + 32 * (__has_c_attribute(no_such_attribute) > 0)     \
     + 64 * (__has_c_attribute(gnu::aligned) > 0) + 128 * (__has_c_attribute(__nodiscard__) > 0))

static long add(long a, long b, long c) { return a + b + c; }
static long neg(long a) { return -a; }
#define CALL(f, a, ...) f(a __VA_OPT__(, ) __VA_ARGS__)
#define NOTHING
#define NAMED(x, ...) x##__VA_OPT__(_more)

static int one = 1, one_more = 2;

static void line(const char *name, long v) {
    put_str(name);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

int main(void) {
    line("branches", BRANCH * 100 + SECOND * 10 + THIRD);
    line("truth", TRUTH);
    line("includes", INCLUDES);
    line("embeds", EMBEDS);
    line("whole", sizeof whole);
    line("last", whole[sizeof whole - 1]);
    put_str(text);
    put_char('\n');
    line("empty", sizeof empty / sizeof empty[0] * 10 + empty[0]);
    line("framed", framed[0] + framed[1] + framed[2] + framed[3] + framed[4]);
    line("attributes", ATTRIBUTES);
    line("va_opt", CALL(add, 1, 2, 3) * 100 + CALL(neg, 5) * 10 + CALL(neg, 7, NOTHING));
    line("va_opt named", NAMED(one) * 10 + NAMED(one, x));
    line("version", __STDC_VERSION__ >= 202311L);
    flush();
    return 0;
}
