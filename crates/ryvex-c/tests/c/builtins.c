/* Builtins computed in place, preprocessor features, _Generic, statement
   expressions and other extensions. Needs no C library. */
#include "free.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>

#define STR(x) #x
#define XSTR(x) STR(x)
#define CAT(a, b) a##b
#define XCAT(a, b) CAT(a, b)
#define COUNT(...) COUNT_(__VA_ARGS__, 5, 4, 3, 2, 1, 0)
#define COUNT_(a, b, c, d, e, n, ...) n
#define MAX(a, b) ({ __typeof__(a) a_ = (a), b_ = (b); a_ > b_ ? a_ : b_; })
#define TYPE_NAME(x) _Generic((x), int: "int", long: "long", double: "double", char *: "char *", default: "other")
#define SQUARE(x) ((x) * (x))
#define LOG(fmt, ...) log_line(fmt, ##__VA_ARGS__)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(NOT_DEFINED) && (1 << 4) == 16
#define MODERN 1
#elif 1
#define MODERN 0
#endif

#ifndef __CHAR_BIT__
#error no char bit
#endif

struct point { int x, y; };
_Static_assert(sizeof(struct point) == 8, "point size");
_Static_assert(offsetof(struct point, y) == 4, "offset");

static int log_count;
static void log_line(const char *s, ...) {
    log_count++;
    put_str(s);
    put_char('\n');
}

static void show(const char *label, long v) {
    put_str(label);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

static int XCAT(fun, 42)(void) { return 42; }

int main(void) {
    volatile uint64_t w = 0xf0f0000012345678ull;
    volatile unsigned u = 0x80u;
    show("popcount", __builtin_popcountll(w) + 100 * __builtin_popcount(u));
    show("clz", __builtin_clzll(w) + 100 * __builtin_clz(u));
    show("ctz", __builtin_ctzll(w) + 100 * __builtin_ctz(u));
    show("ffs", __builtin_ffs(0) + 100 * __builtin_ffsl((long)u) + 10000 * __builtin_parity(7));
    put_hex(__builtin_bswap64(w));
    put_char(' ');
    put_hex(__builtin_bswap32((uint32_t)w));
    put_char(' ');
    put_hex(__builtin_bswap16((uint16_t)w));
    put_char('\n');
    int r;
    unsigned ur;
    long long lr;
    unsigned long long ulr;
    int ov = __builtin_add_overflow(INT_MAX, 1, &r);
    ov = ov * 2 + __builtin_add_overflow(INT_MAX - 1, 1, &r);
    ov = ov * 2 + __builtin_sub_overflow(0u, 1u, &ur);
    ov = ov * 2 + __builtin_mul_overflow(65536u, 65536u, &ur);
    ov = ov * 2 + __builtin_mul_overflow(-65536, 32768, &r);
    ov = ov * 2 + __builtin_mul_overflow(LLONG_MAX, 2LL, &lr);
    ov = ov * 2 + __builtin_mul_overflow(LLONG_MIN, -1LL, &lr);
    ov = ov * 2 + __builtin_add_overflow(ULLONG_MAX, 1ull, &ulr);
    ov = ov * 2 + __builtin_sub_overflow(LLONG_MIN, 1LL, &lr);
    ov = ov * 2 + __builtin_mul_overflow(3000000000ull, 3ull, &ulr);
    ov = ov * 2 + __builtin_mul_overflow(-1, 1, &ulr);
    show("overflow", ov);
    show("results", r + (long)ur);
    volatile double nan = __builtin_nan(""), one = 1.0;
    show("floats", __builtin_isnan(nan) + 2 * __builtin_isinf(__builtin_inf()) + 4 * __builtin_isunordered(one, nan) +
                       8 * __builtin_isfinite(one) + 16 * (__builtin_fabs(-2.5) == 2.5));
    put_str(XSTR(SQUARE(3)) " " STR(a + b) "\n");
    show("count", COUNT(a) * 100 + COUNT(a, b, c, d));
    show("max", MAX(3, 9) + MAX(-1L, -7L));
    put_str(TYPE_NAME(1));
    put_char(' ');
    put_str(TYPE_NAME(1L));
    put_char(' ');
    put_str(TYPE_NAME((char *)0));
    put_char(' ');
    put_str(TYPE_NAME(1.0f));
    put_char('\n');
    LOG("plain");
    LOG("with %d", 1, 2);
    show("modern", MODERN + 10 * log_count);
    show("line", __LINE__);
    show("fun", fun42() + (int)sizeof(__func__));
    show("limits", (SCHAR_MAX == 127) + (UINT_MAX == 4294967295u) * 2 + (INT64_MIN < 0) * 4 + (SIZE_MAX > 0) * 8);
    bool b = 5;
    show("bool", b + (true << 2));
    int x = ({ int t = 0; for (int i = 0; i < 5; i++) t += i; t; });
    show("stmt", x);
    int range = 0;
    for (int i = 0; i < 10; i++) switch (i) { case 2 ... 5: range++; }
    show("range", range);
    show("elvis", (0 ?: 7) + (3 ?: 9));
    /* The first operand is evaluated once. */
    int turns = 0;
    int both = (turns++ ?: 20) + (++turns ?: 9);
    char *start = "abc", *walk = start, *found = walk++ ?: start;
    show("elvis once", both * 100 + turns * 10 + (walk - start) + (found == start));
    struct point p = (struct point){ .y = 3, .x = 1 };
    show("point", p.x * 10 + p.y);
    int arr[] = { [4] = 1, [1] = 2, 3 };
    show("arr", (long)(sizeof arr / sizeof arr[0]) * 100 + arr[2]);
    __typeof__(5L) z = 5L;
    show("auto", (long)sizeof z);
    typeof(p) q = p;
    show("typeof", q.y);
    show("expect", __builtin_expect(x, 10));
    show("compat", __builtin_types_compatible_p(int, signed) + 2 * __builtin_types_compatible_p(int, long));
    flush();
    return ov & 0x7f;
}
