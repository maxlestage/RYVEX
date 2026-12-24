/* Calls between functions that take memory of the stack while they run
   (`alloca`, arrays of variable length): the arguments of a call and the
   room it leaves its callee stay at the stack pointer, wherever it went, and
   the frame is reached from another register. This file is compiled twice,
   as side A (-DSIDE_A) and as side B, like abi.c: each side defines the
   functions below under its own prefix and calls those of the other side and
   its own; every result goes to check(). */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

typedef unsigned long long u64;
typedef long long i64;

void check(u64 value);

struct s8 { int a, b; };
struct s24 { i64 a, b, c; };

static u64 mix(u64 h, u64 v) {
    return (h ^ v) * 0x100000001b3ULL + (h >> 29);
}

/* Everything the declarations of the two sides need. */
#define DECLARE(name) \
    i64 name(many)(int n, double x, i64 a, i64 b, i64 c, i64 d, i64 e, double y, i64 f, int g, double z, i64 h); \
    double name(floats)(int n, double a, double b); \
    struct s24 name(large)(int n, struct s8 s, struct s24 t); \
    i64 name(variadic)(int n, ...); \
    i64 name(recursive)(int depth, int n); \
    void name(run)(i64 k);
DECLARE(MINE)
DECLARE(THEIRS)

/* Many arguments on the stack, and an array of the size of the first. */
i64 MINE(many)(int n, double x, i64 a, i64 b, i64 c, i64 d, i64 e, double y, i64 f, int g, double z, i64 h) {
    i64 v[n];
    _Alignas(64) char wide[64];
    for (int i = 0; i < n; i++)
        v[i] = a * i + b;
    for (int i = 0; i < 64; i++)
        wide[i] = (char)(i + n);
    double r = THEIRS(floats)(n > 6 ? 6 : n, x + y, z);
    return v[n - 1] + v[0] * 3 + c - d + e * 5 + f - g + h * 7 + (i64)(r * 16) + wide[n % 64] +
           ((u64)wide % 64) * 1000000;
}

/* Floats that live over the calls and the allocations. */
double MINE(floats)(int n, double a, double b) {
    double c = a + b, d = a - b, e = a * b, f = a * 0.5, g = b * 0.25, sum = 0;
    for (int i = 1; i <= n; i++) {
        double row[i * 3];
        for (int k = 0; k < i * 3; k++)
            row[k] = c * k + d;
        if (i == n && n > 1)
            sum += THEIRS(floats)(n - 1, row[i] * 0.5, a - b * 0.25);
        sum += row[i * 3 - 1] + f - g;
        c += 1;
    }
    return sum + c + d + e + f + g;
}

/* A result and an argument in memory. */
struct s24 MINE(large)(int n, struct s8 s, struct s24 t) {
    char *p = __builtin_alloca(n * 100);
    for (int i = 0; i < n * 100; i++)
        p[i] = (char)(i * s.a);
    struct s24 r = {t.a + p[n * 100 - 1], t.b * s.b, t.c - p[n]};
    if (n > 1) {
        struct s24 u = THEIRS(large)(n - 1, s, r);
        r.b ^= u.a + u.b * 3 + u.c * 7;
    }
    return r;
}

/* Variable arguments read above an array of variable length. */
i64 MINE(variadic)(int n, ...) {
    va_list ap;
    i64 v[n];
    va_start(ap, n);
    for (int i = 0; i < n; i++)
        v[i] = i % 3 == 2 ? (i64)(va_arg(ap, double) * 4) : i % 3 ? va_arg(ap, int) : va_arg(ap, i64);
    va_end(ap);
    u64 h = 7;
    for (int i = 0; i < n; i++)
        h = mix(h, (u64)v[i]);
    return (i64)h;
}

/* Each level takes a little, and gives back what a scope took. */
i64 MINE(recursive)(int depth, int n) {
    i64 sum = 0;
    for (int turn = 1; turn < 3; turn++) {
        short here[n + depth * turn];
        for (int i = 0; i < n + depth * turn; i++)
            here[i] = (short)(i * turn);
        if (depth > 0)
            sum += THEIRS(recursive)(depth - 1, n);
        sum = sum * 3 + here[n + depth * turn - 1];
    }
    return sum;
}

void MINE(run)(i64 k) {
    for (int n = 1; n < 20; n++) {
        check((u64)THEIRS(many)(n, n * 0.5, 3, n, -5, 6, 7 * k, 8.25, 9, -10, 11.5, 12));
        check((u64)(i64)(THEIRS(floats)(n % 7 + 1, n * 1.5, (double)k) * 256));
        struct s24 r = THEIRS(large)(n, (struct s8){n, -3}, (struct s24){n * 1000003LL, 77, -k});
        check(mix(mix((u64)r.a, (u64)r.b), (u64)r.c));
        check((u64)THEIRS(variadic)(10, 1LL << 40, n, 2.5, -7LL, 8, 0.75, k, -9, 10.25, 11LL));
        check((u64)THEIRS(recursive)(n % 6, n * 40));
    }
}
