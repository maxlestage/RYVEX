/* Code without the registers of floats and vectors (-mgeneral-regs-only) and
   whose accesses are aligned (-mstrict-align), as a kernel wants it, between
   two compilers: variable arguments, whose list has no area of vectors, and
   structures out of their alignment. Compiled twice like abi.c, with the
   same program around. */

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

struct __attribute__((packed)) p { signed char a; i64 b; int c; short d; };
struct pair { i64 a, b; };
struct big { i64 a[9]; };

i64 MINE(sum)(int n, va_list l) {
    i64 s = 0;
    while (n--) s = s * 3 + va_arg(l, int);
    return s;
}
i64 THEIRS(sum)(int n, va_list l);

i64 MINE(ints)(int n, ...) {
    va_list l, m;
    va_start(l, n);
    va_copy(m, l);
    i64 s = THEIRS(sum)(n, l);
    s = s * 5 + MINE(sum)(n, m);
    va_end(m);
    va_end(l);
    return s;
}
i64 THEIRS(ints)(int n, ...);

i64 MINE(mixed)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, ...) {
    va_list l;
    va_start(l, f);
    struct pair p = va_arg(l, struct pair);
    int i = va_arg(l, int);
    struct big g = va_arg(l, struct big);
    struct p q = va_arg(l, struct p);
    i64 last = va_arg(l, i64);
    va_end(l);
    return a + b * 2 + c * 3 + d * 5 + e * 7 + f * 11 + p.a * 13 + p.b * 17 + i * 19 + g.a[0] * 23 + g.a[8] * 29 +
           q.a * 31 + q.b * 37 + q.c * 41 + q.d * 43 + last * 47;
}
i64 THEIRS(mixed)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, ...);

struct p MINE(move)(struct p *at, struct p by) {
    struct p old = *at;
    at->a += by.a;
    at->b += by.b;
    at->c ^= by.c;
    at->d = (short)(at->d - by.d);
    return old;
}
struct p THEIRS(move)(struct p *at, struct p by);

struct big MINE(copy)(const struct big *of, i64 n) {
    struct big b = *of;
    for (int i = 0; i < 9; i++) b.a[i] += n * i;
    return b;
}
struct big THEIRS(copy)(const struct big *of, i64 n);

static u64 all(const struct p *q) { return (u64)q->a * 1000003 + (u64)q->b * 10007 + (u64)q->c * 101 + (u64)q->d; }

void MINE(run)(i64 k) {
    int n = (int)k;
    check((u64)THEIRS(ints)(3, n, n + 1, n + 2));
    check((u64)THEIRS(ints)(12, 1, 2, 3, n, 5, 6, 7, 8, n, 10, 11, 12));
    struct pair pair = {k, k * 7};
    struct big big = {{k, 2, 3, 4, 5, 6, 7, 8, k + 9}};
    struct { char before; struct p p[2]; } at = {1, {{1, k << 33, n, 4}, {-5, ~k, 7, (short)-n}}};
    check((u64)THEIRS(mixed)(k, 2, 3, 4, 5, 6, pair, n, big, at.p[1], k * 3));
    struct p old = THEIRS(move)(&at.p[0], at.p[1]);
    check(all(&old));
    check(all(&at.p[0]));
    check(all(&at.p[1]));
    struct big moved = THEIRS(copy)(&big, k);
    for (int i = 0; i < 9; i += 4) check((u64)moved.a[i]);
}
