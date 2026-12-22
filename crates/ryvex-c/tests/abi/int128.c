/* __int128 across calls, on the targets of 64 bits. This file is compiled
   twice, as side A (-DSIDE_A) and as side B, like abi.c: each side defines
   the functions below under its own prefix and calls those of the other
   side, and those of its own (the calls of the module), and every result
   goes to check().

   The values are named and variable arguments, at even and at odd places,
   in registers, in the last register, past them on the stack, among
   floats, and results; through a pointer to a function, and in a
   structure through its address. Only additions, subtractions, shifts and
   logical operations: a compiler calls functions of its library for the
   others on some targets.

   A function of the module receives 16 words of variable arguments on
   the stack (`VA_STACK_WORDS`): the lists stay within them.

   SPARC64: clang before 20 gives an __int128 the next place, GCC and the
   later clang an even one (as ryvex-c): the cases at odd places are left
   out there. MIPS64: clang passes a variable __int128 at the next place
   and its `va_arg` looks for it at an even one: the variable ones are left
   out there. Windows on ARM64: the other way round, clang passes it at an
   even place and looks for it at the next one: the variable ones at odd
   places are left out there.

   bitint.c is this file with `_BitInt(WIDTH)` in the place of __int128,
   and structures of them passed by value (not on LoongArch64, where one is
   aligned to 16 bytes, which RYVEX refuses to pass there). clang passes a
   variable _BitInt at an even place on RISC-V, where its `va_arg` looks for
   it at the next one: the variable ones at odd places are left out there. */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

#ifdef __sparc__
#define ODD 0
#else
#define ODD 1
#endif
#if defined(__mips__) && !defined(WIDTH)
#define VARIABLE 0
#else
#define VARIABLE 1
#endif
#if defined(_WIN32) && defined(__aarch64__) || defined(WIDTH) && defined(__riscv)
#define ODD_VARIABLE 0
#else
#define ODD_VARIABLE ODD
#endif
#if defined(WIDTH) && !defined(__loongarch__)
#define STRUCTURES 1
#else
#define STRUCTURES 0
#endif

#ifdef WIDTH
typedef _BitInt(WIDTH) i128;
typedef unsigned _BitInt(WIDTH) u128;
#else
typedef __int128 i128;
typedef unsigned __int128 u128;
#endif
typedef unsigned long long u64;
typedef long long i64;

void check(u64 value);

/* Both words of a value in one. */
static u64 fold(i128 x) { return (u64)x * 3 + (u64)((u128)x >> 64) * 5; }

static i128 make(i64 k, u64 salt) {
    u128 high = (u64)(k * 0x1234567 + (i64)salt);
    u128 low = salt * 0x9e3779b97f4a7c15ull + (u64)k;
    return (i128)(high << 64 | low);
}

struct holder {
    char c;
    i128 v;
    long l;
    u128 u;
};

i128 MINE(ret)(i64 k) { return make(k, 1); }

u128 MINE(uret)(u128 x) { return ~x + 3 + (x >> 60); }

i128 MINE(first)(i128 a, i64 b) { return a + b; }

i128 MINE(second)(i64 a, i128 b) { return b - a; }

i128 MINE(third)(i64 a, i64 b, i128 c, int d) { return (c << 3) + a + b + d; }

i128 MINE(many)(i64 a, i128 b, i64 c, i128 d, i64 e, i128 f, i64 g, i128 h) {
    return (b ^ d) + (f >> 7) - h + a + 2 * c + 3 * e + 4 * g;
}

i128 MINE(evens)(i128 a, i128 b, i128 c, i128 d, i128 e, i64 f, i64 f2, i128 g) {
    return a + (b >> 1) + (c << 2) - d + (e ^ g) + f + 3 * f2;
}

i128 MINE(after4)(i64 a, i64 b, i64 c, i64 d, i128 x, i64 y) { return x + a + 2 * b + 3 * c + 4 * d + 5 * y; }

i128 MINE(after5)(i64 a, i64 b, i64 c, i64 d, i64 e, i128 x, i64 y) {
    return x - a - 2 * b - 3 * c - 4 * d - 5 * e + 6 * y;
}

i128 MINE(after6)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i128 x, i64 y, i64 y2, i128 z) {
    return (x ^ z) + a + b + c + d + e + f + 7 * y + 9 * y2;
}

i128 MINE(after7)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, i128 x, i64 y) {
    return x + a + b + c + d + e + f + g * 11 + y * 13;
}

i128 MINE(after9)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, i64 h, i64 i, i128 x, i64 j) {
    return (x << 1) + a + b + c + d + e + f + g + h + 17 * i + 19 * j;
}

i128 MINE(floats)(i128 b, double a, float c, i128 d, double e, i64 f) {
    return b + (d >> 3) + (i64)(a * 4) + (i64)(c * 8) + (i64)(e * 16) + f;
}

i128 MINE(past_floats)(double a, double b, double c, double d, double e, double f, double g, double h, double i,
                       double j, i128 x, i128 y, double l) {
    return x - y + (i64)(a + b + c + d + e + f + g + h + i + j + 3 * l);
}

u128 MINE(unsigned_mix)(u128 b, unsigned char a, unsigned short c, u128 d, unsigned e) {
    return (b >> 5) + (d << 9) + a + c + e;
}

/* The values after `kinds`, one hexadecimal digit each, from the lowest:
   1 a long long, 2 an __int128, 3 a double. */
static u64 walk(u64 kinds, va_list ap) {
    u64 h = 7;
    for (; kinds; kinds >>= 4) {
        switch (kinds & 15) {
        case 1:
            h = h * 31 + (u64)va_arg(ap, i64);
            break;
        case 2:
            h = h * 31 + fold(va_arg(ap, i128));
            break;
        default:
            h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
            break;
        }
    }
    return h;
}

u64 MINE(variable)(u64 kinds, u64 salt, ...) {
    va_list ap;
    va_start(ap, salt);
    u64 h = walk(kinds, ap) + salt;
    va_end(ap);
    return h;
}

/* A named __int128 before the variable arguments. */
u64 MINE(named_then_variable)(i128 x, i64 a, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap) * 3 + fold(x) + (u64)a;
    va_end(ap);
    return h;
}

i128 MINE(variable_result)(int n, int m, ...) {
    va_list ap;
    va_start(ap, m);
    i128 sum = 0;
    for (int i = 0; i < n; i++)
        sum = (sum << 1) + va_arg(ap, i128);
    va_end(ap);
    return sum + m;
}

typedef i128 (*function)(i128, i64);
function MINE(pick)(void) { return MINE(first); }

void MINE(fill)(i128 v, u128 u, struct holder *h) {
    h->c = (char)v;
    h->v = v;
    h->l = (long)(v >> 40);
    h->u = u + h->c;
}

#if STRUCTURES
struct lone {
    i128 v;
};
struct large {
    i64 a;
    i128 v;
    char c;
};

i128 MINE(of_lone)(i64 a, struct lone x, i64 b, struct lone y) { return x.v + (y.v >> 3) + a * 5 + b; }

struct lone MINE(ret_lone)(i128 x) {
    struct lone s = { x - 9 };
    return s;
}

i128 MINE(many_lone)(struct lone a, i64 b, double c, struct lone d, i64 e, struct lone f, i64 g, i64 h) {
    return (a.v ^ d.v) - f.v + b + (i64)(c * 4) + 3 * e + 5 * g + 7 * h;
}

struct large MINE(of_large)(struct large s, i128 by) {
    s.v += by;
    s.a++;
    s.c = (char)by;
    return s;
}

i128 THEIRS(of_lone)(i64, struct lone, i64, struct lone);
struct lone THEIRS(ret_lone)(i128);
i128 THEIRS(many_lone)(struct lone, i64, double, struct lone, i64, struct lone, i64, i64);
struct large THEIRS(of_large)(struct large, i128);
#endif

i128 THEIRS(ret)(i64);
u128 THEIRS(uret)(u128);
i128 THEIRS(first)(i128, i64);
i128 THEIRS(second)(i64, i128);
i128 THEIRS(third)(i64, i64, i128, int);
i128 THEIRS(many)(i64, i128, i64, i128, i64, i128, i64, i128);
i128 THEIRS(evens)(i128, i128, i128, i128, i128, i64, i64, i128);
i128 THEIRS(after4)(i64, i64, i64, i64, i128, i64);
i128 THEIRS(after5)(i64, i64, i64, i64, i64, i128, i64);
i128 THEIRS(after6)(i64, i64, i64, i64, i64, i64, i128, i64, i64, i128);
i128 THEIRS(after7)(i64, i64, i64, i64, i64, i64, i64, i128, i64);
i128 THEIRS(after9)(i64, i64, i64, i64, i64, i64, i64, i64, i64, i128, i64);
i128 THEIRS(floats)(i128, double, float, i128, double, i64);
i128 THEIRS(past_floats)(double, double, double, double, double, double, double, double, double, double, i128, i128,
                         double);
u128 THEIRS(unsigned_mix)(u128, unsigned char, unsigned short, u128, unsigned);
u64 THEIRS(variable)(u64, u64, ...);
u64 THEIRS(named_then_variable)(i128, i64, u64, ...);
i128 THEIRS(variable_result)(int, int, ...);
function THEIRS(pick)(void);
void THEIRS(fill)(i128, u128, struct holder *);

/* Each case with the functions of the other side, then with those of this
   one. */
#define BOTH(call)            \
    do {                      \
        check(THEIRS call);   \
        check(MINE call);     \
    } while (0)

static u64 r(i128 x) { return fold(x); }

void MINE(run)(i64 k) {
    i128 x = make(k, 2), y = make(-k, 3), z = make(k * 5, 4);
    u128 u = (u128)make(k, 5);
    double half = (double)k / 2;
    check(sizeof(i128) + 100 * _Alignof(i128) + 10000 * sizeof(struct holder));
    check(fold(THEIRS(ret)(k)));
    check(fold(MINE(ret)(k)));
    check(fold((i128)THEIRS(uret)(u)));
    check(fold((i128)MINE(uret)(u)));
    check(r(THEIRS(first)(x, k)));
    check(r(MINE(first)(x, k)));
    check(r(THEIRS(third)(k, k + 1, y, (int)k + 2)));
    check(r(MINE(third)(k, k + 1, y, (int)k + 2)));
    check(r(THEIRS(evens)(x, y, z, x + 1, y + 2, k, k + 1, z + 3)));
    check(r(MINE(evens)(x, y, z, x + 1, y + 2, k, k + 1, z + 3)));
    check(r(THEIRS(after4)(k, k + 1, k + 2, k + 3, x, k + 4)));
    check(r(MINE(after4)(k, k + 1, k + 2, k + 3, x, k + 4)));
    check(r(THEIRS(after6)(k, k + 1, k + 2, k + 3, k + 4, k + 5, y, k + 6, k + 7, z)));
    check(r(MINE(after6)(k, k + 1, k + 2, k + 3, k + 4, k + 5, y, k + 6, k + 7, z)));
    check(r(THEIRS(floats)(x, half, (float)half + 1, y, half + 2, k)));
    check(r(MINE(floats)(x, half, (float)half + 1, y, half + 2, k)));
    check(r(THEIRS(past_floats)(half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, half + 7, half + 8,
                                half + 9, x, y, half + 10)));
    check(r(MINE(past_floats)(half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, half + 7, half + 8,
                              half + 9, x, y, half + 10)));
    check(r((i128)THEIRS(unsigned_mix)(u, (unsigned char)k, (unsigned short)k, u + 7, (unsigned)k)));
    check(r((i128)MINE(unsigned_mix)(u, (unsigned char)k, (unsigned short)k, u + 7, (unsigned)k)));
    check(r(THEIRS(pick)()(z, k)));
    check(r(MINE(pick)()(z, k)));
    struct holder h = {0}, g = {0};
    THEIRS(fill)(x, u, &h);
    MINE(fill)(x, u, &g);
    check(fold(h.v) + (u64)h.c + (u64)h.l + fold((i128)h.u));
    check(fold(g.v) + (u64)g.c + (u64)g.l + fold((i128)g.u));
#if STRUCTURES
    struct lone sx = { x }, sy = { y }, sz = { z };
    struct large l = { k, x, 1 }, m;
    check(r(THEIRS(ret_lone)(z).v));
    check(r(MINE(ret_lone)(z).v));
    check(r(THEIRS(of_lone)(k, sx, k + 1, sy)));
    check(r(MINE(of_lone)(k, sx, k + 1, sy)));
    check(r(THEIRS(many_lone)(sx, k, half, sy, k + 1, sz, k + 2, k + 3)));
    check(r(MINE(many_lone)(sx, k, half, sy, k + 1, sz, k + 2, k + 3)));
    m = THEIRS(of_large)(l, y);
    check(r(m.v) + (u64)m.a + (unsigned char)m.c);
    m = MINE(of_large)(l, y);
    check(r(m.v) + (u64)m.a + (unsigned char)m.c);
    check(sizeof(struct lone) * 100 + _Alignof(struct lone) * 10000 + sizeof(struct large));
#endif
#if ODD
    check(r(THEIRS(second)(k, x)));
    check(r(MINE(second)(k, x)));
    check(r(THEIRS(many)(k, x, k + 1, y, k + 2, z, k + 3, x ^ y)));
    check(r(MINE(many)(k, x, k + 1, y, k + 2, z, k + 3, x ^ y)));
    check(r(THEIRS(after5)(k, k + 1, k + 2, k + 3, k + 4, y, k + 5)));
    check(r(MINE(after5)(k, k + 1, k + 2, k + 3, k + 4, y, k + 5)));
    check(r(THEIRS(after7)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, z, k + 7)));
    check(r(MINE(after7)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, z, k + 7)));
    check(r(THEIRS(after9)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, k + 7, k + 8, x, k + 9)));
    check(r(MINE(after9)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, k + 7, k + 8, x, k + 9)));
#endif
#if VARIABLE
    BOTH((variable)(0x2, 1, x));
    BOTH((variable)(0x22222, 2, x, y, z, x + 1, y + 1));
    BOTH((variable)(0x2222222, 3, x, y, z, x + 1, y + 1, z + 1, x + 2));
    BOTH((variable)(0x2332, 4, x, half, half + 1, y));
    BOTH((named_then_variable)(x, k, 0x22, y, z));
    check(r(THEIRS(variable_result)(3, 5, x, y, z)));
    check(r(MINE(variable_result)(3, 5, x, y, z)));
#if ODD_VARIABLE
    BOTH((variable)(0x21, 5, k, x));
    BOTH((variable)(0x2121, 6, k, x, k + 1, y));
    BOTH((variable)(0x2323, 7, half, x, half + 1, y));
    BOTH((variable)(0x211111, 8, k, k + 1, k + 2, k + 3, k + 4, x));
    BOTH((variable)(0x2111111, 9, k, k + 1, k + 2, k + 3, k + 4, k + 5, x));
    BOTH((variable)(0x21111111, 10, k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, x));
    BOTH((variable)(0x212121, 11, k, x, k + 1, y, k + 2, z));
    BOTH((named_then_variable)(x, k, 0x212, y, k, z));
#endif
#endif
}
