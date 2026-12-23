/* Structures among variable arguments where `va_list` is not a pointer:
   x86-64 and AArch64 Linux. This file is compiled twice, as side A
   (-DSIDE_A) and as side B, like abi.c: each side defines the functions
   below under its own prefix and calls those of the other side, and every
   result goes to check().

   The structures of at most 16 bytes x86-64 has in one or two eightbytes,
   each in a register of its kind or all on the stack; the larger ones and
   the packed ones whole on the stack. AArch64 has the homogeneous float
   aggregates in float registers, the other structures of at most 16 bytes
   in integer registers, the larger ones through their address. Named
   structures come before the variable arguments too, some with no
   register left. */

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

struct s1 { signed char a; };
struct s2 { short a; };
struct s4f { float a; };
struct s5 { signed char a[5]; };
struct s8d { double a; };
struct s8ff { float a, b; };
struct s8if { int a; float b; };
struct s9 { signed char a[9]; };
struct s12 { int a, b, c; };
struct s12f { float a, b, c; };
struct s16 { i64 a, b; };
struct s16d { double a, b; };
struct s16id { i64 a; double b; };
struct s16di { double a; i64 b; };
struct s16f { float a, b, c, d; };
struct s16p { signed char a; double b; };
struct s16m { float a; int b; double c; };
struct nest { struct s8ff a; struct s4f b; };
union u8 { double a; i64 b; };
union u16 { struct s12 a; double b; };
struct s20 { int a[5]; };
struct s20f { float a[5]; };
struct s24 { i64 a, b, c; };
struct s24d { double a, b, c; };
struct s32d { double a, b, c, d; };
struct s24m { double a; float b; i64 c; };
struct s40 { i64 a[5]; };
#ifdef __x86_64__
struct __attribute__((packed)) p7 { signed char a; int b; short c; };
struct __attribute__((packed)) p12 { short a; double b; short c; };
#endif

#define F_A(F) F(a)
#define F_AB(F) F(a) F(b)
#define F_ABC(F) F(a) F(b) F(c)
#define F_ABCD(F) F(a) F(b) F(c) F(d)
#define F_A3(F) F(a[0]) F(a[1]) F(a[2])
#define F_A5(F) F_A3(F) F(a[3]) F(a[4])
#define F_A9(F) F_A5(F) F(a[5]) F(a[6]) F(a[7]) F(a[8])
#define F_NEST(F) F(a.a) F(a.b) F(b.a)
#define F_U16(F) F(a.a) F(a.b) F(a.c)

#define SMALL(T) \
    T(struct, s1, F_A) T(struct, s2, F_A) T(struct, s4f, F_A) T(struct, s5, F_A5) \
    T(struct, s8d, F_A) T(struct, s8ff, F_AB) T(struct, s8if, F_AB) T(struct, s9, F_A9) T(struct, s12, F_ABC) \
    T(struct, s12f, F_ABC) T(struct, s16, F_AB) T(struct, s16d, F_AB) T(struct, s16id, F_AB) \
    T(struct, s16di, F_AB) T(struct, s16f, F_ABCD) T(struct, s16p, F_AB) T(struct, s16m, F_ABC) \
    T(struct, nest, F_NEST) T(union, u8, F_A) T(union, u16, F_U16)
#define LARGE(T) \
    T(struct, s20, F_A5) T(struct, s20f, F_A5) T(struct, s24, F_ABC) T(struct, s24d, F_ABC) T(struct, s32d, F_ABCD) \
    T(struct, s24m, F_ABC) T(struct, s40, F_A5)
#ifdef __x86_64__
#define TYPES(T) SMALL(T) LARGE(T) T(struct, p7, F_ABC) T(struct, p12, F_ABC)
#else
#define TYPES(T) SMALL(T) LARGE(T)
#endif

/* The fields take 3, -1, 7, -9, 23... from n = 1. */
#define SET(f) v.f = (n = 5 - 2 * n);
#define ADD(f) h = h * 31 + (u64)(i64)v.f;
#define HELPERS(kind, t, FIELDS) \
    static kind t make_##t(i64 n) { kind t v; FIELDS(SET) return v; } \
    static u64 hash_##t(kind t v) { u64 h = sizeof v; FIELDS(ADD) return h; }
TYPES(HELPERS)

#define NEXT(t) h = h * 31 + hash_##t(va_arg(ap, t_##t))
#define NAMED(kind, t, FIELDS) typedef kind t t_##t;
TYPES(NAMED)

/* One hexadecimal digit of `kinds` for each variable argument, the first
   in the lowest digit. */
static u64 walk(u64 kinds, va_list ap) {
    u64 h = 7;
    for (; kinds; kinds >>= 4) {
        switch (kinds & 15) {
        case 1: h = h * 31 + (u64)(i64)va_arg(ap, int); break;
        case 2: h = h * 31 + (u64)va_arg(ap, i64); break;
        case 3: h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4); break;
        case 4: NEXT(s1); break;
        case 5: NEXT(s4f); break;
        case 6: NEXT(s8ff); break;
        case 7: NEXT(s8if); break;
        case 8: NEXT(s12); break;
        case 9: NEXT(s12f); break;
        case 10: NEXT(s16); break;
        case 11: NEXT(s16d); break;
        case 12: NEXT(s16id); break;
        case 13: NEXT(s16f); break;
        case 14: NEXT(s16m); break;
        default: NEXT(s9); break;
        }
    }
    return h;
}

/* The other structures. */
static u64 walk_others(u64 kinds, va_list ap) {
    u64 h = 11;
    for (; kinds; kinds >>= 4) {
        switch (kinds & 15) {
        case 1: h = h * 31 + (u64)(i64)va_arg(ap, int); break;
        case 2: h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4); break;
        case 3: NEXT(s2); break;
        case 4: NEXT(s5); break;
        case 5: NEXT(s8d); break;
        case 6: NEXT(s16di); break;
        case 7: NEXT(s16p); break;
        case 8: NEXT(nest); break;
        case 9: NEXT(u8); break;
        case 10: NEXT(u16); break;
        case 11: NEXT(s20); break;
        case 12: NEXT(s20f); break;
        case 13: NEXT(s24); break;
        case 14: NEXT(s24d); break;
        case 15: NEXT(s32d); break;
        }
    }
    return h;
}

/* And the last ones. */
static u64 walk_more(u64 kinds, va_list ap) {
    u64 h = 13;
    for (; kinds; kinds >>= 4) {
        switch (kinds & 15) {
        case 1: h = h * 31 + (u64)(i64)va_arg(ap, int); break;
        case 2: h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4); break;
        case 3: NEXT(s24m); break;
        case 4: NEXT(s40); break;
        case 5: NEXT(s16); break;
#ifdef __x86_64__
        case 6: NEXT(p7); break;
        case 7: NEXT(p12); break;
#endif
        }
    }
    return h;
}

u64 MINE(variable)(u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap);
    va_end(ap);
    return h;
}

u64 MINE(others)(u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk_others(kinds, ap);
    va_end(ap);
    return h;
}

u64 MINE(more)(u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk_more(kinds, ap);
    va_end(ap);
    return h;
}

/* Large structures named before the variable arguments: on x86-64 on the
   stack, between the words of the other arguments; on AArch64 through
   their addresses, in integer registers or on the stack. */
u64 MINE(after_large)(i64 a, struct s24 s, double d, struct s40 t, i64 b, i64 c, i64 e, i64 f, i64 g, struct s24m u,
                      u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk_more(kinds, ap);
    va_end(ap);
    h = h * 31 + (u64)(a + 2 * b + 3 * c + 4 * e + 5 * f + 6 * g + (i64)(d * 4));
    return h * 31 + hash_s24(s) + 3 * hash_s40(t) + 5 * hash_s24m(u);
}

/* Named structures before the variable arguments: on x86-64 `s` and `t`
   find no integer register and `f` takes the last one; on AArch64 `t`
   goes to the stack. */
u64 MINE(after_integers)(i64 a, i64 b, i64 c, i64 d, i64 e, struct s16 s, i64 f, struct s16id t, int g, u64 kinds,
                         ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap);
    va_end(ap);
    h = h * 31 + (u64)(a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g);
    return h * 31 + hash_s16(s) + 3 * hash_s16id(t);
}

/* Seven integers: on AArch64 `s` does not fit the last register, goes to
   the stack, and `h` follows it there. */
u64 MINE(after_seven)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, struct s16 s, i64 h, struct s12f t,
                      struct s8if u, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 r = walk(kinds, ap);
    va_end(ap);
    r = r * 31 + (u64)(a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h);
    return r * 31 + hash_s16(s) + 3 * hash_s12f(t) + 5 * hash_s8if(u);
}

/* Seven floats: `p` finds one float register where it wants two. */
u64 MINE(after_floats)(double a, double b, double c, double d, double e, double f, double g, struct s16d p,
                       double z, struct s8ff q, struct s16di r, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap);
    va_end(ap);
    h = h * 31 + (u64)(i64)((a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * z) * 4);
    return h * 31 + hash_s16d(p) + 3 * hash_s8ff(q) + 5 * hash_s16di(r);
}

/* Six floats: `p` finds two float registers where it wants three, as many
   as it has doublewords on AArch64: it is on the stack all the same, and
   `z` after it. */
u64 MINE(after_few)(double a, double b, double c, double d, double e, double f, struct s12f p, double z, u64 kinds,
                    ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap);
    va_end(ap);
    h = h * 31 + (u64)(i64)((a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * z) * 4);
    return h * 31 + hash_s12f(p);
}

/* A structure for a result, and structures read by another function. */
struct s16id MINE(sum)(int count, ...) {
    struct s16id total = {0, 0};
    va_list ap;
    va_start(ap, count);
    while (count-- > 0) {
        struct s16id v = va_arg(ap, struct s16id);
        struct s8ff w = va_arg(ap, struct s8ff);
        total.a += v.a + (i64)w.a;
        total.b += v.b + w.b;
    }
    va_end(ap);
    return total;
}

/* A result through a hidden pointer. */
struct wide { i64 a, b; double c; };
struct wide MINE(wide)(int count, ...) {
    struct wide total = {count, 0, 0};
    va_list ap;
    va_start(ap, count);
    while (count-- > 0) {
        struct s16 v = va_arg(ap, struct s16);
        total.a += v.a;
        total.b += v.b * 3;
        total.c += va_arg(ap, struct s8d).a;
    }
    va_end(ap);
    return total;
}

u64 MINE(list)(u64 kinds, va_list ap) {
    return walk(kinds, ap) * 3;
}

u64 THEIRS(list)(u64, va_list);

u64 MINE(forward)(u64 kinds, ...) {
    va_list ap, again;
    va_start(ap, kinds);
    va_copy(again, ap);
    u64 h = THEIRS(list)(kinds, ap);
    h = h * 31 + walk(kinds, again);
    va_end(again);
    va_end(ap);
    return h;
}

typedef u64 (*variable_function)(u64, ...);
variable_function MINE(pick)(int other) {
    return other ? MINE(others) : MINE(variable);
}

u64 THEIRS(variable)(u64, ...);
u64 THEIRS(others)(u64, ...);
u64 THEIRS(more)(u64, ...);
u64 THEIRS(after_large)(i64, struct s24, double, struct s40, i64, i64, i64, i64, i64, struct s24m, u64, ...);
u64 THEIRS(after_integers)(i64, i64, i64, i64, i64, struct s16, i64, struct s16id, int, u64, ...);
u64 THEIRS(after_seven)(i64, i64, i64, i64, i64, i64, i64, struct s16, i64, struct s12f, struct s8if, u64, ...);
u64 THEIRS(after_floats)(double, double, double, double, double, double, double, struct s16d, double, struct s8ff,
                         struct s16di, u64, ...);
u64 THEIRS(after_few)(double, double, double, double, double, double, struct s12f, double, u64, ...);
struct s16id THEIRS(sum)(int, ...);
struct wide THEIRS(wide)(int, ...);
u64 THEIRS(forward)(u64, ...);
variable_function THEIRS(pick)(int);

void MINE(run)(i64 k) {
    double half = (double)k / 2;
    /* Each structure alone, then after an integer and a float. */
    check(THEIRS(variable)(0x4, make_s1(k)));
    check(THEIRS(variable)(0x5, make_s4f(k)));
    check(THEIRS(variable)(0x6, make_s8ff(k)));
    check(THEIRS(variable)(0x7, make_s8if(k)));
    check(THEIRS(variable)(0x8, make_s12(k)));
    check(THEIRS(variable)(0x9, make_s12f(k)));
    check(THEIRS(variable)(0xa, make_s16(k)));
    check(THEIRS(variable)(0xb, make_s16d(k)));
    check(THEIRS(variable)(0xc, make_s16id(k)));
    check(THEIRS(variable)(0xd, make_s16f(k)));
    check(THEIRS(variable)(0xe, make_s16m(k)));
    check(THEIRS(variable)(0xf, make_s9(k)));
    check(THEIRS(variable)(0xfedcba987654321, (int)k, k - 6000000000, half, make_s1(k), make_s4f(k + 1),
                           make_s8ff(k + 2), make_s8if(k + 3), make_s12(k + 4), make_s12f(k + 5), make_s16(k + 6),
                           make_s16d(k + 7), make_s16id(k + 8), make_s16f(k + 9), make_s16m(k + 10),
                           make_s9(k + 11)));
    check(THEIRS(others)(0x3, make_s2(k)));
    check(THEIRS(others)(0x4, make_s5(k)));
    check(THEIRS(others)(0x5, make_s8d(k)));
    check(THEIRS(others)(0x6, make_s16di(k)));
    check(THEIRS(others)(0x7, make_s16p(k)));
    check(THEIRS(others)(0x8, make_nest(k)));
    check(THEIRS(others)(0x9, make_u8(k)));
    check(THEIRS(others)(0xa, make_u16(k)));
    check(THEIRS(others)(0xa987654321, (int)k, half, make_s2(k), make_s5(k + 1), make_s8d(k + 2), make_s16di(k + 3),
                         make_s16p(k + 4), make_nest(k + 5), make_u8(k + 6), make_u16(k + 7)));
    /* The large structures. */
    check(THEIRS(others)(0xb, make_s20(k)));
    check(THEIRS(others)(0xc, make_s20f(k)));
    check(THEIRS(others)(0xd, make_s24(k)));
    check(THEIRS(others)(0xe, make_s24d(k)));
    check(THEIRS(others)(0xf, make_s32d(k)));
    check(THEIRS(others)(0xfedcb21, (int)k, half, make_s20(k), make_s20f(k + 1), make_s24(k + 2), make_s24d(k + 3),
                         make_s32d(k + 4)));
    check(THEIRS(others)(0x2e2fef, make_s32d(k), make_s24d(k + 1), make_s32d(k + 2), half, make_s24d(k + 3), half + 1));
    check(THEIRS(more)(0x3, make_s24m(k)));
    check(THEIRS(more)(0x4, make_s40(k)));
    check(THEIRS(more)(0x2514321, (int)k, half, make_s24m(k + 1), make_s40(k + 2), (int)k + 3, make_s16(k + 4),
                       half + 5));
    /* Integers and floats in registers between them, then on the stack
       after them. */
    check(THEIRS(more)(0x2121212121214, make_s40(k), (int)k, half, (int)k + 1, half + 1, (int)k + 2, half + 2,
                       (int)k + 3, half + 3, (int)k + 4, half + 4, (int)k + 5, half + 5));
    check(THEIRS(after_large)(k, make_s24(k + 1), half, make_s40(k + 2), k + 3, k + 4, k + 5, k + 6, k + 7,
                              make_s24m(k + 8), 0));
    check(THEIRS(after_large)(k, make_s24(k + 1), half, make_s40(k + 2), k + 3, k + 4, k + 5, k + 6, k + 7,
                              make_s24m(k + 8), 0x213, make_s24m(k + 9), (int)k, half));
#ifdef __aarch64__
    /* More addresses than integer registers, more members than float
       registers. */
    check(THEIRS(others)(0xdbdbdbdbdb, make_s20(k), make_s24(k + 1), make_s20(k + 2), make_s24(k + 3), make_s20(k + 4),
                         make_s24(k + 5), make_s20(k + 6), make_s24(k + 7), make_s20(k + 8), make_s24(k + 9)));
#endif
#ifdef __x86_64__
    /* Packed structures are in memory, whatever their size. */
    check(THEIRS(more)(0x6, make_p7(k)));
    check(THEIRS(more)(0x7, make_p12(k)));
    check(THEIRS(more)(0x675621, (int)k, half, make_p7(k + 1), make_s16(k + 2), make_p12(k + 3), make_p7(k + 4)));
#endif

    /* The integer registers run out in the middle of a structure, which
       goes whole to the stack; what follows may still find a register. */
    check(THEIRS(variable)(0x1a2222, k, k + 1, k + 2, k + 3, make_s16(k), (int)k + 4));
    check(THEIRS(variable)(0x2a1a22222, k, k + 1, k + 2, k + 3, k + 4, make_s16(k), (int)k + 5, make_s16(k + 1),
                           k + 6));
    check(THEIRS(variable)(0x18f22222, k, k + 1, k + 2, k + 3, k + 4, make_s9(k), make_s12(k + 1), (int)k + 5));
    check(THEIRS(variable)(0x7c7c2222, k, k + 1, k + 2, k + 3, make_s16id(k), make_s8if(k + 1), make_s16id(k + 2),
                           make_s8if(k + 3)));
    check(THEIRS(variable)(0xaaaaaa, make_s16(k), make_s16(k + 1), make_s16(k + 2), make_s16(k + 3), make_s16(k + 4),
                           make_s16(k + 5)));
    /* The same with the float registers. */
    check(THEIRS(variable)(0x3b3333333, half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6,
                           make_s16d(k), half + 7));
    check(THEIRS(variable)(0x36d333333, half, half + 1, half + 2, half + 3, half + 4, half + 5, make_s16f(k),
                           make_s8ff(k + 1), half + 6));
    check(THEIRS(variable)(0x3593333333, half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6,
                           make_s12f(k), make_s4f(k + 1), half + 7));
    check(THEIRS(variable)(0xbbbbbb, make_s16d(k), make_s16d(k + 1), make_s16d(k + 2), make_s16d(k + 3),
                           make_s16d(k + 4), make_s16d(k + 5)));
    check(THEIRS(variable)(0x99999, make_s12f(k), make_s12f(k + 1), make_s12f(k + 2), make_s12f(k + 3),
                           make_s12f(k + 4)));
    check(THEIRS(variable)(0xccccccccc, make_s16id(k), make_s16id(k + 1), make_s16id(k + 2), make_s16id(k + 3),
                           make_s16id(k + 4), make_s16id(k + 5), make_s16id(k + 6), make_s16id(k + 7),
                           make_s16id(k + 8)));
    check(THEIRS(others)(0x6666666, make_s16di(k), make_s16di(k + 1), make_s16di(k + 2), make_s16di(k + 3),
                         make_s16di(k + 4), make_s16di(k + 5), make_s16di(k + 6)));
    check(THEIRS(variable)(0xeeeeeee, make_s16m(k), make_s16m(k + 1), make_s16m(k + 2), make_s16m(k + 3),
                           make_s16m(k + 4), make_s16m(k + 5), make_s16m(k + 6)));

    /* Named structures first. */
    check(THEIRS(after_integers)(k, k + 1, k + 2, k + 3, k + 4, make_s16(k), k + 5, make_s16id(k + 1), (int)k + 6,
                                 0));
    check(THEIRS(after_integers)(k, k + 1, k + 2, k + 3, k + 4, make_s16(k), k + 5, make_s16id(k + 1), (int)k + 6,
                                 0x3ca721, (int)k, k + 7, make_s8if(k + 2), make_s16(k + 3), make_s16id(k + 4), half));
    check(THEIRS(after_seven)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, make_s16(k), k + 7, make_s12f(k + 1),
                              make_s8if(k + 2), 0));
    check(THEIRS(after_seven)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, make_s16(k), k + 7, make_s12f(k + 1),
                              make_s8if(k + 2), 0x9b3a1, (int)k, make_s16(k + 3), half, make_s16d(k + 4),
                              make_s12f(k + 5)));
    check(THEIRS(after_floats)(half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, make_s16d(k),
                               half + 7, make_s8ff(k + 1), make_s16di(k + 2), 0) +
          THEIRS(after_few)(half, half + 1, half + 2, half + 3, half + 4, half + 5, make_s12f(k), half + 6, 0x631,
                            (int)k, half + 7, make_s8ff(k + 1)));
    check(THEIRS(after_floats)(half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, make_s16d(k),
                               half + 7, make_s8ff(k + 1), make_s16di(k + 2), 0xc6b35, make_s4f(k + 3), half + 8,
                               make_s16d(k + 4), make_s8ff(k + 5), make_s16id(k + 6)));

    check(hash_s16id(THEIRS(sum)(0)));
    check(hash_s16id(THEIRS(sum)(5, make_s16id(k), make_s8ff(k + 1), make_s16id(k + 2), make_s8ff(k + 3),
                                 make_s16id(k + 4), make_s8ff(k + 5), make_s16id(k + 6), make_s8ff(k + 7),
                                 make_s16id(k + 8), make_s8ff(k + 9))));
    struct wide w = THEIRS(wide)(0);
    check((u64)(w.a + w.b) + (u64)(i64)(w.c * 4));
    w = THEIRS(wide)(4, make_s16(k), make_s8d(k + 1), make_s16(k + 2), make_s8d(k + 3), make_s16(k + 4),
                     make_s8d(k + 5), make_s16(k + 6), make_s8d(k + 7));
    check((u64)(w.a + w.b) + (u64)(i64)(w.c * 4));
    check(THEIRS(forward)(0));
    check(THEIRS(forward)(0xc6b9a7321, (int)k, k + 1, half, make_s8if(k), make_s16(k + 1), make_s12f(k + 2),
                          make_s16d(k + 3), make_s8ff(k + 4), make_s16id(k + 5)));
    check(THEIRS(forward)(0xbbbaaaa, make_s16(k), make_s16(k + 1), make_s16(k + 2), make_s16(k + 3), make_s16d(k + 4),
                          make_s16d(k + 5), make_s16d(k + 6)));

    /* Through a pointer. */
    variable_function f = THEIRS(pick)(0);
    check(f(0));
    check(f(0xedcba987, make_s8if(k), make_s12(k + 1), make_s12f(k + 2), make_s16(k + 3), make_s16d(k + 4),
            make_s16id(k + 5), make_s16f(k + 6), make_s16m(k + 7)));
    f = THEIRS(pick)(1);
    check(f(0xa987654, make_s5(k), make_s8d(k + 1), make_s16di(k + 2), make_s16p(k + 3), make_nest(k + 4),
            make_u8(k + 5), make_u16(k + 6)));
}
