/* A calling convention at work between two compilers. This file is compiled
   twice, as side A (-DSIDE_A) and as side B: each side defines the functions
   below under its own prefix and calls those of the other side, so that with
   the two sides compiled by different compilers each one is both the caller
   and the callee of every case. Every result goes to check(), which the
   program around prints: whatever compiles the two sides, the output must be
   the same.

   No text, no variable, no table: the code needs nothing but its own
   functions, so it also runs where there is no C library. The values come
   from the argument of run(), which no compiler knows. */

#include <stdarg.h>
#include <stddef.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

typedef unsigned long long u64;
typedef long long i64;

/* `long double`, or with -DWIDE=double another type where the two compilers
   do not have the same one. */
#ifndef WIDE
#define WIDE long double
#endif

void check(u64 value);

/* Structures of 1 to 40 bytes: integers, floats, both, arrays, bit-fields,
   padding inside and at the end. */
struct s1 { signed char a; };
struct s2 { short a; };
struct s2c { signed char a; unsigned char b; };
struct s3 { signed char a[3]; };
struct s4 { int a; };
/* With PAIRED_FLOATS (the importer of LLVM IR on SPARC64), no float ends
   alone in a doubleword: clang passes the padding after one as an `i32`
   that the IR does not tell from an `int`, which the importer refuses. A
   second float, not hashed, takes its place. */
#ifdef PAIRED_FLOATS
struct s4f { float a, pad; };
#else
struct s4f { float a; };
#endif
struct s4m { short a; signed char b; };
struct s5 { signed char a[5]; };
struct s6 { short a[3]; };
struct s7 { signed char a[7]; };
struct s8 { i64 a; };
struct s8d { double a; };
struct s8ff { float a, b; };
/* SPARC passes a float and an integer that share a doubleword in both kinds
   of registers, which RYVEX refuses: integers stand in for the floats. */
#ifdef __sparc__
struct s8if { int a; int b; };
#else
struct s8if { int a; float b; };
#endif
struct s8p { signed char a; int b; };
struct s9 { signed char a[9]; };
struct s12 { int a, b, c; };
#ifdef PAIRED_FLOATS
struct s12f { float a, b, c, pad; };
#else
struct s12f { float a, b, c; };
#endif
struct s16 { i64 a, b; };
struct s16d { double a, b; };
struct s16id { i64 a; double b; };
struct s16di { double a; i64 b; };
struct s16f { float a, b, c, d; };
struct s16p { signed char a; double b; };
#ifdef __sparc__
struct s16m { int a; int b; double c; };
#else
struct s16m { float a; int b; double c; };
#endif
struct s20 { int a[5]; };
struct s20f { float a[5]; };
struct s24 { i64 a, b, c; };
struct s24d { double a, b, c; };
#ifdef PAIRED_FLOATS
struct s24m { double a; float b, pad; i64 c; };
#else
struct s24m { double a; float b; i64 c; };
#endif
struct s32d { double a, b, c, d; };
struct s40 { i64 a[5]; };
struct nest { struct s8ff a; struct s4f b; };
struct sl { long a; signed char b; long c; };
struct sw { wchar_t a; signed char b; wchar_t c[2]; };
struct bits { unsigned a : 3; int b : 7; unsigned c : 12; i64 d : 40; signed char e; short f : 9; };
struct bits2 { signed char a : 3; int b : 5; signed char c; unsigned short d : 4; unsigned e : 20; };
struct bits3 { unsigned a : 30; unsigned b : 3; int : 0; signed char c : 2; };
union u8 { double a; i64 b; };
union u16 { struct s12 a; double b; };

#define F_A(F) F(a)
#define F_AB(F) F(a) F(b)
#define F_ABC(F) F(a) F(b) F(c)
#define F_ABCD(F) F(a) F(b) F(c) F(d)
#define F_ABCDE(F) F(a) F(b) F(c) F(d) F(e)
#define F_ABCDEF(F) F(a) F(b) F(c) F(d) F(e) F(f)
#define F_A3(F) F(a[0]) F(a[1]) F(a[2])
#define F_A5(F) F_A3(F) F(a[3]) F(a[4])
#define F_A7(F) F_A5(F) F(a[5]) F(a[6])
#define F_A9(F) F_A7(F) F(a[7]) F(a[8])
#define F_NEST(F) F(a.a) F(a.b) F(b.a)
#define F_SW(F) F(a) F(b) F(c[0]) F(c[1])
#define F_U16(F) F(a.a) F(a.b) F(a.c)

#define TYPES(T) \
    T(struct, s1, F_A) T(struct, s2, F_A) T(struct, s2c, F_AB) T(struct, s3, F_A3) T(struct, s4, F_A) \
    T(struct, s4f, F_A) T(struct, s4m, F_AB) T(struct, s5, F_A5) T(struct, s6, F_A3) T(struct, s7, F_A7) \
    T(struct, s8, F_A) T(struct, s8d, F_A) T(struct, s8ff, F_AB) T(struct, s8if, F_AB) T(struct, s8p, F_AB) \
    T(struct, s9, F_A9) T(struct, s12, F_ABC) T(struct, s12f, F_ABC) T(struct, s16, F_AB) T(struct, s16d, F_AB) \
    T(struct, s16id, F_AB) T(struct, s16di, F_AB) T(struct, s16f, F_ABCD) T(struct, s16p, F_AB) \
    T(struct, s16m, F_ABC) T(struct, s20, F_A5) T(struct, s20f, F_A5) T(struct, s24, F_ABC) T(struct, s24d, F_ABC) \
    T(struct, s24m, F_ABC) T(struct, s32d, F_ABCD) T(struct, s40, F_A5) T(struct, nest, F_NEST) \
    T(struct, sl, F_ABC) T(struct, sw, F_SW) T(struct, bits, F_ABCDEF) T(struct, bits2, F_ABCDE) \
    T(struct, bits3, F_ABC) T(union, u8, F_A) T(union, u16, F_U16)

/* The fields take 3, -1, 7, -9, 23... from n = 1: both signs, and soon more
   than a narrow field holds. */
#define SET(f) v.f = (n = 5 - 2 * n);
#define ADD(f) h = h * 31 + (u64)(i64)v.f;
#define HELPERS(kind, t, FIELDS) \
    static kind t make_##t(i64 n) { kind t v; FIELDS(SET) return v; } \
    static u64 hash_##t(kind t v) { u64 h = sizeof v; FIELDS(ADD) return h; }
TYPES(HELPERS)

/* Each type as an argument before and after others, and as a result. */
#define CALLEES(kind, t, FIELDS) \
    u64 MINE(take_##t)(kind t v, int after) { return hash_##t(v) * 3 + (u64)after; } \
    kind t MINE(give_##t)(i64 n) { return make_##t(n + 1); } \
    kind t MINE(echo_##t)(signed char before, kind t v, double after) { \
        return make_##t((i64)(hash_##t(v) % 1000) + before + (i64)(after * 2)); \
    }
TYPES(CALLEES)

#define DECLARED(kind, t, FIELDS) \
    u64 THEIRS(take_##t)(kind t, int); \
    kind t THEIRS(give_##t)(i64); \
    kind t THEIRS(echo_##t)(signed char, kind t, double);
TYPES(DECLARED)

#define CALLS(kind, t, FIELDS) \
    { \
        kind t v = make_##t(k); \
        check(THEIRS(take_##t)(v, (int)k - 9)); \
        check(hash_##t(THEIRS(give_##t)(k))); \
        check(hash_##t(THEIRS(echo_##t)((signed char)(k - 4), v, half))); \
    }

/* Scalars of every type: more than the registers hold, of both kinds. */
u64 MINE(mixed)(signed char a, short b, int c, i64 d, float e, double f, unsigned char g, unsigned short h, unsigned i,
                _Bool j, float k, double l, long m, wchar_t w, WIDE x, signed char y) {
    u64 r = (u64)(i64)a;
    r = r * 31 + (u64)(i64)b;
    r = r * 31 + (u64)(i64)c;
    r = r * 31 + (u64)d;
    r = r * 31 + (u64)(i64)(e * 4);
    r = r * 31 + (u64)(i64)(f * 4);
    r = r * 31 + g;
    r = r * 31 + h;
    r = r * 31 + i;
    r = r * 31 + j;
    r = r * 31 + (u64)(i64)(k * 4);
    r = r * 31 + (u64)(i64)(l * 4);
    r = r * 31 + (u64)(i64)m;
    r = r * 31 + (u64)(i64)w;
    r = r * 31 + (u64)(i64)(x * 4);
    return r * 31 + (u64)(i64)y;
}

/* Narrow arguments after the registers of both kinds are taken. */
u64 MINE(narrow)(i64 r0, i64 r1, i64 r2, i64 r3, i64 r4, i64 r5, i64 r6, i64 r7, signed char s0, short s1,
                 signed char s2, int s3, unsigned char s4, i64 s5, unsigned short s6, double d0, double d1, double d2,
                 double d3, double d4, double d5, double d6, double d7, float f0, double d8, float f1, float f2,
                 _Bool b0, signed char s7) {
    u64 r = (u64)(r0 + 2 * r1 + 3 * r2 + 4 * r3 + 5 * r4 + 6 * r5 + 7 * r6 + 8 * r7);
    r = r * 31 + (u64)(i64)s0;
    r = r * 31 + (u64)(i64)s1;
    r = r * 31 + (u64)(i64)s2;
    r = r * 31 + (u64)(i64)s3;
    r = r * 31 + s4;
    r = r * 31 + (u64)s5;
    r = r * 31 + s6;
    r = r * 31 + (u64)(i64)((d0 + 2 * d1 + 3 * d2 + 4 * d3 + 5 * d4 + 6 * d5 + 7 * d6 + 8 * d7) * 4);
    r = r * 31 + (u64)(i64)(f0 * 4);
    r = r * 31 + (u64)(i64)(d8 * 4);
    r = r * 31 + (u64)(i64)(f1 * 4);
    r = r * 31 + (u64)(i64)(f2 * 4);
    r = r * 31 + b0;
    return r * 31 + (u64)(i64)s7;
}

/* Structures at every place among the arguments. */
u64 MINE(deep)(int a, double b, int c, double d, struct s12 e, struct s8 f, struct s3 g, struct s16d h, float i,
               struct s4f j, struct s24 k, signed char l) {
    u64 r = (u64)(i64)a * 3 + (u64)(i64)(b * 4) * 5 + (u64)(i64)c * 7 + (u64)(i64)(d * 4) * 11;
    r = r * 31 + hash_s12(e);
    r = r * 31 + hash_s8(f);
    r = r * 31 + hash_s3(g);
    r = r * 31 + hash_s16d(h);
    r = r * 31 + (u64)(i64)(i * 4);
    r = r * 31 + hash_s4f(j);
    r = r * 31 + hash_s24(k);
    return r * 31 + (u64)(i64)l;
}

/* A structure of two registers when one is left, and what follows it. */
u64 MINE(late_struct)(i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6, struct s16 s, i64 after, int last) {
    return (u64)(a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6) + hash_s16(s) * 3 + (u64)after * 5 +
           (u64)(i64)last * 7;
}

/* Three doubles when two registers are left, and what follows them. */
u64 MINE(late_floats)(double d0, double d1, double d2, double d3, double d4, double d5, struct s24d s, double after,
                      float last, struct s8ff t) {
    return (u64)(i64)((d0 + 2 * d1 + 3 * d2 + 4 * d3 + 5 * d4 + 6 * d5) * 4) + hash_s24d(s) * 3 +
           (u64)(i64)(after * 4) * 5 + (u64)(i64)(last * 4) * 7 + hash_s8ff(t) * 11;
}

/* Small structures around the last register. */
u64 MINE(late_small)(i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6, struct s8 s, struct s12 t, struct s4 u,
                     struct s1 v) {
    return (u64)(a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6) + hash_s8(s) * 3 + hash_s12(t) * 5 +
           hash_s4(u) * 7 + hash_s1(v) * 11;
}

/* A result in memory, with arguments of every kind. */
struct s40 MINE(big_result)(int a, double b, struct s16 c, struct s40 d) {
    struct s40 r = make_s40((i64)a + (i64)(b * 4) + (i64)(hash_s16(c) % 100));
    r.a[4] = d.a[0] + d.a[4];
    return r;
}

/* Results of every scalar type. */
signed char MINE(ret_sc)(i64 n) { return (signed char)n; }
unsigned char MINE(ret_uc)(i64 n) { return (unsigned char)n; }
short MINE(ret_s)(i64 n) { return (short)n; }
unsigned short MINE(ret_us)(i64 n) { return (unsigned short)n; }
int MINE(ret_i)(i64 n) { return (int)n; }
unsigned MINE(ret_u)(i64 n) { return (unsigned)n; }
long MINE(ret_l)(i64 n) { return (long)n; }
_Bool MINE(ret_b)(i64 n) { return n > 2; }
float MINE(ret_f)(i64 n) { return (float)n / 4; }
double MINE(ret_d)(i64 n) { return (double)n / 8; }
wchar_t MINE(ret_w)(i64 n) { return (wchar_t)n; }
void *MINE(ret_p)(void *p, i64 n) { return (char *)p + n; }

/* Variable arguments. Each octal digit of `kinds`, from the lowest, tells
   the type of the next one. */
u64 MINE(variable)(u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = 1;
    for (; kinds; kinds /= 8) {
        unsigned kind = (unsigned)(kinds % 8);
        if (kind == 1) h = h * 31 + (u64)(i64)va_arg(ap, int);
        else if (kind == 2) h = h * 31 + (u64)va_arg(ap, i64);
        else if (kind == 3) h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
        else if (kind == 4) h = h * 31 + hash_s4(va_arg(ap, struct s4));
        else if (kind == 5) h = h * 31 + hash_s12(va_arg(ap, struct s12));
        else if (kind == 6) h = h * 31 + hash_s24(va_arg(ap, struct s24));
        else h = h * 31 + hash_s16d(va_arg(ap, struct s16d));
    }
    va_end(ap);
    return h;
}

/* Named parameters of both kinds before the variable ones. */
double MINE(variable_after)(int count, double scale, float more, ...) {
    va_list ap;
    va_start(ap, more);
    double total = more;
    while (count-- > 0) {
        total += va_arg(ap, double) * scale;
        total += va_arg(ap, int);
    }
    va_end(ap);
    return total;
}

/* A list of arguments given to another function, twice. */
u64 MINE(list)(int count, va_list ap) {
    u64 h = 3;
    while (count-- > 0) {
        h = h * 31 + (u64)va_arg(ap, i64);
        h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
        h = h * 31 + hash_s8if(va_arg(ap, struct s8if));
    }
    return h;
}

u64 THEIRS(list)(int, va_list);

u64 MINE(forward)(int count, ...) {
    va_list ap, again;
    va_start(ap, count);
    va_copy(again, ap);
    u64 h = THEIRS(list)(count, ap);
    h = h * 31 + MINE(list)(count, again);
    va_end(again);
    va_end(ap);
    return h;
}

/* Functions given to the other side, which calls them. */
typedef u64 (*callback)(struct s12, double, struct s24, float, signed char);
typedef u64 (*variable_function)(u64, ...);

u64 MINE(called_back)(struct s12 a, double b, struct s24 c, float d, signed char e) {
    return hash_s12(a) + (u64)(i64)(b * 4) * 3 + hash_s24(c) * 5 + (u64)(i64)(d * 4) * 7 + (u64)(i64)e * 11;
}

u64 MINE(apply)(callback f, i64 n) {
    return f(make_s12(n), (double)n / 2, make_s24(n + 1), (float)n / 4, (signed char)-n) + 1;
}

variable_function MINE(pick)(void) { return MINE(variable); }

u64 THEIRS(mixed)(signed char, short, int, i64, float, double, unsigned char, unsigned short, unsigned, _Bool, float,
                  double, long, wchar_t, WIDE, signed char);
u64 THEIRS(narrow)(i64, i64, i64, i64, i64, i64, i64, i64, signed char, short, signed char, int, unsigned char, i64,
                   unsigned short, double, double, double, double, double, double, double, double, float, double, float,
                   float, _Bool, signed char);
u64 THEIRS(deep)(int, double, int, double, struct s12, struct s8, struct s3, struct s16d, float, struct s4f,
                 struct s24, signed char);
u64 THEIRS(late_struct)(i64, i64, i64, i64, i64, i64, i64, struct s16, i64, int);
u64 THEIRS(late_floats)(double, double, double, double, double, double, struct s24d, double, float, struct s8ff);
u64 THEIRS(late_small)(i64, i64, i64, i64, i64, i64, i64, struct s8, struct s12, struct s4, struct s1);
struct s40 THEIRS(big_result)(int, double, struct s16, struct s40);
signed char THEIRS(ret_sc)(i64);
unsigned char THEIRS(ret_uc)(i64);
short THEIRS(ret_s)(i64);
unsigned short THEIRS(ret_us)(i64);
int THEIRS(ret_i)(i64);
unsigned THEIRS(ret_u)(i64);
long THEIRS(ret_l)(i64);
_Bool THEIRS(ret_b)(i64);
float THEIRS(ret_f)(i64);
double THEIRS(ret_d)(i64);
wchar_t THEIRS(ret_w)(i64);
void *THEIRS(ret_p)(void *, i64);
u64 THEIRS(variable)(u64, ...);
double THEIRS(variable_after)(int, double, float, ...);
u64 THEIRS(forward)(int, ...);
u64 THEIRS(apply)(callback, i64);
variable_function THEIRS(pick)(void);

void MINE(run)(i64 k) {
    double half = (double)k / 2;
    float quarter = (float)k / 4;
    TYPES(CALLS)

    check(THEIRS(mixed)((signed char)(k - 100), (short)(k - 30000), (int)(k - 70000), k - 5000000000, quarter, half,
                        (unsigned char)(k + 200), (unsigned short)(k + 60000), (unsigned)k + 4000000000u, k != 0,
                        quarter + 1, half - 8, (long)(k - 7), (wchar_t)(k + 0x20ac), (WIDE)half + 3,
                        (signed char)(k - 5)));
    check(THEIRS(narrow)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, k + 7, (signed char)(k - 90), (short)(k - 900),
                         (signed char)(k + 60), (int)(k - 100000), (unsigned char)(k + 250), k - 9000000000,
                         (unsigned short)(k + 65000), half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6,
                         half + 7, quarter, half - 20, quarter + 2, quarter - 3, k > 0, (signed char)(k - 120)));
    check(THEIRS(deep)((int)k, half, (int)k + 1, half + 1, make_s12(k), make_s8(k + 1), make_s3(k + 2),
                       make_s16d(k + 3), quarter, make_s4f(k + 4), make_s24(k + 5), (signed char)(k - 77)));
    check(THEIRS(late_struct)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, make_s16(k), k - 11, (int)k - 12));
    check(THEIRS(late_floats)(half, half + 1, half + 2, half + 3, half + 4, half + 5, make_s24d(k), half - 6,
                              quarter - 7, make_s8ff(k + 1)));
    check(THEIRS(late_small)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, make_s8(k), make_s12(k + 1), make_s4(k + 2),
                             make_s1(k + 3)));
    check(hash_s40(THEIRS(big_result)((int)k, half, make_s16(k), make_s40(k + 1))));

    check((u64)(i64)THEIRS(ret_sc)(k + 200));
    check(THEIRS(ret_uc)(k + 200));
    check((u64)(i64)THEIRS(ret_s)(k + 40000));
    check(THEIRS(ret_us)(k + 40000));
    check((u64)(i64)THEIRS(ret_i)(k + 3000000000));
    check(THEIRS(ret_u)(k + 3000000000));
    check((u64)(i64)THEIRS(ret_l)(k - 9));
    check(THEIRS(ret_b)(k) + 2 * THEIRS(ret_b)(k + 9));
    check((u64)(i64)(THEIRS(ret_f)(k) * 4));
    check((u64)(i64)(THEIRS(ret_d)(k) * 8));
    check((u64)(i64)THEIRS(ret_w)(k + 0x20ac));
    signed char bytes[4];
    check((u64)((signed char *)THEIRS(ret_p)(bytes, k & 3) - bytes));

    check(THEIRS(variable)(0));
    check(THEIRS(variable)(01, (int)k - 3));
    check(THEIRS(variable)(0321, (int)k, k - 6000000000, half));
    check(THEIRS(variable)(03333333333, half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, half + 7,
                           half + 8, half + 9));
    check(THEIRS(variable)(02121212121, (int)k, k + 1, (int)k + 2, k + 3, (int)k + 4, k + 5, (int)k + 6, k + 7,
                           (int)k + 8, k + 9));
    check(THEIRS(variable)(04, make_s4(k)));
    check(THEIRS(variable)(05, make_s12(k)));
    check(THEIRS(variable)(06, make_s24(k)));
    check(THEIRS(variable)(07, make_s16d(k)));
    check(THEIRS(variable)(0376543, half, make_s4(k), make_s12(k + 1), make_s24(k + 2), make_s16d(k + 3), half - 1));
    /* A structure with its first half in the last integer register, the
       other on the stack, where every argument goes there (Windows on
       ARM64): clang passes it whole on the stack, and reads it split as
       va_arg finds it. -DNO_SPLIT leaves it out. */
#ifndef NO_SPLIT
    check(THEIRS(variable)(07654765413, half, (int)k, make_s4(k), make_s12(k + 1), make_s24(k + 2), make_s16d(k + 3),
                           make_s4(k + 4), make_s12(k + 5), make_s24(k + 6), make_s16d(k + 7)));
#endif
    check((u64)(i64)(THEIRS(variable_after)(0, half, quarter) * 8));
    check((u64)(i64)(THEIRS(variable_after)(3, half, quarter, half + 1, (int)k, half + 2, (int)k + 1, half + 3,
                                            (int)k + 2) * 8));
    check((u64)(i64)(THEIRS(variable_after)(6, half, quarter, half + 1, (int)k, half + 2, (int)k + 1, half + 3,
                                            (int)k + 2, half + 4, (int)k + 3, half + 5, (int)k + 4, half + 6,
                                            (int)k + 5) * 8));
    check(THEIRS(forward)(0));
    check(THEIRS(forward)(3, k, half, make_s8if(k), k + 1, half + 1, make_s8if(k + 1), k + 2, half + 2,
                          make_s8if(k + 2)));

    check(THEIRS(apply)(MINE(called_back), k));
    variable_function f = THEIRS(pick)();
    check(f(0));
    check(f(0321, (int)k, k - 6000000000, half));
    check(f(07653, half, make_s12(k), make_s24(k + 1), make_s16d(k + 2)));
    check(f(03333333333, half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, half + 7, half + 8,
            half + 9));
}
