/* More of a calling convention between two compilers, for the conventions
   that count their registers in their own way: structures of floats of up to
   nine members, a float alone inside structures, doubles at every place of a
   structure, more floats than any convention has registers for, structures
   of floats when the registers of one kind or of the other are taken,
   functions called without a prototype, structures of floats among variable
   arguments, packed structures, structures that end in the middle of a
   register. Compiled twice like abi.c, with the same program around. */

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

struct f1 { float a; };
struct d1 { double a; };
struct wf { struct f1 a; };
struct wd { struct d1 a[1]; };
struct f2 { float a, b; };
struct f3 { float a, b, c; };
struct f5 { struct f2 a[2]; float b; };
struct f7 { float a[7]; };
struct f8 { float a[8]; };
struct f9 { float a[9]; };
struct d2 { double a, b; };
struct d3 { double a[3]; };
struct d4 { struct d2 a, b; };
struct d8 { double a[8]; };
struct d9 { double a[9]; };
/* SPARC passes a float and an integer that share a doubleword in both kinds
   of registers, which RYVEX refuses: integers stand in for the floats. */
#ifdef __sparc__
struct fi { int a; int b; };
#else
struct fi { float a; int b; };
#endif
struct df { double a; float b; };
struct fd { float a; double b; };
#ifdef __sparc__
struct cf { signed char a; int b; };
#else
struct cf { signed char a; float b; };
#endif
struct ld { long a; double b; };
struct dl { double a; long b; };
struct dn { struct d1 a; i64 b; };
struct da { double a[2]; };
struct did { double a; int b; double c; };
struct ddd { i64 a; double b; double c; };
struct fff { float a; i64 b; float c; };
struct __attribute__((packed)) pk { signed char a; int b : 20; signed char c; i64 d : 40; };
struct __attribute__((packed)) pd { signed char a; double b; short c; };
#ifdef __sparc__
struct __attribute__((packed)) pf { int a; double b; };
#else
struct __attribute__((packed)) pf { float a; double b; };
#endif
struct __attribute__((packed)) pc { signed char a; float b; };
struct i3 { int a[3]; };
struct i5 { int a[5]; };
struct si { i64 a; short b; signed char c; };
union uf { float a; int b; };
union ud { double a; i64 b; };
union udd { double a; struct d2 b; };

#define F_A(F) F(a)
#define F_AB(F) F(a) F(b)
#define F_ABC(F) F(a) F(b) F(c)
#define F_ABCD(F) F(a) F(b) F(c) F(d)
#define F_AA(F) F(a.a)
#define F_AA0(F) F(a[0].a)
#define F_F5(F) F(a[0].a) F(a[0].b) F(a[1].a) F(a[1].b) F(b)
#define F_A2(F) F(a[0]) F(a[1])
#define F_A3(F) F_A2(F) F(a[2])
#define F_A7(F) F_A3(F) F(a[3]) F(a[4]) F(a[5]) F(a[6])
#define F_A5(F) F_A3(F) F(a[3]) F(a[4])
#define F_A8(F) F_A7(F) F(a[7])
#define F_A9(F) F_A8(F) F(a[8])
#define F_D4(F) F(a.a) F(a.b) F(b.a) F(b.b)
#define F_DN(F) F(a.a) F(b)
#define F_UDD(F) F(b.a) F(b.b)

#define TYPES(T) \
    T(struct, f1, F_A) T(struct, d1, F_A) T(struct, wf, F_AA) T(struct, wd, F_AA0) T(struct, f2, F_AB) \
    T(struct, f3, F_ABC) T(struct, f5, F_F5) T(struct, f7, F_A7) T(struct, f8, F_A8) T(struct, f9, F_A9) \
    T(struct, d2, F_AB) T(struct, d3, F_A3) T(struct, d4, F_D4) T(struct, d8, F_A8) T(struct, d9, F_A9) \
    T(struct, fi, F_AB) T(struct, df, F_AB) T(struct, fd, F_AB) T(struct, cf, F_AB) T(struct, ld, F_AB) \
    T(struct, dl, F_AB) T(struct, dn, F_DN) T(struct, da, F_A2) T(struct, did, F_ABC) T(struct, ddd, F_ABC) \
    T(struct, fff, F_ABC) T(struct, pk, F_ABCD) T(struct, pd, F_ABC) T(struct, pf, F_AB) T(struct, pc, F_AB) \
    T(struct, i3, F_A3) T(struct, i5, F_A5) T(struct, si, F_ABC) T(union, uf, F_A) T(union, ud, F_A) \
    T(union, udd, F_UDD)

#define SET(f) v.f = (n = 5 - 2 * n);
#define ADD(f) h = h * 31 + (u64)(i64)v.f;
#define HELPERS(kind, t, FIELDS) \
    static kind t make_##t(i64 n) { kind t v; FIELDS(SET) return v; } \
    static u64 hash_##t(kind t v) { u64 h = sizeof v; FIELDS(ADD) return h; }
TYPES(HELPERS)

/* Each type as the first argument, after one argument of each kind, and as
   a result. */
#define CALLEES(kind, t, FIELDS) \
    u64 MINE(take_##t)(kind t v, int after, float last) { \
        return hash_##t(v) * 3 + (u64)after + (u64)(i64)(last * 4) * 5; \
    } \
    kind t MINE(give_##t)(i64 n) { return make_##t(n + 1); } \
    kind t MINE(echo_##t)(signed char before, double first, kind t v, kind t w) { \
        return make_##t((i64)(hash_##t(v) % 1000) + before + (i64)(first * 2) + (i64)(hash_##t(w) % 10)); \
    }
TYPES(CALLEES)

#define DECLARED(kind, t, FIELDS) \
    u64 THEIRS(take_##t)(kind t, int, float); \
    kind t THEIRS(give_##t)(i64); \
    kind t THEIRS(echo_##t)(signed char, double, kind t, kind t);
TYPES(DECLARED)

#define CALLS(kind, t, FIELDS) \
    { \
        kind t v = make_##t(k); \
        check(THEIRS(take_##t)(v, (int)k - 9, quarter)); \
        check(THEIRS(take_##t)(make_##t(k + 3), (int)k, half)); \
        check(hash_##t(THEIRS(give_##t)(k))); \
        check(hash_##t(THEIRS(echo_##t)((signed char)(k - 4), half, v, make_##t(k + 2)))); \
    }

/* More floats than registers of floats, where there are thirteen. */
u64 MINE(floats)(double d0, float f1, double d2, float f3, double d4, float f5, double d6, float f7, double d8,
                 float f9, double d10, float f11, double d12, float f13, double d14, float f15, int i16, double d17,
                 float f18) {
    u64 r = (u64)(i64)((d0 + 2 * d2 + 3 * d4 + 4 * d6 + 5 * d8 + 6 * d10 + 7 * d12 + 8 * d14 + 9 * d17) * 4);
    r = r * 31 + (u64)(i64)((f1 + 2 * f3 + 3 * f5 + 4 * f7 + 5 * f9 + 6 * f11) * 4);
    r = r * 31 + (u64)(i64)(f13 * 4);
    r = r * 31 + (u64)(i64)(f15 * 4);
    r = r * 31 + (u64)(i64)i16;
    return r * 31 + (u64)(i64)(f18 * 4);
}

/* Structures of floats when few registers of floats are left, then none. */
u64 MINE(late_floats)(double d0, double d1, double d2, double d3, double d4, double d5, struct f3 s, double d6,
                      struct d3 t, struct f2 u, double d7, struct d2 v, struct f5 w, float last, struct f1 x) {
    u64 r = (u64)(i64)((d0 + 2 * d1 + 3 * d2 + 4 * d3 + 5 * d4 + 6 * d5 + 7 * d6 + 8 * d7) * 4);
    r = r * 31 + hash_f3(s);
    r = r * 31 + hash_d3(t);
    r = r * 31 + hash_f2(u);
    r = r * 31 + hash_d2(v);
    r = r * 31 + hash_f5(w);
    r = r * 31 + (u64)(i64)(last * 4);
    return r * 31 + hash_f1(x);
}

/* Structures of floats when the registers of integers are taken, and
   structures of both kinds around the last one. */
u64 MINE(late_integers)(i64 a0, i64 a1, i64 a2, i64 a3, struct f2 s, i64 a4, i64 a5, struct fi t, i64 a6,
                        struct ld u, struct f8 v, struct d2 w, struct fi x, struct dl y, struct d1 z, int last) {
    u64 r = (u64)(a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6);
    r = r * 31 + hash_f2(s);
    r = r * 31 + hash_fi(t);
    r = r * 31 + hash_ld(u);
    r = r * 31 + hash_f8(v);
    r = r * 31 + hash_d2(w);
    r = r * 31 + hash_fi(x);
    r = r * 31 + hash_dl(y);
    r = r * 31 + hash_d1(z);
    return r * 31 + (u64)(i64)last;
}

/* Small structures of every kind where the registers of both kinds are
   taken. */
u64 MINE(late_all)(i64 a0, double d0, i64 a1, double d1, i64 a2, double d2, i64 a3, double d3, i64 a4, double d4,
                   i64 a5, double d5, i64 a6, double d6, i64 a7, double d7, struct f1 s, struct d1 t, struct wf u,
                   struct fi v, struct did w, union uf x, struct cf y, float f, signed char c, struct f2 z) {
    u64 r = (u64)(a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6 + 8 * a7);
    r = r * 31 + (u64)(i64)((d0 + 2 * d1 + 3 * d2 + 4 * d3 + 5 * d4 + 6 * d5 + 7 * d6 + 8 * d7) * 4);
    r = r * 31 + hash_f1(s);
    r = r * 31 + hash_d1(t);
    r = r * 31 + hash_wf(u);
    r = r * 31 + hash_fi(v);
    r = r * 31 + hash_did(w);
    r = r * 31 + hash_uf(x);
    r = r * 31 + hash_cf(y);
    r = r * 31 + (u64)(i64)(f * 4);
    r = r * 31 + (u64)(i64)c;
    return r * 31 + hash_f2(z);
}

/* Sixteen floats in the place of eight integers, and floats after them:
   more members than registers of floats while registers of integers are
   left, then neither. */
u64 MINE(many_floats)(struct f8 a, struct f8 b, float c, struct f2 d, double e) {
    return hash_f8(a) + hash_f8(b) * 3 + (u64)(i64)(c * 4) * 5 + hash_f2(d) * 7 + (u64)(i64)(e * 4) * 11;
}

u64 MINE(odd_floats)(struct f7 a, struct f3 b, struct f5 c, int d, struct f1 e) {
    return hash_f7(a) + hash_f3(b) * 3 + hash_f5(c) * 5 + (u64)(i64)d * 7 + hash_f1(e) * 11;
}

/* Structures that end in the middle of a register among enough arguments
   that a compiler keeps some of them in memory for a while. */
u64 MINE(tails)(short a, float b, unsigned short c, struct i3 d, int e, signed char f, struct si g, struct i5 h,
                struct d1 i, float j, struct i5 k, struct i3 l, struct did m, signed char n, struct ld o, short p,
                struct i5 q, struct si s, struct i3 t, struct fff u, struct pk w) {
    u64 r = (u64)(i64)a;
    r = r * 31 + (u64)(i64)(b * 4);
    r = r * 31 + (u64)(i64)c;
    r = r * 31 + hash_i3(d);
    r = r * 31 + (u64)(i64)e;
    r = r * 31 + (u64)(i64)f;
    r = r * 31 + hash_si(g);
    r = r * 31 + hash_i5(h);
    r = r * 31 + hash_d1(i);
    r = r * 31 + (u64)(i64)(j * 4);
    r = r * 31 + hash_i5(k);
    r = r * 31 + hash_i3(l);
    r = r * 31 + hash_did(m);
    r = r * 31 + (u64)(i64)n;
    r = r * 31 + hash_ld(o);
    r = r * 31 + (u64)(i64)p;
    r = r * 31 + hash_i5(q);
    r = r * 31 + hash_si(s);
    r = r * 31 + hash_i3(t);
    r = r * 31 + hash_fff(u);
    return r * 31 + hash_pk(w);
}

/* Plain `char`, signed or not as the target has it. */
char MINE(ret_c)(i64 n) { return (char)n; }
u64 MINE(take_c)(char c, i64 n) { return (u64)((i64)c + n); }

/* A function called without a prototype. */
u64 MINE(old)(int a, double b, i64 c, double d, struct f2 e, struct fi f, int g, double h, i64 i, double j) {
    u64 r = (u64)(i64)a + (u64)(i64)(b * 4) * 3 + (u64)c * 5 + (u64)(i64)(d * 4) * 7;
    r = r * 31 + hash_f2(e);
    r = r * 31 + hash_fi(f);
    return r * 31 + (u64)(i64)g + (u64)(i64)(h * 4) * 3 + (u64)i * 5 + (u64)(i64)(j * 4) * 7;
}

/* SPARC: clang leaves the floats of a structure among variable arguments in
   float registers, where va_arg does not look for them (RYVEX puts them in
   integer registers, as the convention says): structures of doubles stand
   in for those of floats there. */
#ifdef __sparc__
#define VF1 d1
#define VF2 d2
#else
#define VF1 f1
#define VF2 f2
#endif
#define CAT(a, b) CAT_(a, b)
#define CAT_(a, b) a##b

/* Variable arguments: each octal digit of `kinds`, from the lowest, tells
   the type of the next one. */
u64 MINE(variable)(double named, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = (u64)(i64)(named * 4);
    for (; kinds; kinds /= 8) {
        unsigned kind = (unsigned)(kinds % 8);
        if (kind == 1) h = h * 31 + CAT(hash_, VF1)(va_arg(ap, struct VF1));
        else if (kind == 2) h = h * 31 + CAT(hash_, VF2)(va_arg(ap, struct VF2));
        else if (kind == 3) h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
        else if (kind == 4) h = h * 31 + hash_d1(va_arg(ap, struct d1));
        else if (kind == 5) h = h * 31 + hash_fi(va_arg(ap, struct fi));
        else if (kind == 6) h = h * 31 + hash_d3(va_arg(ap, struct d3));
        else h = h * 31 + (u64)(i64)va_arg(ap, int);
    }
    va_end(ap);
    return h;
}

/* Named parameters that take every register, and more, before the
   variable ones. */
u64 MINE(variable_late)(i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6, i64 a7, i64 a8, double d0, double d1,
                        double d2, double d3, double d4, double d5, double d6, double d7, double d8, int count, ...) {
    va_list ap;
    va_start(ap, count);
    u64 h = (u64)(a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6 + 8 * a7 + 9 * a8);
    h = h * 31 + (u64)(i64)((d0 + 2 * d1 + 3 * d2 + 4 * d3 + 5 * d4 + 6 * d5 + 7 * d6 + 8 * d7 + 9 * d8) * 4);
    while (count-- > 0) {
        h = h * 31 + (u64)(i64)va_arg(ap, int);
        h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
        h = h * 31 + hash_f2(va_arg(ap, struct f2));
    }
    va_end(ap);
    return h;
}


u64 THEIRS(floats)(double, float, double, float, double, float, double, float, double, float, double, float, double,
                   float, double, float, int, double, float);
u64 THEIRS(late_floats)(double, double, double, double, double, double, struct f3, double, struct d3, struct f2,
                        double, struct d2, struct f5, float, struct f1);
u64 THEIRS(late_integers)(i64, i64, i64, i64, struct f2, i64, i64, struct fi, i64, struct ld, struct f8, struct d2,
                          struct fi, struct dl, struct d1, int);
u64 THEIRS(late_all)(i64, double, i64, double, i64, double, i64, double, i64, double, i64, double, i64, double, i64,
                     double, struct f1, struct d1, struct wf, struct fi, struct did, union uf, struct cf, float,
                     signed char, struct f2);
u64 THEIRS(many_floats)(struct f8, struct f8, float, struct f2, double);
u64 THEIRS(odd_floats)(struct f7, struct f3, struct f5, int, struct f1);
u64 THEIRS(tails)(short, float, unsigned short, struct i3, int, signed char, struct si, struct i5, struct d1, float,
                  struct i5, struct i3, struct did, signed char, struct ld, short, struct i5, struct si, struct i3,
                  struct fff, struct pk);
char THEIRS(ret_c)(i64);
u64 THEIRS(take_c)(char, i64);
u64 THEIRS(old)();

u64 THEIRS(variable)(double, u64, ...);
u64 THEIRS(variable_late)(i64, i64, i64, i64, i64, i64, i64, i64, i64, double, double, double, double, double, double,
                          double, double, double, int, ...);

void MINE(run)(i64 k) {
    double half = (double)k / 2;
    float quarter = (float)k / 4;
    TYPES(CALLS)

    check(THEIRS(floats)(half, quarter, half + 1, quarter + 1, half + 2, quarter + 2, half + 3, quarter + 3, half + 4,
                         quarter + 4, half + 5, quarter + 5, half + 6, quarter + 6, half + 7, quarter + 7, (int)k - 8,
                         half + 9, quarter + 9));
    check(THEIRS(late_floats)(half, half + 1, half + 2, half + 3, half + 4, half + 5, make_f3(k), half + 6,
                              make_d3(k + 1), make_f2(k + 2), half + 7, make_d2(k + 3), make_f5(k + 4), quarter - 5,
                              make_f1(k + 6)));
    check(THEIRS(late_integers)(k, k + 1, k + 2, k + 3, make_f2(k), k + 4, k + 5, make_fi(k + 1), k + 6,
                                make_ld(k + 2), make_f8(k + 3), make_d2(k + 4), make_fi(k + 5), make_dl(k + 6),
                                make_d1(k + 7), (int)k - 8));
    check(THEIRS(late_all)(k, half, k + 1, half + 1, k + 2, half + 2, k + 3, half + 3, k + 4, half + 4, k + 5,
                           half + 5, k + 6, half + 6, k + 7, half + 7, make_f1(k), make_d1(k + 1), make_wf(k + 2),
                           make_fi(k + 3), make_did(k + 4), make_uf(k + 5), make_cf(k + 6), quarter - 7,
                           (signed char)(k - 8), make_f2(k + 9)));
    check(THEIRS(many_floats)(make_f8(k), make_f8(k + 1), quarter - 2, make_f2(k + 3), half - 4));
    check(THEIRS(odd_floats)(make_f7(k), make_f3(k + 1), make_f5(k + 2), (int)k - 3, make_f1(k + 4)));

    check(THEIRS(tails)((short)(k - 1), quarter, (unsigned short)(k - 2), make_i3(k + 3), (int)k - 4,
                        (signed char)(k - 5), make_si(k + 6), make_i5(k + 7), make_d1(k + 8), quarter - 9,
                        make_i5(k + 10), make_i3(k + 11), make_did(k + 12), (signed char)(k - 13), make_ld(k + 14),
                        (short)(k - 15), make_i5(k + 16), make_si(k + 17), make_i3(k + 18), make_fff(k + 19),
                        make_pk(k + 20)));

    check((u64)(i64)THEIRS(ret_c)(k + 200));
    check(THEIRS(take_c)((char)(k + 200), k));
    check(THEIRS(old)((int)k, half, k - 6000000000, half + 1, make_f2(k), make_fi(k + 1), (int)k - 2, half + 3,
                      k + 4, half + 5));

    check(THEIRS(variable)(half, 0));
    check(THEIRS(variable)(half, 01, CAT(make_, VF1)(k)));
    check(THEIRS(variable)(half, 02, CAT(make_, VF2)(k)));
    check(THEIRS(variable)(half, 04, make_d1(k)));
    check(THEIRS(variable)(half, 05, make_fi(k)));
    check(THEIRS(variable)(half, 06, make_d3(k)));
    check(THEIRS(variable)(half, 07654321, CAT(make_, VF1)(k), CAT(make_, VF2)(k + 1), half + 2, make_d1(k + 3),
                           make_fi(k + 4), make_d3(k + 5), (int)k + 6));
    check(THEIRS(variable)(half, 01234567123, half, CAT(make_, VF2)(k), CAT(make_, VF1)(k + 1), (int)k + 2,
                           make_d3(k + 3), make_fi(k + 4), make_d1(k + 5), half + 6, CAT(make_, VF2)(k + 7),
                           CAT(make_, VF1)(k + 8)));
    check(THEIRS(variable)(half, 033333333333333, half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6,
                           half + 7, half + 8, half + 9, half + 10, half + 11, half + 12, half + 13));
    check(THEIRS(variable_late)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, k + 7, k + 8, half, half + 1, half + 2,
                                half + 3, half + 4, half + 5, half + 6, half + 7, half + 8, 0));
    check(THEIRS(variable_late)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, k + 7, k + 8, half, half + 1, half + 2,
                                half + 3, half + 4, half + 5, half + 6, half + 7, half + 8, 2, (int)k, half - 1,
                                make_f2(k), (int)k + 1, half - 2, make_f2(k + 1)));

}
