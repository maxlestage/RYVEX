/* _Complex numbers by value: each type of them alone, several in a row,
   past the registers of each class, beside other arguments, in structures,
   among variable arguments, and as results. This file is compiled twice, as
   side A (-DSIDE_A) and as side B, like abi.c: each side defines the
   functions below under its own prefix and calls those of the other side,
   of its own side (a call within its module), and through a pointer; every
   part of every number goes to check(). No product nor quotient, which
   would call the library of the compiler. */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

/* `long double`, or with -DWIDE=double another type where the two compilers
   do not have the same one. */
#ifndef WIDE
#define WIDE long double
#endif

typedef unsigned long long u64;
typedef long long i64;

void check(u64 value);

typedef _Complex float cf;
typedef _Complex double cd;
typedef _Complex WIDE cw;
typedef _Complex signed char cc;
typedef _Complex unsigned short cs;
typedef _Complex int ci;
typedef _Complex long long cl;

struct in_f { cf z; };
struct in_d { cd z; };
struct mixed { int before; cf z; };
struct two { cf a, b; };
struct wide { char before; cw z; };
struct in_c { cc z[1]; };
struct in_i { struct { ci z; } s; };
union choice { cd z; i64 words[2]; };

static u64 bits_of_double(double d) {
    union { double d; u64 u; } x;
    x.d = d;
    return x.u;
}

static u64 bits_of_float(float f) {
    union { float f; unsigned u; } x;
    x.f = f;
    return x.u;
}

/* The bytes that hold the value of a WIDE (10 of the 12 or 16 of x87), so
   that no function of a library is needed. */
static u64 is_wide(WIDE w) {
    union { WIDE w; unsigned char bytes[sizeof(WIDE)]; } x;
    unsigned used = sizeof(WIDE);
    u64 hash = 5;
#if defined __x86_64__ || defined __i386__
    if (used > 8 && __LDBL_MANT_DIG__ == 64) used = 10;
#endif
    x.w = w;
    for (unsigned i = 0; i < used; i++) hash = hash * 31 + x.bytes[i];
    return hash;
}

/* The parts of the numbers are constants a double holds. */
#define SEE_F(e) do { cf seen_ = (e); check(bits_of_float(__real__ seen_)); check(bits_of_float(__imag__ seen_)); } while (0)
#define SEE_D(e) do { cd seen_ = (e); check(bits_of_double(__real__ seen_)); check(bits_of_double(__imag__ seen_)); } while (0)
#define SEE_W(e) do { cw seen_ = (e); check(is_wide(__real__ seen_)); check(is_wide(__imag__ seen_)); } while (0)
#define SEE_C(e) do { cc seen_ = (e); check((u64)__real__ seen_); check((u64)__imag__ seen_); } while (0)
#define SEE_S(e) do { cs seen_ = (e); check(__real__ seen_); check(__imag__ seen_); } while (0)
#define SEE_I(e) do { ci seen_ = (e); check((u64)__real__ seen_); check((u64)__imag__ seen_); } while (0)
#define SEE_L(e) do { cl seen_ = (e); check((u64)__real__ seen_); check((u64)__imag__ seen_); } while (0)

#define F(n) __builtin_complex(n + 0.5f, -n - 0.25f)
#define D(n) __builtin_complex(n + 0.125, -n - 1e100)
#define W(n) __builtin_complex((WIDE)n##.0L, (WIDE)-1##n##.5L)

/* One number, and another as the result. */
#define ONE(name, type, value, see) \
    type MINE(one_##name)(type z) { see(z); type r = value; return r; } \
    type THEIRS(one_##name)(type);
ONE(f, cf, F(1), SEE_F)
ONE(d, cd, D(2), SEE_D)
ONE(w, cw, W(3), SEE_W)
ONE(c, cc, -4 + 5i, SEE_C)
ONE(s, cs, 6 + 65535i, SEE_S)
ONE(i, ci, -7 + 0x7fffffffi, SEE_I)
ONE(l, cl, 0x800000001LL - 9i, SEE_L)

/* Two numbers, with something else before, between and after. */
#define PAIR(name, type, see) \
    int MINE(pair_##name)(int a, type x, char b, type y, double c) { \
        check((u64)a); see(x); check((u64)b); see(y); check(bits_of_double(c)); \
        return a + b; \
    } \
    int THEIRS(pair_##name)(int, type, char, type, double);
PAIR(f, cf, SEE_F)
PAIR(d, cd, SEE_D)
PAIR(w, cw, SEE_W)
PAIR(c, cc, SEE_C)
PAIR(s, cs, SEE_S)
PAIR(i, ci, SEE_I)
PAIR(l, cl, SEE_L)

/* More than the registers of any target, of one type. */
#define MANY(name, type, see) \
    type MINE(many_##name)(type a, type b, type c, type d, type e, type f, type g, type h, type i, type j) { \
        see(a); see(b); see(c); see(d); see(e); see(f); see(g); see(h); see(i); see(j); \
        return h; \
    } \
    type THEIRS(many_##name)(type, type, type, type, type, type, type, type, type, type);
MANY(f, cf, SEE_F)
MANY(d, cd, SEE_D)
MANY(w, cw, SEE_W)
MANY(c, cc, SEE_C)
MANY(i, ci, SEE_I)
MANY(l, cl, SEE_L)

/* The last register of floats free, then the last of integers. */
#define EDGE(name, type, see) \
    void MINE(floats_##name)(float a, double b, float c, double d, float e, double f, float g, type z, double h) { \
        check(bits_of_double(a + b + c + d + e + f + g)); see(z); check(bits_of_double(h)); \
    } \
    void THEIRS(floats_##name)(float, double, float, double, float, double, float, type, double); \
    void MINE(ints_##name)(int a, long b, int c, type y, int d, long e, type z, int f) { \
        check((u64)(a + b + c + d + e + f)); see(y); see(z); \
    } \
    void THEIRS(ints_##name)(int, long, int, type, int, long, type, int); \
    void MINE(seven_##name)(int a, int b, int c, int d, int e, int f, int g, type z, int h) { \
        check((u64)(a + b + c + d + e + f + g)); see(z); check((u64)h); \
    } \
    void THEIRS(seven_##name)(int, int, int, int, int, int, int, type, int);
EDGE(f, cf, SEE_F)
EDGE(d, cd, SEE_D)
EDGE(w, cw, SEE_W)
EDGE(c, cc, SEE_C)
EDGE(i, ci, SEE_I)
EDGE(l, cl, SEE_L)

/* In structures and a union. */
struct in_f MINE(in_f)(struct in_f s, int n) { SEE_F(s.z); check((u64)n); s.z = ~s.z; return s; }
struct in_f THEIRS(in_f)(struct in_f, int);
struct in_d MINE(in_d)(int n, struct in_d s) { SEE_D(s.z); check((u64)n); s.z = -s.z; return s; }
struct in_d THEIRS(in_d)(int, struct in_d);
#ifndef NO_MIXED
struct mixed MINE(mixed)(struct mixed s, struct mixed t) {
    SEE_F(s.z);
    SEE_F(t.z);
    check((u64)(s.before + t.before));
    return t;
}
struct mixed THEIRS(mixed)(struct mixed, struct mixed);
#endif
struct two MINE(two)(double d, struct two s) { SEE_F(s.a); SEE_F(s.b); check(bits_of_double(d)); return s; }
struct two THEIRS(two)(double, struct two);
#ifndef NO_WIDE_RECORDS
struct wide MINE(wide)(struct wide s, cw z) { SEE_W(s.z); SEE_W(z); check((u64)s.before); s.z = z; return s; }
struct wide THEIRS(wide)(struct wide, cw);
#endif
/* A structure of one integer number alone, before and past the last two
   registers of integers. */
struct in_c MINE(in_c)(int a, struct in_c s, int b, int c, int d, struct in_c t, struct in_c u) {
    check((u64)(a + b + c + d));
    SEE_C(s.z[0]); SEE_C(t.z[0]); SEE_C(u.z[0]);
    return t;
}
struct in_c THEIRS(in_c)(int, struct in_c, int, int, int, struct in_c, struct in_c);
struct in_i MINE(in_i)(struct in_i s, struct in_i t, struct in_i u, int n, struct in_i v, struct in_i w) {
    SEE_I(s.s.z); SEE_I(t.s.z); SEE_I(u.s.z); SEE_I(v.s.z); SEE_I(w.s.z);
    check((u64)n);
    return v;
}
struct in_i THEIRS(in_i)(struct in_i, struct in_i, struct in_i, int, struct in_i, struct in_i);

union choice MINE(choice)(union choice u) { SEE_D(u.z); return u; }
union choice THEIRS(choice)(union choice);

/* Among variable arguments: `n` rounds of every type. */
static void read_all(int n, va_list ap) {
    for (int k = 0; k < n; k++) {
        SEE_D(va_arg(ap, cd));
        check((u64)va_arg(ap, int));
#ifndef NO_VARIABLE_FLOATS
        SEE_F(va_arg(ap, cf));
#endif
        SEE_I(va_arg(ap, ci));
        SEE_L(va_arg(ap, cl));
        check(bits_of_double(va_arg(ap, double)));
        SEE_C(va_arg(ap, cc));
#ifndef NO_VARIABLE_WIDE
        SEE_W(va_arg(ap, cw));
#endif
        SEE_S(va_arg(ap, cs));
    }
    check((u64)va_arg(ap, int));
}
int MINE(variable)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    read_all(n, ap);
    va_end(ap);
    return n;
}
int THEIRS(variable)(int, ...);
void MINE(v_function)(int n, va_list ap) { read_all(n, ap); }
void THEIRS(v_function)(int, va_list);
void MINE(forward)(int n, double named, cd z, ...) {
    va_list ap;
    check(bits_of_double(named));
    SEE_D(z);
    va_start(ap, z);
    THEIRS(v_function)(n, ap);
    va_end(ap);
}
void THEIRS(forward)(int, double, cd, ...);

#ifndef NO_VARIABLE_FLOATS
#define FLOATS(n) (cf)F(n),
#else
#define FLOATS(n)
#endif
#ifndef NO_VARIABLE_WIDE
#define WIDES(n) (cw)W(n),
#else
#define WIDES(n)
#endif
#define ROUND(n) \
    (cd)D(n), n, FLOATS(n) (ci)(n - 3i), (cl)(-n + 0x700000007i), n * 1.5, (cc)(n + 1i), WIDES(n) (cs)(n * 257 + 2i)

/* The calls of one set of functions, direct and through pointers. */
#define CALLS(f) \
    SEE_F(f(one_f)(F(9))); SEE_D(f(one_d)(D(8))); SEE_W(f(one_w)(W(7))); SEE_C(f(one_c)(100 - 128i)); \
    SEE_S(f(one_s)(65535 + 1i)); SEE_I(f(one_i)(-1 - 2i)); SEE_L(f(one_l)(-3 + 0x123456789abcdefi)); \
    check((u64)f(pair_f)(1, F(2), 3, F(4), 5)); check((u64)f(pair_d)(1, (cd)D(2), 3, (cd)D(4), 5.0)); \
    check((u64)f(pair_w)(1, W(2), -3, W(4), 5)); check((u64)f(pair_c)(1, 2 - 3i, 4, -5 + 6i, 7)); \
    check((u64)f(pair_s)(1, 2 + 3i, 4, 5 + 6i, 7)); check((u64)f(pair_i)(1, 2 - 3i, 4, -5 + 6i, 7)); \
    check((u64)f(pair_l)(1, 2 - 3i, 4, -5 + 0x600000000i, 7)); \
    SEE_F(f(many_f)(F(0), F(1), F(2), F(3), F(4), F(5), F(6), F(7), F(8), F(9))); \
    SEE_D(f(many_d)(D(0), D(1), D(2), D(3), D(4), D(5), D(6), D(7), D(8), D(9))); \
    SEE_W(f(many_w)(W(0), W(1), W(2), W(3), W(4), W(5), W(6), W(7), W(8), W(9))); \
    SEE_C(f(many_c)(0, 1i, 2, 3i, 4, -5i, 6, 7i, 8 - 8i, 9)); \
    SEE_I(f(many_i)(0, 1i, 2, 3i, 4, -5i, 6, 7i, 8 - 8i, 9)); \
    SEE_L(f(many_l)(0, 1i, 2, 3i, 4, -5i, 6, 7i, 8 - 8i, 9)); \
    f(floats_f)(1, 2, 3, 4, 5, 6, 7, F(8), 9); f(floats_d)(1, 2, 3, 4, 5, 6, 7, D(8), 9); \
    f(floats_w)(1, 2, 3, 4, 5, 6, 7, W(8), 9); f(floats_c)(1, 2, 3, 4, 5, 6, 7, 8 - 1i, 9); \
    f(floats_i)(1, 2, 3, 4, 5, 6, 7, 8 - 1i, 9); f(floats_l)(1, 2, 3, 4, 5, 6, 7, 8 - 1i, 9); \
    f(ints_f)(1, 2, 3, F(4), 5, 6, F(7), 8); f(ints_d)(1, 2, 3, D(4), 5, 6, D(7), 8); \
    f(ints_w)(1, 2, 3, W(4), 5, 6, W(7), 8); f(ints_c)(1, 2, 3, 4i, 5, 6, 7 - 7i, 8); \
    f(ints_i)(1, 2, 3, 4i, 5, 6, 7 - 7i, 8); f(ints_l)(1, 2, 3, 4i, 5, 6, 7 - 7i, 8); \
    f(seven_f)(1, 2, 3, 4, 5, 6, 7, F(8), 9); f(seven_d)(1, 2, 3, 4, 5, 6, 7, D(8), 9); \
    f(seven_w)(1, 2, 3, 4, 5, 6, 7, W(8), 9); f(seven_c)(1, 2, 3, 4, 5, 6, 7, 8 - 1i, 9); \
    f(seven_i)(1, 2, 3, 4, 5, 6, 7, 8 - 1i, 9); f(seven_l)(1, 2, 3, 4, 5, 6, 7, 8 - 1i, 9)

#define DIRECT(name) THEIRS(name)
#define LOCAL(name) MINE(name)
#define POINTED(name) (*(__typeof__(&THEIRS(name)) volatile[1]){THEIRS(name)})

void MINE(run)(i64 k) {
    check((u64)k);
    CALLS(DIRECT);
    CALLS(LOCAL);
    CALLS(POINTED);
    struct in_f f = { F(3) };
    SEE_F(THEIRS(in_f)(f, 4).z);
    struct in_d d = { D(5) };
    SEE_D(THEIRS(in_d)(6, d).z);
#ifndef NO_MIXED
    struct mixed m = { 1, F(2) }, o = { 3, F(4) };
    SEE_F(THEIRS(mixed)(m, o).z);
#endif
    struct two t = { F(5), F(6) };
    SEE_F(THEIRS(two)(7, t).b);
#ifndef NO_WIDE_RECORDS
    struct wide w;
    w.before = 8;
    w.z = W(9);
    SEE_W(THEIRS(wide)(w, W(1)).z);
#endif
    struct in_c c1 = { { -1 + 2i } }, c2 = { { 3 - 4i } }, c3 = { { 5 + 6i } };
    SEE_C(THEIRS(in_c)(1, c1, 2, 3, 4, c2, c3).z[0]);
    struct in_i i1 = { { -7 + 8i } }, i2 = { { 9 - 10i } };
    SEE_I(THEIRS(in_i)(i1, i2, i1, 5, i2, i1).s.z);
    union choice u = { D(2) };
    SEE_D(THEIRS(choice)(u).z);
    check((u64)THEIRS(variable)(3, ROUND(1), ROUND(2), ROUND(3), 77));
    check((u64)MINE(variable)(2, ROUND(4), ROUND(5), 78));
    THEIRS(forward)(2, 1.25, D(6), ROUND(6), ROUND(7), 79);
}
