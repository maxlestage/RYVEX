/* The calling convention of `_Float16`, and of `__fp16` where the target has
   it: scalars in every place, results, structures of one to nine, with the
   other types at both sides, unions, packed structures, and variable
   arguments. Compiled twice like abi.c, with the same program around. */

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
typedef _Float16 H;

void check(u64 value);

struct h1 { H a; };
struct w1 { struct h1 a[1]; };
struct h2 { H a, b; };
struct h3 { H a[3]; };
struct h4 { struct h2 a, b; };
struct h5 { H a[5]; };
struct h7 { H a[7]; };
struct h8 { H a[8]; };
struct h9 { H a[9]; };
struct hf { H a; float b; };
struct fh { float a; H b; };
struct hhf { H a, b; float c; };
struct hd { H a; double b; };
struct dh { double a; H b; };
struct hi { H a; int b; };
struct ih { int a; H b; };
struct hc { H a; signed char b; };
struct ch { signed char a; H b; };
struct hs { short a; H b; };
struct hl { H a; i64 b; };
struct lh { i64 a; H b; };
struct hdh { H a; double b; H c; };
struct llh { i64 a, b; H c; };
union u1 { H a; short b; };
union u2 { H a; float b; };
union u3 { H a; struct h3 b; };
struct __attribute__((packed)) ph { signed char a; H b; };
struct __attribute__((packed)) qh { H a; signed char b; H c; };

#define F_A(F) F(a)
#define F_AB(F) F(a) F(b)
#define F_ABC(F) F(a) F(b) F(c)
#define F_W1(F) F(a[0].a)
#define F_A3(F) F(a[0]) F(a[1]) F(a[2])
#define F_H4(F) F(a.a) F(a.b) F(b.a) F(b.b)
#define F_A5(F) F_A3(F) F(a[3]) F(a[4])
#define F_A7(F) F_A5(F) F(a[5]) F(a[6])
#define F_A8(F) F_A7(F) F(a[7])
#define F_A9(F) F_A8(F) F(a[8])
#define F_U3(F) F(b.a[0]) F(b.a[1]) F(b.a[2])

#define TYPES(T) \
    T(struct, h1, F_A) T(struct, w1, F_W1) T(struct, h2, F_AB) T(struct, h3, F_A3) T(struct, h4, F_H4) \
    T(struct, h5, F_A5) T(struct, h7, F_A7) T(struct, h8, F_A8) T(struct, h9, F_A9) T(struct, hf, F_AB) \
    T(struct, fh, F_AB) T(struct, hhf, F_ABC) T(struct, hd, F_AB) T(struct, dh, F_AB) T(struct, hi, F_AB) \
    T(struct, ih, F_AB) T(struct, hc, F_AB) T(struct, ch, F_AB) T(struct, hs, F_AB) T(struct, hl, F_AB) \
    T(struct, lh, F_AB) T(struct, hdh, F_ABC) T(struct, llh, F_ABC) T(union, u1, F_A) T(union, u2, F_A) \
    T(union, u3, F_U3) T(struct, ph, F_AB) T(struct, qh, F_ABC)

#define SET(f) v.f = (n = (n * 3 + 7) % 100);
#define ADD(f) h = h * 31 + (u64)(i64)v.f;
#define HELPERS(kind, t, FIELDS) \
    static kind t make_##t(i64 n) { kind t v; FIELDS(SET) return v; } \
    static u64 hash_##t(kind t v) { u64 h = sizeof v; FIELDS(ADD) return h; }
TYPES(HELPERS)

/* Each type as the first argument, after one argument of each kind, and as
   a result. */
#define CALLEES(kind, t, FIELDS) \
    u64 MINE(take_##t)(kind t v, int after, H last) { \
        return hash_##t(v) * 3 + (u64)after + (u64)(i64)(last * 4) * 5; \
    } \
    kind t MINE(give_##t)(i64 n) { return make_##t(n + 1); } \
    kind t MINE(echo_##t)(signed char before, H first, kind t v, kind t w) { \
        return make_##t((i64)(hash_##t(v) % 1000) + before + (i64)(first * 2) + (i64)(hash_##t(w) % 10)); \
    }
TYPES(CALLEES)

#define DECLARED(kind, t, FIELDS) \
    u64 THEIRS(take_##t)(kind t, int, H); \
    kind t THEIRS(give_##t)(i64); \
    kind t THEIRS(echo_##t)(signed char, H, kind t, kind t);
TYPES(DECLARED)

#define CALLS(kind, t, FIELDS) \
    { \
        kind t v = make_##t(k); \
        check(THEIRS(take_##t)(v, (int)k - 9, quarter)); \
        check(THEIRS(take_##t)(make_##t(k + 3), (int)k, half)); \
        check(hash_##t(THEIRS(give_##t)(k))); \
        check(hash_##t(THEIRS(echo_##t)((signed char)(k - 4), half, v, make_##t(k + 2)))); \
    }

/* Results and one operand, whose bits alone say something. */
H MINE(scale)(H x, float by) { return x * by; }
H MINE(third)(int a, H x, i64 b, H y, H z) { return a + x + b + y * z; }
float MINE(as_float)(H x) { return x; }
H MINE(from_double)(double x) { return (H)x; }
H (*MINE(pointer)(int which))(H, float) { return which ? MINE(scale) : 0; }

/* More of them than any convention has registers for. */
u64 MINE(many)(H h0, H h1, int i2, H h3, float f4, H h5, double d6, H h7, H h8, H h9, i64 i10, H h11, H h12, short i13,
               H h14, H h15, float f16, H h17, struct h2 s18, H h19, struct h3 s20) {
    u64 r = (u64)(i64)((h0 + 2 * h1 + 3 * h3 + 4 * h5 + 5 * h7 + 6 * h8 + 7 * h9) * 4);
    r = r * 31 + (u64)(i64)((h11 + 2 * h12 + 3 * h14 + 4 * h15 + 5 * h17 + 6 * h19) * 4);
    r = r * 31 + (u64)(i64)((f4 + 2 * d6 + 3 * f16) * 4);
    r = r * 31 + (u64)(i2 + 2 * i10 + 3 * i13);
    return r * 31 + hash_h2(s18) + hash_h3(s20) * 7;
}

/* Structures when the registers of integers are taken. */
u64 MINE(late)(i64 a0, i64 a1, i64 a2, i64 a3, struct h1 s, i64 a4, struct h2 t, i64 a5, struct hi u, i64 a6, i64 a7,
               struct h4 v, struct hhf w, struct h8 x, H y, struct h1 z, signed char last) {
    u64 r = (u64)(a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6 + 8 * a7);
    r = r * 31 + hash_h1(s);
    r = r * 31 + hash_h2(t);
    r = r * 31 + hash_hi(u);
    r = r * 31 + hash_h4(v);
    r = r * 31 + hash_hhf(w);
    r = r * 31 + hash_h8(x);
    r = r * 31 + (u64)(i64)(y * 4);
    r = r * 31 + hash_h1(z);
    return r * 31 + (u64)(i64)last;
}

/* For Windows on ARM64, clang 21 stops on every `_Float16` given to a function
   with variable arguments or without a prototype. */
#if defined _WIN32 && defined __aarch64__
#define VARIABLE(x) ((struct h1){ x })
#define VARIABLE_OF(ap) va_arg(ap, struct h1).a
#define NAMED float
#else
#define VARIABLE(x) (x)
#define VARIABLE_OF(ap) va_arg(ap, H)
#define NAMED H
#endif

/* Variable arguments: each octal digit of `kinds`, from the lowest, tells
   the type of the next one. */
u64 MINE(variable)(NAMED named, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = (u64)(i64)(named * 4);
    for (; kinds; kinds /= 8) {
        unsigned kind = (unsigned)(kinds % 8);
        if (kind == 1) h = h * 31 + (u64)(i64)(VARIABLE_OF(ap) * 4);
        else if (kind == 2) h = h * 31 + hash_h1(va_arg(ap, struct h1));
        else if (kind == 3) h = h * 31 + hash_h3(va_arg(ap, struct h3));
        else if (kind == 4) h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
        else if (kind == 5) h = h * 31 + hash_hf(va_arg(ap, struct hf));
        else if (kind == 6) h = h * 31 + hash_h7(va_arg(ap, struct h7));
        else h = h * 31 + (u64)(i64)va_arg(ap, int);
    }
    va_end(ap);
    return h;
}

/* Called without a prototype. */
u64 MINE(old)(int a, H b, i64 c, double d, H e) {
    return (u64)(i64)a + (u64)(i64)(b * 4) * 3 + (u64)c * 5 + (u64)(i64)(d * 4) * 7 + (u64)(i64)(e * 4) * 11;
}

#if defined __aarch64__ || defined __arm__
/* The type of ARM that is for storage. */
typedef __fp16 S;
struct s2 { S a, b; };
S MINE(storage)(S x, struct s2 y, S z) { return x * y.a + y.b - z; }
S THEIRS(storage)(S, struct s2, S);
u64 MINE(stored)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = 0;
    /* A `double` there, as a `float` is. */
    while (n-- > 0) h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
    va_end(ap);
    return h;
}
u64 THEIRS(stored)(int, ...);
#endif

H THEIRS(scale)(H, float);
H THEIRS(third)(int, H, i64, H, H);
float THEIRS(as_float)(H);
H THEIRS(from_double)(double);
H (*THEIRS(pointer)(int))(H, float);
u64 THEIRS(many)(H, H, int, H, float, H, double, H, H, H, i64, H, H, short, H, H, float, H, struct h2, H, struct h3);
u64 THEIRS(late)(i64, i64, i64, i64, struct h1, i64, struct h2, i64, struct hi, i64, i64, struct h4, struct hhf,
                 struct h8, H, struct h1, signed char);
u64 THEIRS(variable)(NAMED, u64, ...);
u64 THEIRS(old)();

static u64 bits(H x) {
    union { H h; unsigned short u; } v = { x };
    return v.u;
}

void MINE(run)(i64 k) {
    H half = (H)k / 2;
    H quarter = (H)k / 4;
    TYPES(CALLS)

    check(bits(THEIRS(scale)(half, 0.333f)));
    check(bits(THEIRS(scale)(1e-7f16, (float)k)));
    check(bits(-THEIRS(scale)(half, 1e6f)));
    check(bits(THEIRS(third)((int)k, half, k + 1, quarter, 3.5f16)));
    check((u64)(i64)(THEIRS(as_float)(half) * 1000));
    check(bits(THEIRS(from_double)((double)k / 3)));
    check(bits(THEIRS(pointer)(1)(quarter, 7)));
    check(THEIRS(pointer)(0) == 0);
    check(THEIRS(many)(half, half + 1, (int)k - 2, half + 3, (float)half + 4, half + 5, (double)half + 6, half + 7,
                       half + 8, half + 9, k - 10, half + 11, half + 12, (short)(k - 13), half + 14, half + 15,
                       (float)half + 16, half + 17, make_h2(k + 18), half + 19, make_h3(k + 20)));
    check(THEIRS(late)(k, k + 1, k + 2, k + 3, make_h1(k), k + 4, make_h2(k + 1), k + 5, make_hi(k + 2), k + 6, k + 7,
                       make_h4(k + 3), make_hhf(k + 4), make_h8(k + 5), quarter, make_h1(k + 6),
                       (signed char)(k - 7)));
    check(THEIRS(variable)(half, 0));
    check(THEIRS(variable)(half, 01, VARIABLE(quarter)));
    check(THEIRS(variable)(half, 02, make_h1(k)));
    check(THEIRS(variable)(half, 03, make_h3(k)));
    check(THEIRS(variable)(half, 05, make_hf(k)));
    check(THEIRS(variable)(half, 06, make_h7(k)));
#ifdef NO_SPLIT /* As in abi.c: clang does not split the last one so. */
    check(THEIRS(variable)(half, 01764321, VARIABLE(half), make_h1(k + 1), make_h3(k + 2), (double)half,
                           make_h7(k + 4), (int)k + 5, VARIABLE(quarter)));
#else
    check(THEIRS(variable)(half, 017654321, VARIABLE(half), make_h1(k + 1), make_h3(k + 2), (double)half,
                           make_hf(k + 3), make_h7(k + 4), (int)k + 5, VARIABLE(quarter)));
#endif
#define V(i) VARIABLE((H)(half + i))
    check(THEIRS(variable)(half, 0111111711111111, V(0), V(1), V(2), V(3), V(4), V(5), V(6), V(7), (int)k, V(8), V(9),
                           V(10), V(11), V(12), V(13)));
    check(THEIRS(variable)(half, 0123412341234123, make_h3(k), make_h1(k + 1), V(0), (double)half + 1, make_h3(k + 2),
                           make_h1(k + 3), V(2), (double)half + 3, make_h3(k + 4), make_h1(k + 5), V(4),
                           (double)half + 5, make_h3(k + 6), make_h1(k + 7), V(6)));
#if !(defined _WIN32 && defined __aarch64__)
    check(THEIRS(old)((int)k, half, k - 6000000000, (double)quarter, half + 1));
#endif
#if defined __aarch64__ || defined __arm__
    check(bits(THEIRS(storage)(half, (struct s2){ half + 1, quarter }, half + 2)));
    check(THEIRS(stored)(3, (S)half, 1.5f, (S)quarter));
#endif
}
