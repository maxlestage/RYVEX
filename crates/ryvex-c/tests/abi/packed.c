/* Packed structures passed by value, between two compilers. Compiled twice
   like abi.c, with the same program around.

   On x86-64 a structure with a member out of its alignment (a packed one,
   or one of #pragma pack) is of the class MEMORY: whole on the stack as an
   argument, the registers left to the later arguments, and returned through
   a hidden pointer; a packed one whose members all are where they would be,
   and one whose only members out of place are bit-fields, travels in
   registers as any other. Each type goes first, after five integers (one
   register left), after six (none), after eight doubles, as a result, among
   variable arguments, and twice in one call. */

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

struct __attribute__((packed)) p5 { signed char a; int b; };
struct __attribute__((packed)) p7 { signed char a; int b; short c; };
struct __attribute__((packed)) p13 { signed char a; int b; i64 c; };
struct __attribute__((packed)) p12 { short a; double b; short c; };
struct __attribute__((packed)) p9 { signed char a; float b; float c; };
struct __attribute__((packed)) p19 { signed char a; i64 b; i64 c; short d; };
struct __attribute__((packed)) p3 { signed char a; short b; };
/* Every member where it would be: in registers. */
struct __attribute__((packed)) a8 { int a; int b; };
struct __attribute__((packed)) a16 { float a; float b; double c; };
struct __attribute__((packed)) a16r { double a; float b; float c; };
struct __attribute__((packed)) a6 { short a; short b; short c; };
/* The same unpacked: in registers too. On x86-64 clang gives the two
   floats of an eightbyte as a <2 x float>, in one register of SSE. */
struct u16 { float a; float b; double c; };
struct u16r { double a; float b; float c; };
/* Only bit-fields out of place: in registers, the bits of the last one in
   the second eightbyte. */
struct __attribute__((packed)) bf { signed char a; int b : 20; signed char c; i64 d : 40; };
/* A packed structure inside another: its members out of place there. */
struct n6 { signed char a; struct p5 b; };
struct n9 { signed char a; struct a8 b; };
#pragma pack(push, 2)
struct k6 { signed char a; int b; };
struct k12 { short a; double b; short c; };
#pragma pack(pop)

#define F_AB(F) F(a) F(b)
#define F_ABC(F) F(a) F(b) F(c)
#define F_ABCD(F) F(a) F(b) F(c) F(d)
#define F_N(F) F(a) F(b.a) F(b.b)

#define TYPES(T) \
    T(p5, F_AB) T(p7, F_ABC) T(p13, F_ABC) T(p12, F_ABC) T(p9, F_ABC) T(p19, F_ABCD) T(p3, F_AB) T(a8, F_AB) \
    T(a16, F_ABC) T(a16r, F_ABC) T(a6, F_ABC) T(bf, F_ABCD) T(n6, F_N) T(n9, F_N) T(k6, F_AB) T(k12, F_ABC) \
    T(u16, F_ABC) T(u16r, F_ABC)

#define SET(f) v.f = (n = 5 - 2 * n);
#define ADD(f) h = h * 31 + (u64)(i64)v.f;
#define HELPERS(t, FIELDS) \
    static struct t make_##t(i64 n) { struct t v; FIELDS(SET) return v; } \
    static u64 hash_##t(struct t v) { u64 h = sizeof v; FIELDS(ADD) return h; }
TYPES(HELPERS)

#define CALLEES(t, FIELDS) \
    u64 MINE(first_##t)(struct t v, int after, double last) { \
        return hash_##t(v) * 3 + (u64)after + (u64)(i64)(last * 4) * 5; \
    } \
    u64 MINE(one_left_##t)(i64 a, i64 b, i64 c, i64 d, i64 e, struct t v, i64 f, float g) { \
        return (((((hash_##t(v) * 7 + (u64)a) * 7 + (u64)b) * 7 + (u64)c) * 7 + (u64)d) * 7 + (u64)e) * 7 + \
               (u64)f * 3 + (u64)(i64)(g * 2); \
    } \
    u64 MINE(none_left_##t)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, struct t v, i64 g) { \
        return (hash_##t(v) * 7 + (u64)(a + b + c + d + e)) * 7 + (u64)f * 5 + (u64)g; \
    } \
    u64 MINE(after_doubles_##t)(double a, double b, double c, double d, double e, double f, double g, double h, \
                                struct t v, double i, int j) { \
        return hash_##t(v) * 11 + (u64)(i64)((a + b + c + d + e + f + g + h) * 2) + (u64)(i64)(i * 8) * 3 + \
               (u64)j; \
    } \
    struct t MINE(give_##t)(i64 n) { return make_##t(n + 1); } \
    struct t MINE(echo_##t)(signed char before, double first, struct t v, struct t w) { \
        return make_##t((i64)(hash_##t(v) % 1000) + before + (i64)(first * 2) + (i64)(hash_##t(w) % 10)); \
    } \
    u64 MINE(variable_##t)(int n, ...) { \
        va_list ap; \
        va_start(ap, n); \
        u64 h = 1; \
        for (int i = 0; i < n; i++) { \
            h = h * 31 + hash_##t(va_arg(ap, struct t)); \
            h = h * 31 + (u64)va_arg(ap, int); \
        } \
        va_end(ap); \
        return h; \
    }
TYPES(CALLEES)

#define DECLARED(t, FIELDS) \
    u64 THEIRS(first_##t)(struct t, int, double); \
    u64 THEIRS(one_left_##t)(i64, i64, i64, i64, i64, struct t, i64, float); \
    u64 THEIRS(none_left_##t)(i64, i64, i64, i64, i64, i64, struct t, i64); \
    u64 THEIRS(after_doubles_##t)(double, double, double, double, double, double, double, double, struct t, double, \
                                  int); \
    struct t THEIRS(give_##t)(i64); \
    struct t THEIRS(echo_##t)(signed char, double, struct t, struct t); \
    u64 THEIRS(variable_##t)(int, ...);
TYPES(DECLARED)

#define CALLS(t, FIELDS) \
    { \
        struct t v = make_##t(k); \
        check(THEIRS(first_##t)(v, (int)k - 9, half)); \
        check(THEIRS(one_left_##t)(k, k + 1, k + 2, k + 3, k + 4, make_##t(k + 5), k + 6, quarter)); \
        check(THEIRS(none_left_##t)(k, k + 1, k + 2, k + 3, k + 4, k + 5, make_##t(k + 6), k + 7)); \
        check(THEIRS(after_doubles_##t)(half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, half + 7, \
                                        make_##t(k + 8), half + 9, (int)k + 10)); \
        check(hash_##t(THEIRS(give_##t)(k))); \
        check(hash_##t(THEIRS(echo_##t)((signed char)(k - 4), half, v, make_##t(k + 2)))); \
        check(THEIRS(variable_##t)(3, v, (int)k, make_##t(k + 1), (int)k + 1, make_##t(k + 2), (int)k + 2)); \
    }

void MINE(run)(i64 k) {
    double half = (double)k / 2;
    float quarter = (float)k / 4;
    TYPES(CALLS)
}
