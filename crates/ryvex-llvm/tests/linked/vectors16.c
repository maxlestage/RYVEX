/* Vectors of 16 bytes as arguments and results on Linux, between two
   compilers: whole in one register of SSE on x86-64 (xmm0 to xmm7) and of
   NEON on AArch64 (v0 to v7), then on the stack aligned to 16; a result
   whole in xmm0 or v0. Compiled twice, as side A (-DSIDE_A) and as side
   B, like linked/vectors.c for Windows, with vectors16_support.c around:
   each side defines the functions under its own prefix and calls those of
   the other side and its own, and every result goes to check(). */

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

#include <stdarg.h>

typedef unsigned long long u64;
typedef long long i64;
typedef float v4f __attribute__((vector_size(16)));
typedef double v2d __attribute__((vector_size(16)));
typedef long long v2l __attribute__((vector_size(16)));
typedef int v4i __attribute__((vector_size(16)));
typedef short v8s __attribute__((vector_size(16)));
typedef signed char v16c __attribute__((vector_size(16)));

void check(u64 value);

v4f MINE(floats)(i64 k) { return (v4f){(float)k / 2, (float)k * 3, -(float)k, 0.25f}; }
v2d MINE(doubles)(i64 k) { return (v2d){(double)k / 8, (double)k * 1e10}; }
v2l MINE(longs)(i64 k) { return (v2l){k * 0x123456789, -k}; }
v4i MINE(ints)(i64 k) { return (v4i){(int)k, (int)k * -7, 1 << 30, (int)k ^ 0x5555}; }
v8s MINE(shorts)(i64 k) {
    v8s v;
    for (int i = 0; i < 8; i++)
        v[i] = (short)(k * (i + 1) * 1000);
    return v;
}
v16c MINE(chars)(i64 k) {
    v16c v;
    for (int i = 0; i < 16; i++)
        v[i] = (signed char)(k * 17 + i * 9);
    return v;
}

v4f THEIRS(floats)(i64);
v2d THEIRS(doubles)(i64);
v2l THEIRS(longs)(i64);
v4i THEIRS(ints)(i64);
v8s THEIRS(shorts)(i64);
v16c THEIRS(chars)(i64);

/* Vectors among scalars of every kind, and more vectors than registers:
   the last ones on the stack, between integers and floats there too. */
v4f MINE(mix)(v4f a, double d, v4i b, i64 k, v2d c, float f, v4f e) {
    return a * (float)d + (v4f){(float)b[0], (float)b[1], (float)b[2], (float)b[3]} +
           (v4f){(float)c[0], (float)c[1], (float)k, f} - e;
}
v4i MINE(many)(v4i a, v4i b, v4i c, v4i d, v4i e, v4i f, v4i g, v4i h, v4i i, i64 k, v4i j, double x, v4i l) {
    return a + 2 * b + 3 * c + 5 * d + 7 * e + 11 * f + 13 * g + 17 * h + 19 * i + (int)k * j + (int)x - l;
}
v2d MINE(stacked)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, i64 h, i64 i, v2d v, double x, v2l w) {
    return v * x + (v2d){(double)(a + b + c + d), (double)(e + f + g + h + i)} + (v2d){(double)w[0], (double)w[1]};
}

v4f THEIRS(mix)(v4f, double, v4i, i64, v2d, float, v4f);
v4i THEIRS(many)(v4i, v4i, v4i, v4i, v4i, v4i, v4i, v4i, v4i, i64, v4i, double, v4i);
v2d THEIRS(stacked)(i64, i64, i64, i64, i64, i64, i64, i64, i64, v2d, double, v2l);

#define HASH(name, type, n, as)                       \
    static u64 hash_##name(type v) {                  \
        u64 h = 7;                                    \
        for (int i = 0; i < n; i++)                   \
            h = h * 31 + (u64)(as)v[i];               \
        return h;                                     \
    }
HASH(floats, v4f, 4, i64)
HASH(doubles, v2d, 2, i64)
HASH(longs, v2l, 2, i64)
HASH(ints, v4i, 4, i64)
HASH(shorts, v8s, 8, i64)
HASH(chars, v16c, 16, i64)

/* Vectors among variable arguments, in registers and on the stack, after
   named ones that take registers of both kinds. */
u64 MINE(variable)(v4f first, int n, double d, ...) {
    va_list list;
    u64 h = hash_floats(first) + (u64)(i64)d;
    va_start(list, d);
    for (int i = 0; i < n; i++) {
        h = h * 31 + hash_floats(va_arg(list, v4f));
        h = h * 31 + (u64)(i64)va_arg(list, double);
        h = h * 31 + (u64)va_arg(list, i64);
        h = h * 31 + hash_longs(va_arg(list, v2l));
    }
    va_end(list);
    return h;
}
u64 THEIRS(variable)(v4f, int, double, ...);

#define CALLS(side)                                                                                      \
    do {                                                                                                 \
        v4f a = {(float)k, 1.5f, -2.0f, (float)k * 4};                                                   \
        v4i b = {(int)k, 7, -9, (int)k * 1000};                                                          \
        v2d c = {(double)k / 4, 1e9};                                                                    \
        check(hash_floats(side(mix)(a, 3.0, b, k * 11, c, 0.5f, a * 2)));                                \
        check(hash_ints(side(many)(b, b + 1, b * 3, b - 4, (v4i){1, 2, 3, 4}, b ^ 0x55, b * b, -b, b + b, \
                                   k, b << 2, 2.5, (v4i){9, 8, 7, (int)k})));                            \
        check(hash_doubles(side(stacked)(1, 2, 3, 4, 5, 6, 7, 8, k, c, 0.5, (v2l){k, -3})));             \
    } while (0)

#define BOTH(name)                                   \
    do {                                             \
        check(hash_##name(THEIRS(name)(k)));         \
        check(hash_##name(MINE(name)(k)));           \
    } while (0)

void MINE(run)(i64 k) {
    BOTH(floats);
    BOTH(doubles);
    BOTH(longs);
    BOTH(ints);
    BOTH(shorts);
    BOTH(chars);
    CALLS(THEIRS);
    CALLS(MINE);
    v4f p = {(float)k, 2, 3, (float)k * 5};
    v2l q = {k * 77, -k};
#define GROUP(n) p * (float)n, (double)(k + n), k * n, q + n
    check(THEIRS(variable)(p, 1, 4.0, GROUP(1)));
    check(MINE(variable)(p, 1, 4.0, GROUP(1)));
    check(THEIRS(variable)(p, 5, 6.0, GROUP(1), GROUP(2), GROUP(3), GROUP(4), GROUP(5)));
    check(MINE(variable)(p, 5, 6.0, GROUP(1), GROUP(2), GROUP(3), GROUP(4), GROUP(5)));
    /* Through pointers. */
    v4f (*f)(i64) = k > 0 ? THEIRS(floats) : MINE(floats);
    check(hash_floats(f(k + 1)));
    v4f (*g)(v4f, double, v4i, i64, v2d, float, v4f) = k > 0 ? THEIRS(mix) : MINE(mix);
    check(hash_floats(g((v4f){1, 2, 3, 4}, (double)k, (v4i){5, 6, 7, 8}, k, (v2d){9, 10}, 11, (v4f){(float)k})));
}
