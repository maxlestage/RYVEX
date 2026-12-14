/* Vectors as arguments and results on Windows on x86-64, between two
   compilers, as the backend of LLVM places them without AVX: a vector of
   16 bytes, or a smaller one, is returned whole in xmm0, one of 32 bytes
   in xmm0 and xmm1; as an argument, named or variable, each 16 bytes of a
   vector are the address of a copy aligned to 16, in a position of their
   own. Compiled twice, as side A (-DSIDE_A) and as side B, like abi.c of
   the tests of ryvex-c, with the same program around (windows_support.c
   there): each side defines the functions under its own prefix and calls
   those of the other side and its own, and every result goes to
   check(). */

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

typedef unsigned long long u64;
typedef long long i64;
typedef float v4f __attribute__((vector_size(16)));
typedef double v2d __attribute__((vector_size(16)));
typedef long long v2l __attribute__((vector_size(16)));
typedef int v4i __attribute__((vector_size(16)));
typedef short v8s __attribute__((vector_size(16)));
typedef signed char v16c __attribute__((vector_size(16)));
typedef float v2f __attribute__((vector_size(8)));
typedef int v2i __attribute__((vector_size(8)));
typedef double v4d __attribute__((vector_size(32)));
typedef int v8i __attribute__((vector_size(32)));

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

/* Arguments: vectors and scalars of every kind around them, beyond the
   four positions of registers. */
v4f MINE(mix)(v4f a, double d, v4i b, i64 k, v2d c, float f, v4f e) {
    return a * (float)d + (v4f){(float)b[0], (float)b[1], (float)b[2], (float)b[3]} +
           (v4f){(float)c[0], (float)c[1], (float)k, f} - e;
}
v4i MINE(many)(v4i a, v4i b, v4i c, v4i d, v4i e, v4i f) { return a + 2 * b + 3 * c + 5 * d + 7 * e + 11 * f; }
v2f MINE(small)(v2f a, v2i b, double d) { return a * (float)d + (v2f){(float)b[0], (float)b[1]}; }
v2i MINE(small_ints)(v2i a, i64 k, v2i b) { return a * (int)k - b; }
v4d MINE(wide)(v4d a, double d, v4d b) { return a * d + b; }
v8i MINE(wide_ints)(i64 k, v8i a, v8i b, v4i c) { return a * (int)k + b - (v8i){c[0], c[1], c[2], c[3], 1, 2, 3, 4}; }
float MINE(total)(int n, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, n);
    float t = 0;
    for (int i = 0; i < n; i++) {
        v4f v = __builtin_va_arg(ap, v4f);
        double d = __builtin_va_arg(ap, double);
        v2d w = __builtin_va_arg(ap, v2d);
        v4i x = __builtin_va_arg(ap, v4i);
        v16c c = __builtin_va_arg(ap, v16c);
        t += v[0] + v[1] * 2 + v[2] * 3 + v[3] * 4 + (float)d + (float)(w[0] - w[1]);
        t += (float)(x[0] - 2 * x[1] + 3 * x[2] - x[3]) + (float)(c[0] + c[7] * 2 - c[15]);
    }
    __builtin_va_end(ap);
    return t;
}

v4f THEIRS(mix)(v4f, double, v4i, i64, v2d, float, v4f);
v4i THEIRS(many)(v4i, v4i, v4i, v4i, v4i, v4i);
v2f THEIRS(small)(v2f, v2i, double);
v2i THEIRS(small_ints)(v2i, i64, v2i);
v4d THEIRS(wide)(v4d, double, v4d);
v8i THEIRS(wide_ints)(i64, v8i, v8i, v4i);
float THEIRS(total)(int, ...);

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
HASH(small, v2f, 2, i64)
HASH(small_ints, v2i, 2, i64)
HASH(wide, v4d, 4, i64)
HASH(wide_ints, v8i, 8, i64)

/* The calls with vector arguments, to one side: every result checked. */
#define CALLS(side)                                                                                     \
    do {                                                                                                \
        v4f a = {(float)k, 1.5f, -2.0f, (float)k * 4};                                                  \
        v4i b = {(int)k, 7, -9, (int)k * 1000};                                                         \
        v2d c = {(double)k / 4, 1e9};                                                                   \
        check(hash_floats(side(mix)(a, 3.0, b, k * 11, c, 0.5f, a * 2)));                               \
        check(hash_ints(side(many)(b, b + 1, b * 3, b - 4, (v4i){1, 2, 3, 4}, b ^ 0x55)));               \
        check(hash_small(side(small)((v2f){(float)k, 2.5f}, (v2i){(int)k * 3, -5}, 4.0)));              \
        check(hash_small_ints(side(small_ints)((v2i){(int)k, 77}, k + 5, (v2i){-1, (int)k * 9})));       \
        v4d w = {(double)k, 0.25, -3e5, (double)k * k};                                                 \
        check(hash_wide(side(wide)(w, 2.0, w * 3)));                                                    \
        v8i x = {1, 2, 3, (int)k, 5, 6, 7, (int)k * 8};                                                 \
        check(hash_wide_ints(side(wide_ints)(k - 2, x, x * x, b)));                                     \
        v16c s = {1, 2, 3, 4, 5, 6, 7, (signed char)k, 9, 10, 11, 12, 13, 14, 15, (signed char)-k};      \
        check((u64)(i64)side(total)(2, a, 0.75, c, b, s, a * 3, (double)k, (v2d){2.5, (double)k}, b * 5, s + s)); \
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
    /* Through pointers. */
    v4f (*f)(i64) = k > 0 ? THEIRS(floats) : MINE(floats);
    check(hash_floats(f(k + 1)));
    v4f (*g)(v4f, double, v4i, i64, v2d, float, v4f) = k > 0 ? THEIRS(mix) : MINE(mix);
    check(hash_floats(g((v4f){1, 2, 3, 4}, (double)k, (v4i){5, 6, 7, 8}, k, (v2d){9, 10}, 11, (v4f){(float)k})));
    v4d (*h)(v4d, double, v4d) = k > 0 ? MINE(wide) : THEIRS(wide);
    check(hash_wide(h((v4d){1, 2, 3, 4}, (double)k, (v4d){(double)k})));
    float (*t)(int, ...) = k > 0 ? THEIRS(total) : MINE(total);
    check((u64)(i64)t(1, (v4f){(float)k, 1, 2, 3}, 0.5, (v2d){1, (double)k}, (v4i){(int)k, 4, 5, 6},
                     (v16c){(signed char)k, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}));
}
