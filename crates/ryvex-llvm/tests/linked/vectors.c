/* Vectors of 16 bytes as results on Windows on x86-64, between two
   compilers: whole in xmm0. Compiled twice, as side A (-DSIDE_A) and as
   side B, like abi.c of the tests of ryvex-c, with the same program around
   (windows_support.c there): each side defines the functions under its own
   prefix and calls those of the other side and its own, and every result
   goes to check(). The arguments are integers: a vector argument goes by
   the address of a copy, as any value of 16 bytes there. */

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
    /* Through a pointer. */
    v4f (*f)(i64) = k > 0 ? THEIRS(floats) : MINE(floats);
    check(hash_floats(f(k + 1)));
}
