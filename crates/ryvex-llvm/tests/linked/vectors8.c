/* Vectors of 8 bytes as arguments and results on AArch64 Linux, between
   two compilers: each in the low half of a register of NEON (a d register,
   v0 to v7), then 8 bytes of the stack; a homogeneous aggregate of up to
   four vectors of one size (8 or 16 bytes, whatever their elements) in as
   many registers in a row, else whole on the stack; a result in d0 (or
   v0), an aggregate from v0 on; variable arguments as named ones. The
   operations of NEON on them too. Compiled twice, as side A (-DSIDE_A) and
   as side B, like vectors16.c, with vectors16_support.c around: each side
   defines the functions under its own prefix and calls those of the other
   side and its own, and every result goes to check(). */

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

typedef unsigned long long u64;
typedef long long i64;
typedef float v2f __attribute__((vector_size(8)));
typedef int v2i __attribute__((vector_size(8)));
typedef unsigned v2u __attribute__((vector_size(8)));
typedef short v4s __attribute__((vector_size(8)));
typedef signed char v8c __attribute__((vector_size(8)));
typedef long long v1l __attribute__((vector_size(8)));
typedef double v1d __attribute__((vector_size(8)));
typedef float v4f __attribute__((vector_size(16)));
typedef int v4i __attribute__((vector_size(16)));

/* Homogeneous aggregates: of vectors of 8 bytes, of different elements
   too; of vectors of 16 bytes; one of a lone vector. */
struct pair {
    v2f a, b;
};
struct mixed {
    v2i a;
    v4s b;
    v2f c;
};
struct four {
    v8c a[4];
};
struct quads {
    v4f a;
    v4i b;
};
struct lone {
    v1d a;
};
/* Not homogeneous: vectors of two sizes (in memory), a vector and a
   double (in integer registers). */
struct sizes {
    v2f a;
    v4f b;
};
struct apart {
    v2f a;
    double d;
};

void check(u64 value);

v2f MINE(floats)(i64 k) { return (v2f){(float)k / 2, (float)k * 3}; }
v2i MINE(ints)(i64 k) { return (v2i){(int)k * -7, 1 << 30}; }
v4s MINE(shorts)(i64 k) { return (v4s){(short)k, (short)(k * 1000), -3, (short)(k ^ 0x5555)}; }
v8c MINE(chars)(i64 k) {
    v8c v;
    for (int i = 0; i < 8; i++)
        v[i] = (signed char)(k * 17 + i * 9);
    return v;
}
v1l MINE(long1)(i64 k) { return (v1l){k * 0x123456789}; }
v1d MINE(double1)(i64 k) { return (v1d){(double)k / 8}; }
struct pair MINE(pair)(i64 k) { return (struct pair){{(float)k, 2.5f}, {-1.0f, (float)k * k}}; }
struct mixed MINE(mixed)(i64 k) { return (struct mixed){{(int)k, 9}, {1, 2, (short)k, 4}, {0.5f, (float)-k}}; }
struct four MINE(four)(i64 k) {
    struct four s;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            s.a[i][j] = (signed char)(k * i + j);
    return s;
}
struct quads MINE(quads)(i64 k) { return (struct quads){{(float)k, 1, 2, 3}, {(int)k, -1, -2, (int)k * 5}}; }
struct lone MINE(lone)(i64 k) { return (struct lone){{(double)k * 1e10}}; }
struct sizes MINE(sizes)(i64 k) { return (struct sizes){{(float)k, 7}, {1, (float)k, 3, 4}}; }
struct apart MINE(apart)(i64 k) { return (struct apart){{(float)k, -7}, (double)k / 3}; }

v2f THEIRS(floats)(i64);
v2i THEIRS(ints)(i64);
v4s THEIRS(shorts)(i64);
v8c THEIRS(chars)(i64);
v1l THEIRS(long1)(i64);
v1d THEIRS(double1)(i64);
struct pair THEIRS(pair)(i64);
struct mixed THEIRS(mixed)(i64);
struct four THEIRS(four)(i64);
struct quads THEIRS(quads)(i64);
struct lone THEIRS(lone)(i64);
struct sizes THEIRS(sizes)(i64);
struct apart THEIRS(apart)(i64);

/* Vectors among scalars, and more than the eight registers: the last ones
   on the stack, 8 bytes each, between doubles and floats there too. */
v2f MINE(mix)(v2f a, double d, v2i b, i64 k, v4s c, float f, v8c e, v4f q) {
    return a * (float)d + (v2f){(float)b[0], (float)b[1]} + (v2f){(float)(c[0] + c[3]), (float)k} +
           (v2f){f, (float)(e[1] - e[7])} + (v2f){q[1], q[3]};
}
v2i MINE(many)(v2i a, v2i b, v2i c, v2i d, v2i e, v2i f, v2i g, v2i h, v2i i, double x, v2i j, float y, v1l l,
               v2u u) {
    return a + 2 * b + 3 * c + 5 * d + 7 * e + 11 * f + 13 * g + 17 * h + 19 * i + (int)x * j - (int)y +
           (int)l[0] + (v2i)(u >> 1);
}
/* Aggregates in registers in a row, and one that no longer fits: whole on
   the stack, and the vectors after it too. */
v2f MINE(aggregates)(struct pair p, struct mixed m, double d, struct pair q, struct lone l, v2f r) {
    return p.a + p.b * (float)d + (v2f){(float)m.a[1], (float)m.b[2]} + m.c - q.a * q.b + (float)l.a[0] + r;
}
v4f MINE(quad_aggregates)(struct quads a, v2f x, struct quads b, struct quads c, struct quads d, v4f e) {
    return a.a + (v4f){x[0], x[1], (float)a.b[1], (float)a.b[3]} * b.a + c.a - (v4f){(float)c.b[0]} + d.a * e;
}
i64 MINE(apart_ints)(struct four f, struct sizes s, struct apart a, v1d z, v1l y) {
    return f.a[0][1] + f.a[1][2] * 3 + f.a[3][7] * 5 + (i64)(s.a[0] * 9 + s.b[1]) + (i64)(a.a[1] * a.d) +
           (i64)(z[0] * 4) + y[0];
}

/* Variable arguments, which Linux places as named ones: in d registers,
   then on the stack. (Windows passes them in integer registers, where
   clang's va_arg does not read them.) */
#ifndef _WIN32
double MINE(total)(int n, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, n);
    double t = 0;
    for (int i = 0; i < n; i++) {
        v2f v = __builtin_va_arg(ap, v2f);
        double d = __builtin_va_arg(ap, double);
        struct pair p = __builtin_va_arg(ap, struct pair);
        v4s s = __builtin_va_arg(ap, v4s);
        t = t * 3 + v[0] + v[1] * 2 + d + p.a[1] - p.b[0] * 5 + s[0] - s[3];
    }
    __builtin_va_end(ap);
    return t;
}
#endif

v2f THEIRS(mix)(v2f, double, v2i, i64, v4s, float, v8c, v4f);
v2i THEIRS(many)(v2i, v2i, v2i, v2i, v2i, v2i, v2i, v2i, v2i, double, v2i, float, v1l, v2u);
v2f THEIRS(aggregates)(struct pair, struct mixed, double, struct pair, struct lone, v2f);
v4f THEIRS(quad_aggregates)(struct quads, v2f, struct quads, struct quads, struct quads, v4f);
i64 THEIRS(apart_ints)(struct four, struct sizes, struct apart, v1d, v1l);
double THEIRS(total)(int, ...);

#ifdef _WIN32
#define VARIABLE(side)
#else
#define VARIABLE(side)                                                                                      \
    check((u64)(i64)side(total)(3, (v2f){(float)k, 1.5f}, 0.5, (struct pair){{(float)k, 2}, {3, 4}},     \
                                (v4s){(short)k, 7, -9, 1}, (v2f){2, (float)k}, (double)k,                  \
                                (struct pair){{1, 2}, {3, 4}}, (v4s){1, 2, 3, (short)k}, (v2f){7, 8}, 1.25, \
                                (struct pair){{5, 6}, {7, (float)k}}, (v4s){-1}))
#endif

#define HASH(name, type, n, as)                       \
    static u64 hash_##name(type v) {                  \
        u64 h = 7;                                    \
        for (int i = 0; i < n; i++)                   \
            h = h * 31 + (u64)(as)v[i];               \
        return h;                                     \
    }
HASH(floats, v2f, 2, i64)
HASH(ints, v2i, 2, i64)
HASH(shorts, v4s, 4, i64)
HASH(chars, v8c, 8, i64)
HASH(long1, v1l, 1, i64)
HASH(double1, v1d, 1, i64)
HASH(quad, v4f, 4, i64)
HASH(quad_ints, v4i, 4, i64)
static u64 hash_pair(struct pair s) { return hash_floats(s.a) * 3 + hash_floats(s.b); }
static u64 hash_mixed(struct mixed s) { return hash_ints(s.a) * 3 + hash_shorts(s.b) * 5 + hash_floats(s.c); }
static u64 hash_four(struct four s) {
    return hash_chars(s.a[0]) + 3 * hash_chars(s.a[1]) + 5 * hash_chars(s.a[2]) + 7 * hash_chars(s.a[3]);
}
static u64 hash_quads(struct quads s) { return hash_quad(s.a) * 3 + hash_quad_ints(s.b); }
static u64 hash_lone(struct lone s) { return hash_double1(s.a); }
static u64 hash_sizes(struct sizes s) { return hash_floats(s.a) * 3 + hash_quad(s.b); }
static u64 hash_apart(struct apart s) { return hash_floats(s.a) * 3 + (u64)(i64)(s.d * 1000); }

#define CALLS(side)                                                                                       \
    do {                                                                                                  \
        v2f a = {(float)k, 1.5f};                                                                         \
        v2i b = {(int)k, -9};                                                                             \
        v4s c = {(short)k, 7, -9, (short)(k * 1000)};                                                     \
        v8c e = {1, 2, 3, 4, 5, 6, 7, (signed char)k};                                                    \
        v4f q = {0.5f, (float)k, 3, -4};                                                                  \
        check(hash_floats(side(mix)(a, 3.0, b, k * 11, c, 0.5f, e, q)));                                  \
        check(hash_ints(side(many)(b, b + 1, b * 3, b - 4, (v2i){1, 2}, b ^ 0x55, b * b, -b, b + b, 2.5, \
                                   b << 2, 3.5f, (v1l){k * 1000}, (v2u){7, (unsigned)k})));               \
        struct pair p = {{(float)k, 2}, {3, 4}};                                                          \
        struct mixed m = {{1, (int)k}, {5, 6, (short)k, 8}, {0.25f, 9}};                                  \
        check(hash_floats(side(aggregates)(p, m, 2.0, p, (struct lone){{(double)k}}, a)));                \
        struct quads s = {{1, 2, (float)k, 4}, {5, (int)k, 7, 8}};                                        \
        check(hash_quad(side(quad_aggregates)(s, a, s, s, s, q)));                                        \
        struct four f = {{{1, 2, 3, 4, 5, 6, 7, 8}, {(signed char)k, 1}, {2}, {3, 3, 3, 3, 3, 3, 3, 9}}}; \
        struct sizes z = {{2, (float)k}, {1, 3, 5, 7}};                                                   \
        struct apart w = {{(float)k, 4}, 0.5};                                                            \
        check((u64)side(apart_ints)(f, z, w, (v1d){(double)k}, (v1l){k * 3}));                            \
        VARIABLE(side);                                                                                   \
    } while (0)

#define BOTH(name)                                   \
    do {                                             \
        check(hash_##name(THEIRS(name)(k)));         \
        check(hash_##name(MINE(name)(k)));           \
    } while (0)

void MINE(run)(i64 k) {
    BOTH(floats);
    BOTH(ints);
    BOTH(shorts);
    BOTH(chars);
    BOTH(long1);
    BOTH(double1);
    BOTH(pair);
    BOTH(mixed);
    BOTH(four);
    BOTH(quads);
    BOTH(lone);
    BOTH(sizes);
    BOTH(apart);
    CALLS(THEIRS);
    CALLS(MINE);
    /* Through pointers. */
    v2f (*f)(i64) = k > 0 ? THEIRS(floats) : MINE(floats);
    check(hash_floats(f(k + 1)));
    struct pair (*g)(i64) = k > 0 ? MINE(pair) : THEIRS(pair);
    check(hash_pair(g(k - 1)));
    /* Operations on the vectors themselves. */
    v2f x = THEIRS(floats)(k), y = MINE(floats)(k + 1);
    v2i i = THEIRS(ints)(k), j = MINE(ints)(k - 1);
    v4s s = THEIRS(shorts)(k);
    v8c c = MINE(chars)(k);
    check(hash_floats(x * y - x / (v2f){2, 4}));
    check(hash_ints((i * j + (i >> 2)) ^ (j << 1)));
    check(hash_ints((v2i)(x > y)));
    check(hash_shorts(s * s - (s >> 1) + __builtin_shufflevector(s, s, 3, 2, 1, 0)));
    check(hash_chars(c + (c << 1) - (v8c)__builtin_shufflevector(c, c, 1, 0, 3, 2, 5, 4, 7, 6)));
    v4f w = __builtin_shufflevector(x, y, 0, 1, 2, 3);
    check(hash_quad(w * w));
    check(hash_floats(__builtin_shufflevector(w, w, 3, 1)));
    check(hash_floats(__builtin_convertvector(i, v2f) + x));
    check(hash_ints(__builtin_convertvector(x * 100, v2i)));
}
