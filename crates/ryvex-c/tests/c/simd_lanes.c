/* The vectors of 16 bytes, for what processors beyond the baseline of
   x86-64 compute whole (SSSE3, SSE4.1, SSE4.2, AVX): every lane read and
   written, every comparison of every width, signed and unsigned, the
   shuffles that blend, rotate and pick bytes, products and splats. The
   same results on every target and with every -m option. Needs no C
   library. */
#include "free.h"

typedef signed char v16qi __attribute__((vector_size(16)));
typedef unsigned char v16qu __attribute__((vector_size(16)));
typedef short v8hi __attribute__((vector_size(16)));
typedef unsigned short v8hu __attribute__((vector_size(16)));
typedef int v4si __attribute__((vector_size(16)));
typedef unsigned int v4ui __attribute__((vector_size(16)));
typedef long long v2di __attribute__((vector_size(16)));
typedef unsigned long long v2du __attribute__((vector_size(16)));
typedef float v4sf __attribute__((vector_size(16)));
typedef double v2df __attribute__((vector_size(16)));

/* Each element as a number when it fits 32 bits, else in hexadecimal. */
static void line(const char *s, const long long *e, int n) {
    put_str(s);
    put_char(':');
    for (int i = 0; i < n; i++) {
        put_char(' ');
        if (e[i] >= -2147483647 - 1 && e[i] <= 2147483647) {
            put_long((long)e[i]);
        } else {
            put_hex((unsigned long)((unsigned long long)e[i] >> 32));
            put_char('.');
            put_hex((unsigned long)(e[i] & 0xffffffff));
        }
    }
    put_char('\n');
}

#define SHOW(s, v)                                                     \
    do {                                                               \
        long long e_[16];                                              \
        int n_ = (int)(sizeof(v) / sizeof((v)[0]));                    \
        for (int i_ = 0; i_ < n_; i_++) e_[i_] = (long long)(v)[i_];   \
        line(s, e_, n_);                                               \
    } while (0)

#define SHOWF(s, v)                                                    \
    do {                                                               \
        long long e_[8];                                               \
        int n_ = (int)(sizeof(v) / sizeof((v)[0]));                    \
        for (int i_ = 0; i_ < n_; i_++) e_[i_] = (int)((v)[i_] * 1000); \
        line(s, e_, n_);                                               \
    } while (0)

__attribute__((noinline)) static v16qi id16(v16qi v) { return v; }
__attribute__((noinline)) static v8hi id8(v8hi v) { return v; }
__attribute__((noinline)) static v4si id4(v4si v) { return v; }
__attribute__((noinline)) static v2di id2(v2di v) { return v; }
__attribute__((noinline)) static v4sf idf(v4sf v) { return v; }
__attribute__((noinline)) static v2df idd(v2df v) { return v; }
__attribute__((noinline)) static long long idn(long long n) { return n; }
__attribute__((noinline)) static float idx(float x) { return x; }

/* Every lane of every type read, then written with a value not known. */
static void lanes(void) {
    v16qi b = id16((v16qi){-1, 2, -3, 4, -5, 6, -7, 8, -9, 10, -11, 12, -13, 14, -128, 127});
    long long s = 0;
    for (int i = 0; i < 16; i++) s = s * 3 + b[i];
    put_long((long)s);
    put_char('\n');
    v16qi c = b;
    c[0] = (signed char)idn(100);
    c[7] = (signed char)idn(-100);
    c[8] = (signed char)idn(55);
    c[15] = (signed char)idn(-1);
    SHOW("i8 set", c);
    SHOW("i8 get", ((v16qi){b[15], b[14], b[9], b[8], b[7], b[1], b[0], c[0], 0, 0, 0, 0, 0, 0, 0, 0}));
    v8hi h = id8((v8hi){-1, 300, -30000, 32767, 5, -6, 7, -32768});
    SHOW("i16 get", ((v8hi){h[7], h[6], h[5], h[4], h[3], h[2], h[1], h[0]}));
    h[1] = (short)idn(-2);
    h[6] = (short)idn(1234);
    SHOW("i16 set", h);
    v4si w = id4((v4si){-1, 2147483647, -2147483647 - 1, 12345});
    for (int i = 0; i < 4; i++) {
        v4si u = w;
        u[i] = (int)idn(i * 1000 - 7);
        SHOW("i32 set", u);
    }
    put_long((long)w[3] - w[2] + w[1] - w[0]);
    put_char('\n');
    v2di q = id2((v2di){-5, 0x123456789abcdefLL});
    v2di r = q;
    r[0] = idn(0x7fffffff00000001LL);
    SHOW("i64 set0", r);
    r[1] = idn(-77);
    SHOW("i64 set1", r);
    SHOW("i64 get", ((v2di){q[1], q[0]}));
    v4sf f = idf((v4sf){1.5f, -2.5f, 3.25f, 1000.0f});
    for (int i = 0; i < 4; i++) {
        v4sf g = f;
        g[i] = idx(-0.125f * (float)(i + 1));
        SHOWF("f32 set", g);
    }
    SHOWF("f32 get", ((v4sf){f[3], f[2], f[1], f[0]}));
    v2df d = idd((v2df){-1.25, 2.5});
    d[1] = (double)idx(9.5f);
    SHOWF("f64 set", d);
}

/* Every comparison of every width, signed and unsigned. */
#define COMPARE(name, T, R, a, b)                                      \
    do {                                                               \
        SHOW(name " eq", (R)(a == b));                                 \
        SHOW(name " ne", (R)(a != b));                                 \
        SHOW(name " lt", (R)(a < b));                                  \
        SHOW(name " le", (R)(a <= b));                                 \
        SHOW(name " gt", (R)(a > b));                                  \
        SHOW(name " ge", (R)(a >= b));                                 \
    } while (0)

static void comparisons(void) {
    v16qi a8 = id16((v16qi){0, 1, -1, 127, -128, 5, 5, -5, 100, -100, 3, 4, 0, -1, 7, 8});
    v16qi b8 = id16((v16qi){0, -1, 1, -128, 127, 5, 6, -6, -100, 100, 4, 3, -1, 0, 7, 9});
    COMPARE("i8", v16qi, v16qi, a8, b8);
    COMPARE("u8", v16qu, v16qi, (v16qu)a8, (v16qu)b8);
    v8hi a16 = id8((v8hi){0, 1, -1, 32767, -32768, 300, -300, 9});
    v8hi b16 = id8((v8hi){0, -1, 1, -32768, 32767, 300, 301, -9});
    COMPARE("i16", v8hi, v8hi, a16, b16);
    COMPARE("u16", v8hu, v8hi, (v8hu)a16, (v8hu)b16);
    v4si a32 = id4((v4si){1, -1, 2147483647, -7});
    v4si b32 = id4((v4si){-1, 1, -2147483647 - 1, -7});
    COMPARE("i32", v4si, v4si, a32, b32);
    COMPARE("u32", v4ui, v4si, (v4ui)a32, (v4ui)b32);
    v2di a64 = id2((v2di){-1, 0x100000000LL});
    v2di b64 = id2((v2di){1, 0xffffffffLL});
    COMPARE("i64", v2di, v2di, a64, b64);
    COMPARE("u64", v2du, v2di, (v2du)a64, (v2du)b64);
    v2di c64 = id2((v2di){0x7fffffffffffffffLL, -0x7fffffffffffffffLL - 1});
    COMPARE("i64 far", v2di, v2di, c64, a64);
    COMPARE("u64 far", v2du, v2di, (v2du)c64, (v2du)a64);
    /* The greater of each lane, through a mask: a loop of them. */
    v4si mx = {-1000, -1000, -1000, -1000};
    v4ui umn = {~0u, ~0u, ~0u, ~0u};
    for (int i = 0; i < 40; i++) {
        v4si v = id4((v4si){i * 37 % 101 - 50, -i * i, i ^ 21, 7 - i});
        v4si gt = v > mx;
        mx = (v & gt) | (mx & ~gt);
        v4ui lt = (v4ui)((v4ui)v < umn);
        umn = ((v4ui)v & (v4ui)lt) | (umn & ~(v4ui)lt);
    }
    SHOW("max", mx);
    SHOW("umin", (v4si)umn);
}

/* Shuffles that blend, rotate and pick bytes. */
static void shuffles(void) {
    v16qi a = id16((v16qi){0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15});
    v16qi b = id16((v16qi){-16, -17, -18, -19, -20, -21, -22, -23, -24, -25, -26, -27, -28, -29, -30, -31});
    SHOW("i8 blend", __builtin_shufflevector(a, b, 0, 1, 18, 19, 4, 5, 22, 23, 24, 25, 10, 11, 28, 29, 14, 15));
    SHOW("i8 bytes", __builtin_shufflevector(a, b, 0, 17, 2, 19, 4, 21, 6, 23, 8, 25, 10, 27, 12, 29, 14, 31));
    SHOW("i8 rot ab", __builtin_shufflevector(a, b, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20));
    SHOW("i8 rot ba", __builtin_shufflevector(a, b, 27, 28, 29, 30, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10));
    SHOW("i8 rot a", __builtin_shufflevector(a, b, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2));
    SHOW("i8 any a", __builtin_shufflevector(a, b, 9, 3, 3, 0, 15, 1, 8, 8, 2, 14, 6, 5, 11, 7, 4, 12));
    SHOW("i8 any b", __builtin_shufflevector(a, b, 31, 30, 16, 16, 20, 21, 25, 17, 18, 19, 29, 28, 27, 26, 24, 23));
    SHOW("i8 any ab", __builtin_shufflevector(a, b, 1, 31, 4, 20, 15, 16, 2, 2, 25, 9, 9, 30, 0, 17, 12, 24));
    v8hi h = id8((v8hi){10, 11, 12, 13, 14, 15, 16, 17});
    v8hi k = id8((v8hi){-20, -21, -22, -23, -24, -25, -26, -27});
    SHOW("i16 blend", __builtin_shufflevector(h, k, 8, 1, 10, 3, 4, 13, 14, 7));
    SHOW("i16 rot", __builtin_shufflevector(h, k, 3, 4, 5, 6, 7, 8, 9, 10));
    SHOW("i16 any", __builtin_shufflevector(h, k, 15, 0, 9, 6, 6, 12, 1, 3));
    v4si w = id4((v4si){100, 101, 102, 103});
    v4si x = id4((v4si){-200, -201, -202, -203});
    SHOW("i32 blend", __builtin_shufflevector(w, x, 0, 5, 2, 7));
    SHOW("i32 blend2", __builtin_shufflevector(w, x, 4, 1, 6, 3));
    SHOW("i32 rot ba", __builtin_shufflevector(w, x, 7, 0, 1, 2));
    SHOW("i32 any", __builtin_shufflevector(w, x, 6, 1, 4, 3));
    v4sf f = idf((v4sf){1.0f, 2.0f, 3.0f, 4.0f});
    v4sf g = idf((v4sf){-1.0f, -2.0f, -3.0f, -4.0f});
    SHOWF("f32 blend", __builtin_shufflevector(f, g, 4, 1, 2, 7));
    SHOWF("f32 one", __builtin_shufflevector(f, g, 0, 1, 2, 5));
    SHOWF("f32 rot", __builtin_shufflevector(f, g, 2, 3, 4, 5));
    v2di p = id2((v2di){1, 2}), q = id2((v2di){-3, -4});
    SHOW("i64 mix", __builtin_shufflevector(p, q, 0, 3));
    SHOW("i64 cross", __builtin_shufflevector(p, q, 3, 0));
}

/* Products and splats of every width, of values not known. */
static void products(void) {
    v16qi a = id16((v16qi){1, -2, 3, -4, 5, -6, 7, -8, 9, -10, 11, -12, 120, -128, 127, 0});
    SHOW("i8 mul", a * id16((v16qi){3, 3, -3, -3, 50, 50, -50, -50, 2, 2, 2, 2, 2, 2, 2, 2}));
    v4si w = id4((v4si){-1, 65537, 2147483647, -123456});
    SHOW("i32 mul", w * id4((v4si){-1, 65537, 3, 1000}));
    SHOW("i32 square", w * w);
    v2di q = id2((v2di){0x100000001LL, -3});
    SHOW("i64 mul", q * id2((v2di){0x100000001LL, 0x7fffffffffffLL}));
    signed char c = (signed char)idn(-77);
    short s = (short)idn(-1234);
    int i = (int)idn(99999);
    long long l = idn(-5);
    SHOW("i8 splat", ((v16qi){c, c, c, c, c, c, c, c, c, c, c, c, c, c, c, c}) + a);
    SHOW("i16 splat", ((v8hi){s, s, s, s, s, s, s, s}));
    SHOW("i32 splat", ((v4si){i, i, i, i}) * w);
    SHOW("i64 splat", ((v2di){l, l}) * q);
    /* A sum of products over an array, four lanes at a time. */
    static int xs[64] __attribute__((aligned(16)));
    for (int k = 0; k < 64; k++) xs[k] = k * k - 300;
    v4si acc = {0, 0, 0, 0};
    v4si m = {3, -5, 7, -11};
    for (int k = 0; k < 64; k += 4) acc += *(v4si *)&xs[k] * m + (*(v4si *)&xs[k] >> 2);
    SHOW("dot", acc);
    put_long((long)(acc[0] + acc[1] + acc[2] + acc[3]));
    put_char('\n');
}

int main(void) {
    lanes();
    comparisons();
    shuffles();
    products();
    flush();
    return 0;
}
