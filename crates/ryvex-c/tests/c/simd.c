/* The vectors of 16 bytes computed whole, in the vector registers of
   x86-64 (SSE2) and AArch64 (NEON), and lane by lane elsewhere: every
   shape (16 x i8 to 2 x f64), every operator, comparisons, shifts by a
   count the same for every element and by a vector of counts, shuffles,
   conversions, loops that carry vectors from one turn to the next, and
   vectors kept across calls. Floats are printed times 1000, or by their
   bits; comparisons of chars as signed chars (a plain char is unsigned on
   some targets). Needs no C library. */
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

/* Each element as a number when it fits 32 bits, else in hexadecimal:
   the same on the targets of 32 bits, without division of 64 bits. */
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

/* Floats by their value times 1000, toward zero (in the range of int). */
#define SHOWF(s, v)                                                    \
    do {                                                               \
        long long e_[8];                                               \
        int n_ = (int)(sizeof(v) / sizeof((v)[0]));                    \
        for (int i_ = 0; i_ < n_; i_++) e_[i_] = (int)((v)[i_] * 1000); \
        line(s, e_, n_);                                               \
    } while (0)

/* Through a function that is not inlined at -O2 either: values the
   optimizer does not know. */
__attribute__((noinline)) static v4si id4(v4si v) { return v; }
__attribute__((noinline)) static v4sf idf(v4sf v) { return v; }
__attribute__((noinline)) static v2df idd(v2df v) { return v; }
__attribute__((noinline)) static v16qi id16(v16qi v) { return v; }
__attribute__((noinline)) static v8hi id8(v8hi v) { return v; }
__attribute__((noinline)) static v2di id2(v2di v) { return v; }
__attribute__((noinline)) static int idn(int n) { return n; }

static void bytes(void) {
    v16qi a = id16((v16qi){1, -2, 3, -4, 5, -6, 7, -8, 9, -10, 11, -12, 120, -128, 127, 0});
    v16qi b = id16((v16qi){7, 7, -7, -7, 100, 100, -100, -100, 1, 2, 3, 4, 5, 6, 7, 8});
    SHOW("i8 add", a + b);
    SHOW("i8 sub", a - b);
    SHOW("i8 mul", a * b);
    SHOW("i8 and", a & b);
    SHOW("i8 or", a | b);
    SHOW("i8 xor", a ^ b);
    SHOW("i8 neg", -a);
    SHOW("i8 not", ~a);
    SHOW("i8 lt", (v16qi)(a < b));
    SHOW("i8 ge", (v16qi)(a >= b));
    SHOW("i8 eq", (v16qi)(a == id16(a)));
    SHOW("i8 shl", a << 3);
    SHOW("i8 shr", a >> 2);
    SHOW("i8 shr n", a >> idn(5));
    v16qu u = (v16qu)a, w = (v16qu)b;
    SHOW("u8 lt", (v16qi)(u < w));
    SHOW("u8 gt", (v16qi)(u > w));
    SHOW("u8 shr", u >> 3);
    SHOW("u8 div", u / (w | 1));
    SHOW("i8 rev", __builtin_shufflevector(a, b, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0));
    SHOW("i8 lo", __builtin_shufflevector(a, b, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23));
    SHOW("i8 hi", __builtin_shufflevector(a, b, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31));
    SHOW("i8 pairs", __builtin_shufflevector(a, b, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13));
    SHOW("i8 rot", __builtin_shufflevector(a, b, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18));
    v16qi c = a;
    c[5] = 99;
    c[14] = b[1];
    SHOW("i8 set", c);
}

static void words(void) {
    v8hi a = id8((v8hi){1, -2, 300, -400, 32767, -32768, 7, 1000});
    v8hi b = id8((v8hi){-5, 6, 7, -8, 1, 1, -7, 99});
    SHOW("i16 add", a + b);
    SHOW("i16 sub", a - b);
    SHOW("i16 mul", a * b);
    SHOW("i16 xor", a ^ b);
    SHOW("i16 gt", a > b);
    SHOW("i16 le", a <= b);
    SHOW("i16 ne", a != b);
    SHOW("i16 shl", a << 4);
    SHOW("i16 shr", a >> 3);
    SHOW("i16 shl n", a << idn(9));
    v8hu u = (v8hu)a;
    SHOW("u16 shr", u >> 3);
    SHOW("u16 ge", u >= (v8hu)b);
    SHOW("u16 shr n", u >> idn(7));
    SHOW("i16 swap", __builtin_shufflevector(a, b, 1, 0, 3, 2, 4, 5, 7, 6));
    SHOW("i16 mix", __builtin_shufflevector(a, b, 0, 8, 1, 9, 2, 10, 3, 11));
    SHOW("i16 any", __builtin_shufflevector(a, b, 7, 12, 3, 3, 0, 15, 9, 1));
    v8hi c = a;
    c[3] = 1234;
    c[0] = b[7];
    SHOW("i16 set", c);
}

static void doublewords(void) {
    v4si a = id4((v4si){1, -2, 2147483647, -2147483647 - 1});
    v4si b = id4((v4si){-7, 3, 1, 1});
    SHOW("i32 add", a + b);
    SHOW("i32 sub", a - b);
    SHOW("i32 mul", a * b);
    SHOW("i32 mul2", a * a);
    SHOW("i32 and", a & b);
    SHOW("i32 or", a | b);
    SHOW("i32 lt", a < b);
    SHOW("i32 le", a <= b);
    SHOW("i32 eq", a == b);
    SHOW("i32 div", a / b);
    SHOW("i32 rem", a % b);
    SHOW("i32 shl", a << 5);
    SHOW("i32 shr", a >> 31);
    SHOW("i32 shr n", a >> idn(3));
    SHOW("i32 shl v", (a << (v4si){0, 1, 2, 3}));
    v4ui u = (v4ui)a;
    SHOW("u32 shr", u >> 1);
    SHOW("u32 lt", u < (v4ui)b);
    SHOW("u32 gt", u > (v4ui)b);
    SHOW("u32 shr n", u >> idn(30));
    SHOW("i32 rev", __builtin_shufflevector(a, b, 3, 2, 1, 0));
    SHOW("i32 dup", __builtin_shufflevector(a, b, 2, 2, 2, 2));
    SHOW("i32 lohi", __builtin_shufflevector(a, b, 0, 1, 4, 5));
    SHOW("i32 zip", __builtin_shufflevector(a, b, 0, 4, 1, 5));
    SHOW("i32 odd", __builtin_shufflevector(a, b, 1, 3, 5, 7));
    SHOW("i32 rot", __builtin_shufflevector(a, b, 1, 2, 3, 4));
    SHOW("i32 to f", __builtin_convertvector(a, v4sf));
    SHOW("u32 to f", __builtin_convertvector((v4ui)b, v4sf));
    v4si c = a;
    c[2] = 77;
    SHOW("i32 set", c);
    long s = 0;
    for (int i = 0; i < 4; i++) s += c[i];
    put_long(s);
    put_char('\n');
}

static void quadwords(void) {
    v2di a = id2((v2di){1234567890123LL, -5});
    v2di b = id2((v2di){-1, 9});
    SHOW("i64 add", a + b);
    SHOW("i64 sub", a - b);
    SHOW("i64 mul", a * b);
    SHOW("i64 xor", a ^ b);
    SHOW("i64 eq", a == id2(a));
    SHOW("i64 ne", a != b);
    SHOW("i64 lt", a < b);
    SHOW("i64 shl", a << 7);
    SHOW("i64 shr", a >> 2);
    SHOW("i64 shr n", a >> idn(1));
    v2du u = (v2du)a;
    SHOW("u64 shr", u >> 60);
    SHOW("u64 gt", u > (v2du)b);
    SHOW("i64 swap", __builtin_shufflevector(a, b, 1, 0));
    SHOW("i64 hi", __builtin_shufflevector(a, b, 1, 3));
    SHOW("i64 to d", __builtin_convertvector(a, v2df));
    v2di c = a;
    c[1] = 42;
    SHOW("i64 set", c);
}

static void floats(void) {
    v4sf a = idf((v4sf){1.5f, -2.25f, 1e5f, 0.0f});
    v4sf b = idf((v4sf){0.5f, 4.0f, -3.0f, -0.0f});
    SHOWF("f32 add", a + b);
    SHOWF("f32 sub", a - b);
    SHOWF("f32 mul", a * b);
    SHOWF("f32 div", a / (b + 1.0f));
    SHOWF("f32 neg", -a);
    SHOW("f32 neg bits", (v4si)-b);
    SHOW("f32 lt", a < b);
    SHOW("f32 le", a <= b);
    SHOW("f32 gt", a > b);
    SHOW("f32 ge", a >= b);
    SHOW("f32 eq", a == b);
    SHOW("f32 ne", a != b);
    v4sf n = idf((v4sf){0.0f / 0.0f, 1.0f, 0.0f / 0.0f, 2.0f});
    SHOW("nan eq", n == n);
    SHOW("nan ne", n != n);
    SHOW("nan lt", n < b);
    SHOW("nan ge", n >= b);
    SHOW("f32 to i", __builtin_convertvector(b * 3.5f, v4si));
    SHOWF("f32 rev", __builtin_shufflevector(a, b, 3, 2, 1, 0));
    SHOWF("f32 mix", __builtin_shufflevector(a, b, 0, 1, 6, 7));
    SHOWF("f32 any", __builtin_shufflevector(a, b, 7, 0, 5, 2));
    SHOWF("f32 splat", a * 2.0f + 1.0f);
    v4sf c = a;
    c[1] = 8.0f;
    c[3] = b[1];
    SHOWF("f32 set", c);
    SHOW("f32 bits", (v4si)a);
    SHOWF("from bits", (v4sf)((v4si)a ^ (v4si){0, 0, 0, (int)0x80000000}));
}

static void doubles(void) {
    v2df a = idd((v2df){1.5, -1e6});
    v2df b = idd((v2df){0.25, 3.0});
    SHOWF("f64 add", a + b);
    SHOWF("f64 sub", a - b);
    SHOWF("f64 mul", b * b);
    SHOWF("f64 div", a / b);
    SHOWF("f64 neg", -b);
    SHOW("f64 lt", a < b);
    SHOW("f64 ge", a >= b);
    SHOWF("f64 swap", __builtin_shufflevector(a, b, 1, 0));
    SHOWF("f64 lo", __builtin_shufflevector(a, b, 0, 2));
    SHOW("f64 to i", __builtin_convertvector(b * 10.0, v2di));
    v2df c = a;
    c[1] = 2.5;
    SHOWF("f64 set", c);
}

/* Loops that carry vectors: a dot product, a sum of integers, a mix. The
   arrays are read as vectors: aligned to 16 on every target. */
static float xs[64] __attribute__((aligned(16))), ys[64] __attribute__((aligned(16)));
static int is[64] __attribute__((aligned(16)));

static void loops(void) {
    for (int i = 0; i < 64; i++) {
        xs[i] = (float)(i % 7) * 0.5f;
        ys[i] = (float)(i % 5) - 1.0f;
        is[i] = i * i - 100;
    }
    v4sf acc = {0, 0, 0, 0};
    v4si sum = {0, 0, 0, 0}, mx = {-1000, -1000, -1000, -1000};
    for (int i = 0; i < 64; i += 4) {
        v4sf x = *(v4sf *)&xs[i], y = *(v4sf *)&ys[i];
        acc += x * y;
        v4si v = *(v4si *)&is[i];
        sum += v ^ (v >> 2);
        v4si gt = v > mx;
        mx = (v & gt) | (mx & ~gt);
    }
    SHOWF("dot", acc);
    SHOW("sum", sum);
    SHOW("max", mx);
    for (int i = 0; i < 64; i += 4) {
        v4sf *p = (v4sf *)&ys[i];
        *p = 2.0f * *(v4sf *)&xs[i] + *p;
    }
    long t = 0;
    for (int i = 0; i < 64; i++) t += (long)(ys[i] * 4);
    put_long(t);
    put_char('\n');
}

/* Many vectors live at once, across calls: spilled and reloaded. */
static void pressure(void) {
    v4si v[20];
    for (int i = 0; i < 20; i++) v[i] = id4((v4si){i, i * 2, -i, i * i});
    v4si a = v[0] * v[1], b = v[2] + v[3], c = v[4] - v[5], d = v[6] ^ v[7];
    v4si e = v[8] | v[9], f = v[10] & v[11], g = v[12] * v[13], h = v[14] - v[15];
    v4si k = id4(v[16] + v[17]);
    v4si m = id4(v[18] * v[19]);
    v4si r = a + b + c + d + e + f + g + h + k + m;
    SHOW("pressure", r);
    v4sf x[12];
    for (int i = 0; i < 12; i++) x[i] = idf((v4sf){(float)i, 0.5f, -(float)i, 2.0f});
    v4sf s = x[0] * x[1] + x[2] * x[3] + x[4] * x[5];
    v4sf t = idf(x[6] - x[7]) + x[8] / (x[9] + 1.0f) + x[10] * x[11];
    SHOWF("pressure f", s + t);
}

int main(void) {
    bytes();
    words();
    doublewords();
    quadwords();
    floats();
    doubles();
    loops();
    pressure();
    flush();
    return 0;
}
