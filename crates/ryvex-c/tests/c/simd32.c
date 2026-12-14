/* The vectors of 32 bytes: in the ymm registers of x86-64 with AVX (and
   AVX2 for the integers), by halves of 16 bytes without, lane by lane on
   the other targets. Every shape (32 x i8 to 4 x f64), the operators,
   comparisons, shifts, shuffles within and across the halves, the halves
   taken and joined, conversions, loops that carry vectors, vectors passed
   to functions and returned (in ymm registers with AVX), many vectors
   live across calls. Floats are printed times 1000, or by their bits.
   Needs no C library. */
#include "free.h"

typedef signed char v32qi __attribute__((vector_size(32)));
typedef unsigned char v32qu __attribute__((vector_size(32)));
typedef short v16hi __attribute__((vector_size(32)));
typedef unsigned short v16hu __attribute__((vector_size(32)));
typedef int v8si __attribute__((vector_size(32)));
typedef unsigned int v8ui __attribute__((vector_size(32)));
typedef long long v4di __attribute__((vector_size(32)));
typedef unsigned long long v4du __attribute__((vector_size(32)));
typedef float v8sf __attribute__((vector_size(32)));
typedef double v4df __attribute__((vector_size(32)));
typedef int v4si __attribute__((vector_size(16)));
typedef float v4sf __attribute__((vector_size(16)));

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
        long long e_[32];                                              \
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

/* Through functions that are not inlined at -O2 either: values the
   optimizer does not know, vectors passed and returned. */
__attribute__((noinline)) static v8si id8(v8si v) { return v; }
__attribute__((noinline)) static v8sf idf(v8sf v) { return v; }
__attribute__((noinline)) static v4df idd(v4df v) { return v; }
__attribute__((noinline)) static v32qi id32(v32qi v) { return v; }
__attribute__((noinline)) static v16hi id16(v16hi v) { return v; }
__attribute__((noinline)) static v4di id4(v4di v) { return v; }
__attribute__((noinline)) static int idn(int n) { return n; }

/* Several vectors and scalars as arguments, a vector of each size. */
__attribute__((noinline)) static v8sf mix(int k, v8sf a, v4sf h, double s, v8sf b) {
    v8sf r = a * (float)s + b;
    r[k] += h[k & 3];
    return r;
}

static void bytes(void) {
    v32qi a = id32((v32qi){1, -2, 3, -4, 5, -6, 7, -8, 9, -10, 11, -12, 120, -128, 127, 0,
                           17, 18, -19, 20, 21, -22, 23, 24, 25, 26, -27, 28, 29, 30, 31, -32});
    v32qi b = id32((v32qi){7, 7, -7, -7, 100, 100, -100, -100, 1, 2, 3, 4, 5, 6, 7, 8,
                           -1, -2, -3, -4, -5, -6, -7, -8, 60, 61, 62, 63, 64, 65, 66, 67});
    SHOW("i8 add", a + b);
    SHOW("i8 sub", a - b);
    SHOW("i8 mul", a * b);
    SHOW("i8 and", a & b);
    SHOW("i8 xor", a ^ b);
    SHOW("i8 neg", -a);
    SHOW("i8 not", ~a);
    SHOW("i8 lt", (v32qi)(a < b));
    SHOW("i8 eq", (v32qi)(a == id32(a)));
    SHOW("i8 shl", a << 3);
    SHOW("i8 shr n", a >> idn(5));
    v32qu u = (v32qu)a, w = (v32qu)b;
    SHOW("u8 gt", (v32qi)(u > w));
    SHOW("u8 div", u / (w | 1));
    SHOW("i8 rev", __builtin_shufflevector(a, b, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16,
                                           15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0));
    SHOW("i8 lane", __builtin_shufflevector(a, b, 1, 0, 3, 2, 5, 4, 7, 6, 9, 8, 11, 10, 13, 12, 15, 14,
                                            17, 16, 19, 18, 21, 20, 23, 22, 25, 24, 27, 26, 29, 28, 31, 30));
    v32qi c = a;
    c[5] = 99;
    c[20] = b[30];
    SHOW("i8 set", c);
}

static void words(void) {
    v16hi a = id16((v16hi){1, -2, 300, -400, 32767, -32768, 7, 1000, 11, 12, 13, -14, 15, 16, 17, -18});
    v16hi b = id16((v16hi){-5, 6, 7, -8, 1, 1, -7, 99, 2, 2, 2, 2, -3, -3, -3, -3});
    SHOW("i16 add", a + b);
    SHOW("i16 mul", a * b);
    SHOW("i16 gt", a > b);
    SHOW("i16 le", a <= b);
    SHOW("i16 shl", a << 4);
    SHOW("i16 shr", a >> 3);
    SHOW("i16 shl n", a << idn(9));
    v16hu u = (v16hu)a;
    SHOW("u16 shr n", u >> idn(7));
    SHOW("u16 ge", u >= (v16hu)b);
    SHOW("i16 mix", __builtin_shufflevector(a, b, 0, 16, 1, 17, 2, 18, 3, 19, 8, 24, 9, 25, 10, 26, 11, 27));
    SHOW("i16 any", __builtin_shufflevector(a, b, 7, 12, 3, 3, 0, 15, 9, 1, 31, 20, 2, 18, 5, 5, 30, 14));
    v16hi c = a;
    c[11] = 1234;
    SHOW("i16 set", c);
}

static void doublewords(void) {
    v8si a = id8((v8si){1, -2, 2147483647, -2147483647 - 1, 5, 6, -7, 8});
    v8si b = id8((v8si){-7, 3, 1, 1, 2, -2, 2, -2});
    SHOW("i32 add", a + b);
    SHOW("i32 sub", a - b);
    SHOW("i32 mul", a * b);
    SHOW("i32 and", a & b);
    SHOW("i32 or", a | b);
    SHOW("i32 lt", a < b);
    SHOW("i32 eq", a == b);
    SHOW("i32 div", a / b);
    SHOW("i32 rem", a % b);
    SHOW("i32 shl", a << 5);
    SHOW("i32 shr", a >> 31);
    SHOW("i32 shr n", a >> idn(3));
    SHOW("i32 shl v", a << id8((v8si){0, 1, 2, 3, 4, 5, 6, 7}));
    v8ui u = (v8ui)a;
    SHOW("u32 shr", u >> 1);
    SHOW("u32 lt", u < (v8ui)b);
    SHOW("i32 rev", __builtin_shufflevector(a, b, 7, 6, 5, 4, 3, 2, 1, 0));
    SHOW("i32 halves", __builtin_shufflevector(a, b, 4, 5, 6, 7, 0, 1, 2, 3));
    SHOW("i32 lows", __builtin_shufflevector(a, b, 0, 1, 2, 3, 8, 9, 10, 11));
    SHOW("i32 zip", __builtin_shufflevector(a, b, 0, 8, 1, 9, 4, 12, 5, 13));
    SHOW("i32 lane", __builtin_shufflevector(a, b, 1, 0, 3, 2, 5, 4, 7, 6));
    SHOW("i32 odd", __builtin_shufflevector(a, b, 1, 3, 5, 7, 9, 11, 13, 15));
    SHOW("i32 to f", __builtin_convertvector(a >> 4, v8sf));
    /* The halves taken, then joined. */
    v4si lo = __builtin_shufflevector(a, a, 0, 1, 2, 3), hi = __builtin_shufflevector(a, a, 4, 5, 6, 7);
    SHOW("i32 lo", lo);
    SHOW("i32 hi", hi);
    SHOW("i32 join", __builtin_shufflevector(hi + 1, lo, 0, 1, 2, 3, 4, 5, 6, 7));
    v8si c = a;
    c[2] = 77;
    c[6] = b[idn(5)];
    SHOW("i32 set", c);
    long s = 0;
    for (int i = 0; i < 8; i++) s += c[i];
    put_long(s);
    put_char('\n');
}

static void quadwords(void) {
    v4di a = id4((v4di){1234567890123LL, -5, 7, -9000000000LL});
    v4di b = id4((v4di){-1, 9, 3, 2});
    SHOW("i64 add", a + b);
    SHOW("i64 sub", a - b);
    SHOW("i64 mul", a * b);
    SHOW("i64 xor", a ^ b);
    SHOW("i64 eq", a == id4(a));
    SHOW("i64 lt", a < b);
    SHOW("i64 shl", a << 7);
    SHOW("i64 shr", a >> 2);
    v4du u = (v4du)a;
    SHOW("u64 shr n", u >> idn(60));
    SHOW("u64 gt", u > (v4du)b);
    SHOW("i64 perm", __builtin_shufflevector(a, b, 3, 1, 2, 0));
    SHOW("i64 cross", __builtin_shufflevector(a, b, 2, 7, 0, 5));
    SHOW("i64 to d", __builtin_convertvector(a, v4df));
}

static void floats(void) {
    v8sf a = idf((v8sf){1.5f, -2.25f, 1e5f, 0.0f, 3.0f, -1.0f, 0.125f, 9.0f});
    v8sf b = idf((v8sf){0.5f, 4.0f, -3.0f, -0.0f, 1.0f, 2.0f, -4.0f, 0.25f});
    SHOWF("f32 add", a + b);
    SHOWF("f32 sub", a - b);
    SHOWF("f32 mul", a * b);
    SHOWF("f32 div", a / (b + 8.0f));
    SHOWF("f32 neg", -a);
    SHOW("f32 neg bits", (v8si)-b);
    SHOW("f32 lt", a < b);
    SHOW("f32 ge", a >= b);
    SHOW("f32 ne", a != b);
    v8sf n = idf((v8sf){0.0f / 0.0f, 1.0f, 0.0f / 0.0f, 2.0f, 1.0f, 0.0f / 0.0f, 3.0f, 4.0f});
    SHOW("nan eq", n == n);
    SHOW("nan ge", n >= b);
    SHOW("f32 to i", __builtin_convertvector(b * 3.5f, v8si));
    SHOWF("f32 rev", __builtin_shufflevector(a, b, 7, 6, 5, 4, 3, 2, 1, 0));
    SHOWF("f32 lane", __builtin_shufflevector(a, b, 1, 0, 3, 2, 5, 4, 7, 6));
    SHOWF("f32 blend", __builtin_shufflevector(a, b, 0, 9, 2, 11, 4, 13, 6, 15));
    SHOWF("f32 splat", a * 2.0f + 1.0f);
    SHOWF("f32 mix", mix(idn(6), a, (v4sf){10.0f, 20.0f, 30.0f, 40.0f}, 0.5, b));
    SHOWF("f32 to d", __builtin_convertvector(__builtin_shufflevector(a, a, 0, 1, 2, 3), v4df));
    v8sf c = a;
    c[1] = 8.0f;
    c[7] = b[1];
    SHOWF("f32 set", c);
}

static void doubles(void) {
    v4df a = idd((v4df){1.5, -1e6, 2.0, 0.75});
    v4df b = idd((v4df){0.25, 3.0, -2.0, 8.0});
    SHOWF("f64 add", a + b);
    SHOWF("f64 mul", b * b);
    SHOWF("f64 div", a / b);
    SHOWF("f64 neg", -b);
    SHOW("f64 lt", a < b);
    SHOWF("f64 swap", __builtin_shufflevector(a, b, 1, 0, 3, 2));
    SHOWF("f64 cross", __builtin_shufflevector(a, b, 6, 1, 4, 3));
    SHOW("f64 to i", __builtin_convertvector(b * 10.0, v4di));
    v4df c = a;
    c[3] = 2.5;
    SHOWF("f64 set", c);
}

/* Loops that carry vectors of 32 bytes, read from arrays aligned to 32. */
static float xs[64] __attribute__((aligned(32))), ys[64] __attribute__((aligned(32)));
static int is[64] __attribute__((aligned(32)));

static void loops(void) {
    for (int i = 0; i < 64; i++) {
        xs[i] = (float)(i % 7) * 0.5f;
        ys[i] = (float)(i % 5) - 1.0f;
        is[i] = i * i - 100;
    }
    v8sf acc = {0, 0, 0, 0, 0, 0, 0, 0};
    v8si sum = {0, 0, 0, 0, 0, 0, 0, 0};
    v8si mx = {-1000, -1000, -1000, -1000, -1000, -1000, -1000, -1000};
    for (int i = 0; i < 64; i += 8) {
        v8sf x = *(v8sf *)&xs[i], y = *(v8sf *)&ys[i];
        acc += x * y;
        v8si v = *(v8si *)&is[i];
        sum += v ^ (v >> 2);
        v8si gt = v > mx;
        mx = (v & gt) | (mx & ~gt);
    }
    SHOWF("dot", acc);
    SHOW("sum", sum);
    SHOW("max", mx);
    for (int i = 0; i < 64; i += 8) {
        v8sf *p = (v8sf *)&ys[i];
        *p = 2.0f * *(v8sf *)&xs[i] + *p;
    }
    long t = 0;
    for (int i = 0; i < 64; i++) t += (long)(ys[i] * 4);
    put_long(t);
    put_char('\n');
}

/* Many vectors live at once, across calls: spilled and reloaded. */
static void pressure(void) {
    v8si v[20];
    for (int i = 0; i < 20; i++) v[i] = id8((v8si){i, i * 2, -i, i * i, 1, 2, 3, i + 7});
    v8si a = v[0] * v[1], b = v[2] + v[3], c = v[4] - v[5], d = v[6] ^ v[7];
    v8si e = v[8] | v[9], f = v[10] & v[11], g = v[12] * v[13], h = v[14] - v[15];
    v8si k = id8(v[16] + v[17]);
    v8si m = id8(v[18] * v[19]);
    v8si r = a + b + c + d + e + f + g + h + k + m;
    SHOW("pressure", r);
    v8sf x[12];
    for (int i = 0; i < 12; i++) x[i] = idf((v8sf){(float)i, 0.5f, -(float)i, 2.0f, 1.0f, (float)i, 3.0f, 0.0f});
    v8sf s = x[0] * x[1] + x[2] * x[3] + x[4] * x[5];
    v8sf t = idf(x[6] - x[7]) + x[8] / (x[9] + 1.0f) + x[10] * x[11];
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
