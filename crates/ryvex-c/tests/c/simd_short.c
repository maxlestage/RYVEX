/* The vectors of 8 bytes, computed whole in the low half of a vector
   register on x86-64 (SSE2) and AArch64 (a d register of NEON), lane by
   lane elsewhere: every shape (8 x i8 to 1 x i64, 2 x f32, 1 x f64),
   every operator, comparisons, shifts, shuffles that keep, join and split
   halves, conversions, elements read and written, loads and stores
   through pointers, vectors in structures and arrays, across calls, and
   loops that carry them from one turn to the next. Floats are printed
   times 1000; comparisons of chars as signed chars. Needs no C library. */
#include "free.h"

typedef signed char v8qi __attribute__((vector_size(8)));
typedef unsigned char v8qu __attribute__((vector_size(8)));
typedef short v4hi __attribute__((vector_size(8)));
typedef unsigned short v4hu __attribute__((vector_size(8)));
typedef int v2si __attribute__((vector_size(8)));
typedef unsigned int v2su __attribute__((vector_size(8)));
typedef long long v1di __attribute__((vector_size(8)));
typedef float v2sf __attribute__((vector_size(8)));
typedef double v1df __attribute__((vector_size(8)));
typedef float v4sf __attribute__((vector_size(16)));
typedef int v4si __attribute__((vector_size(16)));
typedef short v8hi __attribute__((vector_size(16)));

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

/* Not inlined at -O2 either: values the optimizer does not know. */
__attribute__((noinline)) static v8qi id8(v8qi v) { return v; }
__attribute__((noinline)) static v8qu id8u(v8qu v) { return v; }
__attribute__((noinline)) static v4hi id4(v4hi v) { return v; }
__attribute__((noinline)) static v4hu id4u(v4hu v) { return v; }
__attribute__((noinline)) static v2si id2(v2si v) { return v; }
__attribute__((noinline)) static v2su id2u(v2su v) { return v; }
__attribute__((noinline)) static v1di id1(v1di v) { return v; }
__attribute__((noinline)) static v2sf idf(v2sf v) { return v; }
__attribute__((noinline)) static v1df idd(v1df v) { return v; }
__attribute__((noinline)) static int idn(int n) { return n; }

static void bytes(void) {
    v8qi a = id8((v8qi){1, -2, 3, -4, 120, -128, 127, 0});
    v8qi b = id8((v8qi){7, 7, -7, -7, 100, 100, -100, -100});
    SHOW("i8 add", a + b);
    SHOW("i8 sub", a - b);
    SHOW("i8 mul", a * b);
    SHOW("i8 div", a / (b | 1));
    SHOW("i8 and", a & b);
    SHOW("i8 or", a | b);
    SHOW("i8 xor", a ^ b);
    SHOW("i8 neg", -a);
    SHOW("i8 not", ~a);
    SHOW("i8 lt", (v8qi)(a < b));
    SHOW("i8 ge", (v8qi)(a >= b));
    SHOW("i8 eq", (v8qi)(a == id8(a)));
    SHOW("i8 shl", a << 2);
    SHOW("i8 shr", a >> 3);
    SHOW("i8 shl v", a << (b & 7));
    SHOW("i8 splat", a + 5);
    v8qu u = id8u((v8qu){0, 1, 127, 128, 200, 255, 3, 90});
    v8qu w = id8u((v8qu){255, 1, 128, 127, 100, 0, 3, 91});
    SHOW("u8 add", u + w);
    SHOW("u8 lt", (v8qi)(u < w));
    SHOW("u8 gt", (v8qi)(u > w));
    SHOW("u8 shr", u >> 1);
    SHOW("u8 mul", u * w);
}

static void halves(void) {
    v4hi a = id4((v4hi){1000, -2000, 32767, -32768});
    v4hi b = id4((v4hi){3, -7, 2, 2});
    SHOW("i16 add", a + b);
    SHOW("i16 sub", a - b);
    SHOW("i16 mul", a * b);
    SHOW("i16 rem", a % b);
    SHOW("i16 le", a <= b);
    SHOW("i16 ne", a != b);
    SHOW("i16 sar", a >> 4);
    SHOW("i16 shl", a << 1);
    v4hu u = id4u((v4hu){1, 65535, 32768, 40000});
    v4hu w = id4u((v4hu){2, 1, 32767, 40000});
    SHOW("u16 ge", (v4hi)(u >= w));
    SHOW("u16 shr", u >> 3);
    SHOW("u16 xor", u ^ w);
}

static void words(void) {
    v2si a = id2((v2si){123456, -7});
    v2si b = id2((v2si){-1000, 3});
    SHOW("i32 add", a + b);
    SHOW("i32 sub", a - b);
    SHOW("i32 mul", a * b);
    SHOW("i32 div", a / b);
    SHOW("i32 gt", a > b);
    SHOW("i32 sar", a >> 2);
    SHOW("i32 not", ~a);
    SHOW("i32 neg", -a);
    v2su u = id2u((v2su){0x80000000u, 5});
    v2su w = id2u((v2su){1, 0xfffffffeu});
    SHOW("u32 lt", (v2si)(u < w));
    SHOW("u32 shr", u >> 31);
    SHOW("u32 add", u + w);
    v1di l = id1((v1di){0x123456789abcLL});
    SHOW("i64 add", l + l);
    SHOW("i64 mul", l * 3);
    SHOW("i64 sar", -l >> 4);
    SHOW("i64 eq", l == id1(l));
}

static void floats(void) {
    v2sf a = idf((v2sf){1.5f, -2.25f});
    v2sf b = idf((v2sf){0.5f, 4.0f});
    SHOWF("f32 add", a + b);
    SHOWF("f32 sub", a - b);
    SHOWF("f32 mul", a * b);
    SHOWF("f32 div", a / b);
    SHOWF("f32 neg", -a);
    SHOWF("f32 splat", a * 3);
    SHOW("f32 lt", a < b);
    SHOW("f32 ge", a >= b);
    SHOW("f32 eq", a == idf(a));
    v2sf z = idf((v2sf){0.0f, -0.0f});
    SHOWF("f32 neg zero", -z);
    v2si bits = (v2si)(-z);
    SHOW("f32 neg bits", bits);
    v1df d = idd((v1df){2.5});
    SHOWF("f64 mul", d * d + 1);
    SHOW("f64 lt", d < 3);
}

static void shapes(void) {
    v2sf a = idf((v2sf){1, 2});
    v2sf b = idf((v2sf){3, 4});
    SHOWF("shuffle swap", __builtin_shufflevector(a, b, 1, 0));
    SHOWF("shuffle mix", __builtin_shufflevector(a, b, 3, 0));
    SHOWF("shuffle join", __builtin_shufflevector(a, b, 0, 1, 2, 3));
    SHOWF("shuffle join2", __builtin_shufflevector(a, b, 3, 1, 2, 0));
    v4sf q = {5, 6, 7, 8};
    SHOWF("shuffle low", __builtin_shufflevector(q, q, 0, 1));
    SHOWF("shuffle high", __builtin_shufflevector(q, q, 3, 2));
    v4hi h = id4((v4hi){1, 2, 3, 4});
    SHOW("shuffle i16", __builtin_shufflevector(h, h, 3, 3, 0, 1));
    v8qi c = id8((v8qi){1, 2, 3, 4, 5, 6, 7, 8});
    SHOW("shuffle i8", __builtin_shufflevector(c, id8(c + 10), 15, 0, 9, 2, 13, 4, 11, 6));
    v2si i = id2((v2si){-3, 7});
    SHOWF("convert i2f", __builtin_convertvector(i, v2sf));
    SHOW("convert f2i", __builtin_convertvector(idf((v2sf){-2.75f, 9.5f}), v2si));
    SHOW("convert u2f2i", __builtin_convertvector(__builtin_convertvector((v2su){3000000000u, 7}, v2sf), v2su));
    SHOW("convert widen", __builtin_convertvector(h, v4si));
    SHOW("convert narrow", __builtin_convertvector((v4si){70000, -1, 5, 32767}, v4hi));
    v8hi wide = __builtin_convertvector(c, v8hi);
    SHOW("convert widen8", wide);
    /* The same bytes, of another type: a long long of them too, added to
       so that either byte order gives the same elements. */
    v2si one = {1, 2};
    long long bits = (long long)one;
    SHOW("as long", (v2si)(bits + 1 + (1LL << 32)));
}

/* Elements read and written, a constant place and one known at run time. */
static void elements(void) {
    v4hi v = id4((v4hi){10, 20, 30, 40});
    int sum = v[0] + v[1] + v[2] + v[3];
    put_long(sum);
    put_char('\n');
    int k = idn(2);
    v[k] = 99;
    v[0] = (short)(v[3] + 1);
    SHOW("written", v);
    put_long(v[k + 1] - v[idn(1)]);
    put_char('\n');
    v2sf f = idf((v2sf){0.5f, 1.5f});
    f[1] *= 4;
    SHOWF("written f", f);
    v2si c = {idn(5)};
    SHOW("partial", c);
    v2si d = {idn(6), idn(7)};
    SHOW("runtime", d);
    v4hi e = {1, idn(2), 3, idn(4)};
    SHOW("mixed", e);
}

struct pair {
    int tag;
    v2sf p;
    v4hi s[2];
};

__attribute__((noinline)) static struct pair step(struct pair a, v2sf by) {
    a.p += by;
    a.s[0] -= a.s[1];
    a.tag++;
    return a;
}

__attribute__((noinline)) static v2sf axpy(v2sf a, v2sf x, v2sf y) { return a * x + y; }

__attribute__((noinline)) static v4hi mix(v4hi a, v4hi b) { return (a * b + (a >> 2)) ^ (b << 1); }

/* Many vector arguments: past the registers, on the stack. */
__attribute__((noinline)) static v2si many(v2si a, v2si b, v2si c, v2si d, v2si e, v2si f, v2si g, v2si h, v2si i,
                                           v2si j) {
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j;
}

static float xs[16] __attribute__((aligned(8)));
static float ys[16] __attribute__((aligned(8)));
static short ss[16] __attribute__((aligned(8)));

static void memory(void) {
    for (int i = 0; i < 16; i++) {
        xs[i] = (float)i * 0.5f;
        ys[i] = (float)(16 - i);
        ss[i] = (short)(i * 300 - 2000);
    }
    v2sf va = {0.25f, 0.25f};
    for (int i = 0; i < 16; i += 2)
        *(v2sf *)(ys + i) = axpy(va, *(const v2sf *)(xs + i), *(v2sf *)(ys + i));
    v2sf acc = {0, 0};
    for (int i = 0; i < 16; i += 2)
        acc += *(const v2sf *)(xs + i) * *(const v2sf *)(ys + i);
    SHOWF("dot", acc);
    v4hi h = {1, 2, 3, 4};
    for (int i = 0; i < 16; i += 4) {
        v4hi v = *(v4hi *)(ss + i);
        h = mix(h, v);
        *(v4hi *)(ss + i) = v + h;
    }
    SHOW("mix", h);
    long t = 0;
    for (int i = 0; i < 16; i++)
        t = (t * 3 + ss[i]) % 1000003;
    put_long(t);
    put_char('\n');
    struct pair p = {1, {1, 2}, {{1, 2, 3, 4}, {5, 6, 7, 8}}};
    for (int i = 0; i < 3; i++)
        p = step(p, (v2sf){0.5f, -1});
    put_long(p.tag);
    put_char('\n');
    SHOWF("struct p", p.p);
    SHOW("struct s0", p.s[0]);
    v2si arr[10];
    for (int i = 0; i < 10; i++)
        arr[i] = (v2si){i, -i * i};
    SHOW("many", many(arr[0], arr[1], arr[2], arr[3], arr[4], arr[5], arr[6], arr[7], arr[8], arr[9]));
    v2si r = arr[3];
    r += arr[4];
    r *= r;
    r -= 1;
    SHOW("compound", r);
    v2si sel = idn(1) ? arr[5] : arr[6];
    SHOW("select", sel);
}

/* A loop that carries vectors of several types. */
static void loops(void) {
    v8qu c = {1, 2, 3, 4, 5, 6, 7, 8};
    v2sf f = {1, 1};
    v2si s = {0, 1};
    for (int i = 0; i < idn(20); i++) {
        c = c * 3 + 1;
        f = f * 1.5f - 0.25f;
        s = (v2si){s[1], s[0] + s[1]};
    }
    SHOW("loop c", c);
    SHOWF("loop f", f);
    SHOW("loop s", s);
}

int main(void) {
    bytes();
    halves();
    words();
    floats();
    shapes();
    elements();
    memory();
    loops();
    flush();
    return 0;
}
