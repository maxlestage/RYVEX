/* The vectors of GCC: `__attribute__((vector_size(N)))` on integer and
   floating types, element by element as GCC and clang compute them. Their
   operators with vectors and with scalars (broadcast to every element),
   comparisons (0 or -1 in each element), subscripts read and written,
   initializers, casts that keep the bits, __builtin_convertvector and
   __builtin_shufflevector, vectors in structures, unions and arrays, as
   arguments and results of the functions of the program. What depends on
   the byte order is read in the order of the target. Needs no C library. */
#include "free.h"
#include <stddef.h>

#define BIG (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)

typedef int v4si __attribute__((vector_size(16)));
typedef unsigned int v4ui __attribute__((vector_size(16)));
typedef short v8hi __attribute__((vector_size(16)));
typedef unsigned char v16qu __attribute__((vector_size(16)));
typedef signed char v16qi __attribute__((vector_size(16)));
typedef signed char v8qi __attribute__((vector_size(8)));
typedef long long v2di __attribute__((vector_size(16)));
typedef unsigned long long v4du __attribute__((vector_size(32)));
typedef long long v4di __attribute__((vector_size(32)));
typedef float v4sf __attribute__((vector_size(16)));
typedef float v2sf __attribute__((vector_size(8)));
typedef float v8sf __attribute__((vector_size(32)));
typedef double v2df __attribute__((vector_size(16)));
typedef double v8df __attribute__((vector_size(64)));
typedef int v2si __attribute__((vector_size(8)));
typedef short v2hi __attribute__((vector_size(4)));
typedef int v16si __attribute__((vector_size(64)));
/* As glibc's <bits/link.h> has them: a typedef lowers the alignment. */
typedef float ymm __attribute__((__vector_size__(32), __aligned__(16)));
typedef int v4si_4 __attribute__((vector_size(16), aligned(4)));

#if defined(__clang__) || defined(__RYVEX__)
typedef float f4 __attribute__((ext_vector_type(4)));
#else
typedef float f4 __attribute__((vector_size(16)));
#endif

/* `++` and `--` before a vector, which clang does not have. */
#ifdef __clang__
#define INC(v) ((v) += 1)
#define DEC(v) ((v) -= 1)
#else
#define INC(v) (++(v))
#define DEC(v) (--(v))
#endif

/* `!` of a vector, which GCC does not have: `== 0` there. */
#ifdef __RYVEX__
#define NOT(v) (!(v))
#else
#define NOT(v) ((v) == 0)
#endif

static void name(const char *s) {
    put_str(s);
    put_str(":");
}

static void end(void) { put_char('\n'); }

static void ints(const char *s, const int *e, int n) {
    name(s);
    for (int i = 0; i < n; i++) {
        put_char(' ');
        put_long(e[i]);
    }
    end();
}

#define SHOW(s, ...)                                     \
    do {                                                 \
        name(s);                                         \
        for (int i_ = 0; i_ < (int)(sizeof(__VA_ARGS__) / sizeof((__VA_ARGS__)[0])); i_++) { \
            put_char(' ');                               \
            put_long((long)(__VA_ARGS__)[i_]);                     \
        }                                                \
        end();                                           \
    } while (0)

/* A float as four times itself, an integer. */
#define SHOWF(s, ...)                                    \
    do {                                                 \
        name(s);                                         \
        for (int i_ = 0; i_ < (int)(sizeof(__VA_ARGS__) / sizeof((__VA_ARGS__)[0])); i_++) { \
            put_char(' ');                               \
            put_long((long)((__VA_ARGS__)[i_] * 4));               \
        }                                                \
        end();                                           \
    } while (0)

/* A 64-bit element in hexadecimal, as two halves. */
#define SHOWX(s, ...)                                    \
    do {                                                 \
        name(s);                                         \
        for (int i_ = 0; i_ < (int)(sizeof(__VA_ARGS__) / sizeof((__VA_ARGS__)[0])); i_++) { \
            put_char(' ');                               \
            put_hex((unsigned long)((unsigned long long)(__VA_ARGS__)[i_] >> 32)); \
            put_char('_');                               \
            put_hex((unsigned long)((unsigned long long)(__VA_ARGS__)[i_] & 0xffffffffu)); \
        }                                                \
        end();                                           \
    } while (0)

struct holder {
    char c;
    v4si v;
    v2sf w;
    short s;
};

union pun {
    v4si v;
    int a[4];
    v16qu b;
};

struct aligned_low {
    char c;
    v4si_4 v;
};

struct regs {
    ymm a;
    char c;
    ymm b;
};

static v4si g_init = {1, -2, 3, -4};
static v2df g_partial = {2.5};
static v4sf g_table[3] = {{1, 2, 3, 4}, {5, 6}, {7}};
static struct holder g_holder = {'x', {10, 20, 30, 40}, {0.5f, 1.5f}, 7};
static struct holder g_elided = {'y', 1, 2, 3, 4, 5, 6, 8};
static volatile v4si g_volatile;
static v8hi g_zero;

/* Inputs no compiler knows. */
static volatile int seven = 7;
static volatile float fzero = 0;

static v4si add(v4si a, v4si b) { return a + b; }
static v4sf scale(v4sf a, float k) { return a * k; }
static v2df mix(double d, v2df a, int k, v2df b, float f) { return a * d + b * k - f; }
static v8qi bytes(v8qi a, v8qi b) { return a - b; }
static v2hi pair(v2hi a) { return a * 3; }
static v8df wide(v8df a, v8df b) { return a + b / 2; }
static v16si sixteen(v16si a, int k) { return a * k; }
static v4du quad(v4du a, v4du b) { return a ^ (b << 3); }

/* Twelve vectors: past the registers. */
static v4sf many(v4sf a, v4sf b, v4sf c, v4sf d, v4sf e, v4sf f, v4sf g, v4sf h, v4sf i, v4sf j, v4sf k,
                 v4sf l) {
    return a + b + c + d + e + f + g + h + i + j + k + l * 2;
}

/* Integers in their registers, the vectors after them. */
static v4si after(long a, long b, long c, long d, long e, long f, long g, v4si x, long h, v4si y) {
    return x * (int)(a + b + c + d) + y * (int)(e + f + g) - (int)h;
}

static struct holder pass_holder(struct holder h, int k) {
    h.v += k;
    h.w *= 2;
    h.c++;
    return h;
}

static v4si fib(v4si v, int n) { return n == 0 ? v : fib(v + __builtin_shufflevector(v, v, 1, 2, 3, 0), n - 1); }

typedef v4si (*binop)(v4si, v4si);

static v4si apply(binop f, v4si a, v4si b) { return f(a, b); }

static void through(v4sf *out, const v4sf *in, int n) {
    for (int i = 0; i < n; i++) out[i] = in[i] * in[i];
}

static void arithmetic(void) {
    v4si a = {7, -9, 100, -2147483647 - 1}, b = {2, 4, -7, 3};
    SHOW("add", a + b);
    SHOW("sub", a - b);
    SHOW("mul", a * b);
    SHOW("div", a / b);
    SHOW("rem", a % b);
    SHOW("and", a & b);
    SHOW("or", a | b);
    SHOW("xor", a ^ b);
    SHOW("shl", b << (v4si){1, 2, 3, 4});
    SHOW("shr", a >> 2);
    SHOW("neg", -b);
    SHOW("not", ~a);
    SHOW("plus", +b);
    v4ui u = {7, 0xfffffff0u, 100, 0x80000000u};
    SHOWX("ushr", __builtin_convertvector(u >> 3, v4di));
    v4ui ud = u / 3;
    SHOW("udiv", __builtin_convertvector(ud, v4di));
    v8hi h = {32767, -32768, 1000, -1000, 255, 256, 7, -7};
    SHOW("short", h + 1);
    SHOW("shortmul", h * 300);
    v16qu q = {200, 100, 255, 0, 1, 2, 3, 4, 250, 251, 252, 253, 254, 255, 128, 127};
    SHOW("bytes", q + 100);
    SHOW("bytes2", q * 3);
    SHOW("byteshr", q >> 1);
    v2di l = {0x123456789abcdefLL, -5};
    SHOWX("long", l * 3 + (v2di){1, 2});
    SHOWX("longshr", l >> 4);
    v4du du = {1, 2, 3, 0xffffffffffffffffull};
    SHOWX("quad", quad(du, du + 1));
    v4sf f = {1.5f, -2.25f, 1e3f, 0.125f};
    SHOWF("fadd", f + f);
    SHOWF("fmul", f * 3);
    SHOWF("fdiv", f / 2);
    SHOWF("fneg", -f);
    v2df d = {0.75, -12.5};
    SHOWF("dsub", d - 1);
    SHOWF("ddiv", 3 / d);
    v8sf eight = {1, 2, 3, 4, 5, 6, 7, 8};
    SHOWF("eight", eight * eight - 1);
    v2sf two = {0.5f, 8};
    SHOWF("two", two / two + two);
}

static void comparisons(void) {
    v4si a = {1, 5, -3, 7}, b = {1, 2, 3, 8};
    SHOW("eq", a == b);
    SHOW("ne", a != b);
    SHOW("lt", a < b);
    SHOW("le", a <= b);
    SHOW("gt", a > b);
    SHOW("ge", a >= b);
    SHOW("not", NOT(a - b));
    v4ui u = {1, 0xffffffffu, 3, 0}, w = {2, 1, 3, 0x80000000u};
    SHOW("ult", u < w);
    v4sf f = {1, -0.0f, 2, 0};
    float nan = fzero / fzero;
    v4sf g = {1, 0.0f, nan, nan};
    SHOW("feq", f == g);
    SHOW("fne", f != g);
    SHOW("flt", f < g);
    SHOW("fge", f >= g);
    v2df d = {nan, 1}, e = {nan, 2};
    v2di m = d < e;
    SHOWX("dlt", m);
    v8hi h = {1, 2, 3, 4, 5, 6, 7, 8};
    SHOW("short", h > 4);
    v16qu q = {0, 255, 128, 127};
    /* Of plain `char` for clang, unsigned on some targets, of `signed
       char` for GCC: read as signed. */
    SHOW("byte", (v16qi)(q >= 128));
    SHOW("sizes", ((v4si){sizeof(a == b), sizeof(f < g), sizeof(h > 4), sizeof(m)}));
    /* The mask selects. */
    v4si mask = a > b;
    SHOW("select", (a & mask) | (b & ~mask));
}

static void broadcast(void) {
    v4si a = {1, 2, 3, 4};
    SHOW("plus", a + 10);
    SHOW("times", 3 * a);
    SHOW("minus", 100 - a);
    SHOW("shift", 1 << a);
    char c = 2;
    SHOW("char", a * c);
    v4sf f = {1, 2, 3, 4};
    SHOWF("float", f * 0.5f);
    SHOWF("int", f + 1);
    v2df d = {1, 2};
    SHOWF("double", d * 1.5);
    SHOWF("dint", d - seven);
    v8hi h = {1, 2, 3, 4, 5, 6, 7, 8};
    SHOW("short", h * (short)1000);
}

static void subscripts(void) {
    v4si a = {0};
    for (int i = 0; i < 4; i++) a[i] = i * i + seven;
    a[1] += 100;
    a[2]++;
    SHOW("set", a);
    int sum = 0;
    for (int i = 0; i < 4; i++) sum += a[i];
    put_long(sum);
    end();
    v4sf f = {0};
    f[seven - 5] = 2.5f;
    SHOWF("float", f);
    v16qu q = {0};
    for (int i = 0; i < 16; i++) q[i] = (unsigned char)(i * 37);
    SHOW("bytes", q);
    struct holder h = g_holder;
    h.v[3] = -1;
    h.w[0] = 9;
    SHOW("member", h.v);
    v4si arr[2] = {{1, 2, 3, 4}, {5, 6, 7, 8}};
    arr[1][2] = 70;
    SHOW("array", arr[1]);
    v4si *p = &arr[0];
    (*p)[0] = 11;
    p[1][3] = 88;
    SHOW("pointer", arr[0] + arr[1]);
    g_volatile = (v4si){1, 2, 3, 4};
    v4si r = g_volatile;
    g_volatile[2] = 30;
    SHOW("volatile", r + g_volatile);
}

static void initializers(void) {
    SHOW("global", g_init);
    SHOWF("partial", g_partial);
    for (int i = 0; i < 3; i++) SHOWF("table", g_table[i]);
    put_char(g_holder.c);
    SHOW(" holder", g_holder.v);
    SHOWF("holder", g_holder.w);
    put_long(g_holder.s);
    end();
    put_char(g_elided.c);
    SHOW(" elided", g_elided.v);
    SHOWF("elided", g_elided.w);
    put_long(g_elided.s);
    end();
    SHOW("zero", g_zero);
    v4si local = {seven, seven * 2};
    SHOW("local", local);
    v4si copy = local;
    copy[0] = 0;
    SHOW("copy", copy + local);
    v4sf compound = (v4sf){1, 2, 3, 4} * (v4sf){seven, 1, 0.5f};
    SHOWF("compound", compound);
    struct holder h = {.v = {seven, 0, 5}, .s = 3};
    SHOW("designated", h.v);
    union pun u = {.v = {1, 2, 3, 4}};
    ints("union", u.a, 4);
    v4si from_scalar = (v4si){seven, seven, seven, seven};
    SHOW("scalar", from_scalar);
    static v2si s = {5, 6};
    s += 1;
    SHOW("static", s);
}

static void casts(void) {
    v4sf f = {1.0f, -2.0f, 0.5f, 0};
    v4si bits = (v4si)f;
    name("bits");
    for (int i = 0; i < 4; i++) {
        put_char(' ');
        put_hex((unsigned)bits[i]);
    }
    end();
    v4ui ub = (v4ui)bits;
    SHOW("unsigned", ub >> 31);
    /* Elements of another size: the bytes in the order of the target. */
    v4si w = {0x01020304, 0x05060708, -1, 0x7f000080};
    v16qu q = (v16qu)w;
    name("bytes");
    for (int i = 0; i < 16; i++) {
        put_char(' ');
        put_long(q[BIG ? (i & ~3) + 3 - (i & 3) : i]);
    }
    end();
    v8hi h = (v8hi)w;
    name("halves");
    for (int i = 0; i < 8; i++) {
        put_char(' ');
        put_long(h[BIG ? i ^ 1 : i]);
    }
    end();
    v2si two = {0x11223344, 0x55667788};
    long long whole = (long long)two;
    unsigned long long expect = BIG ? 0x1122334455667788ull : 0x5566778811223344ull;
    put_long(whole == (long long)expect);
    end();
    v2si back = (v2si)whole;
    SHOW("back", back == two);
    union pun u;
    u.b = (v16qu){1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    SHOW("pun", u.v == (v4si)u.b);
    v4si from = __builtin_convertvector(f, v4si);
    SHOW("convert", from);
    v4sf to = __builtin_convertvector((v4si){-3, 7, 100000, 0}, v4sf);
    SHOWF("tofloat", to);
    v2df dd = __builtin_convertvector((v2sf){1.25f, -8}, v2df);
    SHOWF("todouble", dd);
    v4si narrow = __builtin_convertvector((v4du){1, 0xffffffffffull, 3, 4}, v4si);
    SHOW("narrow", narrow);
    v8hi sext = __builtin_convertvector((v8qi){-1, 2, -128, 127, 0, 1, -2, 3}, v8hi);
    SHOW("sext", sext);
    v4ui ufrom = __builtin_convertvector((v4sf){1.5f, 3e9f, 7, 0}, v4ui);
    SHOWX("unsigned", __builtin_convertvector(ufrom, v4di));
}

static void shuffles(void) {
    v4si a = {1, 2, 3, 4}, b = {5, 6, 7, 8};
    SHOW("one", __builtin_shufflevector(a, a, 3, 2, 1, 0));
    SHOW("two", __builtin_shufflevector(a, b, 0, 4, 1, 5));
    SHOW("wider", __builtin_shufflevector(a, b, 0, 1, 2, 3, 4, 5, 6, 7));
    v2si lo = __builtin_shufflevector(a, a, 2, 3);
    SHOW("narrower", lo);
    v4sf f = {0.5f, 1, 2, 4};
    SHOWF("float", __builtin_shufflevector(f, f, 3, 3, 0, 1));
    SHOW("fib", fib(a, 5));
}

static void functions(void) {
    v4si a = {1, 2, 3, 4}, b = {10, 20, 30, 40};
    SHOW("add", add(a, b));
    SHOW("apply", apply(add, a, b * 2));
    SHOWF("scale", scale((v4sf){1, 2, 3, 4}, 2.5f));
    SHOWF("mix", mix(2, (v2df){1, 2}, 3, (v2df){4, 5}, 0.5f));
    SHOW("bytes", bytes((v8qi){1, 2, 3, 4, 5, 6, 7, -128}, (v8qi){8, 7, 6, 5, 4, 3, 2, 1}));
    SHOW("pair", pair((v2hi){seven, -seven}));
    v8df x = {1, 2, 3, 4, 5, 6, 7, 8};
    SHOWF("wide", wide(x, x * 2));
    v16si s = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    SHOW("sixteen", sixteen(s, -seven));
    v4sf f = {1, 2, 3, 4};
    SHOWF("many", many(f, f + 1, f + 2, f + 3, f + 4, f + 5, f + 6, f + 7, f + 8, f + 9, f + 10, f + 11));
    SHOW("after", after(1, 2, 3, 4, 5, 6, 7, a, 8, b));
    struct holder h = pass_holder(g_holder, seven);
    put_char(h.c);
    SHOW(" passed", h.v);
    SHOWF("passed", h.w);
    v4sf in[3] = {{1, 2, 3, 4}, {-1, 0.5f, 2, 3}, {7}}, out[3];
    through(out, in, 3);
    for (int i = 0; i < 3; i++) SHOWF("through", out[i]);
}

static void assignments(void) {
    v4si a = {1, 2, 3, 4};
    a += 5;
    a *= (v4si){1, 2, 3, 4};
    a -= 1;
    a <<= 1;
    a >>= (v4si){0, 1, 2, 3};
    a |= 0x100;
    a &= ~(v4si){1, 1, 1, 1};
    a ^= 3;
    a /= 2;
    a %= 50;
    SHOW("compound", a);
    v4si b = INC(a);
    DEC(a);
    DEC(a);
    SHOW("incdec", a + b);
    v4sf f = {1, 2, 3, 4};
    f /= 4;
    f *= 3;
    INC(f);
    SHOWF("float", f);
    v4si c = seven > 3 ? a : b;
    v4si d = seven < 3 ? a : b;
    SHOW("cond", c - d);
    v4si x, y;
    x = y = (v4si){9, 8, 7, 6};
    SHOW("chain", x + y);
    f4 e = {1, 2, 3, 4};
    e = e * e + 1;
    SHOWF("ext", e);
}

static void layout(void) {
    SHOW("size", ((v4si){sizeof(v4si), sizeof(v2si), sizeof(v8sf), sizeof(v16si)}));
    SHOW("size2", ((v4si){sizeof(v2hi), sizeof(v8qi), sizeof(v8df), sizeof(f4)}));
    SHOW("elems", ((v4si){sizeof(v4si) / sizeof(int), sizeof(v16qu) / sizeof(unsigned char), sizeof(v2df) / sizeof(double), 0}));
    SHOW("align", ((v4si){_Alignof(v2si), _Alignof(v2hi), _Alignof(v8qi), _Alignof(v4si) >= 8}));
#ifndef _WIN32
    /* The layout of Windows keeps the natural alignment of a member. */
    SHOW("lowered", ((v4si){offsetof(struct aligned_low, v), sizeof(struct aligned_low), _Alignof(v4si_4), 0}));
    SHOW("regs", ((v4si){offsetof(struct regs, b), sizeof(struct regs), _Alignof(ymm), sizeof(ymm)}));
#endif
    SHOW("holder", ((v4si){offsetof(struct holder, v) >= 8, offsetof(struct holder, w) - offsetof(struct holder, v), 0, 0}));
}

int main(void) {
    arithmetic();
    comparisons();
    broadcast();
    subscripts();
    initializers();
    casts();
    shuffles();
    functions();
    assignments();
    layout();
    flush();
    return 0;
}
