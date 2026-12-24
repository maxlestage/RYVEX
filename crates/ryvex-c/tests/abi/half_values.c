/* The values of `_Float16`: every one of them made a `float`, a `double`
   and a `long double` and back, the roundings around every middle between
   two of them, operations on random ones, conversions of integers,
   constants, and what an expression keeps of a value between two
   operations. Each side calls the functions of the other. Compiled twice
   like abi.c, with the same program around. WIDE is `double` where there is
   no library for the `long double` of the target. */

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
typedef _Float16 H;
/* The conversions of `__int128` are in that library too. */
#if defined __SIZEOF_INT128__ && !defined WIDE && !defined _WIN32
#define INT128
#endif
#ifndef WIDE
#define WIDE long double
#endif

void check(u64 value);

static u64 hash;
static void mix(u64 v) {
    hash = (hash ^ v) * 0x100000001b3u;
    hash ^= hash >> 29;
}
static void part(void) {
    check(hash);
    hash = 0xcbf29ce484222325u;
}

static H half(unsigned b) { return ((union { unsigned short u; H h; }){ (unsigned short)b }).h; }
static unsigned bits(H h) { return ((union { H h; unsigned short u; }){ h }).u; }
static unsigned fbits(float f) { return ((union { float f; unsigned u; }){ f }).u; }
static u64 dbits(double d) { return ((union { double d; u64 u; }){ d }).u; }
static float fof(unsigned u) { return ((union { unsigned u; float f; }){ u }).f; }
static double dof(u64 u) { return ((union { u64 u; double d; }){ u }).d; }
/* The bits of a NaN are those of the processor. */
static unsigned number(H h) { return h != h ? 0x7e00 : bits(h); }

/* Conversions. */
float MINE(to_float)(H h) { return h; }
double MINE(to_double)(H h) { return h; }
WIDE MINE(to_long)(H h) { return h; }
H MINE(of_float)(float f) { return (H)f; }
H MINE(of_double)(double d) { return (H)d; }
H MINE(of_long)(WIDE d) { return (H)d; }
H MINE(of_int)(int i) { return i; }
H MINE(of_unsigned)(unsigned i) { return i; }
H MINE(of_i64)(i64 i) { return i; }
H MINE(of_u64)(u64 i) { return i; }
H MINE(of_char)(signed char i) { return i; }
int MINE(to_int)(H h) { return (int)h; }
unsigned MINE(to_unsigned)(H h) { return (unsigned)h; }
i64 MINE(to_i64)(H h) { return (i64)h; }
u64 MINE(to_u64)(H h) { return (u64)h; }
short MINE(to_short)(H h) { return (short)h; }
_Bool MINE(to_bool)(H h) { return h; }

/* Operations: what is computed within an expression is a `float`, rounded
   where C says it is (AArch64 rounds each operation). */
H MINE(add)(H a, H b) { return a + b; }
H MINE(sub)(H a, H b) { return a - b; }
H MINE(mul)(H a, H b) { return a * b; }
H MINE(div)(H a, H b) { return a / b; }
H MINE(negated)(H a) { return -a; }
H MINE(chain)(H a, H b, H c, H d) { return a * b + c / d - a; }
H MINE(cut)(H a, H b, H c) { return (H)(a * b) + c; }
H MINE(signs)(H a, H b, H c) { return -a * b - -(c - a); }
float MINE(wide)(H a, H b, H c) { return a * b + c; }
double MINE(wider)(H a, H b, H c) { return a + b + c; }
int MINE(compare)(H a, H b) {
    return (a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a != b) << 5 | !a << 6 |
           (a && b) << 7 | (a ? 1 : 0) << 8 | (a + b == b) << 9;
}
H MINE(steps)(H a, H b, int i, float f, double d) {
    a += b;
    a *= b;
    a -= i;
    a /= f;
    a += d;
    a++;
    --a;
    H old = a--;
    old += b * a;
    return old * a++;
}
H MINE(pick)(int c, H a, H b) { return c ? a : b; }
H MINE(sum)(const H *p, int n) {
    H s = 0;
    for (int i = 0; i < n; i++) s += p[i] * p[i];
    return s;
}
H MINE(halve)(H x) {
    while (x > 1) x /= 2;
    do x *= 1.5f;
    while (x < 1);
    return x;
}

/* The classes, with the least normal number of the type. */
int MINE(classes)(H x) {
    return __builtin_isnan(x) + 2 * !!__builtin_isinf(x) + 4 * !!__builtin_isfinite(x) + 8 * !!__builtin_isnormal(x) +
           16 * !!__builtin_signbit(x) + 32 * __builtin_fpclassify(1, 2, 3, 4, 5, x);
}
int MINE(quiet)(H a, H b) {
    return __builtin_isgreater(a, b) + 2 * __builtin_isless(a, b) + 4 * __builtin_islessgreater(a, b) +
           8 * __builtin_isunordered(a, b) + 16 * __builtin_isgreaterequal(a, b);
}

float THEIRS(to_float)(H);
double THEIRS(to_double)(H);
WIDE THEIRS(to_long)(H);
H THEIRS(of_float)(float);
H THEIRS(of_double)(double);
H THEIRS(of_long)(WIDE);
H THEIRS(of_int)(int);
H THEIRS(of_unsigned)(unsigned);
H THEIRS(of_i64)(i64);
H THEIRS(of_u64)(u64);
H THEIRS(of_char)(signed char);
int THEIRS(to_int)(H);
unsigned THEIRS(to_unsigned)(H);
i64 THEIRS(to_i64)(H);
u64 THEIRS(to_u64)(H);
short THEIRS(to_short)(H);
_Bool THEIRS(to_bool)(H);
H THEIRS(add)(H, H);
H THEIRS(sub)(H, H);
H THEIRS(mul)(H, H);
H THEIRS(div)(H, H);
H THEIRS(negated)(H);
H THEIRS(chain)(H, H, H, H);
H THEIRS(cut)(H, H, H);
H THEIRS(signs)(H, H, H);
float THEIRS(wide)(H, H, H);
double THEIRS(wider)(H, H, H);
int THEIRS(compare)(H, H);
H THEIRS(steps)(H, H, int, float, double);
H THEIRS(pick)(int, H, H);
H THEIRS(sum)(const H *, int);
H THEIRS(halve)(H);
int THEIRS(classes)(H);
int THEIRS(quiet)(H, H);

static void every_value(void) {
    unsigned bad = 0;
    for (unsigned i = 0; i < 65536; i++) {
        H h = half(i);
        float f = THEIRS(to_float)(h);
        double d = THEIRS(to_double)(h);
        WIDE l = THEIRS(to_long)(h);
        if (h != h) {
            H x = THEIRS(of_float)(f), y = THEIRS(of_double)(d), z = THEIRS(of_long)(l);
            bad += f == f || d == d || l == l || x == x || y == y || z == z;
            continue;
        }
        bad += bits(THEIRS(of_float)(f)) != i || bits(THEIRS(of_double)(d)) != i || bits(THEIRS(of_long)(l)) != i;
        mix(fbits(f));
        mix(dbits(d));
        mix(dbits((double)l));
    }
    check(bad);
    part();
}

/* Around the middle between each and the next, and around each. */
static void every_middle(void) {
    unsigned bad = 0;
    for (unsigned i = 0; i < 0x7c00; i++) {
        double a = THEIRS(to_double)(half(i)), b = i == 0x7bff ? 65536 : THEIRS(to_double)(half(i + 1));
        double m = (a + b) / 2;
        u64 u = dbits(m);
        unsigned even = i + (i & 1);
        bad += bits(THEIRS(of_double)(m)) != even;
        bad += bits(THEIRS(of_double)(dof(u - 1))) != i;
        bad += bits(THEIRS(of_double)(dof(u + 1))) != i + 1;
        bad += bits(THEIRS(of_double)(-dof(u + 1))) != (i + 1 | 0x8000);
        bad += bits(THEIRS(of_double)(dof(u - 0x100000))) != i;
        bad += bits(THEIRS(of_double)(dof(u + 0x10000000))) != i + 1;
        /* The middle is a `float` too, and its neighbours are apart. */
        unsigned s = fbits((float)m);
        bad += bits(THEIRS(of_float)(fof(s))) != even;
        bad += bits(THEIRS(of_float)(fof(s - 1))) != i;
        bad += bits(THEIRS(of_float)(fof(s + 1))) != i + 1;
        bad += bits(THEIRS(of_float)(-fof(s - 1))) != (i | 0x8000);
        /* A `long double`, on the side its last bits say. */
        WIDE l = m;
        bad += bits(THEIRS(of_long)(l)) != even;
        bad += bits(THEIRS(of_long)(l + l * (WIDE)0x1p-52)) != i + 1;
        bad += bits(THEIRS(of_long)(l - l * (WIDE)0x1p-52)) != i;
        if (sizeof(WIDE) > 8) {
            bad += bits(THEIRS(of_long)(l + l * (WIDE)0x1p-62)) != i + 1;
            bad += bits(THEIRS(of_long)(-(l - l * (WIDE)0x1p-62))) != (i | 0x8000);
        }
    }
    check(bad);
    static const double far[] = { 65519.99, 65520, 1e300, -1e300, 1e-300, -1e-310, -0.0, 0x1p-25, 0x1.0001p-25 };
    for (int i = 0; i < 9; i++) mix(bits(THEIRS(of_double)(far[i]))), mix(bits(THEIRS(of_long)(far[i])));
    mix(bits(THEIRS(of_double)(__builtin_inf())));
    mix(bits(THEIRS(of_long)(-__builtin_inf())));
    part();
}

static void random_ones(void) {
    u64 r = 88172645463325252u;
    for (int i = 0; i < 40000; i++) {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        H a = half((unsigned)r), b = half((unsigned)(r >> 16)), c = half((unsigned)(r >> 32)), d = half(r >> 48);
        if (i & 1) {
            /* Of exponents that are near. */
            a = half((unsigned)((r & 0x83ff) | (10 + (r >> 10 & 7)) << 10));
            b = half((unsigned)((r >> 16 & 0x83ff) | (10 + (r >> 26 & 7)) << 10));
        }
        double x = dof((r & 0x800fffffffffffffu) | (u64)(995 + r % 46) << 52);
        mix(bits(THEIRS(of_double)(x)));
        mix(bits(THEIRS(of_float)((float)x)));
        mix(number(THEIRS(add)(a, b)));
        mix(number(THEIRS(sub)(a, b)));
        mix(number(THEIRS(mul)(a, b)));
        mix(number(THEIRS(div)(a, b)));
        mix(number(THEIRS(negated)(a)));
        mix(number(THEIRS(chain)(a, b, c, d)));
        mix(number(THEIRS(cut)(a, b, c)));
        mix(number(THEIRS(signs)(a, b, c)));
        float w = THEIRS(wide)(a, b, c);
        mix(w != w ? 0 : fbits(w));
        x = THEIRS(wider)(a, b, c);
        mix(x != x ? 0 : dbits(x));
        mix((u64)THEIRS(compare)(a, b));
        mix((u64)THEIRS(compare)(a, a));
        mix(number(THEIRS(steps)(a, b, (int)(r >> 40) >> 12, 3.25f, 0.1)));
        mix(number(THEIRS(pick)(r & 1, a, b)));
        mix((u64)THEIRS(classes)(c));
        mix((u64)THEIRS(quiet)(a, b));
    }
    part();
}

static void integers(void) {
    for (int i = 0; i < 65536; i += 7) {
        H h = half((unsigned)i);
        mix(THEIRS(to_bool)(h));
        if (h > -30000 && h < 30000) {
            mix((u64)THEIRS(to_int)(h));
            mix((u64)THEIRS(to_i64)(h));
            mix((u64)THEIRS(to_short)(h));
#ifdef INT128
            mix((u64)(__int128)h);
#endif
        }
        if (h >= 0) mix(THEIRS(to_unsigned)(h < 60000 ? h : 1)), mix(THEIRS(to_u64)(h < 60000 ? h : 2));
        mix(bits(THEIRS(of_int)(i * 3 - 90000)));
        mix(bits(THEIRS(of_unsigned)((unsigned)i * 70001)));
        mix(bits(THEIRS(of_i64)((i64)i * i * i - 4000000)));
        mix(bits(THEIRS(of_u64)((u64)i * 5)));
        mix(bits(THEIRS(of_char)((signed char)i)));
#ifdef INT128
        mix(bits((H)(__int128)(i * 3 - 70000)));
        mix(bits((H)((unsigned __int128)i << 40)));
#endif
    }
    part();
}

struct mixed { char c; H h; int i; H k[2]; };

H MINE(global) = 1.5f16;
extern H THEIRS(global);
static H zero, array[3] = { 1, 2, 3.25 }, *pointer = &array[1];
static volatile H kept = 2.5;
static struct mixed record = { 1, 2, 3, { 4, 5.5 } };
static union { H h; unsigned short s; float f; } both = { 0.1 };
static const H table[] = { 1 / 3.0f16, 0x1.8p3f16, 65504, 1e5, -1e5f, .5F16, 1E-5f16, 123456789, 0x1p-25,
                           0.333251953125000000001L, 0.1f16 + 0.2f16 + 0.3f16, -2.5F16 };
enum { THREE = (int)(H)3.7, LESS = (H)0.1f > 0.1 };
_Static_assert(sizeof(H) == 2 && _Alignof(H) == 2 && sizeof(struct mixed) == 12, "sizes");
_Static_assert((H)0.1 != 0.1 && (H)2049 == 2048 && (H)1 + (H)2 == 3, "values");
_Static_assert(sizeof((H)1 + (H)1) == 2 && sizeof(-(H)1) == 2 && sizeof((H)1 + 1.0f) == 4, "types");

#define TYPE(x) _Generic((x), float: 1, double: 2, _Float16: 3, long double: 4, default: 5)
_Static_assert(TYPE((H)1 + (H)1) == 3 && TYPE((H)1 * 2) == 3 && TYPE((H)1 + 1.0f) == 1, "types");
_Static_assert(TYPE((H)1 + 1.0) == 2 && TYPE(+(H)1) == 3 && TYPE(1 ? (H)1 : 2) == 3 && TYPE(1.f16) == 3, "types");
_Static_assert(__FLT16_MANT_DIG__ == 11 && __FLT16_MAX__ == 65504 && __FLT16_EPSILON__ == 0x1p-10, "macros");
_Static_assert(__FLT16_MIN__ == 0x1p-14 && __FLT16_DENORM_MIN__ == 0x1p-24 && __FLT16_DIG__ == 3, "macros");

static struct mixed changed(struct mixed x) {
    x.h = -x.h;
    x.k[0]++;
    x.k[1] *= 3;
    return x;
}
static H old_style(x, y) H x; float y; { return x * y; }
static H after(H a, H b) { return (a++, a + b) + b; }
static H statement(H a) { return ({ H t = a * a; t + 1; }) * 2; }
static H bit_integers(_BitInt(23) a, unsigned _BitInt(3) b) { return (H)a + b; }

static void objects(i64 k) {
    for (unsigned i = 0; i < sizeof table / sizeof *table; i++) mix(bits(table[i]));
    mix(bits(both.h));
    mix(both.s);
    mix(bits(THEIRS(global)));
    THEIRS(global) += k / 8.0f16;
    mix(bits(THEIRS(global)));
    mix(bits(*pointer));
    mix(bits(zero++));
    mix(bits(zero));
    zero = 0;
    kept += 1;
    kept = kept * kept;
    mix(bits(kept++));
    mix(bits(kept));
    kept = 2.5;
    struct mixed m = changed(record);
    mix(bits(m.h)), mix(bits(m.k[0])), mix(bits(m.k[1])), mix((u64)m.i);
    mix(THREE), mix(LESS);
    mix(bits(THEIRS(sum)(array, 3)));
    mix(bits(THEIRS(halve)((H)(k * k * 100))));
    mix(bits(old_style((H)1.25, 3)));
    mix(bits(after(0.3f16, 0.1f16)));
    mix(bits(statement(1.7f16)));
    mix(bits(bit_integers(12345, 7)));
    mix(bits(bit_integers(-3000000, 7)));
    H x = 5, y = 3;
    mix(bits(x / y * y)), mix(bits((H)(x / y) * y)), mix(bits(x - y * (H)0.1));
    mix(bits(x *= y += 0.3)), mix(bits(y));
    int i = 3;
    i += x;
    mix((u64)i);
    i *= 1.5f16;
    mix((u64)i);
    unsigned char c = 200;
    c -= 7.5f16;
    mix(c);
    double d = 1;
    d += x;
    mix(dbits(d));
    WIDE l = x;
    l /= 3;
    mix(bits((H)l));
    x += l;
    mix(bits(x));
    mix(bits(__builtin_inff16())), mix(bits(-__builtin_huge_valf16()));
    mix(bits(__builtin_nanf16(""))), mix(bits(__builtin_nanf16("3")));
    mix(bits(__builtin_fabsf16(-(H)k)));
    _Complex float z = x;
    z *= y;
    z += (H)2;
    mix(fbits(__real__ z)), mix(fbits(__imag__ z));
    static const H special[] = { 0, -0.0f16, 1, -2, 6.1e-5f16, 6e-5f16, 1e-7f16, 65504 };
    for (int j = 0; j < 8; j++) mix((u64)THEIRS(classes)(special[j]));
    part();
}

void MINE(run)(i64 k) {
    part();
    objects(k);
    if (k < 0) return;
    every_value();
    every_middle();
    random_ones();
    integers();
}
