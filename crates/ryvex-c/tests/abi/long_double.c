/* long double across calls, on the targets where it is the binary128 of
   IEEE 754, and on x86-64 and i686 Linux, where it is the 80-bit extended
   type of x87. This file is compiled twice, as side A (-DSIDE_A) and as side
   B, like abi.c: each side defines the functions below under its own prefix
   and calls those of the other side, and those of its own (the calls of the
   module), and every result goes to check().

   The values are named and variable arguments, at even and at odd places,
   in registers, in the last register, past them on the stack, among
   integers and floats, and results; through a pointer to a function, and in
   a structure through its address. Each side computes with them as well:
   the four operations, comparisons (with a NaN too), conversions from and
   to every integer and float type, constants of more digits than a double
   holds. Both compilers call the functions of the library of the target for
   them (libgcc, or the C library on SPARC64), which round exactly, or the
   instructions of x87, which do as well: whatever compiles a side, the
   bits are the same. The 80 bits of x87 are followed by 6 bytes of padding
   (2 on i686), of no value: they are not folded.

   A function of the module receives 16 words of variable arguments on the
   stack (`VA_STACK_WORDS`): the lists stay within them.

   SPARC64: clang (18) reads a variable long double at the next place, where
   its calls, GCC and ryvex-c put it at an even one: the variable ones at
   odd places are left out there. It also gives _Qp_uitoq an `unsigned`
   extended by its sign, which the C library reads as 64 bits: the one
   converted there has its high bit clear.

   MIPS64: clang (18) passes the __int128 of __floattitf and __floatuntitf
   in float registers, and reads that of __fixtfti and __fixunstfti there,
   where libgcc has them in integer registers (as ryvex-c does): the
   conversions between the two types are left out there.

   i686 has no __int128. */

#include <stdarg.h>

#if defined(__mips__) || defined(__i386__)
#define WIDE_CONVERSIONS 0
#else
#define WIDE_CONVERSIONS 1
#endif
#ifdef __sparc__
#define ODD_VARIABLE 0
#define UNSIGNED_MASK 0x7fffffffu
#else
#define ODD_VARIABLE 1
#define UNSIGNED_MASK 0xffffffffu
#endif

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

typedef long double ld;
typedef unsigned long long u64;
typedef long long i64;

#if __LDBL_MANT_DIG__ == 64
#define HIGH_BITS 0xffffull
#else
#define HIGH_BITS 0xffffffffffffffffull
#endif

void check(u64 value);

/* Both words of a value in one. */
static u64 fold(ld x) {
    union {
        ld v;
        u64 w[2];
    } u;
    u.v = x;
    return u.w[0] * 3 + (u.w[1] & HIGH_BITS) * 5;
}

static ld make(i64 k, int salt) { return (ld)k * 1.25L + (ld)salt / 3 + 0.1L; }

struct holder {
    char c;
    ld v;
    float f;
    ld w;
    long l;
};

/* Structures of a long double passed and returned by value between the
   functions of one side: ryvex-c refuses them between modules but on
   AArch64, RISC-V 32, x86-64 and i686 (long_double_records.c). */
struct one {
    ld v;
};
struct mix {
    char c;
    ld v;
};
static struct one scale(struct one x, int k) {
    x.v *= k;
    return x;
}
static struct mix shift(int k, struct mix m, struct one o) {
    m.c += k;
    m.v = m.v / k + o.v;
    return m;
}

ld MINE(ret)(i64 k) { return make(k, 1); }

ld MINE(first)(ld a, i64 b) { return a + b; }

ld MINE(second)(i64 a, ld b) { return b - a; }

ld MINE(third)(i64 a, double b, ld c, int d) { return c * 3 + a + b + d; }

ld MINE(many)(i64 a, ld b, double c, ld d, int e, ld f, float g, ld h) {
    return (b - d) * f / h + a + 2 * c + 3 * e + 4 * g;
}

ld MINE(evens)(ld a, ld b, ld c, ld d, ld e, i64 f, i64 f2, ld g) { return a + b / 2 - c * 4 + d - e * g + f + 3 * f2; }

ld MINE(after5)(i64 a, i64 b, i64 c, i64 d, i64 e, ld x, i64 y) { return x - a - 2 * b - 3 * c - 4 * d - 5 * e + 6 * y; }

ld MINE(after6)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, ld x, i64 y, i64 y2, ld z) {
    return x / z + a + b + c + d + e + f + 7 * y + 9 * y2;
}

ld MINE(after7)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, ld x, i64 y) {
    return x + a + b + c + d + e + f + g * 11 + y * 13;
}

ld MINE(past_floats)(double a, double b, double c, double d, double e, double f, double g, double h, double i,
                     double j, ld x, ld y, double l) {
    return x - y + (a + b + c + d + e + f + g + h + i + j + 3 * l);
}

ld MINE(single)(float a, ld x, float b) { return x * a + b; }

/* The values after `kinds`, one hexadecimal digit each, from the lowest:
   1 a long long, 2 a long double, 3 a double. */
static u64 walk(u64 kinds, va_list ap) {
    u64 h = 7;
    for (; kinds; kinds >>= 4) {
        switch (kinds & 15) {
        case 1:
            h = h * 31 + (u64)va_arg(ap, i64);
            break;
        case 2:
            h = h * 31 + fold(va_arg(ap, ld));
            break;
        default:
            h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
            break;
        }
    }
    return h;
}

u64 MINE(variable)(u64 kinds, u64 salt, ...) {
    va_list ap;
    va_start(ap, salt);
    u64 h = walk(kinds, ap) + salt;
    va_end(ap);
    return h;
}

/* A named long double before the variable arguments. */
u64 MINE(named_then_variable)(ld x, i64 a, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap) * 3 + fold(x) + (u64)a;
    va_end(ap);
    return h;
}

ld MINE(variable_result)(int n, int m, ...) {
    va_list ap;
    va_start(ap, m);
    ld sum = 0;
    for (int i = 0; i < n; i++)
        sum = sum * 2 + va_arg(ap, ld);
    va_end(ap);
    return sum + m;
}

typedef ld (*function)(ld, i64);
function MINE(pick)(void) { return MINE(first); }

/* The value of a negative v converted to a char without a sign is
   undefined: it goes through an int. */
void MINE(fill)(ld v, double d, struct holder *h) {
    h->c = (char)(int)v;
    h->v = v;
    h->f = (float)v;
    h->w = d;
    h->l = (long)(v * 1000);
}

/* What one side computes with two values: every operation and conversion,
   each conversion to an integer type of a value that fits it. */
u64 MINE(compute)(ld x, ld y, i64 k) {
    u64 h = fold(x + y) * 3 + fold(x - y) * 5 + fold(x * y) * 7 + fold(x / y) * 11;
    h = h * 31 + (x < y) + 2 * (x <= y) + 4 * (x > y) + 8 * (x >= y) + 16 * (x == y) + 32 * (x != y);
    h = h * 31 + (x < x) + 2 * (x <= x) + 4 * (x > x) + 8 * (x >= x) + 16 * (x == x) + 32 * (x != x);
    h = h * 31 + fold(-x) + fold(x * 0) + (!x) + 2 * (!(x - x)) + (x ? 4 : 0);
    h = h * 31 + (u64)(int)x + (u64)(unsigned)(x * x) + (u64)(i64)(x * 1e15L) + (u64)(x * x * x * x);
    ld a = __builtin_fabsl(x);
    h = h * 31 + (u64)(signed char)x + (u64)(short)x + (unsigned char)a + (unsigned short)(a * 100) + (u64)a;
#if WIDE_CONVERSIONS
    h = h * 31 + (u64)(__int128)(x * x * 1e20L) + (u64)((unsigned __int128)(x * x * 1e30L) >> 64);
#endif
    union {
        double d;
        u64 w;
    } d = {(double)x};
    union {
        float f;
        unsigned w;
    } f = {(float)y};
    h = h * 31 + d.w + f.w;
    h = h * 31 + fold((ld)k) + fold((ld)(u64)k) + fold((ld)(int)k) + fold((ld)((unsigned)k & UNSIGNED_MASK));
    h = h * 31 + fold((ld)(short)k) + fold((ld)(unsigned char)k) + fold((ld)(float)k / 7) + fold((ld)((double)k / 7));
#if WIDE_CONVERSIONS
    __int128 big = (__int128)k << 90;
    h = h * 31 + fold((ld)big) + fold((ld)(unsigned __int128)big);
#endif
    h = h * 31 + fold((ld)(u64)-1);
    ld z = x;
    z += y;
    z *= 3;
    z -= k;
    z /= y;
    z++;
    --z;
    ++z;
    h = h * 31 + fold(z);
    h = h * 31 + fold(z--);
    h = h * 31 + fold(z);
    int i = 3;
    i += x;
    i *= y;
    h = h * 31 + (u64)i;
    /* A NaN, which no comparison but != holds for, and infinities. */
    ld zero = (ld)(k - k);
    ld nan = zero / zero, inf = 1 / zero;
    h = h * 31 + (nan < x) + 2 * (nan <= x) + 4 * (nan > x) + 8 * (nan >= x) + 16 * (nan == nan) + 32 * (nan != nan);
    h = h * 31 + __builtin_isnan(nan) + 2 * __builtin_isnan(x) + 4 * __builtin_isinf(inf) + 8 * __builtin_isinf(x);
    h = h * 31 + 16 * __builtin_isinf(-inf) + 32 * __builtin_isfinite(x) + 64 * __builtin_isfinite(inf);
    h = h * 31 + 128 * __builtin_isunordered(x, nan) + 256 * __builtin_isunordered(x, y) + fold(inf) + fold(-inf);
    h = h * 31 + fold(__builtin_fabsl(-x)) + fold(__builtin_fabsl(x)) + fold(__builtin_infl());
    return h;
}

ld THEIRS(ret)(i64);
ld THEIRS(first)(ld, i64);
ld THEIRS(second)(i64, ld);
ld THEIRS(third)(i64, double, ld, int);
ld THEIRS(many)(i64, ld, double, ld, int, ld, float, ld);
ld THEIRS(evens)(ld, ld, ld, ld, ld, i64, i64, ld);
ld THEIRS(after5)(i64, i64, i64, i64, i64, ld, i64);
ld THEIRS(after6)(i64, i64, i64, i64, i64, i64, ld, i64, i64, ld);
ld THEIRS(after7)(i64, i64, i64, i64, i64, i64, i64, ld, i64);
ld THEIRS(past_floats)(double, double, double, double, double, double, double, double, double, double, ld, ld,
                       double);
ld THEIRS(single)(float, ld, float);
u64 THEIRS(variable)(u64, u64, ...);
u64 THEIRS(named_then_variable)(ld, i64, u64, ...);
ld THEIRS(variable_result)(int, int, ...);
function THEIRS(pick)(void);
void THEIRS(fill)(ld, double, struct holder *);
u64 THEIRS(compute)(ld, ld, i64);

/* Each case with the functions of the other side, then with those of this
   one. */
#define BOTH(call)            \
    do {                      \
        check(THEIRS call);   \
        check(MINE call);     \
    } while (0)
#define BOTH_LD(call)               \
    do {                            \
        check(fold(THEIRS call));   \
        check(fold(MINE call));     \
    } while (0)

/* Constants of the target, which each compiler writes itself. */
static const ld table[] = {
    3.14159265358979323846264338327950288L,
    0.1L,
    1e4000L,
    1e-4000L,
    0x1.23456789abcdef0123456789abcdp+1000L,
    __LDBL_MAX__,
    __LDBL_MIN__,
    __LDBL_EPSILON__,
    __LDBL_DENORM_MIN__,
    -2.5L,
    1.0L / 3,
    (ld)0.1,
    (ld)0.1f,
    (ld)18446744073709551615ull,
    (ld)-9223372036854775807ll,
    123456789012345678901234567890.0L,
};

void MINE(run)(i64 k) {
    ld x = make(k, 2), y = make(-k, 3), z = make(k * 5, 4);
    double half = (double)k / 2;
    check(sizeof(ld) + 100 * _Alignof(ld) + 10000 * sizeof(struct holder) + 1000000 * __builtin_offsetof(struct holder, w));
    check(__LDBL_MANT_DIG__ + 1000 * __LDBL_MAX_EXP__ + 100000000ull * __LDBL_DIG__);
    for (unsigned i = 0; i < sizeof table / sizeof table[0]; i++)
        check(fold(table[i]));
    check(fold(THEIRS(ret)(k)));
    check(fold(MINE(ret)(k)));
    BOTH_LD((first)(x, k));
    BOTH_LD((second)(k, x));
    BOTH_LD((third)(k, half, y, (int)k + 2));
    BOTH_LD((many)(k, x, half, y, (int)k, z, (float)half, x + 1));
    BOTH_LD((evens)(x, y, z, x + 1, y + 2, k, k + 1, z + 3));
    BOTH_LD((after5)(k, k + 1, k + 2, k + 3, k + 4, y, k + 5));
    BOTH_LD((after6)(k, k + 1, k + 2, k + 3, k + 4, k + 5, y, k + 6, k + 7, z));
    BOTH_LD((after7)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, z, k + 7));
    BOTH_LD((past_floats)(half, half + 1, half + 2, half + 3, half + 4, half + 5, half + 6, half + 7, half + 8, half + 9, x,
                          y, half + 10));
    BOTH_LD((single)((float)half, x, (float)half + 1));
    check(fold(THEIRS(pick)()(z, k)));
    check(fold(MINE(pick)()(z, k)));
    struct one o = {x};
    o = scale(o, 3);
    struct mix mm = {'a', y};
    mm = shift(2, mm, o);
    check(fold(o.v) + fold(mm.v) * 3 + (u64)mm.c);
    struct holder h = {0}, g = {0};
    THEIRS(fill)(x, half, &h);
    MINE(fill)(x, half, &g);
    check(fold(h.v) + (u64)h.c + (u64)h.l + (u64)(i64)(h.f * 8) + fold(h.w));
    check(fold(g.v) + (u64)g.c + (u64)g.l + (u64)(i64)(g.f * 8) + fold(g.w));
    BOTH((compute)(x, y, k));
    BOTH((compute)(y, z, -k));
    BOTH((compute)(table[0], table[1], k * 1000));
    BOTH((variable)(0x2, 1, x));
    BOTH((variable)(0x22222, 2, x, y, z, x + 1, y + 1));
    BOTH((variable)(0x2332, 4, x, half, half + 1, y));
    BOTH((named_then_variable)(x, k, 0x22, y, z));
    BOTH_LD((variable_result)(3, 5, x, y, z));
#if ODD_VARIABLE
    BOTH((variable)(0x21, 5, k, x));
    BOTH((variable)(0x2121, 6, k, x, k + 1, y));
    BOTH((variable)(0x2323, 7, half, x, half + 1, y));
    BOTH((variable)(0x211111, 8, k, k + 1, k + 2, k + 3, k + 4, x));
    BOTH((variable)(0x2111111, 9, k, k + 1, k + 2, k + 3, k + 4, k + 5, x));
    BOTH((variable)(0x21111111, 10, k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, x));
    BOTH((variable)(0x212121, 11, k, x, k + 1, y, k + 2, z));
    BOTH((named_then_variable)(x, k, 0x212, y, k, z));
#endif
}
