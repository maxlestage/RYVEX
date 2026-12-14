/* long double at its edges, across calls: the 80-bit extended type of x87
   on x86-64 and i686 Linux, and the binary128 of IEEE 754 on s390x, whose
   processor computes with it (no function of libgcc but those of
   __int128). Compiled twice, as side A (-DSIDE_A) and as side B, like
   abi.c: each side calls the functions of the other side and its own, and
   every result goes to check().

   The values are those where a conversion or a comparison has something to
   decide: NaNs (of both signs, and with a payload), infinities, zeros of
   both signs, the largest and the smallest numbers, denormals, the bounds
   of every integer type and the values just past them, halves and the
   values a narrower type rounds (to even, up, down, to an infinity or to a
   denormal). They cross calls as named arguments (many, past the
   registers), as variable ones (read by va_arg, through va_copy too), as
   results (st0 on x86, memory on s390x), in structures and through pointers to functions, and keep
   their bits. Each side converts them to and from every integer and float
   type, the integer ones only where C defines it (the value truncated fits
   the type), and compares them, NaNs too, with the six operators and
   isunordered.

   The 80 bits are followed by padding (6 bytes on x86-64, 2 on i686), of no
   value: it is not folded. A NaN is folded as its bits but where an
   operation made it: x87 (and s390x) makes the default NaN, which constant
   folding by a compiler may not. */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

#ifdef __SIZEOF_INT128__
#define WIDE 1
#else
#define WIDE 0
#endif

typedef long double ld;
typedef unsigned long long u64;
typedef long long i64;

#if __LDBL_MANT_DIG__ == 64
#define X87 1
#else
#define X87 0
#endif

void check(u64 value);

union bits {
    ld v;
    u64 w[2];
};

#if X87
/* The significand, then the sign and the exponent. */
static u64 fold(ld x) {
    union bits u;
    u.v = x;
    return u.w[0] * 3 + (u.w[1] & 0xffff) * 5;
}

/* A value of its bits. */
static ld of_bits(u64 significand, unsigned top) {
    union bits u = {0};
    u.w[0] = significand;
    u.w[1] = top;
    return u.v;
}
#else
/* The two doublewords, in the order of memory. */
static u64 fold(ld x) {
    union bits u;
    u.v = x;
    return u.w[0] * 3 + u.w[1] * 5;
}

/* A value of its bits: the low doubleword of its fraction, then the one of
   the sign, the exponent and the high bits of the fraction. */
static ld of_bits(u64 low, u64 high) {
    union bits u;
    int big = __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__;
    u.w[big] = low;
    u.w[!big] = high;
    return u.v;
}
#endif

static u64 float_bits(float f) {
    union {
        float f;
        unsigned w;
    } u = {f};
    return u.w;
}

static u64 double_bits(double d) {
    union {
        double d;
        u64 w;
    } u = {d};
    return u.w;
}

/* Whether a value is a NaN, without a call. */
static int nan_of(ld x) { return x != x; }

/* The six comparisons, and isunordered. */
static u64 compare(ld x, ld y) {
    return (u64)((x < y) + 2 * (x <= y) + 4 * (x > y) + 8 * (x >= y) + 16 * (x == y) + 32 * (x != y) +
                 64 * __builtin_isunordered(x, y) + 128 * !(x < y) + 256 * (x < y || x > y));
}

/* Every conversion of a value: to the float types, and to each integer type
   whose range holds it truncated; the comparisons with zero, itself and
   NaN. */
u64 MINE(convert)(ld x) {
    u64 h = fold(x);
    h = h * 31 + float_bits((float)x);
    h = h * 31 + double_bits((double)x);
    h = h * 31 + compare(x, 0) + 512 * compare(x, x) + 262144 * compare(x, -x);
    h = h * 31 + compare(x, __builtin_nanl("")) + 512 * compare(__builtin_infl(), x);
    h = h * 31 + (u64)(!x) + 2 * (u64)(x ? 1 : 0) + 4 * (u64)(_Bool)x + 8 * (u64)nan_of(x);
    if (x > -129.0L && x < 128.0L)
        h = h * 31 + (u64)(i64)(signed char)x;
    if (x > -1.0L && x < 256.0L)
        h = h * 31 + (u64)(unsigned char)x;
    if (x > -32769.0L && x < 32768.0L)
        h = h * 31 + (u64)(i64)(short)x;
    if (x > -1.0L && x < 65536.0L)
        h = h * 31 + (u64)(unsigned short)x;
    if (x > -2147483649.0L && x < 2147483648.0L)
        h = h * 31 + (u64)(i64)(int)x;
    if (x > -1.0L && x < 4294967296.0L)
        h = h * 31 + (u64)(unsigned)x;
    if (x > -2147483649.0L && x < 2147483648.0L && sizeof(long) == 4)
        h = h * 31 + (u64)(i64)(long)x;
    if (x > -9223372036854775809.0L && x < 9223372036854775808.0L) {
        h = h * 31 + (u64)(i64)x;
        if (sizeof(long) == 8)
            h = h * 31 + (u64)(long)x;
    }
    if (x > -1.0L && x < 18446744073709551616.0L)
        h = h * 31 + (u64)x + (sizeof(unsigned long) == 8 ? (u64)(unsigned long)x : 0);
#if WIDE
    if (x > -0x1p127L - 1 && x < 0x1p127L) {
        __int128 v = (__int128)x;
        h = h * 31 + (u64)v + (u64)(v >> 64) * 3;
    }
    if (x > -1.0L && x < 0x1p128L) {
        unsigned __int128 v = (unsigned __int128)x;
        h = h * 31 + (u64)v + (u64)(v >> 64) * 3;
    }
#endif
    return h;
}

/* Every integer conversion to long double, from the bits of two
   integers. */
u64 MINE(from_integers)(i64 s, u64 u) {
    u64 h = fold((ld)s) + 3 * fold((ld)u);
    h = h * 31 + fold((ld)(int)s) + 3 * fold((ld)(unsigned)u);
    h = h * 31 + fold((ld)(long)s) + 3 * fold((ld)(unsigned long)u);
    h = h * 31 + fold((ld)(short)s) + 3 * fold((ld)(unsigned short)u);
    h = h * 31 + fold((ld)(signed char)s) + 3 * fold((ld)(unsigned char)u) + 5 * fold((ld)(char)s);
    h = h * 31 + fold((ld)(_Bool)u) + 3 * fold((ld)(_Bool)s);
#if WIDE
    __int128 big = ((__int128)s << 64) | u;
    h = h * 31 + fold((ld)big) + 3 * fold((ld)(unsigned __int128)big);
    h = h * 31 + fold((ld)(__int128)((unsigned __int128)s << 63)) + 3 * fold((ld)((unsigned __int128)u << 64));
#endif
    return h;
}

/* A float and a double to long double, and back: exact both ways. */
u64 MINE(from_floats)(float f, double d) {
    ld a = f, b = d;
    u64 h = fold(a) + 3 * fold(b);
    h = h * 31 + float_bits((float)a) + 3 * double_bits((double)b) + 5 * float_bits((float)b);
    h = h * 31 + compare(a, b) + 512 * compare(a, f) + 262144 * compare(b, d);
    return h;
}

/* A long double back as it came: st0 on x86-64 and i686. */
ld MINE(id)(ld x) { return x; }

/* The one asked for among many, past the registers: their bits kept. */
ld MINE(pick)(int n, ld a, double d, ld b, int i, ld c, float f, ld e, i64 l, ld g, ld k, ld m, ld p) {
    ld all[] = {a, b, c, e, g, k, m, p, (ld)d, (ld)i, (ld)f, (ld)l};
    return all[n % 12];
}

struct one {
    ld v;
};
struct two {
    char c;
    ld v;
    short s;
};

/* A structure of a lone long double: returned in st0 on x86-64. */
struct one MINE(one)(struct one x, int negate) {
    if (negate)
        x.v = -x.v;
    return x;
}

struct two MINE(two)(int k, struct two t, struct one o) {
    t.c = (char)(t.c + k);
    t.s = (short)(t.s * 3);
    t.v = o.v;
    return t;
}

/* The values after `n`, long doubles and doubles in turn, read twice:
   through the list and through a copy of it. */
u64 MINE(variable)(int n, ...) {
    va_list ap, aq;
    va_start(ap, n);
    va_copy(aq, ap);
    u64 h = 7;
    for (int i = 0; i < n; i++) {
        if (i % 2 == 0)
            h = h * 31 + fold(va_arg(ap, ld));
        else
            h = h * 31 + double_bits(va_arg(ap, double));
    }
    for (int i = 0; i < n; i++) {
        if (i % 2 == 0)
            h = h * 37 + MINE(convert)(va_arg(aq, ld));
        else
            h = h * 37 + double_bits(va_arg(aq, double));
    }
    va_end(aq);
    va_end(ap);
    return h;
}

/* A va_list given on. */
u64 MINE(walk)(int n, va_list ap) {
    u64 h = 11;
    for (int i = 0; i < n; i++)
        h = h * 31 + fold(va_arg(ap, ld));
    return h;
}

typedef ld (*identity)(ld);
identity MINE(identity)(void) { return MINE(id); }

u64 THEIRS(convert)(ld);
u64 THEIRS(from_integers)(i64, u64);
u64 THEIRS(from_floats)(float, double);
ld THEIRS(id)(ld);
ld THEIRS(pick)(int, ld, double, ld, int, ld, float, ld, i64, ld, ld, ld, ld);
struct one THEIRS(one)(struct one, int);
struct two THEIRS(two)(int, struct two, struct one);
u64 THEIRS(variable)(int, ...);
u64 THEIRS(walk)(int, va_list);
identity THEIRS(identity)(void);

static void both_walks(int n, ...) {
    va_list ap, aq;
    va_start(ap, n);
    va_copy(aq, ap);
    check(THEIRS(walk)(n, ap));
    check(MINE(walk)(n, aq));
    va_end(aq);
    va_end(ap);
}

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

/* The values at the edges, of each side's own making. */
static const ld edges[] = {
    0.0L,
    -0.0L,
    1.0L,
    -1.0L,
    0.5L,
    -0.5L,
    1.5L,
    2.5L,
    -2.5L,
    0.999999999999999999L,
    -0.999999999999999999L,
    127.9L,
    -128.9L,
    128.0L,
    255.99L,
    256.0L,
    -129.0L,
    32767.5L,
    -32768.75L,
    65535.75L,
    65536.0L,
    2147483647.5L,
    -2147483648.5L,
    2147483648.0L,
    4294967295.5L,
    4294967296.0L,
    9223372036854775807.0L,
    -9223372036854775808.0L,
    9223372036854775808.0L,
    18446744073709551615.0L,
    18446744073709551616.0L,
    0x1p127L,
    -0x1p127L,
    0x1p128L,
    16777217.0L,
    16777219.0L,
    9007199254740993.0L,
    9007199254740995.0L,
    0x1.00000000000008p0L,
    0x1.00000000000008000000002p0L,
    0x1.fffffffffffff8p1023L,
    0x1.fffffffffffff7fep1023L,
    0x1.fffffep127L,
    0x1.ffffffp127L,
    0x1p-1074L,
    0x1p-1075L,
    0x1.8p-1075L,
    0x1p-1080L,
    0x1p-149L,
    0x1p-150L,
    0x1.8p-150L,
    0x1p-1022L,
    0x1.ffffffffffffep-1023L,
    __LDBL_MAX__,
    -__LDBL_MAX__,
    __LDBL_MIN__,
    -__LDBL_MIN__,
    __LDBL_DENORM_MIN__,
    -__LDBL_DENORM_MIN__,
    __LDBL_MIN__ / 2,
    __LDBL_MIN__ - __LDBL_DENORM_MIN__,
    __LDBL_EPSILON__,
    1.0L + __LDBL_EPSILON__,
    1.0L - __LDBL_EPSILON__ / 2,
    __builtin_infl(),
    -__builtin_infl(),
    __builtin_nanl(""),
    -__builtin_nanl(""),
    __builtin_nanl("0x1234"),
    0.1L,
    -1e-4000L,
    1e4000L,
    3.14159265358979323846264338327950288L,
};

#define EDGES (sizeof edges / sizeof edges[0])

/* The integers at the edges, as (signed, unsigned) bits. */
static const i64 signed_edges[] = {
    0,
    1,
    -1,
    127,
    -128,
    255,
    32767,
    -32768,
    65535,
    2147483647,
    -2147483647 - 1,
    4294967295ll,
    9007199254740993ll,
    -9007199254740993ll,
    0x7fffffffffffffffll,
    -0x7fffffffffffffffll - 1,
    0x7ffffffffffffc00ll,
    0x40000000000003ffll,
};
static const u64 unsigned_edges[] = {
    0,
    1,
    0xffffffffffffffffull,
    0x8000000000000000ull,
    0xfffffffffffff800ull,
    0x8000000000000001ull,
    0xffffffffull,
    0x80000000ull,
    0xffffull,
    0xffull,
    0x20000000000001ull,
    0x7fffffffffffffffull,
};

/* The floats and doubles at the edges. */
static const float float_edges[] = {
    0.0f,
    -0.0f,
    1.5f,
    -2.5f,
    0x1.fffffep127f,
    0x1p-126f,
    0x1p-149f,
    -0x1.4p-140f,
    __builtin_inff(),
    -__builtin_inff(),
    __builtin_nanf(""),
    16777216.0f,
};
static const double double_edges[] = {
    0.0,
    -0.0,
    0.1,
    -2.5,
    0x1.fffffffffffffp1023,
    0x1p-1022,
    0x1p-1074,
    -0x1.8p-1060,
    __builtin_inf(),
    -__builtin_inf(),
    __builtin_nan(""),
    9007199254740993.0,
};

void MINE(run)(i64 k) {
    /* What an operation makes, on each side, out of a value no compiler
       knows: the default NaN of the processor, an overflow and an underflow. */
    volatile ld unknown = 0;
    ld zero = unknown, one = zero + 1;
    ld made[] = {zero / zero, -(zero / zero), one / zero, __LDBL_MAX__ * (one + one), __LDBL_DENORM_MIN__ / (one + one),
                 __LDBL_MIN__ * (one / 4), one / 3 * k};
    check(sizeof(ld) + 100 * _Alignof(ld) + 10000 * sizeof(struct two) + 1000000 * __builtin_offsetof(struct two, s));
    check(__LDBL_MANT_DIG__ + 1000 * __LDBL_MAX_EXP__ + 100000000ull * __LDBL_DIG__);
    for (unsigned i = 0; i < EDGES; i++) {
        ld x = edges[i];
        check(fold(x));
        BOTH((convert)(x));
        BOTH_LD((id)(x));
        check(fold(THEIRS(identity)()(x)) + 3 * fold(MINE(identity)()(x)));
        ld y = edges[(i + (u64)k + EDGES) % EDGES];
        BOTH_LD((pick)((int)i, x, (double)i, y, (int)k, -x, 0.5f, y, k, x, y, x, -y));
        BOTH_LD((pick)((int)i + 7, y, (double)x, x, (int)i, y, (float)x, -x, k, y, x, y, x));
        struct one o = {x};
        check(fold(THEIRS(one)(o, (int)i & 1).v) + 3 * fold(MINE(one)(o, (int)i & 1).v));
        struct two t = {(char)i, y, (short)(k * 100)};
        struct two r = THEIRS(two)((int)k, t, o), q = MINE(two)((int)k, t, o);
        check(fold(r.v) + 3 * (u64)r.c + 5 * (u64)r.s + 7 * fold(q.v) + 11 * (u64)q.c + 13 * (u64)q.s + fold(t.v));
        BOTH((variable)(5, x, (double)x, y, (double)y, -x));
        both_walks(3, x, y, x);
    }
    /* Of their bits: a NaN of a payload and of each sign, the largest
       denormal, the smallest negative one. */
#if X87
    ld bit_made[] = {of_bits(0xc000000000000001ull, 0xffff), of_bits(0xe0000000000abcdeull, 0x7fff),
                     of_bits(0x7fffffffffffffffull, 0), of_bits(1, 0x8000)};
#else
    ld bit_made[] = {of_bits(1, 0xffff800000000000ull), of_bits(0xe0000000000abcdeull, 0x7fffc0000000abcdull),
                     of_bits(~0ull, 0x0000ffffffffffffull), of_bits(1, 0x8000000000000000ull)};
#endif
    for (unsigned i = 0; i < sizeof bit_made / sizeof bit_made[0]; i++) {
        BOTH((convert)(bit_made[i]));
        BOTH_LD((id)(bit_made[i]));
        BOTH((variable)(3, bit_made[i], 0.5, bit_made[(i + 1) % 4]));
    }
    for (unsigned i = 0; i < sizeof made / sizeof made[0]; i++) {
        BOTH((convert)(made[i]));
        BOTH_LD((id)(made[i]));
    }
    for (unsigned i = 0; i < sizeof signed_edges / sizeof signed_edges[0]; i++)
        for (unsigned j = 0; j < sizeof unsigned_edges / sizeof unsigned_edges[0]; j += 3)
            BOTH((from_integers)((i64)(k < 0 ? 0 - (u64)signed_edges[i] : (u64)signed_edges[i]),
                                 unsigned_edges[(i + j) % 12]));
    for (unsigned i = 0; i < sizeof float_edges / sizeof float_edges[0]; i++)
        BOTH((from_floats)(float_edges[i], double_edges[i]));
    BOTH((variable)(9, edges[0], 1.0, edges[1], -0.0, edges[60], __builtin_inf(), edges[61], 0x1p-1074, edges[62]));
    both_walks(6, made[0], made[1], made[2], made[3], made[4], made[5]);
}
