/* Many arguments on the stack for functions with variable arguments: 40
   and 100 of them, of mixed types (long, int, double, structures of 8
   and 16 bytes, long double), read by va_arg as many as they are. This
   file is compiled twice, as side A (-DSIDE_A) and as side B, like abi.c:
   each side defines the functions below under its own prefix and calls
   those of the other side, of its own side (a call within its module),
   and through a pointer; every result goes to check().

   The arguments past the registers are on the stack, past the named
   parameters there; a `va_list` made by one compiler is read by the
   other's v-function. Named parameters on the stack come before the
   variable ones too: twelve integers and ten doubles, more than every
   target has registers for. */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

/* `long double`, or with -DWIDE=double another type where the two compilers
   do not have the same one. */
#ifndef WIDE
#define WIDE long double
#endif

typedef unsigned long long u64;
typedef long long i64;

void check(u64 value);

struct s8 { int a, b; };
struct s16 { i64 a, b; };

static struct s8 make_s8(int k) {
    struct s8 s = { k * 3 + 1, -k * 5 - 2 };
    return s;
}

static struct s16 make_s16(int k) {
    struct s16 s = { (i64)k * 0x10001 + 7, -(i64)k * 0x3000000005LL };
    return s;
}

/* Constants only: no arithmetic on `long double`, which would call the
   library of the compiler on some targets. */
static const WIDE wides[8] = { 1.5L, -2.25L, 3.125L, 1e-3L, 7e10L, -0.5L, 1234.5678L, 3.0e100L };

static u64 mix(u64 h, u64 v) {
    return (h ^ v) * 0x100000001b3ULL + (h >> 29);
}

static u64 bits_of_double(double d) {
    union { double d; u64 u; } x;
    x.d = d;
    return x.u;
}

/* The bytes of a `long double` that hold its value: 10 of x87. */
static u64 bits_of_wide(WIDE w) {
    const unsigned char *p = (const unsigned char *)&w;
    unsigned n = sizeof(WIDE);
#if __LDBL_MANT_DIG__ == 64
    if (n > 10) n = 10;
#endif
    u64 h = 0;
    for (unsigned i = 0; i < n; i++) h = h * 257 + p[i];
    return h;
}

/* The argument of kind `i % 6`. */
#define A0(i) (long)(k * (i) + 3)
#define A1(i) (int)(k - (i) * 7)
#define A2(i) (half * (i) + 0.75)
#define A3(i) make_s8(k + (i))
#define A4(i) wides[((i) + k) & 7]
#define A5(i) make_s16(k * 2 + (i))
#define SIX(i) A0(i), A1(i + 1), A2(i + 2), A3(i + 3), A4(i + 4), A5(i + 5)
#define TWELVE(i) SIX(i), SIX(i + 6)
#define THIRTY_SIX(i) TWELVE(i), TWELVE(i + 12), TWELVE(i + 24)
#define FORTY(i) THIRTY_SIX(i), A0(i + 36), A1(i + 37), A2(i + 38), A3(i + 39)
/* From kind 2: double first. */
#define SIX2(i) A2(i), A3(i + 1), A4(i + 2), A5(i + 3), A0(i + 4), A1(i + 5)
#define HUNDRED2(i) \
    SIX2(i), SIX2(i + 6), SIX2(i + 12), SIX2(i + 18), SIX2(i + 24), SIX2(i + 30), SIX2(i + 36), SIX2(i + 42), \
        SIX2(i + 48), SIX2(i + 54), SIX2(i + 60), SIX2(i + 66), SIX2(i + 72), SIX2(i + 78), SIX2(i + 84), \
        SIX2(i + 90), A2(i + 96), A3(i + 97), A4(i + 98), A5(i + 99)
#define HUNDRED(i) \
    THIRTY_SIX(i), THIRTY_SIX(i + 36), TWELVE(i + 72), TWELVE(i + 84), A0(i + 96), A1(i + 97), A2(i + 98), A3(i + 99)

/* Reads `n` arguments of `ap`, the first of kind `shift`. */
u64 MINE(vwalk)(int n, int shift, va_list ap) {
    u64 h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < n; i++) {
        switch ((i + shift) % 6) {
        case 0: h = mix(h, (u64)(i64)va_arg(ap, long)); break;
        case 1: h = mix(h, (u64)(i64)va_arg(ap, int)); break;
        case 2: h = mix(h, bits_of_double(va_arg(ap, double))); break;
        case 3: {
            struct s8 s = va_arg(ap, struct s8);
            h = mix(mix(h, (u64)(i64)s.a), (u64)(i64)s.b);
            break;
        }
        case 4: h = mix(h, bits_of_wide(va_arg(ap, WIDE))); break;
        default: {
            struct s16 s = va_arg(ap, struct s16);
            h = mix(mix(h, (u64)s.a), (u64)s.b);
        }
        }
    }
    return mix(h, (u64)n);
}

u64 MINE(vwalk)(int, int, va_list);
u64 THEIRS(vwalk)(int, int, va_list);

/* The arguments from kind 0, read here. */
u64 MINE(many)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = MINE(vwalk)(n, 0, ap);
    va_end(ap);
    return h;
}

/* The arguments from kind 2, read by the other side. */
u64 MINE(shifted)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = THEIRS(vwalk)(n, 2, ap);
    va_end(ap);
    return h;
}

/* Twelve named integers and ten named doubles, some of them on the stack,
   before the variable arguments; a copy of the `va_list` read twice. */
u64 MINE(named)(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, long a8, long a9, long a10,
                long a11, double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7,
                double d8, double d9, int n, ...) {
    long a[12] = { a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11 };
    double d[10] = { d0, d1, d2, d3, d4, d5, d6, d7, d8, d9 };
    u64 h = 0;
    for (int i = 0; i < 12; i++) h = mix(h, (u64)(i64)a[i]);
    for (int i = 0; i < 10; i++) h = mix(h, bits_of_double(d[i]));
    va_list ap, again;
    va_start(ap, n);
    va_copy(again, ap);
    h = mix(h, MINE(vwalk)(n, 0, ap));
    h = mix(h, THEIRS(vwalk)(n, 0, again));
    va_end(again);
    va_end(ap);
    return h;
}

u64 MINE(many)(int, ...);
u64 MINE(shifted)(int, ...);
u64 MINE(named)(long, long, long, long, long, long, long, long, long, long, long, long, double, double, double,
                double, double, double, double, double, double, double, int, ...);
u64 THEIRS(many)(int, ...);
u64 THEIRS(shifted)(int, ...);
u64 THEIRS(named)(long, long, long, long, long, long, long, long, long, long, long, long, double, double, double,
                  double, double, double, double, double, double, double, int, ...);

typedef u64 (*variable_function)(int, ...);

variable_function MINE(pick)(int which) {
    return which ? MINE(shifted) : MINE(many);
}

variable_function THEIRS(pick)(int);

#define NAMED(k) \
    (long)(k), (long)(k) + 1, (long)(k) + 2, (long)(k) + 3, (long)(k) + 4, (long)(k) + 5, (long)(k) + 6, \
        (long)(k) + 7, (long)(k) + 8, (long)(k) + 9, (long)(k) + 10, (long)(k) + 11, half, half + 1, half + 2, \
        half + 3, half + 4, half + 5, half + 6, half + 7, half + 8, half + 9

void MINE(run)(i64 kk) {
    int k = (int)kk;
    double half = (double)k / 2;
    /* Their functions. */
    check(THEIRS(many)(0));
    check(THEIRS(many)(40, FORTY(0)));
    check(THEIRS(many)(100, HUNDRED(0)));
    check(THEIRS(shifted)(40, HUNDRED2(0)));
    check(THEIRS(shifted)(100, HUNDRED2(1)));
    check(THEIRS(named)(NAMED(k), 40, FORTY(2)));
    check(THEIRS(named)(NAMED(k + 1), 100, HUNDRED(3)));
    /* Those of this side, in the same module. */
    check(MINE(many)(40, FORTY(4)));
    check(MINE(shifted)(100, HUNDRED2(5)));
    check(MINE(named)(NAMED(k + 2), 100, HUNDRED(6)));
    /* Through a pointer. */
    variable_function f = THEIRS(pick)(0);
    check(f(100, HUNDRED(7)));
    f = THEIRS(pick)(1);
    check(f(40, HUNDRED2(8)));
    f = MINE(pick)(0);
    check(f(40, FORTY(9)));
}
