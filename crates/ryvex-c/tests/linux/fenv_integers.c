/* `#pragma STDC FENV_ACCESS ON`: the conversions between floats and
   integers of every size, in the four rounding modes, each checked with its
   value and its exceptions computed on integers: rounded as the sign of the
   number says, inexact only when the value changes, invalid when the
   integer does not hold it. Prints each error, then how many there are and
   how many conversions were checked.

   With BARE, no C library: `set_mode`, `clear_exceptions` and
   `read_exceptions` are functions of another object, and the result is the
   one of `main` (0 without an error, else the line of the first). */
typedef long long i64;
typedef unsigned long long u64;

/* The magnitude of the integers of the target. */
#ifdef __SIZEOF_INT128__
typedef unsigned __int128 wide;
#else
typedef u64 wide;
#endif

enum { NEAREST, DOWN, UP, ZERO };
enum { INEXACT = 1, INVALID = 2 };

#ifdef BARE
void set_mode(int mode);
void clear_exceptions(void);
int read_exceptions(void);
static int first;
#define FAILED(what, value, mode) (first = first ? first : __LINE__)
#else
#include <fenv.h>
#include <stdio.h>
static void set_mode(int mode) {
    static const int modes[] = { FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO };
    fesetround(modes[mode]);
}
static void clear_exceptions(void) { feclearexcept(FE_ALL_EXCEPT); }
static int read_exceptions(void) {
    int f = fetestexcept(FE_ALL_EXCEPT);
    return (f & FE_INEXACT ? INEXACT : 0) | (f & FE_INVALID ? INVALID : 0);
}
#define FAILED(what, value, mode) printf("%s of %a, mode %d\n", what, (double)(value), mode)
#endif

static int errors, checked;

static u64 double_bits(double x) {
    union { double x; u64 bits; } u = { x };
    return u.bits;
}
static u64 float_bits(float x) {
    union { float x; unsigned bits; } u = { x };
    return u.bits;
}

/* The bits of the float of `digits` bits of mantissa nearest to a number in
   a rounding mode, and whether they are not exactly it. */
static u64 rounded(int negative, wide m, int digits, int mode, int *inexact) {
    int bits = 0, exponent;
    u64 q, bias = digits == 53 ? 1023 : 127;
    *inexact = 0;
    if (!m) return 0;
    while (bits < 8 * (int)sizeof m && m >> bits) bits++;
    if (bits <= digits) {
        q = (u64)m << (digits - bits);
    } else {
        int shift = bits - digits;
        wide lost = m - (m >> shift << shift), half = (wide)1 << (shift - 1);
        q = (u64)(m >> shift);
        *inexact = lost != 0;
        if (mode == NEAREST ? lost > half || lost == half && q & 1
                            : lost && mode == (negative ? DOWN : UP)) q++;
    }
    exponent = bits - 1;
    /* A carry out of the mantissa goes to the exponent. */
    q += (u64)(exponent + bias - 1) << (digits - 1);
    return q | (u64)negative << (digits == 53 ? 63 : 31);
}

#pragma STDC FENV_ACCESS ON
#define FROM(T, name, float_type, float_name)                                                   \
    __attribute__((noinline)) static void name##_to_##float_name(T x, int mode) {               \
        int negative = x < 0, inexact, raised;                                                  \
        wide m = negative ? -(wide)x : (wide)x;                                                 \
        int digits = sizeof(float_type) == 8 ? 53 : 24;                                         \
        u64 want = rounded(negative, m, digits, mode, &inexact);                                \
        float_type y;                                                                           \
        set_mode(mode);                                                                         \
        clear_exceptions();                                                                     \
        y = x;                                                                                  \
        raised = read_exceptions();                                                             \
        set_mode(NEAREST);                                                                      \
        checked++;                                                                              \
        if (float_name##_bits(y) != want || raised != (inexact ? INEXACT : 0)) {                \
            errors++;                                                                           \
            FAILED(#name " to " #float_name, x, mode);                                          \
        }                                                                                       \
    }

/* The integer a number of a float type is, towards zero, and its
   exceptions: `limit` is 2 to the bits of the magnitudes the type holds. */
#define TO(T, name, float_type, float_name, bits, is_signed)                                    \
    __attribute__((noinline)) static void float_name##_to_##name(float_type x, int mode) {      \
        u64 b = double_bits(x), mantissa = (b & ((u64)1 << 52) - 1) | (u64)1 << 52;             \
        int negative = (int)(b >> 63), exponent = (int)(b >> 52 & 2047) - 1023;                 \
        int fraction, invalid, raised;                                                          \
        wide m;                                                                                 \
        T y;                                                                                    \
        if (exponent < 0) m = 0, fraction = b << 1 != 0;                                        \
        else if (exponent <= 52) {                                                              \
            m = mantissa >> (52 - exponent);                                                    \
            fraction = (u64)m << (52 - exponent) != mantissa;                                   \
        } else m = exponent < 8 * (int)sizeof m ? (wide)mantissa << (exponent - 52) : 0, fraction = 0; \
        if (is_signed) {                                                                        \
            wide top = (wide)1 << (bits - 1);                                                   \
            invalid = exponent >= bits || (negative ? m > top : m >= top);                      \
        } else invalid = exponent >= bits || negative && m;                                     \
        set_mode(mode);                                                                         \
        clear_exceptions();                                                                     \
        y = (T)x;                                                                               \
        raised = read_exceptions();                                                             \
        set_mode(NEAREST);                                                                      \
        checked++;                                                                              \
        if (invalid ? !(raised & INVALID) : y != (T)(negative ? -m : m) || raised != fraction) { \
            errors++;                                                                           \
            FAILED(#float_name " to " #name, x, mode);                                          \
        }                                                                                       \
    }

#define BOTH(T, name, bits, is_signed)     \
    FROM(T, name, double, double)          \
    FROM(T, name, float, float)            \
    TO(T, name, double, double, bits, is_signed) \
    TO(T, name, float, float, bits, is_signed)

BOTH(int, int, 32, 1)
BOTH(unsigned, unsigned, 32, 0)
BOTH(i64, i64, 64, 1)
BOTH(u64, u64, 64, 0)
#ifdef __SIZEOF_INT128__
BOTH(__int128, i128, 128, 1)
BOTH(unsigned __int128, u128, 128, 0)
#endif

static void integer(wide x, int mode) {
    int_to_double((int)x, mode), int_to_float((int)x, mode);
    unsigned_to_double((unsigned)x, mode), unsigned_to_float((unsigned)x, mode);
    i64_to_double((i64)x, mode), i64_to_float((i64)x, mode);
    u64_to_double((u64)x, mode), u64_to_float((u64)x, mode);
#ifdef __SIZEOF_INT128__
    i128_to_double((__int128)x, mode), i128_to_float((__int128)x, mode);
    u128_to_double(x, mode), u128_to_float(x, mode);
#endif
}

static void number(double x, int mode) {
    double_to_int(x, mode), double_to_unsigned(x, mode);
    double_to_i64(x, mode), double_to_u64(x, mode);
#ifdef __SIZEOF_INT128__
    double_to_i128(x, mode), double_to_u128(x, mode);
#endif
}

/* Vectors, element by element. */
typedef float floats __attribute__((vector_size(16)));
typedef int ints __attribute__((vector_size(16)));
typedef unsigned unsigneds __attribute__((vector_size(16)));

__attribute__((noinline)) static void vectors(floats exact, floats fraction, floats large, int mode) {
    int raised[5];
    ints whole = { 16777217, -16777217, 3, 0 };
    set_mode(mode);
    clear_exceptions();
    ints a = __builtin_convertvector(exact, ints);
    unsigneds b = __builtin_convertvector(exact, unsigneds);
    raised[0] = read_exceptions();
    a += __builtin_convertvector(fraction, ints);
    raised[1] = read_exceptions();
    clear_exceptions();
    b += __builtin_convertvector(fraction, unsigneds);
    raised[2] = read_exceptions();
    clear_exceptions();
    ints c = __builtin_convertvector(large, ints);
    raised[3] = read_exceptions() & INVALID;
    clear_exceptions();
    floats d = __builtin_convertvector(whole, floats);
    raised[4] = read_exceptions();
    set_mode(NEAREST);
    checked++;
    if (raised[0] || raised[1] != INEXACT || raised[2] != INEXACT || !raised[3] || raised[4] != INEXACT
        || a[0] != 1 || a[3] != 16777216 || b[0] != 1 || b[3] != 16777216 || c[0] != 1
        || d[0] != (mode == UP ? 16777218 : 16777216) || d[1] != (mode == DOWN ? -16777218 : -16777216)) {
        errors++;
        FAILED("vectors", 0, mode);
    }
}

static void single(float x, int mode) {
    float_to_int(x, mode), float_to_unsigned(x, mode);
    float_to_i64(x, mode), float_to_u64(x, mode);
#ifdef __SIZEOF_INT128__
    float_to_i128(x, mode), float_to_u128(x, mode);
#endif
}

int main(void) {
    static const double plain[] = { 0,     -0.0, 0.5,   -0.5,   1,      -1,     1.5,    -1.5,  5,
                                    -5,    1e-300, -1e-300, 0x1p-1074, 0.99999999, 1e300, -1e300,
                                    1.8e19, -1.8e19, 123456789.75, -98765432109.25, 4294967295.5 };
    u64 seed = 0x2545f4914f6cdd1d;
    for (int mode = 0; mode < 4; mode++) {
        for (unsigned i = 0; i < sizeof plain / sizeof *plain; i++) number(plain[i], mode);
        vectors((floats){ 1, 2, 3, 16777216 }, (floats){ 0, -0.5f, 0, 0 }, (floats){ 1, 2, 3e9f, 4 }, mode);
        single(0.5f, mode), single(-0.75f, mode), single(3e38f, mode), single(-3e38f, mode), single(1e-40f, mode);
        for (int bits = 0; bits < 8 * (int)sizeof(wide); bits++) {
            wide power = (wide)1 << bits;
            /* The powers of two and what is beside them, near and at the
               places where the two types of floats round. */
            integer(power, mode), integer(power - 1, mode), integer(power + 1, mode);
            integer(-power, mode), integer(-power - 1, mode), integer(-power + 1, mode);
            integer(power | power >> 24, mode), integer(-(power | power >> 24), mode);
            integer(power | power >> 53, mode), integer(-(power | power >> 53 | 1), mode);
            seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
            wide any = seed;
            if (sizeof any > 8) any = any << (4 * sizeof any) | seed * 0x9e3779b97f4a7c15;
            integer(any, mode), integer(any >> bits, mode), integer(-(any >> bits), mode);
        }
        /* Floats of every exponent up to 2^130, and beside the powers. */
        for (int exponent = -3; exponent <= 130; exponent++) {
            union { u64 bits; double x; } u;
            seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
            u64 top = (u64)(exponent + 1023) << 52;
            u64 mantissas[] = { 0, 1, ((u64)1 << 52) - 1, seed >> 12, seed >> 12 & ~(u64)0 << 29 };
            for (int i = 0; i < 5; i++) {
                u.bits = top | mantissas[i], number(u.x, mode), number(-u.x, mode);
                if (i != 1 && i != 2 && i != 3 && exponent < 128) single((float)u.x, mode), single(-(float)u.x, mode);
            }
        }
    }
#ifdef BARE
    return checked < 1000 ? 255 : first % 251 + (first != 0);
#else
    printf("%d errors\n", errors);
    printf("%d conversions\n", checked);
    return errors != 0;
#endif
}
