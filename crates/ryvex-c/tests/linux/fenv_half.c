/* `#pragma STDC FENV_ACCESS ON`: the conversions to `_Float16`, and its
   arithmetic, in the four rounding modes, each checked with its value and
   its exceptions computed on integers. The exception of underflow of the
   numbers that only their rounding makes normal is not looked at: the
   processors do not agree on it. Prints each error, then how many there
   are and how many operations were checked. */
#include <fenv.h>
#include <stdio.h>
#include <string.h>

#pragma STDC FENV_ACCESS ON

typedef unsigned long long u64;

enum { NEAREST, DOWN, UP, ZERO };
enum { INEXACT = 1, OVERFLOW = 2, UNDERFLOW = 4, OTHERS = 8 };

#ifdef __FLT16_MANT_DIG__
typedef _Float16 H;

static const int modes[] = { FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO };
static int errors, checked, mode;

static unsigned bits(H h) {
    unsigned short b;
    memcpy(&b, &h, 2);
    return b;
}

static H half(unsigned b) {
    unsigned short s = (unsigned short)b;
    H h;
    memcpy(&h, &s, 2);
    return h;
}

static u64 bits_of(double d) {
    u64 b;
    memcpy(&b, &d, 8);
    return b;
}

static double double_of(u64 b) {
    double d;
    memcpy(&d, &b, 8);
    return d;
}

/* The bits of the half a double is rounded to in the mode, with
   `*exceptions`, all on integers. */
static unsigned rounded(u64 b, int *exceptions) {
    u64 m = (b & 0xfffffffffffff) | 1ULL << 52;
    unsigned sign = (unsigned)(b >> 48 & 0x8000);
    int e = (int)(b >> 52 & 2047) - 1023, up = mode == (sign ? DOWN : UP);
    *exceptions = 0;
    if (!(b << 1)) return sign;
    if (e == 1024) return sign | 0x7c00;
    if (e > 15) {
        *exceptions = OVERFLOW | INEXACT;
        return sign | (up || mode == NEAREST ? 0x7c00 : 0x7bff);
    }
    int cut = e < -14 ? 42 - 14 - e : 42;
    if (cut > 54) {
        *exceptions = UNDERFLOW | INEXACT;
        return sign | (unsigned)up;
    }
    u64 kept = m >> cut, rest = m & ((1ULL << cut) - 1), middle = 1ULL << (cut - 1);
    if (rest) *exceptions = INEXACT | (e < -14 ? UNDERFLOW : 0);
    if (mode == NEAREST) kept += rest > middle || (rest == middle && (kept & 1));
    else kept += rest && up;
    unsigned h = (unsigned)((e < -14 ? 0 : (u64)(e + 14) << 10) + kept);
    if (h >= 0x7c00) *exceptions |= OVERFLOW;
    return sign | h;
}

static int raised(void) {
    int e = fetestexcept(FE_ALL_EXCEPT);
    return (e & FE_INEXACT ? INEXACT : 0) | (e & FE_OVERFLOW ? OVERFLOW : 0) | (e & FE_UNDERFLOW ? UNDERFLOW : 0) |
           (e & (FE_INVALID | FE_DIVBYZERO) ? OTHERS : 0);
}

static void expect(const char *what, unsigned got, int exceptions, u64 exact) {
    int wanted;
    unsigned want = rounded(exact, &wanted);
    /* Made normal by its rounding. */
    if ((want & 0x7fff) == 0x400) wanted &= ~UNDERFLOW, exceptions &= ~UNDERFLOW;
    checked++;
    if ((got != want || exceptions != wanted) && ++errors <= 20)
        printf("%s of %llx, mode %d: %04x (%d), not %04x (%d)\n", what, exact, mode, got, exceptions, want, wanted);
}

__attribute__((noinline)) H of_double(double d) { return (H)d; }
__attribute__((noinline)) H of_float(float f) { return (H)f; }
__attribute__((noinline)) H of_int(int i) { return (H)i; }
__attribute__((noinline)) H sum(H a, H b) { return a + b; }
__attribute__((noinline)) H product(H a, H b) { return a * b; }

static void convert(u64 b) {
    double d = double_of(b);
    feclearexcept(FE_ALL_EXCEPT);
    H h = of_double(d);
    expect("double", bits(h), raised(), b);
    float f = (float)d;
    b = bits_of(f);
    feclearexcept(FE_ALL_EXCEPT);
    h = of_float(f);
    expect("float", bits(h), raised(), b);
}

static void near(u64 b) {
    convert(b);
    convert(b + 1);
    convert(b - 1);
    convert(b ^ 1ULL << 63);
    convert(b + (1ULL << 40));
}

int main(void) {
    for (mode = 0; mode < 4; mode++) {
        fesetround(modes[mode]);
        /* From below the least half to above the greatest, by a quarter of
           the distance of two of them. */
        for (u64 b = (u64)(1023 - 27) << 52; b < (u64)(1023 + 17) << 52; b += (1ULL << 40) * 13) near(b);
        for (unsigned a = 1; a < 0x7bff; a += 301) near(bits_of(half(a)));
        convert(1);
        convert(0);
        convert(1ULL << 63);
        convert(bits_of(1e300));
        for (int i = -70000; i < 70000; i += 37) {
            feclearexcept(FE_ALL_EXCEPT);
            H h = of_int(i);
            int e = raised();
            expect("int", bits(h), e, bits_of(i));
        }
        unsigned seed = 1;
        for (int i = 0; i < 20000; i++) {
            seed = seed * 1103515245 + 12345;
            H a = half(seed >> 16 & 0xbbff);
            seed = seed * 1103515245 + 12345;
            H b = half(seed >> 16 & 0xbbff);
            double x = (double)a + (double)b, y = (double)a * (double)b;
            feclearexcept(FE_ALL_EXCEPT);
            H h = sum(a, b);
            int e = raised();
            expect("sum", bits(h), e, bits_of(x));
            feclearexcept(FE_ALL_EXCEPT);
            h = product(a, b);
            e = raised();
            expect("product", bits(h), e, bits_of(y));
        }
        /* The invalid operations. */
        H infinity = half(0x7c00), quiet = half(0x7e00);
        feclearexcept(FE_ALL_EXCEPT);
        H none = sum(infinity, -infinity);
        int e = raised();
        checked++;
        if (none == none || e != OTHERS) errors++, printf("inf - inf, mode %d: %d\n", mode, e);
        feclearexcept(FE_ALL_EXCEPT);
        none = of_double(quiet);
        e = raised();
        checked++;
        if (none == none || e) errors++, printf("a quiet NaN, mode %d: %d\n", mode, e);
    }
    fesetround(FE_TONEAREST);
    printf("%d errors\n", errors);
    printf("%d operations\n", checked);
    return errors != 0;
}
#else
int main(void) {
    printf("0 errors\n");
    return 0;
}
#endif
