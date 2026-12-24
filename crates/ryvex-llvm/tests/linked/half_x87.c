/* Floats of 16 bits and the `long double` of x86, of 64 bits of precision:
   the middle of each two halves in a row, and the numbers just below and just
   above it, which a conversion through a `double` or a `float` would round
   twice; and the integers of 128 bits. The program checks what it computes. */
#include <stdio.h>

typedef union { unsigned short u; _Float16 h; } Half;

__attribute__((noinline)) static unsigned narrowed(long double x) { return ((Half){ .h = (_Float16)x }).u; }
__attribute__((noinline)) static long double widened(unsigned u) { return ((Half){ .u = u }).h; }

static long errors, checks;

static void check(long double x, unsigned want) {
    checks++;
    if (narrowed(x) != want && errors++ < 10) printf("%La: %x, not %x\n", x, narrowed(x), want);
}

__attribute__((noinline)) static unsigned of_wide(__int128 i) { return ((Half){ .h = (_Float16)i }).u; }
__attribute__((noinline)) static unsigned of_unsigned(unsigned __int128 i) { return ((Half){ .h = (_Float16)i }).u; }
__attribute__((noinline)) static __int128 to_wide(unsigned u) { return (__int128)((Half){ .u = u }).h; }
__attribute__((noinline)) static unsigned __int128 to_unsigned(unsigned u) {
    return (unsigned __int128)((Half){ .u = u }).h;
}

static void equal(__int128 got, __int128 want) {
    checks++;
    if (got != want && errors++ < 10) printf("%lld, not %lld\n", (long long)got, (long long)want);
}

int main(void) {
    for (int i = 0; i < 70000; i++) {
        unsigned want = narrowed(i);
        equal(of_wide(i), want);
        equal(of_wide(-(__int128)i), i ? want | 0x8000 : 0);
        equal(of_unsigned(i), want);
    }
    equal(of_wide((__int128)1 << 100), 0x7c00);
    equal(of_wide(-((__int128)1 << 100)), 0xfc00);
    equal(of_unsigned(-(unsigned __int128)1), 0x7c00);
    for (unsigned u = 0; u < 0x7c00; u++) {
        long long whole = (long long)widened(u);
        equal(to_wide(u), whole);
        equal(to_wide(u | 0x8000), -whole);
        equal(to_unsigned(u), whole);
    }
    for (unsigned u = 0; u < 0x7c00; u++) {
        long double a = widened(u), b = u == 0x7bff ? 65536.0L : widened(u + 1);
        long double middle = (a + b) / 2, near = middle * 0x1p-63L;
        for (int sign = 0; sign < 2; sign++) {
            unsigned s = sign << 15;
            long double m = sign ? -1 : 1;
            check(m * a, s | u);
            check(m * (middle - near), s | u);
            check(m * middle, s | (u + (u & 1)));
            check(m * (middle + near), s | (u + 1));
        }
    }
    check(__builtin_infl(), 0x7c00);
    check(-1e4000L, 0xfc00);
    check(1e-4000L, 0);
    check(__builtin_nanl(""), 0x7e00);
    printf("%ld checks, %ld errors\n", checks, errors);
    return errors != 0;
}
