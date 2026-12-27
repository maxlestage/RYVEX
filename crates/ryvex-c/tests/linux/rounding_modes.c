/* Functions that say nothing of the environment of floats, called in each
   rounding mode: what clang gives for them, which writes operations that
   round as the processor is told to. `floor` and the others give the same
   integer in every mode, `rint` and `nearbyint` the one of the mode. */
#include <fenv.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define N __attribute__((noinline))
#ifndef __has_builtin
#define __has_builtin(x) 0
#endif

#define TWO(name, op) \
    N double name(double a, double b) { return op; } \
    N float name##f(float a, float b) { return op; }
TWO(add, a + b)
TWO(sub, a - b)
TWO(mul, a * b)
TWO(quo, a / b)
N double root(double a, double b) { return __builtin_sqrt(__builtin_fabs(a)) - b; }
N float rootf(float a, float b) { return __builtin_sqrtf(__builtin_fabsf(a)) - b; }
N double fused(double a, double b) { return __builtin_fma(a, b, a); }
N float fusedf(float a, float b) { return __builtin_fmaf(a, b, a); }

#define ONE(name) \
    N double my_##name(double a) { return __builtin_##name(a); } \
    N float my_##name##f(float a) { return __builtin_##name##f(a); }
ONE(floor)
ONE(ceil)
ONE(trunc)
ONE(round)
ONE(rint)
ONE(nearbyint)

N float narrow(double x) { return (float)x; }
N double from_long(long long x) { return (double)x; }
N double from_ulong(unsigned long long x) { return (double)x; }
N float from_longf(long long x) { return (float)x; }
N float from_ulongf(unsigned long long x) { return (float)x; }
N float from_intf(int x) { return (float)x; }
N float from_uintf(unsigned x) { return (float)x; }
N int to_int(double x) { return (int)x; }
N long long to_long(double x) { return (long long)x; }
N long nearest(double x) { return __builtin_lrint(x); }

static uint64_t bits(double x) {
    uint64_t b;
    memcpy(&b, &x, 8);
    return x != x ? 1 : b;
}
static uint32_t bitsf(float x) {
    uint32_t b;
    memcpy(&b, &x, 4);
    return x != x ? 1 : b;
}

static const volatile double doubles[] = {
    0.0, -0.0, 0.1, -0.1, 0.3, 0.5, -0.5, 0.7, -0.7, 1.0, -1.0, 1.2, 1.5, -1.5, 1.7, -1.7, 2.5, -2.5, 3.5, -3.5,
    0x1.fffffffffffffp-2, -0x1.fffffffffffffp-2, 0x1.fffffffffffffp-1, 0x1.0000000000001p0, 8388607.5, -8388607.5,
    8388606.5, 4194303.5, 8388608.0, 16777217.0, 1e9 + 0.25, -1e9 - 0.75, 0x1.fffffffffffffp51, -0x1.fffffffffffffp51,
    0x1.fffffffffffffp50, 0x1.ffffffffffffdp51, 0x1p52, 0x1.0000000000001p52, -0x1p53, 1e300, -1e300, 4.9e-324, -4.9e-324, 1e-40,
    INFINITY, -INFINITY, NAN,
};
static const volatile float floats[] = {
    0.0f, -0.0f, 0.1f, -0.1f, 0.3f, 0.5f, -0.5f, 0.7f, -0.7f, 1.0f, -1.0f, 1.2f, 1.5f, -1.5f, 1.7f, 2.5f, -2.5f, 3.5f,
    -3.5f, 0x1.fffffep-2f, -0x1.fffffep-2f, 0x1.fffffep-1f, 0x1.000002p0f, 4194303.5f, -4194303.5f, 4194302.5f,
    2097151.5f, 8388607.0f, 8388607.5f, 8388608.0f, -8388609.0f, 16777216.0f, 1e30f, -1e30f, 1e-45f, -1e-45f, 1e-40f, INFINITY, -INFINITY,
    NAN,
};
static const volatile long long integers[] = {
    0, 1, -1, 16777217, -16777217, 16777219, 2147483647, -2147483647, 0x20000000000001, -0x20000000000001,
    0x20000000000003, 0x7fffffffffffffff, -0x7fffffffffffffff, 0x7ffffffffffffc01, 0x7fffffbfffffffff, 0x4000004000000001,
};
#define COUNT(x) (int)(sizeof(x) / sizeof(x)[0])

static const struct { const char *name; int mode; } modes[] = {
    {"nearest", FE_TONEAREST}, {"down", FE_DOWNWARD}, {"up", FE_UPWARD}, {"zero", FE_TOWARDZERO},
};

typedef double two(double, double);
typedef float twof(float, float);
typedef double one(double);
typedef float onef(float);
static two *const twos[] = {add, sub, mul, quo, root, fused};
static twof *const twofs[] = {addf, subf, mulf, quof, rootf, fusedf};
static one *const ones[] = {my_floor, my_ceil, my_trunc, my_round, my_rint, my_nearbyint};
static onef *const onefs[] = {my_floorf, my_ceilf, my_truncf, my_roundf, my_rintf, my_nearbyintf};

int main(void) {
    for (int m = 0; m < 4; m++) {
        uint64_t r[6];
        printf("%s\n", modes[m].name);
        for (int i = 0; i < COUNT(doubles); i++) {
            double x = doubles[i], y = doubles[(i * 7 + 3) % COUNT(doubles)];
            float n;
            long near;
            fesetround(modes[m].mode);
            for (int k = 0; k < 6; k++) r[k] = bits(ones[k](x));
            n = narrow(x);
            near = x > -2e9 && x < 2e9 ? nearest(x) : 0;
            fesetround(FE_TONEAREST);
            printf("%a:", x);
            for (int k = 0; k < 6; k++) printf(" %llx", (unsigned long long)r[k]);
            printf(" %x %ld\n ", bitsf(n), near);
            fesetround(modes[m].mode);
            for (int k = 0; k < 6; k++) r[k] = bits(twos[k](x, y));
            fesetround(FE_TONEAREST);
            for (int k = 0; k < 6; k++) printf(" %llx", (unsigned long long)r[k]);
            if (x > -2e9 && x < 2e9) {
                fesetround(modes[m].mode);
                int a = to_int(x);
                long long b = to_long(x);
                fesetround(FE_TONEAREST);
                printf(" %d %lld", a, b);
            }
            puts("");
        }
        for (int i = 0; i < COUNT(floats); i++) {
            float x = floats[i], y = floats[(i * 7 + 3) % COUNT(floats)];
            uint32_t f[12];
            fesetround(modes[m].mode);
            for (int k = 0; k < 6; k++) f[k] = bitsf(onefs[k](x)), f[k + 6] = bitsf(twofs[k](x, y));
            fesetround(FE_TONEAREST);
            printf("%a:", x);
            for (int k = 0; k < 12; k++) printf(" %x", f[k]);
            puts("");
        }
        for (int i = 0; i < COUNT(integers); i++) {
            long long x = integers[i];
            fesetround(modes[m].mode);
            uint64_t a = bits(from_long(x)), b = bits(from_ulong(x));
            uint32_t c = bitsf(from_longf(x)), d = bitsf(from_ulongf(x)), e = bitsf(from_intf((int)x)),
                     f = bitsf(from_uintf((unsigned)x));
            fesetround(FE_TONEAREST);
            printf("%lld: %llx %llx %x %x %x %x\n", x, (unsigned long long)a, (unsigned long long)b, c, d, e, f);
        }
    }
}
