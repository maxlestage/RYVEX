/* Floats and doubles: arithmetic, conversions, comparisons with NaN, libm. */
#include "common.h"

double ds[] = {1.5, -2.25, 1e10, -0.0, 3.141592653589793, 1e-7};
float fs[] = {1.5f, -2.25f, 1e10f, -0.0f, 3.1415927f, 1e-7f};

__attribute__((noinline)) static double dmix(double a, double b) {
    return a * b + a / (b == 0 ? 1 : b) - (a - b) * 0.5;
}

__attribute__((noinline)) static float fmix(float a, float b) {
    return a * b + a / (b == 0 ? 1 : b) - (a - b) * 0.5f;
}

__attribute__((noinline)) static int compare(double a, double b) {
    return (a < b) + 2 * (a <= b) + 4 * (a > b) + 8 * (a >= b) + 16 * (a == b) + 32 * (a != b) +
           64 * __builtin_isunordered(a, b) + 128 * (!(a < b));
}

__attribute__((noinline)) static long long to_int(double d) { return (long long)d; }
__attribute__((noinline)) static unsigned long long to_uint(double d) { return (unsigned long long)d; }
__attribute__((noinline)) static double from_uint(unsigned long long x) { return (double)x; }
__attribute__((noinline)) static float from_int(int x) { return (float)x; }
__attribute__((noinline)) static int ftoi(float f) { return (int)f; }

int main(void) {
    double acc = 0;
    float facc = 0;
    for (int i = 0; i < 6; i++)
        for (int j = 0; j < 6; j++) {
            acc += dmix(ds[i], ds[j]) * 1e-9;
            facc += fmix(fs[i], fs[j]) * 1e-9f;
        }
    printf("acc=%.6g facc=%.4g\n", acc, (double)facc);
    double nan = 0.0 / 0.0;
    int cmps = 0;
    for (int i = 0; i < 6; i++)
        cmps = cmps * 7 + compare(ds[i], ds[(i + 1) % 6]) + compare(ds[i], nan);
    printf("cmps=%d\n", cmps);
    printf("int=%lld uint=%llu\n", to_int(-12345.75), to_uint(1.8e19));
    printf("from=%.1f %.1f\n", from_uint(18000000000000000000ULL), (double)from_int(-7));
    printf("ftoi=%d %d\n", ftoi(2.99f), ftoi(-2.99f));
    printf("sqrt=%.10f fabs=%.2f floor=%.1f\n", sqrt(2.0), __builtin_fabs(-3.5), floor(-2.5));
    printf("mixed %d %.3f %ld %.3f %s %c\n", 1, 2.5, 3L, (double)4.25f, "five", '6');
    float f = 0.1f;
    double d = f;
    printf("widen=%.12f narrow=%.6f\n", d, (double)(float)(d * 3));
    int bad = (nan == nan) + (nan < 1) + (nan > 1);
    return bad + (int)((long long)(acc * 100) % 50) + ftoi(fs[4] * 10);
}
