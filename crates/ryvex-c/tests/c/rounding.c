/* The roundings of <math.h>, the signs of floats, fmin and fmax, on the
   edge values: NaN, the zeros, the halves, the largest numbers with a
   fraction, the huge ones, the infinities. Each result is shown by its
   bits (a NaN as "nan"; the NaN of the tables is positive; fmin and fmax
   of two zeros, either of which C allows, as "zero"). The prototypes are
   those of <math.h>; needs no C library, the compiler computes them. */
#include "free.h"

double floor(double);
double ceil(double);
double trunc(double);
double rint(double);
double nearbyint(double);
double round(double);
double roundeven(double);
double copysign(double, double);
double fabs(double);
double fmin(double, double);
double fmax(double, double);
float floorf(float);
float ceilf(float);
float truncf(float);
float rintf(float);
float nearbyintf(float);
float roundf(float);
float roundevenf(float);
float copysignf(float, float);
float fabsf(float);
float fminf(float, float);
float fmaxf(float, float);

static double f64s[] = {
    0.0, -0.0, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5, 0.49999999999999994, -0.49999999999999994,
    1.0, -1.0, 2.7, -2.7, 3.5, -3.5, 4503599627370495.5, -4503599627370495.5, 4503599627370496.0,
    9007199254740993.0, 2251799813685247.5, -2251799813685248.5, 1e300, -1e300, 4.9e-324, -4.9e-324,
    2.2250738585072014e-308, 1.0 / 0.0, -1.0 / 0.0, __builtin_nan(""), 123456.75, -0.75,
};

static float f32s[] = {
    0.0f, -0.0f, 0.5f, -0.5f, 1.5f, -1.5f, 2.5f, -2.5f, 0.49999997f, -0.49999997f,
    1.0f, -1.0f, 2.7f, -2.7f, 3.5f, -3.5f, 8388607.5f, -8388607.5f, 8388608.0f,
    16777217.0f, 4194303.5f, -4194304.5f, 3.4e38f, -3.4e38f, 1.4e-45f, -1.4e-45f,
    1.17549435e-38f, 1.0f / 0.0f, -1.0f / 0.0f, __builtin_nanf(""), 1234.75f, -0.75f,
};

#define N (int)(sizeof f64s / sizeof f64s[0])

static void put_bits(unsigned long long v, int digits) {
    const char *hex = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; i--) put_char(hex[(v >> (4 * i)) & 15]);
}

static void show64(double x) {
    union { double d; unsigned long long u; } b = { x };
    put_char(' ');
    if (x != x) put_str("nan");
    else put_bits(b.u, 16);
}

static void show32(float x) {
    union { float f; unsigned u; } b = { x };
    put_char(' ');
    if (x != x) put_str("nan");
    else put_bits(b.u, 8);
}

int main(void) {
    for (int i = 0; i < N; i++) {
        double x = f64s[i], y = f64s[(i + 5) % N];
        put_long(i);
        put_str(" d");
        show64(floor(x));
        show64(ceil(x));
        show64(trunc(x));
        show64(rint(x));
        show64(nearbyint(x));
        show64(round(x));
        show64(roundeven(x));
        show64(fabs(x));
        show64(copysign(x, y));
        show64(copysign(1.0, x));
        show64(__builtin_floor(x));
        if (x == 0 && y == 0) {
            put_str(" zero zero");
        } else {
            show64(fmin(x, y));
            show64(fmax(y, x));
        }
        put_char('\n');
    }
    for (int i = 0; i < N; i++) {
        float x = f32s[i], y = f32s[(i + 7) % N];
        put_long(i);
        put_str(" f");
        show32(floorf(x));
        show32(ceilf(x));
        show32(truncf(x));
        show32(rintf(x));
        show32(nearbyintf(x));
        show32(roundf(x));
        show32(roundevenf(x));
        show32(fabsf(x));
        show32(copysignf(x, y));
        show32(copysignf(2.0f, x));
        show32(__builtin_copysignf(x, -1.0f));
        if (x == 0 && y == 0) {
            put_str(" zero zero");
        } else {
            show32(fminf(y, x));
            show32(fmaxf(x, y));
        }
        put_char('\n');
    }
    /* In loops, where the optimizer may keep them out of the way. */
    double sum = 0;
    float sumf = 0;
    for (int i = 0; i < N; i++) {
        double x = f64s[i];
        float y = f32s[i];
        if (x - x == 0) sum += floor(x) + 2 * ceil(x) + 3 * trunc(x) + 4 * rint(x) + 5 * round(x);
        if (y < 1e30f && y > -1e30f) sumf += floorf(y) + 2 * ceilf(y) + 3 * truncf(y) + 4 * nearbyintf(y) + 5 * roundevenf(y);
    }
    put_str("sums");
    show64(sum);
    show32(sumf);
    put_char('\n');
    put_str("constants");
    show64(ceil(-0.5));
    show64(floor(-0.0));
    show64(round(-0.4));
    show64(roundeven(-2.5));
    show32(truncf(-0.9f));
    show32(rintf(3.5f));
    put_char('\n');
    flush();
    return 0;
}
