/* Floats, doubles and conversions. */
#include <stdio.h>

float half(float x) { return x / 2; }
double avg(double a, double b, double c) { return (a + b + c) / 3; }
double mix(int a, float b, double c, long d, float e) { return a + b + c + d + e; }

int main(void) {
    float f = 1.5f;
    double d = 2.25;
    long double ld = 3.125L;
    printf("%f %f %f\n", f, d, (double)ld);
    printf("%.3f %.3f\n", half(3.0f), avg(1, 2, 4));
    printf("%.4f\n", mix(1, 2.5f, 3.25, 4, 0.125f));
    f = 16777217;
    printf("f %.1f\n", f);
    d = 1e300;
    d *= 10;
    printf("big %g\n", d * 1e10);
    printf("conv %d %d %u %ld\n", (int)3.99, (int)-3.99, (unsigned)3e9, (long)-1e15);
    printf("i2f %f %f\n", (double)123456789, (float)-42);
    unsigned long ul = 18446744073709551615UL;
    printf("u2f %.0f\n", (double)ul);
    unsigned u = 4000000000u;
    printf("u32f %.1f\n", (double)u);
    double z = 0.0;
    printf("cmp %d %d %d %d\n", 0.1 + 0.2 == 0.3, 1.0 < 2.0, -0.0 == 0.0, z != z);
    float g = 0.1f;
    double gd = g;
    printf("widen %.10f\n", gd);
    printf("narrow %.10f\n", (float)0.1);
    int n = 7;
    double r = n / 2;
    double r2 = n / 2.0;
    printf("int div %f %f\n", r, r2);
    float acc = 0;
    for (int i = 1; i <= 10; i++) acc += 1.0f / i;
    printf("harmonic %.6f\n", acc);
    double x = 2;
    x++;
    x *= 1.5;
    x -= 0.5;
    x /= 2;
    printf("x %f\n", x);
    printf("neg %f %f\n", -x, -(-x));
    printf("ternary %f\n", n > 3 ? 1.5 : 2);
    char c = 65.7;
    printf("char %d\n", c);
    _Bool b = 0.5;
    printf("bool %d\n", b);
    printf("hex %a\n", 1.0);
    printf("exp %e %.2e\n", 12345.678, 0.000123);
    return (int)(acc * 10);
}
