/* The math library, linked with -lm, and float conversions around it. */
#include <stdio.h>
#include <math.h>
#include <float.h>

static double newton_sqrt(double x) {
    double g = x / 2;
    for (int i = 0; i < 30; i++) g = (g + x / g) / 2;
    return g;
}

int main(void) {
    printf("%.6f %.6f %.6f\n", sqrt(2.0), sin(1.0), cos(1.0));
    printf("%.6f %.6f %.6f\n", tan(0.5), atan2(1.0, -1.0), exp(1.5));
    printf("%.6f %.6f %.6f\n", log(10.0), log10(1000.0), pow(2.0, 0.5));
    printf("%.1f %.1f %.1f %.1f\n", floor(-2.5), ceil(-2.5), round(2.5), trunc(-2.7));
    printf("%.4f %.4f\n", fmod(10.5, 3.0), fabs(-7.25));
    printf("%.6f %.6f\n", newton_sqrt(10.0), hypot(3.0, 4.0));
    float f = sqrtf(2.0f);
    printf("%.5f %.5f\n", (double)f, (double)sinf(0.5f));
    printf("nan %d inf %d finite %d\n", isnan(NAN) != 0, isinf(INFINITY) != 0, isfinite(1.0) != 0);
    printf("eps %g max %g\n", DBL_EPSILON, FLT_MAX);
    double pi = acos(-1.0);
    double s = 0;
    for (int k = 1; k <= 1000; k++) s += 1.0 / ((double)k * k);
    printf("basel %.6f %.6f\n", s, pi * pi / 6);
    int ex;
    double m = frexp(48.0, &ex);
    printf("frexp %.3f %d ldexp %.1f\n", m, ex, ldexp(0.75, 4));
    double ip;
    double fp = modf(-3.75, &ip);
    printf("modf %.2f %.2f\n", ip, fp);
    long rounded = lround(-2.5);
    printf("lround %ld\n", rounded);
    printf("cbrt %.4f\n", cbrt(27.0));
    return (int)(sqrt(144.0));
}
