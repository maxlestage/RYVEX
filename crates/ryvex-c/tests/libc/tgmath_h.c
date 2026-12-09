/* <tgmath.h>: the function of the type of the argument. */
#include <stdio.h>
#include <tgmath.h>

#define KIND(e) (sizeof(e) == sizeof(float) ? "float" : "double")

int main(void) {
    float f = 2.0f;
    double d = 2.0;
    int i = 2;
    printf("%s %s %s\n", KIND(sqrt(f)), KIND(sqrt(d)), KIND(sqrt(i)));
    printf("%s %s %s %s\n", KIND(pow(f, f)), KIND(pow(f, d)), KIND(pow(f, i)), KIND(pow(i, i)));
    printf("%s %s %s\n", KIND(fabs(f)), KIND(floor(f)), KIND(ldexp(f, 3)));
    printf("%s %s\n", KIND(fmax(f, 1.0f)), KIND(fmax(f, 1.0)));
    printf("%.9g %.17g\n", (double)sqrt(f), sqrt(d));
    printf("%g %g %g %g\n", (double)pow(f, 10), pow(i, 10), (double)fabs(-f), ceil(2.5));
    printf("%g %g %g\n", (double)round(2.5f), trunc(-2.7), (double)copysign(f, -1.0f));
    printf("%d %ld %g\n", ilogb(8.0f), lround(2.5), (double)hypot(3.0f, 4.0f));
    return 0;
}
