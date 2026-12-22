/* <tgmath.h>: the function of the type of the arguments, of float, double
   and long double, an integer taken for a double, and the values the
   functions give. */
#include <stdio.h>
#include <tgmath.h>

#define KIND(e) _Generic((e), float: 'f', double: 'd', long double: 'l', int: 'i', long: 'g', long long: 'q', default: '?')
#define ONE(name, x) \
    do { \
        printf("%s %c%c%c%c %.6f %.6f %.6f %.6f\n", #name, KIND(name(f)), KIND(name(d)), KIND(name(l)), KIND(name(i)), \
               (double)name((float)(x)), (double)name((double)(x)), (double)name((long double)(x)), (double)name(i)); \
    } while (0)
#define TWO(name) \
    do { \
        printf("%s %c%c%c%c%c%c %.6f %.6f %.6f\n", #name, KIND(name(f, f)), KIND(name(f, d)), KIND(name(d, l)), \
               KIND(name(f, i)), KIND(name(i, i)), KIND(name(l, f)), (double)name(f, i), (double)name(d, f), \
               (double)name(l, d)); \
    } while (0)

int main(void) {
    float f = 1.25f;
    double d = 2.5;
    long double l = 3.75L;
    int i = 2, e = 0;

    ONE(acos, 0.5 * (f > 1));
    ONE(asin, 0.5);
    ONE(atan, 0.5);
    ONE(cos, 0.5);
    ONE(sin, 0.5);
    ONE(tan, 0.5);
    ONE(acosh, 1.5);
    ONE(asinh, 0.5);
    ONE(cosh, 0.5);
    ONE(sinh, 0.5);
    ONE(tanh, 0.5);
    ONE(exp, 0.5);
    ONE(log, 0.5);
    ONE(sqrt, 0.5);
    ONE(fabs, -0.5);
    ONE(cbrt, 27);
    ONE(ceil, 1.5);
    ONE(floor, -1.5);
    ONE(exp2, 3);
    ONE(expm1, 0.5);
    ONE(ilogb, 20);
    ONE(llrint, 2.5);
    ONE(llround, 2.5);
    ONE(log10, 1000);
    ONE(log1p, 0.5);
    ONE(log2, 8);
    ONE(logb, 20);
    ONE(lrint, -2.5);
    ONE(lround, -2.5);
    ONE(nearbyint, 2.5);
    ONE(rint, 3.5);
    ONE(round, 2.5);
    ONE(trunc, -2.5);
    TWO(atan2);
    TWO(copysign);
    TWO(fdim);
    TWO(fmax);
    TWO(fmin);
    TWO(fmod);
    TWO(hypot);
    TWO(nextafter);
    TWO(pow);
    TWO(remainder);
#ifndef _WIN32
    ONE(erf, 0.5);
    ONE(erfc, 0.5);
    ONE(lgamma, 3.5);
    ONE(tgamma, 3.5);
    printf("fma %c%c%c %.6f\n", KIND(fma(f, f, f)), KIND(fma(f, i, f)), KIND(fma(f, d, l)), (double)fma(f, d, l));
#endif
    printf("ldexp %c%c %.6f\n", KIND(ldexp(f, 3)), KIND(ldexp(l, 3)), (double)ldexp(f, 3));
    printf("scalbn %c%c %.6f\n", KIND(scalbn(d, 3)), KIND(scalbln(l, 3L)), (double)scalbn(d, 3));
    double m = (double)frexp(10.0f, &e);
    printf("frexp %c %.6f %d\n", KIND(frexp(f, &e)), m, e);
    m = (double)remquo(10.0f, 3.0f, &e);
    printf("remquo %c%c %.6f %d\n", KIND(remquo(f, f, &e)), KIND(remquo(f, l, &e)), m, e & 7);
    /* One evaluation of each argument, and calls inside calls. */
    int n = 0;
    double p = pow((double)++n, 2) + sqrt((float)++n);
    printf("%d %.6f %c\n", n, p, KIND(sqrt(fabs(cos(sin(f))))));
    return 0;
}
