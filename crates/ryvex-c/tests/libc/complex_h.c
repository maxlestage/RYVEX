/* <complex.h>: the arithmetic of complex numbers, the functions every
   library here has, and <tgmath.h> on them. */
#include <complex.h>
#include <math.h>
#include <stdio.h>
#include <tgmath.h>

/* A zero has its sign, an infinity and a NaN their names. */
static void part(double x) {
    if (isnan(x)) printf(" nan");
    else if (isinf(x)) printf(x < 0 ? " -inf" : " inf");
    else if (fabs(x) < 1e-9) printf(signbit(x) ? " -0" : " 0");
    else printf(" %.6g", x);
}

static void show(const char *name, double _Complex z) {
    printf("%s", name);
    part(__real__ z);
    part(__imag__ z);
    printf("\n");
}

static double _Complex times(double _Complex a, double _Complex b) { return a * b; }
static double _Complex over(double _Complex a, double _Complex b) { return a / b; }
static float _Complex timesf(float _Complex a, float _Complex b) { return a * b; }
static float _Complex overf(float _Complex a, float _Complex b) { return a / b; }
static long double _Complex timesl(long double _Complex a, long double _Complex b) { return a * b; }
static long double _Complex overl(long double _Complex a, long double _Complex b) { return a / b; }

static double _Complex at(double re, double im) { return __builtin_complex(re, im); }
#define ATF(re, im) __builtin_complex((float)(re), (float)(im))
#define ATL(re, im) __builtin_complex((long double)(re), (long double)(im))

int main(void) {
    double inf = HUGE_VAL, none = inf - inf;
    show("I * I", I * I);
    show("sum", (1 + 2 * I) + (3 - 5 * I));
    show("product", times(1 + 2 * I, 3 - 5 * I));
    show("quotient", over(1 + 2 * I, 3 - 4 * I));
    show("productf", timesf(1 + 2 * I, 3 - 5 * I));
    show("quotientf", overf(1 + 2 * I, 3 - 4 * I));
    show("productl", timesl(1 + 2 * I, 3 - 5 * I));
    show("quotientl", overl(1 + 2 * I, 3 - 4 * I));
    /* An infinity times a number is one, though its parts are NaN. */
    show("infinite product", times(at(inf, inf), at(2, 1)));
    show("infinite product", times(at(inf, none), at(1, 0)));
    show("infinite productf", timesf(ATF(inf, none), ATF(1, 1)));
    show("infinite productl", timesl(ATL(none, inf), ATL(1, 1)));
    show("large product", times(at(1e200, 1e200), at(1e200, 1e200)));
    show("over zero", over(at(1, 1), at(0, 0)));
    show("over infinity", over(at(1, 1), at(inf, 1)));
    show("infinity over", over(at(inf, 1), at(1, 1)));
    show("infinity overf", overf(ATF(inf, 1), ATF(1, 1)));
    show("nan", over(at(none, 1), at(1, 1)));
    /* The squares of these parts are out of range. */
    show("large quotient", over(at(1e300, 1e300), at(1e300, -1e300)));
    show("small quotient", over(at(1e-300, 1e-300), at(1e-300, -1e-300)));
    show("large quotientf", overf(ATF(1e37f, 1e37f), ATF(1e37f, -1e37f)));
    printf("%d %d %d\n", 1 + 0 * I == 1, 2 * I != 2, !(0 * I));

    double _Complex z = 3 - 4 * I;
    printf("%g %g %.6f %g %g\n", cabs(z), creal(z), carg(z), cimag(z), (double)cabsf((float _Complex)z));
    show("conj", conj(z));
    show("cproj", cproj(z));
    show("cproj", cproj(at(-inf, -2)));
    show("cexp", cexp(at(1, 2)));
    show("cexp", cexp(at(0, 0)));
    show("clog", clog(z));
    show("clog", clog(at(-1, -0.0)));
    show("csqrt", csqrt(z));
    show("csqrt", csqrt(at(-4, 0)));
    show("csqrt", csqrt(at(-4, -0.0)));
    show("csqrt", csqrt(at(1e308, 1e308)));
    show("csqrt", csqrt(at(1, inf)));
    show("cpow", cpow(z, 2));
    show("cpow", cpow(I, I));
    show("csqrtf", csqrtf((float _Complex)z));
    show("cexpl", cexpl(ATL(1, 2)));
    show("conjl", conjl(ATL(1, 2)));

    float _Complex f = 3 - 4 * I;
    printf("%d %d %d %d\n", (int)sizeof sqrt(f), (int)sizeof exp(z), (int)sizeof fabs(f), (int)sizeof log(2.0f));
    show("sqrt", sqrt(z));
    show("exp", exp(f * 0));
    show("pow", pow(2, 1 + 0 * I));
    printf("%g %g %g\n", (double)fabs(f), (double)creal(f), (double)cimag(2.5));
    return 0;
}
