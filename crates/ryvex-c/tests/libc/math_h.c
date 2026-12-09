/* <math.h>: every function of C17 the three C libraries have for double
   and float, on ordinary numbers and on the special ones (those for long
   double are in long_double.c). The numbers come from texts, so that
   the functions are called when the program runs. Results that a library
   may round one way or the other are printed with 12 digits. */
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* strtod does not read "inf" and "nan" in every library: an infinity is a
   number too large, and their difference is not a number. */
static double in(const char *text) {
    double large = strtod("1e999", NULL);
    if (strcmp(text, "inf") == 0) return large;
    if (strcmp(text, "-inf") == 0) return -large;
    if (strcmp(text, "nan") == 0) return copysign(large - large, 1.0);
    return strtod(text, NULL);
}

static const char *const samples[] = {"0", "-0.0", "0.3", "0.5", "-0.5", "1",    "1.5",   "-1.5", "2.5",
                                      "-2.5", "3.7", "-3.7", "1e15", "4503599627370497", "-7.5",  "1e300",
                                      "inf",  "-inf", "nan"};
#define SAMPLES ((int)(sizeof samples / sizeof samples[0]))

/* A number as text: the sign of zero is shown, the one of a NaN is not,
   and the infinities are written here (not every printf writes "inf"). */
static const char *show(double v) {
    static char texts[8][40];
    static int next;
    char *to = texts[next++ % 8];
    if (isnan(v)) return "nan";
    if (isinf(v)) return v > 0 ? "inf" : "-inf";
    sprintf(to, "%.12g", v);
    return to;
}

static void whole(const char *name, double (*f)(double)) {
    int i;
    printf("%s:", name);
    for (i = 0; i < SAMPLES; i++) printf(" %s", show(f(in(samples[i]))));
    printf("\n");
}

static void one(const char *name, double (*f)(double), const char *list[], int n) {
    int i;
    printf("%s:", name);
    for (i = 0; i < n; i++) printf(" %s", show(f(in(list[i]))));
    printf("\n");
}

static void classes(void) {
    double values[8];
    float small = (float)in("1e-40");
    int i;
    values[0] = in("0");
    values[1] = in("-0.0");
    values[2] = in("1.5");
    values[3] = in("-1e-310");
    values[4] = in("inf");
    values[5] = in("-inf");
    values[6] = in("nan");
    values[7] = DBL_MAX;
    for (i = 0; i < 8; i++) {
        double v = values[i];
        int c = fpclassify(v);
        printf("%s: %s, finite %d inf %d nan %d normal %d sign %d\n", show(v),
               c == FP_ZERO ? "zero" : c == FP_SUBNORMAL ? "subnormal" : c == FP_NORMAL ? "normal" :
               c == FP_INFINITE ? "infinite" : c == FP_NAN ? "nan" : "?",
               isfinite(v) != 0, isinf(v) != 0, isnan(v) != 0, isnormal(v) != 0, signbit(v) != 0);
    }
    printf("float: %d %d %d %d %d\n", fpclassify(small) == FP_SUBNORMAL, fpclassify(1.0f) == FP_NORMAL,
           isinf((float)in("1e39")) != 0, signbit(-0.0f) != 0, isnan(NAN) != 0);
    printf("ordered: %d %d %d %d %d %d\n", isgreater(in("2"), in("1")), isgreaterequal(in("2"), in("2")),
           isless(in("1"), in("2")), islessequal(in("3"), in("2")), islessgreater(in("1"), in("2")),
           isunordered(in("1"), in("2")));
    printf("with nan: %d %d %d %d %d %d\n", isgreater(in("nan"), in("1")), isgreaterequal(in("2"), in("nan")),
           isless(in("nan"), in("2")), islessequal(in("nan"), in("nan")), islessgreater(in("1"), in("nan")),
           isunordered(in("1"), in("nan")));
    printf("macros: %d %d %d %d %d\n", HUGE_VAL == in("inf"), HUGE_VALF == INFINITY, isinf(HUGE_VALL) != 0,
           isnan(NAN) != 0, sizeof(INFINITY) == sizeof(float));
    printf("pi %.15f, e %.15f, sqrt2 %.15f, ln2 %.15f\n", M_PI, M_E, M_SQRT2, M_LN2);
}

static void rounding(void) {
    int i;
    whole("ceil", ceil);
    whole("floor", floor);
    whole("trunc", trunc);
    whole("round", round);
    whole("rint", rint);
    whole("nearbyint", nearbyint);
    whole("fabs", fabs);
    printf("to integers:");
    for (i = 0; i < 12; i++) {
        double v = in(samples[i]);
        printf(" %ld,%ld,%d,%d", lround(v), lrint(v), (int)llround(v), (int)llrint(v));
    }
    printf("\n");
    printf("large: %d %d\n", llround(in("4611686018427387904.5")) == 4611686018427387904LL,
           llrint(in("-1e18")) == -1000000000000000000LL);
    printf("round of what is below a half: %s %s\n", show(round(in("0.49999999999999994"))),
           show(round(in("-0.49999999999999994"))));
    printf("float: %s %s %s %s %s %s\n", show(roundf(2.5f)), show(truncf(-2.7f)), show(rintf(3.5f)),
           show(ceilf(1.1f)), show(floorf(-1.1f)), show(nearbyintf(-0.4f)));
    printf("float: %ld %ld %d %d %s\n", lroundf(-2.5f), lrintf(2.5f), (int)llroundf(1e9f), (int)llrintf(-1.5f),
           show(fabsf(-1.25f)));
}

static void powers(void) {
    static const char *positive[] = {"0", "1e-300", "0.001", "0.5", "1", "2", "8", "10", "27", "1000", "1e300",
                                     "inf", "nan", "-1", "-8"};
    static const char *small[] = {"0", "-0.0", "1e-20", "-1e-10", "0.001", "0.5", "1", "-0.5", "3", "30", "-30",
                                  "709", "inf", "-inf", "nan"};
    static const char *unit[] = {"0", "-0.0", "1e-10", "0.25", "-0.5", "0.999", "1", "-1", "2", "nan"};
    one("sqrt", sqrt, positive, 15);
    one("cbrt", cbrt, positive, 15);
    one("log", log, positive, 13);
    one("log2", log2, positive, 13);
    one("log10", log10, positive, 13);
    one("log1p", log1p, small, 15);
    one("exp", exp, small, 15);
    one("exp2", exp2, small, 15);
    one("expm1", expm1, small, 15);
    one("sinh", sinh, small, 11);
    one("cosh", cosh, small, 11);
    one("tanh", tanh, small, 15);
    one("asinh", asinh, small, 15);
    one("acosh", acosh, positive, 13);
    one("atanh", atanh, unit, 10);
    one("sin", sin, small, 11);
    one("cos", cos, small, 11);
    one("tan", tan, small, 9);
    one("asin", asin, unit, 10);
    one("acos", acos, unit, 10);
    one("atan", atan, small, 15);
    one("logb", logb, positive, 13);
    printf("exact: %d %d %d %d\n", log2(in("1024")) == 10, log2(in("0.125")) == -3, exp2(in("10")) == 1024,
           sqrt(in("1e100")) == in("1e50"));
    printf("pow: %s %s %s %s %s %s %s\n", show(pow(in("2"), in("10"))), show(pow(in("2"), in("0.5"))),
           show(pow(in("-8"), in("3"))), show(pow(in("10"), in("-2"))), show(pow(in("0"), in("0"))),
           show(pow(in("-1"), in("0.5"))), show(pow(in("2"), in("inf"))));
    printf("atan2: %s %s %s %s %s\n", show(atan2(in("1"), in("1"))), show(atan2(in("-1"), in("-1"))),
           show(atan2(in("0"), in("-1"))), show(atan2(in("-0.0"), in("-1"))), show(atan2(in("1"), in("0"))));
    printf("hypot: %s %s %s %s\n", show(hypot(in("3"), in("4"))), show(hypot(in("1e200"), in("1e200"))),
           show(hypot(in("inf"), in("nan"))), show(hypot(in("-5"), in("12"))));
    printf("float: %s %s %s %s %s %s\n", show(sqrtf(2.0f)), show(cbrtf(27.0f)), show(powf(2.0f, 0.5f)),
           show(expf(1.0f)), show(logf(10.0f)), show(hypotf(3.0f, 4.0f)));
    printf("float: %s %s %s %s %s %s\n", show(sinf(1.0f)), show(cosf(1.0f)), show(atan2f(1.0f, 2.0f)),
           show(log2f(8.0f)), show(exp2f(-1.0f)), show(log1pf(1.0f)));
}

static void parts(void) {
    double whole_part, m;
    float fwhole;
    int e, q;
    m = frexp(in("48"), &e);
    printf("frexp: %s %d", show(m), e);
    m = frexp(in("-0.1"), &e);
    printf(", %s %d", show(m), e);
    m = frexp(in("0"), &e);
    printf(", %s %d\n", show(m), e);
    printf("ldexp: %s %s %s, scalbn: %s %s\n", show(ldexp(in("0.75"), 6)), show(ldexp(in("1"), -1074)),
           show(ldexp(in("1"), 2000)), show(scalbn(in("3"), -1)), show(scalbln(in("1"), 10L)));
    m = modf(in("-3.75"), &whole_part);
    printf("modf: %s %s", show(whole_part), show(m));
    m = modf(in("inf"), &whole_part);
    printf(", %s %s", show(whole_part), show(m));
    m = modff(2.5f, &fwhole);
    printf(", %s %s\n", show(fwhole), show(m));
    printf("ilogb: %d %d %d %d %d %d\n", ilogb(in("1")), ilogb(in("1000")), ilogb(in("0.1")), ilogb(in("1e-310")),
           ilogb(in("0")) == FP_ILOGB0, ilogb(in("nan")) == FP_ILOGBNAN);
    printf("ilogb: %d %d\n", ilogb(in("inf")) == INT_MAX, ilogbf(0.5f));
    printf("fmod: %s %s %s %s %s\n", show(fmod(in("7.5"), in("2"))), show(fmod(in("-7.5"), in("2"))),
           show(fmod(in("7.5"), in("-2"))), show(fmod(in("1"), in("0"))), show(fmod(in("5"), in("inf"))));
    printf("remainder: %s %s %s %s %s %s %s\n", show(remainder(in("7.5"), in("2"))),
           show(remainder(in("-7.5"), in("2"))), show(remainder(in("5"), in("2"))), show(remainder(in("7"), in("2"))),
           show(remainder(in("1"), in("0"))), show(remainder(in("5"), in("inf"))),
           show(remainder(in("1e300"), in("3"))));
    printf("remainder: %s %s %s\n", show(remainder(in("-6"), in("3"))), show(remainder(in("0.3"), in("0.1"))),
           show(remainder(in("1.7e308"), in("1.6e308"))));
    m = remquo(in("29"), in("3"), &q);
    printf("remquo: %s %d", show(m), q);
    m = remquo(in("-11"), in("4"), &q);
    printf(", %s %d", show(m), q);
    m = remquo(in("10"), in("-4"), &q);
    printf(", %s %d", show(m), q);
    m = remquo(in("2"), in("5"), &q);
    printf(", %s %d\n", show(m), q);
    printf("copysign: %s %s %s %s\n", show(copysign(in("3"), in("-0.0"))), show(copysign(in("-3"), in("2"))),
           show(copysign(in("0"), in("-1"))), show(copysignf(1.5f, -2.0f)));
    printf("fmax: %s %s %s, fmin: %s %s %s\n", show(fmax(in("1"), in("2"))), show(fmax(in("nan"), in("2"))),
           show(fmax(in("-inf"), in("-1"))), show(fmin(in("1"), in("2"))), show(fmin(in("1"), in("nan"))),
           show(fminf(-1.0f, 3.0f)));
    printf("fdim: %s %s %s %s\n", show(fdim(in("5"), in("3"))), show(fdim(in("3"), in("5"))),
           show(fdim(in("nan"), in("1"))), show(fdimf(2.5f, 1.0f)));
    printf("nextafter: %d %d %d %d %d\n", nextafter(in("1"), in("2")) == 1 + DBL_EPSILON,
           nextafter(in("1"), in("0")) == 1 - DBL_EPSILON / 2, nextafter(in("0"), in("1")) == in("4.9406564584124654e-324"),
           nextafter(in("5"), in("5")) == 5, nextafter(DBL_MAX, in("inf")) == in("inf"));
    printf("nextafterf: %d %d %d %d\n", nextafterf(1.0f, 2.0f) == 1 + FLT_EPSILON,
           nextafterf(1.0f, 0.0f) == 1 - FLT_EPSILON / 2, nextafterf(0.0f, -1.0f) < 0, nextafterf(-1.0f, -2.0f) < -1.0f);
    printf("nan: %d %d\n", isnan(nan("")) != 0, isnan(nanf("")) != 0);
}

int main(void) {
    classes();
    rounding();
    powers();
    parts();
    return 0;
}
