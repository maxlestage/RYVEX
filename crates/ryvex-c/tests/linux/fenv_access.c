/* `#pragma STDC FENV_ACCESS ON`: the operations on floats of a function are
   done when the program runs, where they are written, in the rounding mode
   in force there, and raise their exceptions, whether their results are
   used or not; static initializers are computed by the compiler. */
#include <fenv.h>
#include <math.h>
#include <stdio.h>

/* The type of `long` on the target. */
#ifndef LONG
#define LONG long
#endif

#define SHOW(text, x) printf("%s %a\n", text, (double)(x))

static int raised(void) {
    int f = fetestexcept(FE_ALL_EXCEPT);
    feclearexcept(FE_ALL_EXCEPT);
    return !!(f & FE_DIVBYZERO) * 1000 + !!(f & FE_INVALID) * 100 + !!(f & FE_OVERFLOW) * 10 + !!(f & FE_INEXACT);
}

/* The scope of the pragma: this function is before it. */
static double outside(double x) { return x * 2 + 1; }

#pragma STDC FENV_ACCESS ON
static const double third_at_compile_time = 1.0 / 3.0;

__attribute__((noinline)) static double third(void) { return 1.0 / 3.0; }
static inline double sum(double a, double b) { return a + b; }
static float narrowed(void) { return 0.1; }

static void constants(int mode, const char *name) {
    static const double inside = 1.0 / 3.0;
    static float table[2] = {0.1, 1.0f / 3};
    double a = 1.0, b = 3.0;
    int i = 16777217;
    LONG l = (LONG)(~0ull >> (65 - 8 * (int)sizeof(LONG)));
    printf("%s\n", name);
    fesetround(mode);
    double r1 = third(), r2 = a / b, r3 = -1.0 / 3.0, r4 = 0.1 + 0.2, r5 = sum(1e16, 1.0);
    float f1 = 0.1, f2 = i, f3 = narrowed(), f4 = 1.0f / 3.0f;
    double d1 = l;
    int nearest = 10.0 / 4.0 > 2.5 ? 1 : (10.0 / 3.0) * 3.0 == 10.0 ? 2 : 3;
    fesetround(FE_TONEAREST);
    SHOW("1/3", r1);
    SHOW("a/b", r2);
    SHOW("-1/3", r3);
    SHOW("0.1 + 0.2", r4);
    SHOW("sum", r5);
    SHOW("float 0.1", f1);
    SHOW("float of an int", f2);
    SHOW("returned", f3);
    SHOW("float 1/3", f4);
    SHOW("double of a long", d1);
    printf("chosen %d\n", nearest);
    SHOW("static", inside);
    SHOW("static", third_at_compile_time);
    SHOW("static", table[0]);
    SHOW("static", table[1]);
}

/* One value computed in two modes: not merged, not moved. */
static void twice(double a, double b) {
    double down, up;
    fesetround(FE_DOWNWARD);
    down = a / b;
    fesetround(FE_UPWARD);
    up = a / b;
    fesetround(FE_TONEAREST);
    printf("twice %d %d\n", down < up, down < a / b || a / b < up);
}

static void exceptions(double zero, double one, double big) {
    double x;
    volatile double kept, nan;
    float f;
    feclearexcept(FE_ALL_EXCEPT);
    one / zero;
    printf("unused division %d\n", raised());
    1.0 / 0.0;
    printf("constant division %d\n", raised());
    kept = 1.0 / 0.0;
    printf("kept %d\n", raised());
    x = 0.0 / 0.0;
    printf("nan %d\n", raised());
    x = big * big;
    printf("overflow %d\n", raised());
    f = big;
    printf("conversion %d\n", raised());
    x = one + 1e-30;
    printf("inexact %d\n", raised());
    x = one + one;
    printf("exact %d\n", raised());
    x = one / 3;
    feclearexcept(FE_ALL_EXCEPT);
    printf("cleared after %d\n", raised());
    feclearexcept(FE_ALL_EXCEPT);
    x = 1;
    printf("before %d\n", raised());
    x = x / zero;
    printf("loop");
    for (int i = 0; i < 3; i++) {
        x = one / (i - one);
        printf(" %d", raised());
    }
    printf("\n");
    if (one / zero > big) printf("compared %d\n", raised());
    (void)(int)1e300;
    printf("to an integer %d\n", raised() / 100);
    printf("in range %d", (int)(big > 1 ? 2147483647.0 : 0));
    printf(" %d", (int)-2147483648.0);
    printf(" %d\n", raised());
    f = NAN;
    nan = zero / zero;
    printf("a constant NaN and one computed %d\n", raised());
    printf("operators %d %d", x < nan, raised());
    printf(" %d %d", nan >= one, raised());
    printf(" %d %d", nan == one, raised());
    printf(" %d %d", isless(x, nan), raised());
    printf(" %d %d", __builtin_isgreaterequal(one, one), raised());
    printf(" %d %d", islessgreater(nan, one), raised());
    printf(" %d %d\n", islessgreater(zero, one), raised());
    (void)f, (void)kept;
}

/* A compound statement of its own. */
#pragma STDC FENV_ACCESS OFF
static double folded(double x) { return x + 1.0 / 3.0; }

static double partly(void) {
    double r = 0;
    {
#pragma STDC FENV_ACCESS ON
        fesetround(FE_UPWARD);
        r = 1.0 / 3.0;
        fesetround(FE_TONEAREST);
    }
    return r;
}

int main(void) {
    constants(FE_TONEAREST, "nearest");
    constants(FE_UPWARD, "up");
    constants(FE_DOWNWARD, "down");
    constants(FE_TOWARDZERO, "zero");
    twice(1, 3);
    twice(2, 7);
    exceptions(0, 1, 1e300);
    SHOW("partly", partly());
    SHOW("folded", folded(1) + outside(2));
    return 0;
}
