/* <fenv.h>: the rounding of the processor and the exceptions raised. The
   numbers come from texts and the results go to a function of the library,
   so that the operations are computed when the program runs. */
#include <fenv.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static double in(const char *text) {
    return strtod(text, NULL);
}

/* Uses a result: a call the compiler knows nothing of. */
static char sink[64];
static void use(double v) {
    sprintf(sink, "%d", v > 1);
}

static const char *raised(void) {
    static char text[8];
    int n = 0;
    if (fetestexcept(FE_INVALID)) text[n++] = 'i';
    if (fetestexcept(FE_DIVBYZERO)) text[n++] = 'z';
    if (fetestexcept(FE_OVERFLOW)) text[n++] = 'o';
    if (fetestexcept(FE_UNDERFLOW)) text[n++] = 'u';
    if (n == 0) text[n++] = '-';
    text[n] = 0;
    return text;
}

static void rounding(int mode, const char *name) {
    double third, minus_third, r[4];
    int ok = fesetround(mode);
    third = in("1") / in("3");
    minus_third = in("-1") / in("3");
    r[0] = rint(in("2.5"));
    r[1] = rint(in("-2.5"));
    r[2] = rint(in("0.3"));
    r[3] = rint(in("-0.3"));
    printf("%s: set %d, read back %d", name, ok, fegetround() == mode);
    fesetround(FE_TONEAREST);
    printf(", 1/3 %s, -1/3 %s", third > 0.33333333333333331 ? "up" : "down",
           minus_third < -0.33333333333333331 ? "down" : "up");
    printf(", rint %g %g %g %g\n", r[0], r[1], r[2], r[3]);
}

int main(void) {
    fenv_t env;
    fexcept_t flags;
    printf("at the start: nearest %d, raised %s\n", fegetround() == FE_TONEAREST, raised());
    rounding(FE_TONEAREST, "to nearest");
    rounding(FE_UPWARD, "upward");
    rounding(FE_DOWNWARD, "downward");
    rounding(FE_TOWARDZERO, "toward zero");
    printf("no such rounding: %d, still nearest %d\n", fesetround(-1) != 0, fegetround() == FE_TONEAREST);

    feclearexcept(FE_ALL_EXCEPT);
    use(in("1") / in("0"));
    printf("1/0: %s\n", raised());
    use(in("0") / in("0"));
    printf("0/0: %s\n", raised());
    feclearexcept(FE_DIVBYZERO);
    printf("one cleared: %s\n", raised());
    feclearexcept(FE_ALL_EXCEPT);
    use(in("1e300") * in("1e300"));
    printf("overflow: %s, inexact %d\n", raised(), fetestexcept(FE_INEXACT) != 0);
    feclearexcept(FE_ALL_EXCEPT);
    use(in("1e-300") * in("1e-300"));
    printf("underflow: %s\n", raised());
    feclearexcept(FE_ALL_EXCEPT);
    use(in("1") / in("3"));
    printf("inexact: %d, the others: %s\n", fetestexcept(FE_INEXACT) != 0, raised());
    feclearexcept(FE_ALL_EXCEPT);
    use(in("1") / in("4"));
    printf("exact: %d\n", fetestexcept(FE_ALL_EXCEPT) == 0);

    printf("raise: %d", feraiseexcept(FE_INVALID | FE_DIVBYZERO));
    printf(", %s, both %d\n", raised(), fetestexcept(FE_INVALID | FE_DIVBYZERO) == (FE_INVALID | FE_DIVBYZERO));
    fegetexceptflag(&flags, FE_ALL_EXCEPT);
    feclearexcept(FE_ALL_EXCEPT);
    printf("kept, then cleared: %s\n", raised());
    fesetexceptflag(&flags, FE_INVALID);
    printf("one put back: %s\n", raised());
    feclearexcept(FE_ALL_EXCEPT);
    feraiseexcept(FE_OVERFLOW);
    printf("raised: %s\n", raised());

    feclearexcept(FE_ALL_EXCEPT);
    fesetround(FE_UPWARD);
    fegetenv(&env);
    fesetround(FE_DOWNWARD);
    feraiseexcept(FE_DIVBYZERO);
    fesetenv(&env);
    printf("environment put back: upward %d, raised %s\n", fegetround() == FE_UPWARD, raised());
    feholdexcept(&env);
    use(in("1") / in("0"));
    printf("held: %s", raised());
    feclearexcept(FE_DIVBYZERO);
    feraiseexcept(FE_INVALID);
    feupdateenv(&env);
    printf(", updated: %s, upward %d\n", raised(), fegetround() == FE_UPWARD);
    fesetenv(FE_DFL_ENV);
    printf("default: nearest %d, raised %s\n", fegetround() == FE_TONEAREST, raised());
    printf("macros apart: %d\n", (FE_INVALID & FE_DIVBYZERO) == 0 && (FE_OVERFLOW & FE_UNDERFLOW) == 0 &&
                                     (FE_INEXACT & (FE_INVALID | FE_DIVBYZERO | FE_OVERFLOW | FE_UNDERFLOW)) == 0 &&
                                     FE_ALL_EXCEPT != 0 && FE_UPWARD != FE_DOWNWARD);
    return 0;
}
