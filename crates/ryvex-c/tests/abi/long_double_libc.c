/* long double with the C library of a target where it is the binary128 of
   IEEE 754, or the 80-bit type of x87, compiled by GCC: printf and its kind read it among variable
   arguments (at even and at odd places, and through a va_list a function
   of the program gives them), strtold gives one, and the functions of
   <math.h> take and give it by value. Every digit is printed: whatever
   compiles the program, the output is the same. */
#include <float.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* printf through a va_list this function makes. */
static void say(const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    vprintf(format, ap);
    va_end(ap);
}

/* The same, with the values read here first: the va_list goes on after
   them. */
static void skip_then_say(int n, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    long double sum = 0;
    for (int i = 0; i < n; i++)
        sum += va_arg(ap, long double);
    printf("%.33Lg: ", sum);
    vprintf(format, ap);
    va_end(ap);
}

static long double through(long double (*f)(long double), long double x) { return f(x); }

int main(void) {
    volatile long double one = 1;
    long double third = one / 3, pi = 3.14159265358979323846264338327950288L;
    printf("%zu %zu %d %d %d %d\n", sizeof(long double), _Alignof(long double), LDBL_MANT_DIG, LDBL_DIG,
           LDBL_MAX_EXP, LDBL_MIN_EXP);
    printf("%.36Lg\n%.36Lg\n%.36Lg\n%.36Lg\n", LDBL_MAX, LDBL_MIN, LDBL_EPSILON, LDBL_TRUE_MIN);
    printf("%Lf %.33Lf %.30Le %La\n", third, pi, pi * 1e1000L, third);
    printf("%d %.33Lg %d %.33Lg %d\n", 1, pi, 2, -third, 3);
    printf("%.33Lg %d %.33Lg %d %.33Lg\n", pi, 4, third, 5, pi * third);
    say("%.36Lg %.36Lg|%d|%.33Lg\n", 1e4000L, 1e-4000L, 7, 0.1L);
    say("%d %.33Lg\n", 8, third * 7);
    skip_then_say(3, "%.33Lg %d %.33Lg\n", pi, third, one, pi / 7, 9, third / 7);
    skip_then_say(1, "%d %.33Lg\n", third, 10, pi * pi);
    char text[128];
    snprintf(text, sizeof text, "%.36Lg", pi);
    char *end;
    long double back = strtold(text, &end);
    printf("%s %d %d\n", text, back == pi, *end == 0);
    long double sum = 0;
    for (int i = 1; i <= 1000; i++)
        sum += one / i;
    printf("%.33Lg\n", sum);
    printf("%.33Lg %.33Lg %.33Lg %.33Lg\n", sqrtl(2 * one), fabsl(-pi), floorl(pi * 100), ldexpl(third, 300));
    printf("%.33Lg %.33Lg %.33Lg\n", fmal(pi, third, one), fmodl(pi * 1000, third), through(sqrtl, 3 * one));
    printf("%.33Lg %.33Lg %d\n", copysignl(pi, -one), nextafterl(one, 2 * one), ilogbl(pi * 1e100L));
    int e;
    long double m = frexpl(pi * 1024, &e);
    printf("%.33Lg %d %ld %lld\n", m, e, lroundl(pi * 1e9L), llrintl(-pi * 1e15L));
    printf("%d %d %d %d\n", isnan(nanl("")) != 0, isinf(HUGE_VALL) != 0, signbit(-third) != 0, isnormal(LDBL_MIN));
    return 0;
}
