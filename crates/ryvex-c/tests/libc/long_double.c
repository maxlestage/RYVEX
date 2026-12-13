/* long double: the functions of <math.h>, <stdlib.h> and <wchar.h> for it,
   and printf. It is double for RYVEX on Windows and macOS, and the binary128
   of IEEE 754 on Linux on RISC-V 64, LoongArch64, MIPS64 and SPARC64 (where
   tests/cross.rs runs this program, and on s390x and little-endian
   PowerPC64, whose C library takes the double then). Not for the other
   Linux targets, whose C library has a type RYVEX does not have. */
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static const char *show(long double v) {
    static char texts[8][40];
    static int next;
    char *to = texts[next++ % 8];
    sprintf(to, "%.12g", (double)v);
    return to;
}

int main(void) {
    long double x = strtold("2", NULL), whole;
    char *end;
    int e, q;
    printf("%s %s %s %s %s %s\n", show(sqrtl(x)), show(powl(x, 10.0L)), show(fabsl(-x)), show(floorl(x + 0.5L)),
           show(ceill(x + 0.5L)), show(cbrtl(8.0L)));
    printf("%s %s %s %s %s %s\n", show(roundl(x + 0.5L)), show(truncl(-x - 0.5L)), show(rintl(x + 0.5L)),
           show(nearbyintl(x + 1.5L)), show(fmodl(7.0L, x)), show(remainderl(7.0L, x)));
    printf("%s %s %s %s %s %s\n", show(expl(x)), show(exp2l(x)), show(expm1l(x)), show(logl(x)), show(log2l(x)),
           show(log10l(x)));
    printf("%s %s %s %s %s %s\n", show(log1pl(x)), show(sinl(x)), show(cosl(x)), show(tanl(x)), show(atanl(x)),
           show(atan2l(x, x)));
    printf("%s %s %s %s %s %s\n", show(asinl(0.5L)), show(acosl(0.5L)), show(sinhl(x)), show(coshl(x)),
           show(tanhl(x)), show(hypotl(3.0L, 4.0L)));
    printf("%s %s %s %s %s %s\n", show(asinhl(x)), show(acoshl(x)), show(atanhl(0.5L)), show(logbl(x)),
           show(copysignl(x, -1.0L)), show(fdiml(x, 1.0L)));
    printf("%s %s %s %s %s\n", show(ldexpl(x, 3)), show(scalbnl(x, -1)), show(scalblnl(x, 2L)), show(frexpl(x, &e)),
           show(modfl(x + 0.25L, &whole)));
    printf("%d %s %ld %ld %d %d %d\n", e, show(whole), lroundl(x + 0.5L), lrintl(x + 0.5L), (int)llroundl(-x - 0.5L),
           (int)llrintl(-x - 0.5L), ilogbl(x));
    printf("%s %s %s", show(fmaxl(x, 3.0L)), show(fminl(x, 3.0L)), show(remquol(7.0L, x, &q)));
    printf(" %d %d\n", q, isnan(nanl("")) != 0);
    printf("%d %d %d\n", nextafterl(1.0L, x) > 1.0L, nexttowardl(1.0L, 0.0L) < 1.0L,
           nexttoward(1.0, x) == 1 + DBL_EPSILON);
    printf("%d %d\n", nexttowardf(1.0f, 0.0L) == 1 - FLT_EPSILON / 2, nexttowardf(1.0f, 1.0L) == 1.0f);
    printf("%s", show(strtold("  -0.125e1 rest", &end)));
    printf(" [%s] %s\n", end, show(wcstold(L"3.5", NULL)));
    printf("[%Lf] [%.3Le] [%Lg] [%10.2Lf]\n", x, x * 1000, x / 8, -x);
    printf("%d %d\n", isinf(HUGE_VALL) != 0, sizeof(long double) >= sizeof(double));
    return 0;
}
