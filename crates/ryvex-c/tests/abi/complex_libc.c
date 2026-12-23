/* The arithmetic of _Complex numbers with the C library of the target: the
   operations of Annex G on every pair of a table of values, infinities, NaNs
   and signed zeros among them, the conversions, the parts, the operators
   that write, the constants computed in the compiler against the same
   computed when the program runs, and <complex.h> and <tgmath.h>. */
#include <complex.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <tgmath.h>

/* The header of glibc gives these to GCC alone, not to clang. */
#ifndef CMPLX
#define CMPLX(x, y) __builtin_complex((double)(x), (double)(y))
#define CMPLXF(x, y) __builtin_complex((float)(x), (float)(y))
#define CMPLXL(x, y) __builtin_complex((long double)(x), (long double)(y))
#endif

/* A NaN has no sign nor payload here: C gives it none. */
static void put(long double x) {
    if (isnan(x)) printf(" nan");
    else printf(" %La", x);
}
static void put_double(double x) {
    if (isnan(x)) printf(" nan");
    else printf(" %a", x);
}

static const char *kind_of(int k) { return k == 1 ? "float" : k == 2 ? "double" : k == 3 ? "long double" : "other"; }
#define KIND(e) _Generic((e), float _Complex: 1, double _Complex: 2, long double _Complex: 3, default: 0)

#define SHOW_double(z) (put_double(__real__(z)), put_double(__imag__(z)), printf(";"))
#define SHOW_wide(z) (put(__real__(z)), put(__imag__(z)), printf(";"))

/* The operations on numbers of one floating type, `volatile` so that the
   compiler computes nothing itself. */
#define OPERATIONS(name, type, show, values) \
    static void name(void) { \
        static const type table[] = values; \
        enum { N = sizeof table / sizeof table[0] }; \
        for (int i = 0; i < N * N; i++) \
            for (int j = 0; j < N * N; j += i % 3 + 1) { \
                volatile type _Complex x = __builtin_complex(table[i / N], table[i % N]); \
                volatile type _Complex y = __builtin_complex(table[j / N], table[j % N]); \
                volatile type r = table[j / N]; \
                printf(#name " %d %d:", i, j); \
                show(x + y); show(x - y); show(x * y); show(x / y); \
                show(x + r); show(r - x); show(x * r); show(r * x); show(x / r); show(r / x); \
                printf(" %d%d%d%d%d", x == y, x != y, x == r, r != x, !x); \
                type _Complex z = x; \
                z += y; show(z); z -= r; show(z); z *= y; show(z); z /= x; show(z); z *= r; show(z); \
                printf("\n"); \
            } \
    }
#define VALUES(big, small) { 0, -0.0, 1, -2.5, 3, big, small, INFINITY, -INFINITY, NAN }
OPERATIONS(on_float, float, SHOW_double, VALUES(1e30f, 1e-38f))
OPERATIONS(on_double, double, SHOW_double, VALUES(1e300, -1e-307))
OPERATIONS(on_wide, long double, SHOW_wide, VALUES(1e300L, 1e-300L))

static void others(void) {
    volatile float _Complex f = 1.5f - 2.5fi;
    volatile double _Complex d = -3.25 + 1e10i;
    volatile long double _Complex w = 7.5L + 0.5Li;
    volatile _Complex int n = 7 - 3i;
    volatile _Complex unsigned char c = 250 + 3i;
    volatile int k = 5;
    /* The type of a result. */
    printf("types %s, %s, %s, %s, %s, %s, %s\n", kind_of(KIND(f + 1.0)), kind_of(KIND(f + f)), kind_of(KIND(d * w)),
           kind_of(KIND(f + k)), kind_of(KIND(1.0L * f)), kind_of(KIND(n + 1.0f)), kind_of(KIND(k ? f : d)));
    /* Between types. */
    SHOW_double(f + d); SHOW_wide(w * f); SHOW_double(f * k); SHOW_double(n * f); SHOW_double((double _Complex)n);
    SHOW_double((float _Complex)d); SHOW_wide((long double _Complex)f); SHOW_double((double)d); SHOW_double((float)w);
    printf("\n%d %d %d %d\n", (int)d, (_Bool)f, (_Bool)(0 * 1i), (_Bool)0.5i);
    /* Integers, of GNU C. */
    _Complex int m = n * (2 + 5i), q = (17 + 4i) / n, o = n + c;
    m += 3;
    printf("%d %d, %d %d, %d %d, %d %d\n", __real__ m, __imag__ m, __real__ q, __imag__ q, __real__ o, __imag__ o,
           __real__ -n, __imag__ ~n);
    /* The parts are objects. */
    double _Complex z = 1;
    __real__ z += 4;
    __imag__ z = 9;
    double *imaginary = &__imag__ z;
    ++*imaginary;
    ((double *)&z)[0] *= 2;
    SHOW_double(z); SHOW_double(z++); SHOW_double(++z); SHOW_double(z--); SHOW_double(--z); SHOW_double(~z); SHOW_double(-z);
    SHOW_double(+z); SHOW_double(!z); SHOW_double(__real__ 2.5 + __imag__ 3.5);
    double r = 3;
    r += z; SHOW_double(r); r = z; SHOW_double(r);
    float x = 1.5f;
    x *= 2 + 3i; SHOW_double(x);
    printf("\n%d%d%d%d\n", z && 1, 0i || 0.0fi, z ? 1 : 0, f == 1.5f - 2.5fi);
    if (z) printf("not zero\n");
    while (z) z = 0;
    /* Objects with their values, of every storage. */
    static double _Complex s = 2.0 - 1.0i, t = { 3, 4 }, u = { 5 }, a[3] = { 1i, { 2, 3 }, 4 };
    static struct { int i; float _Complex z; } st = { 1, 2 + 3i };
    double _Complex once = { ({ int n = 1; more: if (n < 5) { n++; goto more; } n; }), };
    double _Complex lt = { r, 4 }, lu = { r }, la[3] = { [1] = d, 1.0i };
    SHOW_double(s); SHOW_double(t); SHOW_double(u); SHOW_double(a[0]); SHOW_double(a[1]); SHOW_double(a[2]);
    SHOW_double(st.z); SHOW_double(once); SHOW_double(lt); SHOW_double(lu); SHOW_double(la[0]); SHOW_double(la[1]); SHOW_double(la[2]);
    printf("\n%d %d %d\n", (int)sizeof f, (int)sizeof d, _Alignof(double _Complex) == _Alignof(double));
}

/* The same expressions, constants in one table and computed in the other. */
#define CONSTANT(X) \
    X((1 + 2i) * (3 - 4i)) X((1 + 2i) / (3.0 - 4i)) X((1.5 + 2i) / 3) X(2 / (1.0 + 1i)) X(1e200 * (1e200 + 1i)) \
    X((1e200 + 1e200i) / (1e200 - 3e200i)) X(CMPLX(INFINITY, NAN) * CMPLX(1, 1)) X(CMPLX(1, 2) / CMPLX(0, 0)) \
    X(CMPLX(3, INFINITY) * CMPLX(2, INFINITY)) X(CMPLX(1, 2) / CMPLX(INFINITY, 1)) X(-(1 + 0.0i)) X(~(2.5 + 1i)) \
    X(CMPLX(INFINITY, 1) / CMPLX(1, 2)) X((float)1 + 0.1fi) X(0.1i - 0.1fi) X(__real__(3 + 4i) + 1i) X(1.0i == 1.0i)
#define ITEM(e) e,
static const double _Complex computed[] = { CONSTANT(ITEM) };
static void constants(void) {
    for (int i = 0; i < (int)(sizeof computed / sizeof computed[0]); i++) SHOW_double(computed[i]);
    printf("\n");
}

static void close_to(const char *what, double _Complex z) {
    printf("%s %.8f %.8f\n", what, creal(z) + 0.0, cimag(z) + 0.0);
}

static void library(void) {
    volatile double _Complex vz = 0.75 - 1.25 * I;
    double _Complex z = vz;
    float _Complex f = (float _Complex)z;
    long double _Complex w = z;
    SHOW_double(z); SHOW_double(I * I); SHOW_double(CMPLXF(1, -0.0f)); SHOW_wide(CMPLXL(0.5L, INFINITY));
    printf("\n%.8f %.8f %.6f %.8Lf\n", cabs(z), carg(z), cabsf(f), cabsl(w));
    SHOW_double(conj(z)); SHOW_double(cproj(z)); SHOW_double(cproj(CMPLX(INFINITY, -1))); SHOW_double(conjf(f));
    SHOW_double(__builtin_conj(z)); printf("%a %a\n", __builtin_creal(z), __builtin_cimag(z));
    close_to("cexp", cexp(z)); close_to("clog", clog(z)); close_to("csqrt", csqrt(z)); close_to("cpow", cpow(z, z));
    close_to("csin", csin(z)); close_to("ccos", ccos(z)); close_to("ctan", ctan(z)); close_to("casin", casin(z));
    close_to("cacos", cacos(z)); close_to("catan", catan(z)); close_to("csinh", csinh(z)); close_to("ccosh", ccosh(z));
    close_to("ctanh", ctanh(z)); close_to("casinh", casinh(z)); close_to("cacosh", cacosh(z)); close_to("catanh", catanh(z));
    close_to("cexpl", cexpl(w)); close_to("cpowl", cpowl(w, z)); close_to("csqrtl", csqrtl(w));
    /* <tgmath.h>, by the type of the argument. */
    close_to("exp", exp(z)); close_to("pow", pow(z, 2)); close_to("sin", sin(w)); close_to("sqrt", sqrt(-1.0 + 0i));
    printf("%d %d %d %d %d\n", (int)sizeof sin(f), (int)sizeof sin(z), (int)sizeof sin(1), (int)sizeof fabs(f),
           (int)sizeof pow(f, 1.0));
    printf("%.8f %.8f %.8f\n", (double)fabs(z), (double)carg(z), (double)creal(w));
}

int main(void) {
    on_float();
    on_double();
    on_wide();
    others();
    constants();
    library();
    return 0;
}
