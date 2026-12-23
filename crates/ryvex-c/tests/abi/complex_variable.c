/* The _Complex numbers among variable arguments that clang passes where its
   own va_arg does not read them: two floats on MIPS64 and SPARC64, two long
   doubles on big-endian MIPS64. The caller, side A (-DSIDE_A), is compiled
   by ryvex-c alone; the function that reads them, side B, by both. Each
   check() is 1 when a value is the one passed. */

#include <stdarg.h>

typedef unsigned long long u64;
void check(u64 value);
void take(int n, ...);

#ifdef SIDE_A
void a_run(long long k) {
    _Complex float f = __builtin_complex(1.5f, -2.5f);
    _Complex long double w = __builtin_complex(1.0L, -11.5L);
    take(1, f, 7, f, 2.5, w, 8, w, f, 9);
}
#else
/* Whether two objects have the same bytes: a comparison of long doubles
   would call the library of the compiler. */
static int same(const void *a, const void *b, unsigned long n) {
    const char *p = a, *q = b;
    while (n--)
        if (*p++ != *q++) return 0;
    return 1;
}

static void is_float(_Complex float z) {
    float re = __real__ z, im = __imag__ z;
    check(re == 1.5f && im == -2.5f);
}

static void is_wide(_Complex long double z) {
    long double re = __real__ z, im = __imag__ z, one = 1.0L, other = -11.5L;
    check(same(&re, &one, sizeof re) && same(&im, &other, sizeof im));
}

void take(int n, ...) {
    va_list ap;
    va_start(ap, n);
    is_float(va_arg(ap, _Complex float));
    check(va_arg(ap, int) == 7);
    is_float(va_arg(ap, _Complex float));
    check(va_arg(ap, double) == 2.5);
    is_wide(va_arg(ap, _Complex long double));
    check(va_arg(ap, int) == 8);
    is_wide(va_arg(ap, _Complex long double));
    is_float(va_arg(ap, _Complex float));
    check(va_arg(ap, int) == 9);
    va_end(ap);
}

void b_run(long long k) {}
#endif
