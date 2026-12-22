/* Values that a compiler may compute where they are read, or leave out when
   one instruction does the work of several: the magnitude of a float read
   twice, a comparison of floats with memory that is written before the jump,
   the address of an array aligned to more than the stack chosen by a
   condition, an element at an index plus an integer. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

NOINLINE static double magnitude_and_sign(double a, double b) {
    return __builtin_fabs(a) * 8 + __builtin_copysign(a, b);
}

NOINLINE static float both_signs(float a, float b) {
    float m = __builtin_fabsf(a);
    return m * 4 + __builtin_copysignf(a, b) - __builtin_copysignf(m, a);
}

NOINLINE static int before_the_store(double *p, double y, int c) {
    double x = *p;
    if (c) {
        char r = y > x;
        *p = 9;
        while (r) {
            c++;
            r = 0;
        }
    }
    return c;
}

NOINLINE static int first(const int *p) { return *p; }

NOINLINE static int chosen(int c) {
    _Alignas(64) int a[4], b[4], d[4], e[4], f[4], g[4];
    int n;
    a[0] = 1, b[0] = 2, d[0] = 3, e[0] = 4, f[0] = 5, g[0] = 6;
    n = first(a) + first(b) + first(d) + first(e) + first(f) + first(g);
    return n * 10 + first(c ? a : b);
}

typedef __SIZE_TYPE__ address;

static long long cells[4] = {5, 77, 6, 8};

NOINLINE static long at(address i, address base) { return (long)*(long long *)((i << 3) + base); }
NOINLINE static long at_too(address i, address base) {
    return (long)(*(long long *)(base + (i << 3)) + ((long long *)base)[i + 1]);
}

int main(void) {
    double d = 1;
    show("magnitude and sign", (long)(magnitude_and_sign(-3.5, -1) * 10));
    show("both signs", (long)(both_signs(-2.5f, 1) * 10));
    show("before the store", before_the_store(&d, 2, 2) * 10 + (long)d);
    show("chosen", chosen(0) * 1000L + chosen(1));
    show("at", at(1, (address)cells));
    show("at too", at_too(2, (address)cells));
    flush();
    return 0;
}
