/* The other side of the calls of conventions.ry-ir: compiled by clang for
   arm64-apple-macos, so with the convention of macOS as clang knows it. */
#include <stdarg.h>

typedef struct {
    long a, b, c;
} Triple;

/* More arguments than registers: the last six go on the stack, each with
   its own size. */
long c_take(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, signed char b, short s, int i,
            long l, double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7, float f,
            double d) {
    long ints = a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6 + 8 * a7 + 9 * b + 10 * s + 11 * i + 12 * l;
    double floats = d0 + 2 * d1 + 3 * d2 + 4 * d3 + 5 * d4 + 6 * d5 + 7 * d6 + 8 * d7 + 9 * f + 10 * d;
    return ints + (long)floats;
}

/* Variable arguments: `n` of them, a long then a double, and so on. */
long c_sum(int n, ...) {
    va_list ap;
    long total = 0;
    va_start(ap, n);
    for (int k = 0; k < n; k++) {
        if (k & 1) {
            total += (long)(va_arg(ap, double) * 2);
        } else {
            total = total * 3 + va_arg(ap, long);
        }
    }
    va_end(ap);
    return total;
}

/* Variable arguments after named parameters that already reach the stack,
   and end 4 bytes into it: the variable ones start at the next 8. */
long c_sum_after(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, signed char tag, short n,
                 ...) {
    va_list ap;
    long total = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + 100 * tag;
    va_start(ap, n);
    for (int k = 0; k < n; k++) {
        total = total * 2 + va_arg(ap, int);
    }
    va_end(ap);
    return total;
}

/* A structure too large for registers: the caller gives the address of the
   result in x8. */
Triple c_make(long x, long y) {
    Triple t = {x + y, x - y, x * y};
    return t;
}

long r_take(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, signed char b, short s, int i,
            long l, double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7, float f,
            double d);
Triple r_make(long x, long y);
long r_mixed(float f0, char c0, float f1, char c1, float f2, char c2, float f3, char c3, float f4, char c4, float f5,
             char c5, float f6, char c6, float f7, char c7, float f8, char c8, float f9, char c9, short s);

/* clang calls the functions of RYVEX. */
long c_calls(long k, double x) {
    Triple t = r_make(k, 3);
    long taken = r_take(k, 2, 3, 4, 5, 6, 7, 8, (signed char)(k - 100), (short)(k * 1000), (int)(k * -100000), k << 40,
                        x, 2, 3, 4, 5, 6, 7, 8, (float)x / 4, x * 3);
    long mixed = r_mixed(1, 'a', 2, 'b', 3, 'c', 4, 'd', 5, 'e', 6, 'f', 7, 'g', 8, 'h', (float)x, (char)k, 10, 'j',
                         (short)(-k));
    return t.a + 10 * t.b + 100 * t.c + taken + mixed;
}
