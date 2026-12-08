/* The calls of tests/macos.rs whose stack is compared with clang's: more
   arguments than registers, and variable arguments. */
long take(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, signed char b, short s, int i,
          long l, double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7, float f,
          double d);
int printf(const char *, ...);
long after(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, signed char tag, short n, ...);

long give(long k, double x) {
    return take(k, k, k, k, k, k, k, k, (signed char)k, (short)k, (int)k, k, x, x, x, x, x, x, x, x, (float)x, x);
}

int show(const char *format, int i, double d, const char *s, long l) { return printf(format, i, d, s, l); }

long give_after(long k, double x) { return after(k, k, k, k, k, k, k, k, (signed char)k, (short)k, (int)k, x, k); }

/* The callee: reads its last six parameters on the stack. */
long taken(long a0, long a1, long a2, long a3, long a4, long a5, long a6, long a7, signed char b, short s, int i,
           long l, double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7, float f,
           double d) {
    return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + b + s + i + l + (long)(d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7 + f + d);
}
