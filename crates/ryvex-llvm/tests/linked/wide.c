/* Integers of 128 bits across a call between two compilers. This file is
   compiled twice: with -DSIDE_A it is the program, which calls the
   functions of the other side and prints what they return; without, it
   defines them. Whatever compiles each side, the program prints the same.

   The values are at even and at odd places among the arguments, alone and
   in a structure, in registers and past them, named and variable.
   -DNO_VARIABLE leaves the variable ones out: for MIPS, where clang itself
   does not put them where its `va_arg` looks for them. */
typedef __int128 i128;
typedef unsigned __int128 u128;
typedef __builtin_va_list va_list;

struct pair {
    long a;
    i128 b;
};

i128 b_first(i128 a, long b);
i128 b_second(long a, i128 b);
i128 b_third(long a, long b, i128 c, int d);
i128 b_many(long a, i128 b, long c, i128 d, long e, i128 f, long g, i128 h);
long b_variable(int n, ...);
struct pair b_pair(struct pair p, i128 x);
struct pair b_pair_second(long a, struct pair p, long b);

/* A structure of two registers when one is left, before variable
   arguments: AArch64 puts it whole on the stack, and then nothing in the
   register left; with floats, AArch64 alone is asked. */
struct two {
    long a, b;
};
struct real {
    double a, b;
};
long b_late(long a, long b, long c, long d, long e, long f, long g, struct two s, ...);
double b_late_real(double a, double b, double c, double d, double e, double f, double g, struct real s, ...);

#ifdef SIDE_A
int printf(const char *, ...);

static void show(const char *what, i128 v) {
    printf("%s %lx %lx\n", what, (unsigned long)((u128)v >> 64), (unsigned long)v);
}

/* The values, which the compiler must not know. */
__attribute__((noinline)) static i128 value(long high, unsigned long low) { return ((i128)high << 64) | low; }

int main(void) {
    i128 x = value(0x1122334455667788, 0x99aabbccddeeff00), y = -x + 5;
    show("first", b_first(x, 7));
    show("second", b_second(7, y));
    show("third", b_third(1, 2, x, 3));
    show("many", b_many(1, x, 2, y, 3, x ^ y, 4, x + y));
#ifndef NO_VARIABLE
    printf("variable %lx %lx\n", b_variable(3, x, 11L, y), b_variable(4, 5L, x, y, 6L));
#endif
    struct pair p = {5, x};
    struct pair q = b_pair(p, y);
    show("pair", q.b);
    q = b_pair_second(q.a, p, 9);
    show("pair second", q.b);
    printf("pair.a %ld\n", q.a);
    struct two t = {(long)x, (long)y};
    printf("late %ld\n", b_late(1, 2, 3, 4, 5, 6, 7, t, 8L, 2.5, 9L));
#ifdef __aarch64__
    struct real r = {1.5, (double)(long)q.a};
    printf("late real %ld\n", (long)(4 * b_late_real(1, 2, 3, 4, 5, 6, 7, r, 0.25, 10L, 0.5)));
#endif
    return 0;
}
#else
i128 b_first(i128 a, long b) { return a + b; }

i128 b_second(long a, i128 b) { return b - a; }

i128 b_third(long a, long b, i128 c, int d) { return c * 3 + a + b + d; }

i128 b_many(long a, i128 b, long c, i128 d, long e, i128 f, long g, i128 h) { return b + d + f + h + a + c + e + g; }

/* With n == 3: an i128, a long, an i128. Otherwise: a long, two i128, a
   long. */
long b_variable(int n, ...) {
    va_list ap;
    __builtin_va_start(ap, n);
    long first = n == 3 ? 0 : __builtin_va_arg(ap, long);
    i128 x = __builtin_va_arg(ap, i128);
    long middle = n == 3 ? __builtin_va_arg(ap, long) : 0;
    i128 y = __builtin_va_arg(ap, i128);
    long last = n == 3 ? 0 : __builtin_va_arg(ap, long);
    __builtin_va_end(ap);
    return (long)(x >> 64) + 3 * (long)x + 5 * middle + 7 * (long)(y >> 64) + 11 * (long)y + n + 13 * first + 17 * last;
}

struct pair b_pair(struct pair p, i128 x) {
    struct pair r = {p.a + 1, p.b + x + 2};
    return r;
}

struct pair b_pair_second(long a, struct pair p, long b) {
    struct pair r = {p.a + a + b, p.b * 2 - a - b};
    return r;
}

long b_late(long a, long b, long c, long d, long e, long f, long g, struct two s, ...) {
    va_list ap;
    __builtin_va_start(ap, s);
    long first = __builtin_va_arg(ap, long);
    double middle = __builtin_va_arg(ap, double);
    long last = __builtin_va_arg(ap, long);
    __builtin_va_end(ap);
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + s.a % 1000 + s.b % 777 + 11 * first +
           (long)(4 * middle) + 13 * last;
}

double b_late_real(double a, double b, double c, double d, double e, double f, double g, struct real s, ...) {
    va_list ap;
    __builtin_va_start(ap, s);
    double first = __builtin_va_arg(ap, double);
    long middle = __builtin_va_arg(ap, long);
    double last = __builtin_va_arg(ap, double);
    __builtin_va_end(ap);
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + s.a + s.b + 11 * first + (double)middle + 13 * last;
}
#endif
