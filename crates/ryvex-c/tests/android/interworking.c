/* Calls between two files that may be in the two instruction sets of
   ARMv7 (A32 and Thumb-2), each compiled by either compiler: direct calls
   both ways (`bl`, which the linker turns into `blx` where the sets
   differ), tail calls (clang's `b`, which needs a veneer of the linker),
   calls through pointers (`blx` of a register: bit 0 of the address says
   the set), pointers to functions in initialized data and taken in code,
   compared across the files, passed to `qsort` and `bsearch` of bionic
   (Thumb-2 in the NDK's libc.a) and back, returns of 64-bit integers and
   of doubles (in r0 and r1 on armeabi-v7a), variadic calls, and mutual
   recursion. Side A defines the `a_` functions, side B (with `main`) the
   `b_` ones. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

typedef int (*op)(int);

#ifdef SIDE_A
int b_leaf(int x);
int b_recurse(int n);
long long b_wide(long long x, int shift);
double b_scale(double x, float by);
int b_sum(int count, ...);

static int a_static(int x) {
    return x * 3 - 1;
}

int a_twice(int x) {
    return 2 * x;
}

/* A table of pointers in data: R_ARM_ABS32 to functions of both files. */
op const a_table[] = {a_twice, b_leaf, a_static};

int a_apply(op f, int x) {
    return f(x) + f(x + 1);
}

op a_pick(int which) {
    switch (which) {
    case 0:
        return a_twice;
    case 1:
        return b_leaf;
    default:
        return a_static;
    }
}

int a_tail(int x) {
    return b_leaf(x + 5);
}

int a_recurse(int n) {
    return n <= 0 ? 1 : n + b_recurse(n - 1);
}

int a_compare(const void *p, const void *q) {
    int x = *(const int *)p, y = *(const int *)q;
    return (x > y) - (x < y);
}

long long a_wide(long long x) {
    return b_wide(x, 7) ^ (x << 3);
}

double a_scale(double x) {
    return b_scale(x, 1.5f) + 0.25;
}

int a_print(const char *what, int x) {
    return printf("a_print %s %d %d\n", what, x, b_sum(3, x, 2 * x, 3 * x));
}
#else
int a_twice(int x);
extern op const a_table[];
int a_apply(op f, int x);
op a_pick(int which);
int a_tail(int x);
int a_recurse(int n);
int a_compare(const void *p, const void *q);
long long a_wide(long long x);
double a_scale(double x);
int a_print(const char *what, int x);

int b_leaf(int x) {
    return x + 100;
}

static int b_static(int x) {
    return x * x;
}

int b_recurse(int n) {
    return n <= 0 ? 2 : n * 2 + a_recurse(n - 1);
}

long long b_wide(long long x, int shift) {
    return (x >> shift) + 0x100000001LL;
}

double b_scale(double x, float by) {
    return x * by;
}

int b_sum(int count, ...) {
    va_list ap;
    va_start(ap, count);
    int s = 0;
    for (int i = 0; i < count; i++) {
        s += va_arg(ap, int);
    }
    va_end(ap);
    return s;
}

int b_compare_down(const void *p, const void *q) {
    return a_compare(q, p);
}

/* Pointers to functions of side A in the data of side B. */
op b_table[] = {a_twice, b_static, b_leaf};

int main(void) {
    for (int i = 0; i < 3; i++) {
        printf("table %d: %d %d\n", i, a_table[i](i + 10), b_table[i](i + 10));
        printf("apply %d: %d %d\n", i, a_apply(a_table[i], i), a_apply(b_table[i], i));
        printf("pick %d: %d\n", i, a_pick(i)(i + 20));
    }
    printf("same: %d %d %d %d\n", a_pick(0) == a_twice, a_pick(1) == b_leaf, a_table[0] == b_table[0],
           a_table[1] == b_table[2]);
    printf("odd: %d %d\n", (int)((unsigned long)a_twice & 1) == (int)((unsigned long)a_table[0] & 1),
           (int)((unsigned long)b_leaf & 1) == (int)((unsigned long)b_table[2] & 1));
    printf("tail: %d\n", a_tail(7));
    printf("recurse: %d %d\n", a_recurse(9), b_recurse(8));
    int v[] = {5, -3, 99, 0, 42, -77, 8, 13, 1, 2};
    int n = (int)(sizeof v / sizeof v[0]);
    qsort(v, n, sizeof v[0], a_compare);
    for (int i = 0; i < n; i++) {
        printf("%d%c", v[i], i + 1 < n ? ' ' : '\n');
    }
    int key = 42;
    int *found = bsearch(&key, v, n, sizeof v[0], a_compare);
    printf("found %d at %d\n", found ? *found : -1, found ? (int)(found - v) : -1);
    qsort(v, n, sizeof v[0], b_compare_down);
    for (int i = 0; i < n; i++) {
        printf("%d%c", v[i], i + 1 < n ? ' ' : '\n');
    }
    printf("wide: %lld\n", a_wide(0x123456789abLL));
    printf("scale: %.3f\n", a_scale(2.5));
    int printed = a_print("x", 11);
    printf("printed %d\n", printed);
    return a_recurse(3) == 10 ? 0 : 1;
}
#endif
