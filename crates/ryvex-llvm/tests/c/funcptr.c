/* Function pointers, callbacks from the C library (qsort), dispatch tables. */
#include "common.h"

typedef int (*binop)(int, int);
static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
static int maxi(int a, int b) { return a > b ? a : b; }

__attribute__((noinline)) static int fold(const int *v, int n, binop f, int init) {
    for (int i = 0; i < n; i++)
        init = f(init, v[i]);
    return init;
}

static binop choose(char c) {
    switch (c) {
    case '+': return add;
    case '*': return mul;
    default: return maxi;
    }
}

static int cmp_int(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

struct Shape { const char *name; double (*area)(const double *); double dims[2]; };
static double rect(const double *d) { return d[0] * d[1]; }
static double tri(const double *d) { return d[0] * d[1] / 2; }

static void apply(void (*cb)(int, void *), void *ctx, int n) {
    for (int i = 0; i < n; i++)
        cb(i, ctx);
}
static void accumulate(int i, void *ctx) { *(long *)ctx += (long)i * i; }

int main(void) {
    int v[] = {5, 3, 9, 1, 7, 2, 8};
    printf("%d %d %d\n", fold(v, 7, choose('+'), 0), fold(v, 7, choose('*'), 1), fold(v, 7, choose('m'), -1));
    qsort(v, 7, sizeof v[0], cmp_int);
    for (int i = 0; i < 7; i++)
        printf("%d ", v[i]);
    const char *names[] = {"pear", "apple", "fig", "banana", "cherry"};
    qsort(names, 5, sizeof names[0], cmp_str);
    for (int i = 0; i < 5; i++)
        printf("%s ", names[i]);
    printf("\n");
    struct Shape shapes[] = {{"rect", rect, {3, 4}}, {"tri", tri, {3, 4}}};
    for (int i = 0; i < 2; i++)
        printf("%s %.1f\n", shapes[i].name, shapes[i].area(shapes[i].dims));
    long total = 0;
    apply(accumulate, &total, 10);
    printf("total %ld\n", total);
    binop table[3] = {add, mul, maxi};
    int r = 0;
    for (int i = 0; i < 9; i++)
        r = table[i % 3](r, i + 1);
    return r % 256;
}
