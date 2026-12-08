/* Function pointers and callbacks: qsort with comparators, tables of
   functions, functions returning functions. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int by_value(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static int by_value_desc(const void *a, const void *b) { return -by_value(a, b); }

static int by_name(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

struct person { const char *name; int age; };

static int by_age(const void *a, const void *b) {
    const struct person *p = a, *q = b;
    return p->age - q->age;
}

static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int mul(int a, int b) { return a * b; }

typedef int (*binop)(int, int);

static binop pick(char c) {
    switch (c) {
    case '+': return add;
    case '-': return sub;
    default: return mul;
    }
}

static void apply(int *v, int n, int (*f)(int)) {
    for (int i = 0; i < n; i++) v[i] = f(v[i]);
}

static int square(int x) { return x * x; }

static binop table[] = { add, sub, mul };

static double integrate(double (*f)(double), double a, double b, int n) {
    double h = (b - a) / n, s = 0;
    for (int i = 0; i < n; i++) s += f(a + (i + 0.5) * h) * h;
    return s;
}

static double cube(double x) { return x * x * x; }

int main(void) {
    int v[] = { 5, 3, 9, 1, 7, 2, 8 };
    int n = sizeof v / sizeof v[0];
    qsort(v, n, sizeof v[0], by_value);
    for (int i = 0; i < n; i++) printf("%d ", v[i]);
    printf("\n");
    qsort(v, n, sizeof v[0], by_value_desc);
    for (int i = 0; i < n; i++) printf("%d ", v[i]);
    printf("\n");
    const char *names[] = { "pear", "apple", "fig", "banana" };
    qsort(names, 4, sizeof names[0], by_name);
    for (int i = 0; i < 4; i++) printf("%s ", names[i]);
    printf("\n");
    struct person people[] = { { "ann", 31 }, { "bob", 25 }, { "cid", 40 }, { "dee", 19 } };
    qsort(people, 4, sizeof people[0], by_age);
    for (int i = 0; i < 4; i++) printf("%s:%d ", people[i].name, people[i].age);
    printf("\n");
    printf("pick %d %d %d\n", pick('+')(6, 3), pick('-')(6, 3), pick('*')(6, 3));
    int total = 0;
    for (int i = 0; i < 3; i++) total += table[i](10, 2);
    printf("table %d\n", total);
    apply(v, n, square);
    printf("apply %d %d\n", v[0], v[n - 1]);
    int (*fp)(int, int) = &add;
    printf("deref %d %d\n", (*fp)(1, 2), fp(3, 4));
    printf("integrate %.6f\n", integrate(cube, 0, 2, 1000));
    int key = 7;
    int sorted[] = { 1, 3, 5, 7, 9 };
    int *found = bsearch(&key, sorted, 5, sizeof(int), by_value);
    printf("bsearch %td\n", found - sorted);
    return total;
}
