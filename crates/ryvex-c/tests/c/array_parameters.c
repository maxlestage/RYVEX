/* Parameters of array type. The parameter is a pointer to its elements,
   which may be arrays of a length known when the program runs; the lengths,
   that of the parameter itself too, are evaluated where the function
   begins, in their order and with their effects. The brackets may also hold
   `static` and the qualifiers of the pointer, and `[*]` in a prototype
   stands for a length said elsewhere. */
#include <stdarg.h>
#include <stddef.h>
int printf(const char *, ...);

int count = 3;
int two(void) {
    printf("two ");
    return 2;
}

int matrix(int n, int m, int a[n][m]) { return a[1][1] + (int)sizeof a[0]; }
int with_effect(int i, int a[i++]) { return i; }
int in_order(int i, int a[static i + 1], int b[two()][i++]) { return i + (int)sizeof *b; }
int three(int n, int a[n][two()][n]) { return (int)(sizeof *a + sizeof **a); }
int pointed(int n, int (*a)[n]) { return a[1][0] + (int)sizeof *a; }
int in_sizeof(int n, char (*p)[sizeof(int[n++])]) { return n + (int)sizeof *p; }
int of_a_global(int a[count++]) { return count; }
int comma(int a[(count += 2, 1)], int k) { return count + k; }

/* The brackets hold more than a length. */
int qualified(int a[const 3], int b[restrict], int c[static const 2]) { return a[0] + b[0] + c[0]; }
int last(int n, int a[static const restrict n]) { return a[n - 1]; }
_Static_assert(_Generic(&last, int (*)(int, int *) : 1, default : 0), "a qualifier of the parameter itself");

/* Lengths said elsewhere, and prototypes that do not agree on them. */
int star(int n, int m, int a[n][*]);
int star(int n, int m, int a[*][m]);
int star(int n, int m, int a[n][m]) { return a[1][2]; }
int plain(int n, int a[*]);
int plain(int n, int a[n]) { return a[n - 1]; }

/* A length of a parameter that is a function is never evaluated. */
int callback(int n, int f(int a[n++], int n)) { return n; }

/* The names a parameter declares serve the next ones and the body. */
int names(enum { FOUR = 4 } e, struct pair { int x, y; } *s, int a[s->x++][FOUR + e]) {
    struct pair other = *s;
    return FOUR + other.x + (int)sizeof *a;
}

int variadic(int n, int a[n++], ...) {
    va_list l;
    va_start(l, a);
    int x = va_arg(l, int);
    va_end(l);
    return x + n;
}

static inline int doubles(int n, int m, double (*p)[n][m]) {
    return (int)(sizeof *p + sizeof **p) + (int)p[1][1][1];
}

int trace(int n, int a[n][n]) {
    int s = 0;
    for (int i = 0; i < n; i++)
        s += a[i][i];
    return s;
}
int apply(int (*f)(int n, int a[n][n]), int k, int a[k][k]) { return f(k, a); }

/* The length stays what it was where the function began. */
int kept(int n, int a[n][n]) {
    n = 100;
    return a[1][0] + (int)sizeof a[0];
}

/* The type of such a parameter. */
int typeof_parameter(int n, int (*a)[n], int (*b)[n]) {
    __typeof__(a) c = b;
    __typeof__(*a) *d = c + 1;
    return (int)(c - a) + (int)sizeof *d + (*d)[-1];
}

int typeof_before(int n, __typeof__(int[n++]) *a) { return n + (int)sizeof *a; }

const int *constant(int n, const int a[n][n], const volatile int (*b)[n]) {
    printf("%d ", b[1][1]);
    return &a[1][0];
}

/* A function that returns a pointer to an array, and one to a function. */
int (*returned(int n, int a[n][n]))[3] {
    static int r[3];
    r[0] = (int)sizeof *a;
    return &r;
}
int next(int x) { return x + 1; }
int (*choose(int n, int a[n][n]))(int x) {
    printf("%d ", (int)sizeof *a);
    return next;
}

int main(void) {
    int a[3][3] = {{1, 2, 3}, {4, 5, 6}, {7, 8, 9}};
    double d[2][2][2] = {{{0}}, {{1, 2}, {3, 4}}};
    struct pair {
        int x, y;
    } s = {2, 3};
    printf("%d\n", matrix(3, 3, a));
    printf("%d\n", with_effect(1, 0));
    printf("%d\n", in_order(1, a[0], 0));
    printf("%d\n", three(3, 0));
    printf("%d\n", pointed(3, a));
    printf("%d\n", in_sizeof(3, 0));
    printf("%d\n", of_a_global(0));
    printf("%d\n", comma(0, 1));
    printf("%d\n", qualified(a[0], a[1], a[2]));
    printf("%d\n", last(3, a[0]));
    printf("%d\n", star(3, 3, a));
    printf("%d\n", plain(3, a[1]));
    printf("%d\n", callback(3, 0));
    printf("%d\n", names(1, (void *)&s, 0));
    printf("%d\n", variadic(3, 0, 5));
    printf("%d\n", doubles(2, 2, d));
    printf("%d\n", apply(trace, 3, a));
    printf("%d\n", kept(3, a));
    printf("%d\n", typeof_parameter(3, a, a + 2));
    printf("%d\n", typeof_before(3, 0));
    printf("%d\n", *constant(3, a, a));
    printf("%d\n", (*returned(3, a))[0]);
    printf("%d\n", choose(3, a)(1));
    return 0;
}
