/* `sizeof` and `typeof` of what has a variable length: C evaluates the
   operand then, which may be what computes the length (a cast, a comma, a
   statement expression), and leaves the others alone. */
int printf(const char *, ...);

static int calls;
static int next(void) { return ++calls + 2; }

static void show(const char *what, unsigned long long size) { printf("%s %llu calls %d\n", what, size, calls); }

/* In a loop: each turn has its own length. */
static int triangle(int n) {
    int total = 0;
    for (int i = 1; i <= n; i++)
        total += sizeof(*({ char row[i]; row[0] = 0; &row; }));
    return total;
}

/* The size of a type in an operand that is not evaluated stays there. */
static int unless(int c, int n, int (*rows)[n]) {
    return (c ? (int (*)[n])({ next(); rows; }) : rows + 1)[0][n - 1];
}

int main(void) {
    int n = 5;
    int a[n];
    int m[n][3];
    int (*p)[n] = (int (*)[n])m;
    for (int i = 0; i < n * 3; i++)
        m[i / 3][i % 3] = i;

    show("array", sizeof a);
    show("decayed", sizeof(({ 0; a; })) == sizeof(int *));
    show("row", sizeof(*p));
    show("statements", sizeof(*({ next(); (int (*)[n])m; })));
    show("comma", sizeof(*(next(), (int (*)[n + 1])m)));
    show("own length", sizeof(*({ int (*r)[next()] = 0; r; })));
    show("condition", sizeof(*(n ? p : p)));
    show("subscript", sizeof(p[next()]));
    show("fixed", sizeof(m[next()]));
    show("type", sizeof(int[next()]));
    show("number", sizeof(({ int v[next()]; v[0] = 1; })));
    show("align", _Alignof(int[next()]));

    typeof(({ int (*r)[n + 2] = 0; r; })) x = 0;
    show("typeof statements", sizeof(*x));
    typeof((next(), p)) y = p;
    show("typeof comma", sizeof(*y));
    typeof(p[next()]) z;
    show("typeof row", sizeof z);
    typeof(m[next()]) fixed;
    show("typeof fixed", sizeof fixed);
    typeof(int[next()]) k;
    show("typeof type", sizeof k);
    show("sizeof typeof", sizeof(typeof(p[next()])));
    show("elements", &((int (*)[n + 1])m)[2] - (int (*)[n + 1])m);

    int g = 1;
    typeof(g++) h = 2;
    typeof(p[g++]) row;
    show("counted", sizeof row / sizeof(int) + g * 10 + h);
    printf("%d %d %d\n", triangle(6), unless(0, 5, p), unless(1, 5, p));
    show("end", 0);
    return 0;
}
