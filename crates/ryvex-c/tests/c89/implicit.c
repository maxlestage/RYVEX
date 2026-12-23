/* What C89 lets a program leave out: the type of a declaration, which is
   then `int`, and the declaration of a function called. A function of the C
   library keeps its own type then: `strchr` returns a pointer, and `sqrt`
   takes and returns a `double`. */
extern printf(const char *, ...);

static counter = 3;
const limit = 10, *where = &counter;
static table[] = {1, 2, 3};
typedef number;
extern defined_later;

add(a, b) { return a + b; }
static twice(x) register x; { return 2 * x; }
*address(p) int *p; { return p + 1; }
volatile unsigned bits = 5;

pointers() {
    char text[] = "undeclared";
    char *found = strchr(text, 'c');
    char *copy = malloc(strlen(text) + 1);
    strcpy(copy, found);
    printf("pointers %d %s\n", (int)(found - text), copy);
    free(copy);
}

main() {
    auto local = 4;
    register i;
    static calls;
    const fixed = 7;
    number n = 8;
    for (i = 0; i < 3; i++)
        calls += table[i];
    printf("values %d %d %d %d %d\n", counter, limit, *where, local + fixed, calls + n);
    printf("functions %d %d %d\n", add(1, 2), twice(21), *address(table));
    printf("later %d %d\n", defined_later, later(4, 5));
    printf("library %.3f %d\n", sqrt(2), abs(-5));
    pointers();
    return 0;
}

defined_later = 12;
later(a, b) { return a * b; }
