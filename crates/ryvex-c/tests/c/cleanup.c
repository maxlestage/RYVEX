/* The attribute `cleanup` of GNU C: the function it names is called on the
   address of the variable when its scope is left, by its end, `break`,
   `continue`, `goto`, `return` or the end of a statement
   expression, the last declared first, once the value of a `return` or of the
   expression is computed. Needs no C library. */
#include "free.h"

#define CLEAN(f) __attribute__((cleanup(f)))

struct big {
    long a[5];
};

struct pair {
    int a;
    double b;
};

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

static void clean(int *p) {
    show("  clean", *p);
    *p = -1;
}

static int clean_long(long *p) {
    show("  clean long", *p);
    *p = -1;
    return 1;
}

static void clean_big(struct big *p) {
    show("  clean big", p->a[4]);
    p->a[4] = -1;
}

static void clean_pair(struct pair *p) {
    show("  clean pair", p->a);
    p->a = -1;
    p->b = -1;
}

static void clean_text(const char *const *p) {
    put_str("  clean ");
    put_str(*p);
    put_char('\n');
}

__attribute__((noinline)) static int scopes(int n) {
    int a CLEAN(clean) = n;
    CLEAN(clean) int b = n + 1, c = n + 2;
    {
        int inner CLEAN(clean) = n + 10;
        inner++;
    }
    if (n > 3) return a + b + c;
    for (int i CLEAN(clean) = 0; i < 4; i++) {
        long turn CLEAN(clean_long) = i;
        if (i == 0) continue;
        if (i == n) break;
        switch (i) {
        case 1: {
            int one CLEAN(clean) = 100;
            break;
        }
        case 2: {
            int two CLEAN(clean) = 200;
            if (n == 3) goto out;
        }
        default:
            put_str("  after\n");
        }
    }
out:
    return b;
}

__attribute__((noinline)) static struct big whole(int n) {
    struct big b CLEAN(clean_big) = {{1, 2, 3, 4, n}};
    if (n == 1) return b;
    struct big other = {{5, 6, 7, 8, 9}};
    return n == 2 ? other : b;
}

/* Not `return p;`, where clang makes `p` in the place of the result, and
   cleans the result with it; GCC and RYVEX do not. */
__attribute__((noinline)) static struct pair two(int n) {
    struct pair p CLEAN(clean_pair) = {n, n / 2.0};
    return n ? p : (struct pair){0, 0};
}

__attribute__((noinline)) static double number(int n) {
    struct pair p CLEAN(clean_pair) = {n, n / 2.0};
    return p.b;
}

__attribute__((noinline)) static long double wide(int n) {
    struct pair p CLEAN(clean_pair) = {n, n / 4.0};
    return p.b;
}

static void nothing(int n) {
    int a CLEAN(clean) = n;
    if (n == 1) return;
    if (n == 2) return nothing(1);
    a++;
}

/* Back before the declaration, each turn with a variable of its own. */
static int back(int turns) {
    int n = 0;
again:;
    int x CLEAN(clean) = n * 10;
    if (++n < turns) goto again;
    return n;
}

/* Arrays of variable length between those that are cleaned. */
static int arrays(int n) {
    int sum = 0;
    for (int i = 0; i < 3; i++) {
        int a[n + i];
        a[n - 1] = i;
        long first CLEAN(clean_long) = a[n - 1];
        int b[n * 2];
        b[0] = 5;
        int second CLEAN(clean) = b[0];
        if (i == 1) continue;
        sum += a[n - 1] + b[0];
    }
    return sum;
}

/* A computed `goto` in the scopes of some. */
static int labels(int n) {
    int kept CLEAN(clean) = 7;
    int a CLEAN(clean) = n;
    static const void *const to[] = {&&in, &&out, &&end};
    goto *to[n];
in:
    put_str("  in\n");
out:
    if (n == 0) goto end;
    put_str("  out\n");
end:
    return kept;
}

static int expressions(int n) {
    int a = ({
        int x CLEAN(clean) = n;
        x + 1;
    });
    struct pair p = ({
        struct pair x CLEAN(clean_pair) = {n, 2.5};
        x;
    });
    struct big b = ({
        struct big x CLEAN(clean_big) = {{0, 0, 0, 0, n}};
        x;
    });
    return a * 10000 + p.a * 1000 + (int)(p.b * 10) * 10 + (int)b.a[4];
}

/* One that is not a variable of a block is left alone. */
static int kept CLEAN(clean) = 3;

static int left(int n CLEAN(clean)) {
    static int inside CLEAN(clean) = 4;
    return kept + inside + n;
}

/* The function takes a pointer to `void`, or is inline. */
static inline void any(void *p) {
    show("  any", *(int *)p);
}

int main(void) {
    for (int n = 1; n < 6; n++) show("scopes", scopes(n));
    for (int n = 1; n < 4; n++) show("whole", whole(n).a[4]);
    show("two", two(8).a + (long)(two(9).b * 10));
    show("number", (long)(number(5) * 10));
    show("wide", (long)(wide(6) * 100));
    for (int n = 1; n < 4; n++) nothing(n);
    show("back", back(3));
    show("arrays", arrays(4));
    for (int n = 0; n < 3; n++) show("labels", labels(n));
    show("expressions", expressions(3));
    show("left", left(5));
    {
        const char *const text CLEAN(clean_text) = "text";
        int x __attribute__((unused, cleanup(any))) = 12;
        [[gnu::cleanup(any)]] int y = 13;
        volatile int z CLEAN(any) = 14;
    }
    flush();
    return 0;
}
