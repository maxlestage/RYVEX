/* What GNU C adds to structures and unions: a union as the type of a
   parameter that takes the type of any of its members (`transparent_union`,
   as <sys/socket.h> of glibc has), a cast to a union, and members designated
   as before C99. Needs no C library. */
#include "free.h"

struct in {
    int family, port;
};

struct any {
    int family;
};

typedef union {
    const struct any *any;
    const struct in *in;
    const char *text;
} address __attribute__((__transparent_union__));

union __attribute__((transparent_union)) word {
    int *i;
    long *l;
};

union number {
    int i;
    float f;
    double d;
    struct in s;
    char c[12];
};

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

__attribute__((noinline)) static int port(int n, address a, int m) {
    return a.any ? (a.any->family == 2 ? a.in->port + n + m : a.any->family) : -1;
}

__attribute__((noinline)) static long read(union word w, int wide) {
    return wide ? *w.l : *w.i;
}

/* Declared with a member, then with the union, as a program declares again
   a function of the C library. */
int first(int, const struct in *, int);
int first(int, address, int);
int first(int n, address a, int m) {
    return a.in->port * n - m;
}

/* Called as one that takes the member. */
typedef int by_member(int, const struct in *, int);

__attribute__((noinline)) static float of(union number n) {
    return n.f;
}

struct old {
    int a, b[3];
    struct in s;
    const char *t;
};

static struct old given = {a: 1, b: {4, 5, 6}, s: {port: 9}, t: "old"};
static union number constant = (union number)2.5f;
static union number list[] = {(union number)7, {d: 1.5}, (union number)3.0};

int main(void) {
    struct in in = {2, 80};
    const struct any other = {5};
    char text[8] = {5, 0, 0, 0, 5};
    void *raw = &in;
    show("in", port(1, &in, 2));
    show("any", port(1, &other, 2));
    show("any of in", port(1, (struct any *)&in, 3));
    show("void", port(1, raw, 4));
    show("null", port(1, 0, 4) + port(1, (void *)0, 4));
    show("union", port(1, (address){.in = &in}, 5));
    show("text", port(1, (char *)&other, 5));
    show("first", first(3, &in, 1));
    show("by member", ((by_member *)port)(6, &in, 7));
    int i = 12;
    long l = 1L << 20;
    show("words", read(&i, 0) + read(&l, 1));
    float f = 1.25f;
    show("cast", (long)(of((union number)f) * 100));
    show("structure", ((union number)in).s.port);
    union number n = (union number)i;
    show("integer", n.i);
    n = (union number)8.5;
    show("double", (long)(n.d * 10));
    show("constant", (long)(constant.f * 10));
    show("list", list[0].i + (long)(list[1].d * 10) + (long)(list[2].d * 1000));
    show("old", given.a + given.b[1] * 10 + given.s.family + given.s.port * 100);
    put_str(given.t);
    put_char('\n');
    struct old local = {t: "local", s: {family: 3}, a: text[0]};
    show("local", local.a * 10 + local.s.family + local.b[0]);
    put_str(local.t);
    put_char('\n');
    flush();
    return 0;
}
