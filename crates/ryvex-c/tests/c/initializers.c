/* Initializers of GNU C and C99: the elements given to a flexible array
   member, which are after the size of its structure; an object given again
   in braces or by a string, whose first value counts no more; bit-fields of
   packed structures, whose units go past the end of the structure. Needs no
   C library. */
#include "free.h"

struct list {
    int n;
    int items[];
};
static struct list primes = {4, {2, 3, 5, 7}};
static int after = 11;

struct text {
    char kind;
    char text[];
};
static const struct text name = {'n', "flexible"};

struct pair {
    int a;
    short b[2];
};
struct named {
    char name[6];
    int n;
};
struct outer {
    struct pair p;
    int last;
};

static struct named again[] = {{{"abcde"}, 1}, [0] = {.name[0] = 'x'}};
static struct named shorter[] = {{{"abcde"}, 1}, [0].name = {"z"}, [0].n = 2};
static struct named one[] = {{{"abcde"}, 1}, [0].name[1] = 'y'};
static struct outer twice = {.p = {1, {2, 3}}, .p = {.a = 9}};
static struct outer part = {.p = {1, {2, 3}}, .p.b = {4}};

struct __attribute__((packed)) bits {
    int a : 3;
    int b : 18;
};
static struct bits packed[3] = {{1, 2}, {3, -4}, {-1, 5}};
static struct bits packed_last = {2, -2};

/* A name with its zeros as dots, and its number. */
static void show(const char *what, const struct named *p) {
    put_str(what);
    put_char(' ');
    for (int i = 0; i < 6; i++) put_char(p->name[i] ? p->name[i] : '.');
    put_char(' ');
    put_long(p->n);
    put_char('\n');
}

int main(void) {
    struct pair from = {6, {7, 8}};
    struct named here[] = {{{"abcde"}, 1}, [0] = {.name[0] = 'x'}};
    struct outer dropped = {.p = from, .p = {.a = 5}, .last = 1};
    static struct list local = {2, {8, 9}};
    int sum = 0;
    for (int i = 0; i < primes.n; i++) sum = sum * 10 + primes.items[i];
    put_long(sum);
    put_char(' ');
    put_long(after + sizeof primes + local.items[1]);
    put_char(' ');
    put_str(name.text);
    put_char('\n');
    show("again", again);
    show("shorter", shorter);
    show("one", one);
    show("here", here);
    put_long(twice.p.a * 100 + twice.p.b[0] * 10 + twice.p.b[1]);
    put_char(' ');
    put_long(part.p.a * 100 + part.p.b[0] * 10 + part.p.b[1]);
    put_char(' ');
    put_long(dropped.p.a * 100 + dropped.p.b[0] * 10 + dropped.p.b[1]);
    put_char('\n');
    struct bits on_stack[2] = {{1, 7}, {-3, -7}};
    put_long(packed[0].a * 10000 + packed_last.b + packed[1].b * 1000 + packed[2].b * 100 + on_stack[0].b * 10 + on_stack[1].a);
    put_char('\n');
    flush();
    return 0;
}
