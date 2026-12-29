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

/* An object is not at the null pointer: these are constants too. */
static int seven = 7;
static int plus_seven(int n) { return n + seven; }
static int *const chosen = &seven == (int *)0 ? (int *)0 : &seven;
static const int there = (&seven != 0) + 2 * (plus_seven == (int (*)(int))0) + 4 * !(0 != &seven);

/* What GCC and clang know there and C does not call constant: the value of a
   const object, that of a compound literal, the length of a string. And a
   choice of constants is one, whose 0 makes a null pointer. */
static const unsigned three = 1 + 2;
static const struct {
    int a;
    short b;
} sizes = {4, 5};
static int eleven = 11;
static const struct {
    int id, length;
    int *of;
} known[] = {{three, __builtin_strlen("four"), (int *){&eleven}}, {.id = sizes.b * 2, .length = !three, .of = (void *){&eleven}}};
/* A const structure or an element of an array of them, whole. */
static const struct box {
    const char *name;
    int size;
} small = {"small", 3}, boxes[2] = {{"first", 1}, {"second", 2}};
static const struct shelf {
    int k;
    struct box one, two[2], last;
} shelf = {1, small, {small, {"third", 9}}, .last = boxes[1]};
static struct box taken = shelf.two[1];
#define IS_CONSTANT(x) (sizeof(int) == sizeof(*(8 ? ((void *)((long)(x) * 0l)) : (int *)8)))
#define LARGER(a, b) ((a) > (b) ? (a) : (b))
static int length_of(const char *s) { return s[0] ? 1 + length_of(s + 1) : 0; }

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
    put_char(' ');
    put_long(plus_seven(*chosen) * 10 + there);
    put_char('\n');
    for (int i = 0; i < 2; i++) {
        put_long(known[i].id * 1000 + known[i].length * 100 + *known[i].of);
        put_char(' ');
    }
    union {
        char bytes[__builtin_choose_expr(IS_CONSTANT(LARGER(sizeof(struct pair), 4)), 5, length_of("a"))];
    } sized;
    put_long(sizeof sized);
    put_char('\n');
    static const struct box *const all[] = {&shelf.one, shelf.two, shelf.two + 1, &shelf.last, &taken};
    for (int i = 0; i < 5; i++) {
        put_str(all[i]->name);
        put_long(all[i]->size + shelf.k);
        put_char(' ');
    }
    put_char('\n');
    flush();
    return 0;
}
