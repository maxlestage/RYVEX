/* Names of arrays aligned below or above their types (`typedef int quad[4]
   __attribute__((aligned(16)))`), as GCC and clang lay them out: the size
   stays that of the array, the alignment is that of the name for the
   objects and the members declared with it, whose elements keep the type
   of the array. Arrays that land between bytes are read and written through
   the member, a pointer to the name and a parameter. The compound literals
   of a name of a type aligned above it (an array, a structure, a scalar)
   are aligned as it says. A processor that refuses a misaligned access
   stops the program where the compiler does not split it. Needs no C
   library. */
#include "free.h"

typedef unsigned long long u64;

struct pair {
    int a;
    signed char b;
};

typedef int quad16[4] __attribute__((aligned(16)));
typedef int quad_1[4] __attribute__((aligned(1)));
typedef double reals_2[3] __attribute__((aligned(2)));
typedef short grid_1[2][3] __attribute__((aligned(1)));
typedef signed char three32[3] __attribute__((aligned(32)));
typedef struct pair pairs_1[2] __attribute__((aligned(1)));
typedef struct pair pair16 __attribute__((aligned(16)));
typedef int int32a __attribute__((aligned(32)));
typedef int int_1 __attribute__((aligned(1)));
typedef quad16 quad16b;
typedef quad_1 quads_1[2];

struct low {
    signed char c;
    quad_1 q;
    signed char d;
    reals_2 r;
    signed char e;
    grid_1 g;
    pairs_1 p;
    signed char f;
    quads_1 qq;
};
struct high {
    signed char c;
    quad16 q;
    signed char d;
    three32 t;
    signed char e;
    quad16b b;
};

static signed char pad1 = 1;
static quad_1 low_global = { 1, 2, 3, 4 };
static signed char pad2 = 2;
static three32 high_global = { 5, 6, 7 };
static signed char pad3 = 3;
static struct low lows[2] = { { 1, { 2, 3, 4, 5 }, 6, { 1.5, 2.5, 3.5 }, 7, { { 1, 2, 3 }, { 4, 5, 6 } } } };
static struct high highs[2];
/* Literals at file scope: they last as long as the program. */
static int *literal = (quad16){ 10, 20, 30, 40 };
static int32a *scalar = &(int32a){ 7 };
static pair16 *record = &(pair16){ 8, 9 };

static void show(const char *name, u64 v) {
    put_str(name);
    put_char(' ');
    put_hex((unsigned long)(v >> 32));
    put_char(' ');
    put_hex((unsigned long)(v & 0xffffffffu));
    put_char('\n');
}

#define AT(p, n) ((unsigned long)(__UINTPTR_TYPE__)(p) % (n))

__attribute__((noinline)) static u64 sum(quad_1 *q, int n) {
    u64 s = 0;
    for (int i = 0; i < n; i++)
        for (int k = 0; k < 4; k++) s = s * 3 + (unsigned)q[i][k];
    return s;
}

__attribute__((noinline)) static void fill(struct low *l, int by) {
    for (int k = 0; k < 4; k++) l->q[k] = by * k - 1;
    for (int k = 0; k < 3; k++) l->r[k] = by * 0.5 + k;
    for (int i = 0; i < 2; i++)
        for (int k = 0; k < 3; k++) l->g[i][k] = (short)(by + 10 * i + k);
    for (int i = 0; i < 2; i++) {
        l->p[i].a = by * (i + 3);
        l->p[i].b = (signed char)(by + i);
        for (int k = 0; k < 4; k++) l->qq[i][k] = by * 100 + 10 * i + k;
    }
    l->d = l->e = l->f = (signed char)by;
}

__attribute__((noinline)) static u64 total(const struct low *l) {
    u64 s = sum((quad_1 *)&l->q, 1) + sum((quad_1 *)l->qq, 2);
    for (int k = 0; k < 3; k++) s += (u64)(l->r[k] * 4);
    for (int i = 0; i < 2; i++)
        for (int k = 0; k < 3; k++) s = s * 5 + (u64)l->g[i][k];
    return s + (u64)l->p[1].a * 7 + (u64)l->p[0].b + (u64)l->d + (u64)l->e + (u64)l->f;
}

/* An array parameter of a low name: a pointer to elements anywhere. */
__attribute__((noinline)) static u64 of_parameter(int_1 v[], int n) {
    u64 s = 0;
    for (int i = 0; i < n; i++) s += (u64)v[i] << i;
    return s;
}

/* The place of the literals of a function, whatever its frame holds. */
__attribute__((noinline)) static unsigned long literals(int n) {
    signed char odd[3] = { (signed char)n, 2, 3 };
    int *q = (quad16){ n, n + 1, n + 2, n + 3 };
    signed char *t = (three32){ (signed char)n };
    int32a *i = &(int32a){ n * 2 };
    pair16 *p = &(pair16){ n * 3, 4 };
    unsigned long low = AT(q, 16) + AT(t, 32) + AT(i, 32) + AT(p, 16);
    return low * 100000 + (unsigned long)(q[3] + t[0] + *i + p->a + p->b + odd[2]);
}

int main(void) {
    show("sizes", sizeof(quad16) * 1000000 + sizeof(quad_1) * 10000 + sizeof(three32) * 100 + sizeof(grid_1));
    show("alignments", _Alignof(quad16) * 100000 + _Alignof(quad_1) * 10000 + _Alignof(three32) * 100 + _Alignof(reals_2));
    show("low", sizeof(struct low) * 100 + _Alignof(struct low));
    show("low offsets", __builtin_offsetof(struct low, q) * 1000000 + __builtin_offsetof(struct low, r) * 10000
                            + __builtin_offsetof(struct low, g) * 100 + __builtin_offsetof(struct low, p));
    show("low arrays", __builtin_offsetof(struct low, qq));
    show("high", sizeof(struct high) * 100 + _Alignof(struct high));
    show("high offsets", __builtin_offsetof(struct high, q) * 1000000 + __builtin_offsetof(struct high, t) * 1000
                             + __builtin_offsetof(struct high, b));

    show("globals", sum(&low_global, 1) + (u64)high_global[2] + (u64)(pad1 + pad2 + pad3));
    show("global addresses", AT(high_global, 32) * 1000 + AT(highs, 32) * 100 + AT(&highs[1].q, 16) * 10
                                 + AT(highs[1].b, 16));
    show("initialized", total(&lows[0]));
    fill(&lows[1], 6);
    show("filled", total(&lows[1]));

    /* At every address the structure may have, aligned to 2 as its members
       ask; the arrays of ints at every address. */
    static union {
        _Alignas(16) signed char bytes[400];
        double d;
    } raw;
    for (int shift = 0; shift < 8; shift++) {
        struct low *l = (struct low *)(raw.bytes + 2 * shift);
        fill(l, shift + 2);
        struct low copy = *l;
        copy.q[shift % 4] += 1;
        quad_1 *q = (quad_1 *)(raw.bytes + 200 + shift);
        for (int k = 0; k < 4; k++) (*q)[k] = copy.q[k] * 3;
        show("shifted", total(l) + total(&copy) + sum(q, 1) + of_parameter(*q, 4) + of_parameter(l->q, 4));
    }

    quad_1 low_local = { 9, 8, 7 };
    quad16 high_local = { 1 };
    __typeof__(high_global) like = { 4 };
    __typeof__(high_local[0]) element = 5;
    low_local[3] = element;
    show("locals", sum(&low_local, 1) + (u64)high_local[0] + (u64)like[0]);
    show("local addresses", AT(high_local, 16) * 100 + AT(like, 32));

    show("literals at file scope", (u64)(literal[3] + *scalar + record->a + record->b));
    show("their addresses", AT(literal, 16) + AT(scalar, 32) + AT(record, 16));
    show("literals", literals(3));
    show("literals again", literals(-3));
    show("literal sizes", sizeof((quad16){ 1 }) * 100 + sizeof((int32a){ 1 }));
    flush();
    return 0;
}
