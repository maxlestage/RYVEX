/* Structures: by pointer, by value in registers and in memory, returned. */
#include "common.h"

struct Pair { int a, b; };
struct Wide { long x, y; };
struct Dbl { double re, im; };
struct Big { long a, b, c, d; };
struct Mixed { char tag; double value; short count; };
struct Node { int value; struct Node *next; };
struct Outer { struct Pair p; int arr[3]; struct Dbl d; };

__attribute__((noinline)) static struct Pair make_pair(int a, int b) { struct Pair p = {a, b}; return p; }
__attribute__((noinline)) static int pair_sum(struct Pair p) { return p.a * 10 + p.b; }
__attribute__((noinline)) static struct Wide make_wide(long x) { struct Wide w = {x, -x * 3}; return w; }
__attribute__((noinline)) static long wide_dot(struct Wide a, struct Wide b) { return a.x * b.x + a.y * b.y; }
__attribute__((noinline)) static struct Dbl cmul(struct Dbl a, struct Dbl b) {
    struct Dbl r = {a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re};
    return r;
}
__attribute__((noinline)) static struct Big make_big(long base) {
    struct Big b = {base, base + 1, base * 2, base * base};
    return b;
}
__attribute__((noinline)) static long big_sum(struct Big b, int scale, struct Big c) {
    return (b.a + b.b + b.c + b.d) * scale - (c.a + c.d);
}
__attribute__((noinline)) static struct Mixed make_mixed(char t, double v, short n) {
    struct Mixed m = {t, v, n};
    return m;
}
__attribute__((noinline)) static double mixed_val(struct Mixed m) { return m.tag + m.value * m.count; }
__attribute__((noinline)) static void scale(struct Outer *o, int k) {
    o->p.a *= k;
    o->p.b *= k;
    for (int i = 0; i < 3; i++)
        o->arr[i] += k;
    o->d.re *= k;
}
__attribute__((noinline)) static int list_sum(const struct Node *n) {
    int s = 0;
    for (; n; n = n->next)
        s += n->value;
    return s;
}
__attribute__((noinline)) static long many(long a, long b, long c, long d, long e, long f, long g, long h, struct Wide w,
                                           double x, struct Big big) {
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + w.x - w.y + (long)x + big.c;
}

int main(void) {
    struct Pair p = make_pair(3, 4);
    printf("pair %d %d sum %d\n", p.a, p.b, pair_sum(p));
    struct Wide w = make_wide(7);
    printf("wide %ld %ld dot %ld\n", w.x, w.y, wide_dot(w, make_wide(-2)));
    struct Dbl z = {1.5, -2.0};
    struct Dbl z2 = cmul(z, z);
    printf("cmul %.2f %.2f\n", z2.re, z2.im);
    struct Big b = make_big(5);
    printf("big %ld %ld %ld %ld sum %ld\n", b.a, b.b, b.c, b.d, big_sum(b, 3, make_big(2)));
    struct Mixed m = make_mixed('A', 2.5, 4);
    printf("mixed %c %.1f %d val %.1f\n", m.tag, m.value, m.count, mixed_val(m));
    struct Outer o = {{1, 2}, {10, 20, 30}, {0.5, 0.25}};
    struct Outer copy = o;
    scale(&o, 3);
    printf("outer %d %d %d %d %d %.2f copy %d %d\n", o.p.a, o.p.b, o.arr[0], o.arr[1], o.arr[2], o.d.re, copy.p.a,
           copy.arr[2]);
    struct Node nodes[5];
    for (int i = 0; i < 5; i++) {
        nodes[i].value = i * i;
        nodes[i].next = i < 4 ? &nodes[i + 1] : 0;
    }
    printf("list %d\n", list_sum(nodes));
    long r = many(1, 2, 3, 4, 5, 6, 7, 8, w, 9.75, b);
    printf("many %ld\n", r);
    struct Big arr[3];
    for (int i = 0; i < 3; i++)
        arr[i] = make_big(i + 1);
    struct Big t = arr[0];
    arr[0] = arr[2];
    arr[2] = t;
    printf("swap %ld %ld\n", arr[0].d, arr[2].d);
    return (int)((r + pair_sum(p)) % 256);
}
