/* Structures passed and returned by value in every size class, functions
   with variable arguments read with va_arg, through direct and indirect
   calls. Needs no C library. */
#include "free.h"
#include <stdarg.h>

struct small { char c; short s; };
struct pair { int a, b; };
struct mixed { double d; int i; };
struct floats { float x, y, z; };
struct doubles { double a, b; };
struct big { long v[5]; char tag; };
struct nested { struct pair p; struct small s; };

static struct small make_small(char c, short s) { return (struct small){ c, s }; }
static struct pair swap_pair(struct pair p) { return (struct pair){ p.b, p.a }; }
static struct mixed scale(struct mixed m, double k) {
    m.d *= k;
    m.i = (int)(m.i * k);
    return m;
}
static struct floats cross(struct floats u, struct floats v) {
    return (struct floats){ u.y * v.z - u.z * v.y, u.z * v.x - u.x * v.z, u.x * v.y - u.y * v.x };
}
static struct doubles add_d(struct doubles a, struct doubles b) { return (struct doubles){ a.a + b.a, a.b + b.b }; }
static struct big fill(long start, char tag) {
    struct big b;
    for (int i = 0; i < 5; i++) b.v[i] = start + i * i;
    b.tag = tag;
    return b;
}
static long sum_big(struct big b) {
    long s = b.tag;
    for (int i = 0; i < 5; i++) s += b.v[i];
    b.v[0] = 0; /* a copy: the caller's is unchanged */
    return s;
}
static long many(struct pair a, struct mixed b, struct floats c, struct doubles d, struct big e, int f, double g,
                 struct small h, struct nested n) {
    return a.a + a.b + (long)b.d + b.i + (long)(c.x + c.y + c.z) + (long)(d.a * d.b) + e.v[4] + f + (long)g + h.c +
           h.s + n.p.a + n.s.s;
}

static double average(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0;
    for (int i = 0; i < n; i++) s += va_arg(ap, double);
    va_end(ap);
    return n ? s / n : 0;
}

static long mixed_args(const char *kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    long s = 0;
    for (; *kinds; kinds++) {
        if (*kinds == 'i') s = s * 10 + va_arg(ap, int);
        else if (*kinds == 'l') s = s * 10 + va_arg(ap, long);
        else if (*kinds == 'd') s = s * 10 + (long)va_arg(ap, double);
        else if (*kinds == 'p') s = s * 10 + *va_arg(ap, int *);
    }
    va_end(ap);
    return s;
}

static void print_floats(const char *label, struct floats f) {
    put_str(label);
    put_long((long)(f.x * 100));
    put_char(' ');
    put_long((long)(f.y * 100));
    put_char(' ');
    put_long((long)(f.z * 100));
    put_char('\n');
}

int main(void) {
    struct small s = make_small('x', -300);
    put_str("small ");
    put_long(s.c);
    put_char(' ');
    put_long(s.s);
    put_char('\n');
    struct pair p = swap_pair((struct pair){ 1, 2 });
    struct pair (*fp)(struct pair) = swap_pair;
    struct pair q = fp(p);
    put_str("pair ");
    put_long(p.a * 10 + p.b);
    put_char(' ');
    put_long(q.a * 10 + q.b);
    put_char('\n');
    struct mixed m = scale((struct mixed){ 1.5, 10 }, 3.0);
    put_str("mixed ");
    put_long((long)(m.d * 10));
    put_char(' ');
    put_long(m.i);
    put_char('\n');
    print_floats("cross ", cross((struct floats){ 1, 0, 0 }, (struct floats){ 0, 1, 0.5f }));
    struct doubles d = add_d((struct doubles){ 1.25, 2.5 }, (struct doubles){ 0.75, -0.5 });
    put_str("doubles ");
    put_long((long)(d.a * 100));
    put_char(' ');
    put_long((long)(d.b * 100));
    put_char('\n');
    struct big b = fill(100, 7);
    put_str("big ");
    put_long(sum_big(b));
    put_char(' ');
    put_long(b.v[0]);
    put_char('\n');
    struct nested n = { { 3, 4 }, { 'n', 5 } };
    put_str("many ");
    put_long(many(p, m, (struct floats){ 1, 2, 3 }, d, b, 9, 2.75, s, n));
    put_char('\n');
    put_str("average ");
    put_long((long)(average(5, 1.0, 2.0, 3.5, 4.0, 5.5) * 100));
    put_char(' ');
    put_long((long)(average(10, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0) * 100));
    put_char('\n');
    int k = 4;
    put_str("mixed args ");
    put_long(mixed_args("ildpidlidl", 1, 2L, 3.9, &k, 5, 6.1, 7L, 8, 9.0, 0L));
    put_char('\n');
    long (*mx)(const char *, ...) = mixed_args;
    put_str("indirect ");
    put_long(mx("iil", 4, 2, 7L));
    put_char('\n');
    flush();
    return (int)(sum_big(b) & 0x7f);
}
