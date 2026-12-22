/* Structures, unions, enums and bit-fields; copies and passing by value. */
#include <stdio.h>
#include <string.h>

enum color { RED, GREEN = 5, BLUE };
typedef enum { SMALL = -1, BIG = 1000 } size_kind;

struct point { int x, y; };
struct rect { struct point a, b; };
struct mixed { char c; double d; short s; };
struct pair { long a; double b; };
struct big { long v[5]; char tag; };
struct small { char a, b, c; };
struct fl { float x, y; };
struct flags {
    unsigned ready : 1;
    unsigned mode : 3;
    signed delta : 5;
    unsigned : 0;
    unsigned wide : 20;
};
union value { int i; float f; unsigned char bytes[4]; };
struct tagged {
    int kind;
    union { long l; double d; };
};

struct point make_point(int x, int y) {
    struct point p = { x, y };
    return p;
}

struct point add(struct point a, struct point b) {
    struct point r;
    r.x = a.x + b.x;
    r.y = a.y + b.y;
    return r;
}

struct pair swap_pair(struct pair p) {
    struct pair q = { (long)p.b, (double)p.a };
    return q;
}

struct big fill(int n) {
    struct big b;
    for (int i = 0; i < 5; i++) b.v[i] = n * i;
    b.tag = 'B';
    return b;
}

long sum_big(struct big b) {
    long s = 0;
    for (int i = 0; i < 5; i++) s += b.v[i];
    return s + b.tag;
}

struct small bump(struct small s) {
    s.a++;
    s.b++;
    s.c++;
    return s;
}

struct fl scale(struct fl v, float k) {
    v.x *= k;
    v.y *= k;
    return v;
}

int area(const struct rect *r) { return (r->b.x - r->a.x) * (r->b.y - r->a.y); }

int main(void) {
    struct point p = make_point(3, 4);
    struct point q = add(p, make_point(10, 20));
    printf("q %d %d\n", q.x, q.y);
    struct rect r = { { 1, 2 }, { 5, 7 } };
    printf("area %d\n", area(&r));
    struct rect r2 = r;
    r2.b.x = 11;
    printf("copy %d %d\n", r.b.x, r2.b.x);
    printf("sizes %zu %zu %zu %zu\n", sizeof(struct mixed), sizeof(struct big), sizeof(struct small), sizeof(union value));
    struct pair pr = swap_pair((struct pair){ 7, 2.5 });
    printf("pair %ld %.1f\n", pr.a, pr.b);
    struct big b = fill(3);
    printf("big %ld %c\n", sum_big(b), b.tag);
    struct small sm = bump((struct small){ 'a', 'b', 'c' });
    printf("small %c%c%c\n", sm.a, sm.b, sm.c);
    struct fl v = scale((struct fl){ 1.5f, -2.0f }, 3.0f);
    printf("fl %.2f %.2f\n", v.x, v.y);

    enum color c = BLUE;
    size_kind k = SMALL;
    printf("enum %d %d %d %d\n", RED, GREEN, c, k < 0);

    struct flags fl = { 1, 5, -3, 1000 };
    printf("bits %u %u %d %u size %zu\n", fl.ready, fl.mode, fl.delta, fl.wide, sizeof fl);
    fl.mode = 9;
    fl.delta += 20;
    fl.wide++;
    printf("bits %u %u %d %u\n", fl.ready, fl.mode, fl.delta, fl.wide);

    union value u;
    u.f = 1.0f;
    printf("union %08x %u\n", u.i, u.bytes[3]);
    struct tagged t = { 1, { .l = 42 } };
    t.d = 0.5;
    printf("tagged %d %.2f\n", t.kind, t.d);

    struct point arr[3] = { [2] = { 9, 9 }, [0].y = 1 };
    for (int i = 0; i < 3; i++) printf("arr %d %d\n", arr[i].x, arr[i].y);
    struct point *pp = arr;
    pp[1] = *pp;
    pp[1].x += 5;
    printf("pp %d %d\n", (pp + 1)->x, pp[1].y);
    /* ++ and -- of a compound literal, and of what is reached in one. */
    printf("literals %d %d", ++(int){ 3 } + sizeof (int){ 3 } + *&(int){ 4 } == 8 + sizeof(int), --(int){ 3 } * 2);
    printf(" %d %d %d\n", ++(struct point){ 4, 5 }.y, ++(int[]){ 6, 7 }[1], *++(int *){ (int[]){ 8, 9 } });
    struct mixed m;
    memset(&m, 0, sizeof m);
    m.c = 'z';
    m.d = 2.5;
    m.s = -7;
    struct mixed m2;
    m2 = m;
    printf("mixed %c %.1f %d\n", m2.c, m2.d, m2.s);
    return q.x + q.y;
}
