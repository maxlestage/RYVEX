/* Vectors of 16 and 8 bytes as members of packed structures, at every
   misalignment: read, computed with, written and copied whole. A processor
   that refuses a misaligned access (SPARC64, MIPS64, ARM before ARMv7)
   stops the program where the compiler does not split their accesses.
   Needs no C library. */
#include "free.h"

typedef int v4si __attribute__((vector_size(16)));
typedef short v4hi __attribute__((vector_size(8)));
typedef double v2df __attribute__((vector_size(16)));

struct __attribute__((packed)) pv {
    char c;
    v4si v;
    v4hi h;
    char d;
    v2df f;
};

static void show_v(const char *name, v4si v) {
    put_str(name);
    for (int k = 0; k < 4; k++) {
        put_char(' ');
        put_long(v[k]);
    }
    put_char('\n');
}

static void show_h(const char *name, v4hi h) {
    put_str(name);
    for (int k = 0; k < 4; k++) {
        put_char(' ');
        put_long(h[k]);
    }
    put_char('\n');
}

__attribute__((noinline)) static v4si twice(const struct pv *p) {
    return p->v + p->v;
}

__attribute__((noinline)) static void put_square(struct pv *p, v4si x) {
    p->v = x * x;
}

__attribute__((noinline)) static v4hi half_sum(const struct pv *p) {
    v4hi h = p->h;
    return h + h;
}

__attribute__((noinline)) static void put_half(struct pv *p, v4hi x) {
    p->h = x;
}

__attribute__((noinline)) static long scaled(struct pv *p, double k) {
    p->f = p->f * k;
    return (long)(p->f[0] * 10) + (long)(p->f[1] * 100);
}

__attribute__((noinline)) static void copy_v(struct pv *to, const struct pv *from) {
    to->v = from->v;
    to->h = from->h;
}

/* Bytes whose first ones put the structures at every misalignment. */
static union {
    double align;
    unsigned char bytes[2 * sizeof(struct pv) + 16];
} raw;

int main(void) {
    for (int shift = 0; shift < 8; shift++) {
        struct pv *p = (struct pv *)(raw.bytes + shift);
        v4si x = {shift, -2 * shift, 300, -4000 + shift};
        put_square(p, x);
        show_v("square", p->v);
        show_v("twice", twice(p));
        v4hi h = {(short)shift, 2, -3, (short)(1000 * shift)};
        put_half(p, h);
        show_h("half", half_sum(p));
        p->f = (v2df){0.5 + shift, -1.25};
        put_long(scaled(p, 3.0));
        put_char('\n');
        struct pv *q = (struct pv *)(raw.bytes + 7 - shift + sizeof(struct pv));
        copy_v(q, p);
        show_v("copied", q->v);
        show_h("copied half", q->h);
    }
    struct pv local = {1, {5, 6, 7, 8}, {9, 10, 11, 12}, 2, {0.25, 4.0}};
    show_v("local", twice(&local));
    show_h("local half", half_sum(&local));
    put_long(scaled(&local, -2.0));
    put_char('\n');
    flush();
    return 0;
}
