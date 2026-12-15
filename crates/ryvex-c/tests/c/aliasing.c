/* What the rules of C on types let the optimizer assume, and what they do
   not: an object read through a character type, a union, memcpy, a signed
   or unsigned variant of its type, a pointer to one of its members; the
   members of a structure written through pointers that may be the same;
   arrays at the end of a structure used past their declared bound. Each
   function is made so that a load moved or reused across a store that may
   write it changes what the program prints. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct body { double x, y, z, vx, vy, vz, mass; };
struct node { int kind; struct node *next; long count; };
struct head { int n; int items[]; };
struct old_tail { long n; long data[1]; };
struct inner { int a; int b[4]; };
struct outer { long tag; struct inner in; double w; };
struct base { int type; };
struct derived { struct base b; int extra; };
union pun { double d; unsigned long long u; float f[2]; unsigned u32[2]; };

/* b and c may be the same body: the masses are read again after each
   store to a speed. */
__attribute__((noinline)) static double pull(struct body *b, struct body *c, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) {
        b->vx -= c->x * c->mass;
        c->vy += b->y * b->mass;
        b->mass += 0.5;
        s += b->vx + c->vy + c->mass;
    }
    return s;
}

/* The bytes of a double changed through a char pointer: read again. */
__attribute__((noinline)) static double through_chars(double *d, unsigned char *p, int n) {
    double s = 0;
    for (int i = 0; i < n; i++) {
        s += *d;
        p[0] ^= 0x80;
        p[7] ^= 0x80;
    }
    return s;
}

/* The bits of a double through a union, written and read in a loop. */
__attribute__((noinline)) static unsigned long long through_union(union pun *u, int n) {
    unsigned long long s = 0;
    for (int i = 0; i < n; i++) {
        u->d = i * 1.5;
        s += u->u >> 40;
        u->f[0] = 2.0f;
        s += u->u32[0] >> 20;
    }
    return s;
}

/* memcpy moves the bytes of a double into a long and back. */
__attribute__((noinline)) static long long through_memcpy(double *d, long long *l, int n) {
    long long s = 0;
    for (int i = 0; i < n; i++) {
        *d = i + 0.25;
        memcpy(l, d, sizeof *l);
        s += *l >> 44;
        *l += 1LL << 40;
        memcpy(d, l, sizeof *d);
        s += (long long)*d;
    }
    return s;
}

/* int and unsigned int are the same object. */
__attribute__((noinline)) static unsigned signedness(int *a, unsigned *b, int n) {
    unsigned s = 0;
    for (int i = 0; i < n; i++) {
        *b += 3;
        s += *a;
        *a -= 1;
    }
    return s;
}

/* A pointer to a member and the member through the structure. */
__attribute__((noinline)) static long member_pointer(struct node *nd, long *count, int n) {
    long s = 0;
    for (int i = 0; i < n; i++) {
        *count += i;
        s += nd->count;
        nd->count *= 2;
        s += *count & 0xff;
    }
    return s;
}

/* The flexible member and the old idiom of an array of one, read past
   their bound through a variable index. */
__attribute__((noinline)) static long tails(struct head *h, struct old_tail *t, int n) {
    long s = 0;
    for (int i = 0; i < n; i++) {
        h->items[i + 1] = h->items[i] + i;
        t->data[i + 1] = t->data[i] * 2 + h->n;
        s += h->items[n] + t->data[n];
    }
    return s;
}

/* An array inside a nested structure, a constant index and a variable one
   that reach the same element. */
__attribute__((noinline)) static long nested(struct outer *o, int k, int n) {
    long s = 0;
    for (int i = 0; i < n; i++) {
        o->in.b[k] += i;
        s += o->in.b[2] + o->in.a;
        o->in.a ^= o->in.b[k];
        o->w += 1;
    }
    return s + (long)o->w;
}

/* A structure that starts with another: the common member through both. */
__attribute__((noinline)) static int prefix(struct derived *d, struct base *b, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        b->type += 2;
        s += d->b.type * 3 + d->extra;
        d->b.type -= 1;
    }
    return s;
}

/* Two lists that may share nodes: the counts are read again after each
   write of the other. */
__attribute__((noinline)) static long lists(struct node *a, struct node *b) {
    long s = 0;
    for (; a && b; a = a->next, b = b->next) {
        a->count += b->count;
        b->count += a->count;
        s += a->count + b->kind;
    }
    return s;
}

int main(void) {
    struct body bodies[2] = {
        { 1, 2, 3, 0, 0, 0, 4 },
        { 5, 6, 7, 0, 0, 0, 8 },
    };
    /* Each call before the printf that shows it: the order of the
       arguments of a call is not that of the program. */
    double two = pull(&bodies[0], &bodies[1], 5);
    double one = pull(&bodies[0], &bodies[0], 5);
    printf("pull %.6f %.6f\n", two, one);
    printf("bodies %.6f %.6f %.6f\n", bodies[0].vx, bodies[0].vy, bodies[1].mass + bodies[0].mass);

    double d = 3.5;
    printf("chars %.6f\n", through_chars(&d, (unsigned char *)&d, 7));

    union pun u;
    memset(&u, 0, sizeof u);
    printf("union %llu\n", through_union(&u, 9));

    double dd = 0;
    long long ll = 0;
    printf("memcpy %lld\n", through_memcpy(&dd, &ll, 6));

    int x = 10;
    unsigned sum = signedness(&x, (unsigned *)&x, 8);
    printf("signedness %u %d\n", sum, x);

    struct node nd = { 1, 0, 3 };
    long counted = member_pointer(&nd, &nd.count, 6);
    printf("member %ld %ld\n", counted, nd.count);

    struct head *h = malloc(sizeof *h + 12 * sizeof(int));
    struct old_tail *t = malloc(sizeof *t + 12 * sizeof(long));
    h->n = 3;
    t->n = 0;
    for (int i = 0; i < 12; i++) {
        h->items[i] = i;
        t->data[i] = 1;
    }
    printf("tails %ld\n", tails(h, t, 10));
    free(h);
    free(t);

    struct outer o = { 7, { 1, { 2, 3, 4, 5 } }, 0.5 };
    long first = nested(&o, 2, 6);
    long second = nested(&o, 1, 4);
    printf("nested %ld %ld\n", first, second);

    struct derived dv = { { 5 }, 9 };
    int typed = prefix(&dv, &dv.b, 7);
    printf("prefix %d %d\n", typed, dv.b.type);

    struct node ns[4];
    for (int i = 0; i < 4; i++) {
        ns[i].kind = i;
        ns[i].count = i + 1;
        ns[i].next = i < 3 ? &ns[i + 1] : 0;
    }
    long shifted = lists(&ns[0], &ns[1]);
    long shared = lists(&ns[0], &ns[0]);
    printf("lists %ld %ld\n", shifted, shared);
    return 0;
}
