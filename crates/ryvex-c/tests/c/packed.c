/* The members of packed structures, out of their alignment: integers of
   16, 32 and 64 bits, floats, doubles and pointers read and written at odd
   places, in globals, in locals, through pointers, in arrays of such
   structures, in a structure aligned to 2, through `#pragma pack`, in
   bit-fields, volatile, by compound assignments and by copies; and through
   pointers to names of types aligned below their types, as zstd reads
   memory. A processor that refuses a misaligned access (SPARC64, MIPS64,
   ARM before ARMv7) stops the program where the compiler does not split
   it. Needs no C library. */
#include "free.h"

typedef unsigned long long u64;

struct __attribute__((packed)) odd {
    char c;
    short s;
    int i;
    long long l;
    float f;
    double d;
    void *p;
    unsigned short us;
    unsigned u;
};

/* Packed but aligned to 2: the members at 2, 6, 10... */
struct __attribute__((packed, aligned(2))) even {
    char c;
    char pad;
    int i;
    long long l;
    double d;
};

/* One member packed: `i` right after `c`. */
struct one {
    char c;
    int i __attribute__((packed));
    short s;
};

#pragma pack(push, 1)
struct pragma {
    char c;
    double d;
    int i;
    struct one inner;
};
#pragma pack(pop)

struct __attribute__((packed)) bits {
    char c;
    unsigned a : 3;
    unsigned b : 20;
    long long w : 40;
};

/* An aligned structure inside a packed one: its copies are of bytes. */
struct point {
    int x, y;
    double z;
};

struct __attribute__((packed)) holder {
    char c;
    struct point pt;
    int tail[3];
};

struct odd g = {1, -2, 0x12345678, 0x123456789abcdefLL, 1.5f, -2.25, 0, 7, 0xdeadbeef};
struct odd garr[3];
struct pragma gp = {3, 3.5, 99, {4, 5, 6}};
static int target = 42;

static void put_u64(u64 v) {
    put_hex((unsigned long)(v >> 32));
    put_char(':');
    put_hex((unsigned long)(v & 0xffffffffu));
}

static u64 float_bits(float f) {
    union { float f; unsigned u; } x = {f};
    return x.u;
}

static u64 double_bits(double d) {
    union { double d; u64 u; } x = {d};
    return x.u;
}

static void show(const char *name, u64 v) {
    put_str(name);
    put_char(' ');
    put_u64(v);
    put_char('\n');
}

static void show_odd(const char *name, const struct odd *o) {
    put_str(name);
    put_char(':');
    put_char(' ');
    put_long(o->c);
    put_char(' ');
    put_long(o->s);
    put_char(' ');
    put_long(o->i);
    put_char(' ');
    put_u64((u64)o->l);
    put_char(' ');
    put_u64(float_bits(o->f));
    put_char(' ');
    put_u64(double_bits(o->d));
    put_char(' ');
    put_long(o->p == &target ? 1 : o->p == 0 ? 0 : -1);
    put_char(' ');
    put_long(o->us);
    put_char(' ');
    put_u64(o->u);
    put_char('\n');
}

__attribute__((noinline)) static void write_odd(struct odd *o, int k) {
    o->c = (char)k;
    o->s = (short)(-300 * k);
    o->i = 0x01020304 * k;
    o->l = 0x0102030405060708LL * k;
    o->f = 0.75f * (float)k;
    o->d = -1.125 * k;
    o->p = k ? &target : 0;
    o->us = (unsigned short)(65000 + k);
    o->u = 0xf0e0d0c0u + (unsigned)k;
}

__attribute__((noinline)) static void bump_odd(struct odd *o) {
    o->s += 3;
    o->i *= 5;
    o->l -= 0x1111111111LL;
    o->f *= 2.0f;
    o->d += 0.5;
    o->us ^= 0x5555;
    o->u >>= 4;
    ++*(int *)o->p;
}

__attribute__((noinline)) static u64 sum_odd(const struct odd *o) {
    return (u64)o->s + (u64)o->i + (u64)o->l + float_bits(o->f) + double_bits(o->d) + o->us + o->u;
}

__attribute__((noinline)) static int read_target(const struct odd *o) {
    return *(int *)o->p;
}

__attribute__((noinline)) static u64 read_even(const struct even *e) {
    return (u64)e->i + (u64)e->l + double_bits(e->d);
}

__attribute__((noinline)) static void write_even(struct even *e, int k) {
    e->i = -7 * k;
    e->l = 0x7766554433221100LL + k;
    e->d = 0.125 * k;
}

__attribute__((noinline)) static u64 read_one(const struct one *o) {
    return (u64)o->i * 3 + (u64)o->s;
}

__attribute__((noinline)) static void write_pragma(struct pragma *p, int k) {
    p->d = 6.5 * k;
    p->i = 1000 + k;
    p->inner.i = -k;
    p->inner.s = (short)(k * 9);
}

__attribute__((noinline)) static u64 read_pragma(const struct pragma *p) {
    return double_bits(p->d) + (u64)p->i + (u64)p->inner.i + (u64)p->inner.s;
}

__attribute__((noinline)) static u64 read_bits(const struct bits *b) {
    return (u64)b->a + ((u64)b->b << 3) + ((u64)b->w << 23);
}

__attribute__((noinline)) static void write_bits(struct bits *b, int k) {
    b->a = (unsigned)k;
    b->b = 0xabcde + (unsigned)k;
    b->w = -0x123456789LL * k;
}

__attribute__((noinline)) static void move_point(struct holder *h, const struct point *from) {
    h->pt = *from;
    h->tail[1] = h->pt.x + h->pt.y;
}

__attribute__((noinline)) static struct point take_point(const struct holder *h) {
    return h->pt;
}

__attribute__((noinline)) static int sum_tail(const struct holder *h, int n) {
    int s = 0;
    for (int k = 0; k < n; k++)
        s += h->tail[k];
    return s;
}

/* Names of types aligned below their types, as zstd reads and writes
   memory: what their pointers point to is at any address. */
typedef unsigned short u16_any __attribute__((aligned(1)));
typedef __attribute__((aligned(1))) unsigned u32_any;
typedef u64 u64_any __attribute__((aligned(1)));
typedef double double_any __attribute__((aligned(1)));

__attribute__((noinline)) static u64 read_any(const void *p) {
    const unsigned char *b = p;
    u64 x = *(const u16_any *)(b + 1) + ((u64)*(const u32_any *)(b + 3) << 16);
    return x ^ *(const u64_any *)(b + 7) ^ double_bits(*(const double_any *)(b + 17));
}

__attribute__((noinline)) static void write_any(void *p, int k) {
    unsigned char *b = p;
    *(u16_any *)(b + 1) = (unsigned short)(0xa1b2 + k);
    *(u32_any *)(b + 3) = 0xc3d4e5f6u + (unsigned)k;
    *(u64_any *)(b + 7) = 0x0123456789abcdefULL * (u64)(k + 1);
    *(double_any *)(b + 17) = 1.25 * k;
}

__attribute__((noinline)) static u64 sum_any(const u32_any *p, int n) {
    u64 s = 0;
    for (int k = 0; k < n; k++)
        s += p[k];
    return s;
}

/* Bytes whose first ones put the structures at every misalignment. */
static union {
    u64 align;
    unsigned char bytes[8 * sizeof(struct odd) + 16];
} raw;

int main(void) {
    show_odd("global", &g);
    g.p = &target;
    g.i += 1;
    g.l <<= 4;
    g.d = g.d * 3;
    show_odd("global changed", &g);
    show("global sum", sum_odd(&g));

    for (int k = 0; k < 3; k++)
        write_odd(&garr[k], k + 1);
    for (int k = 0; k < 3; k++) {
        bump_odd(&garr[k]);
        show_odd("array", &garr[k]);
    }
    show("target", (u64)read_target(&garr[2]));
    volatile struct odd *vo = &garr[1];
    vo->i = 77;
    vo->l = vo->i * -3LL;
    vo->d = vo->l;
    show("volatile", (u64)vo->i + (u64)vo->l + double_bits(vo->d));

    for (int shift = 0; shift < 8; shift++) {
        struct odd *o = (struct odd *)(raw.bytes + shift);
        write_odd(o, shift + 2);
        bump_odd(o);
        show("shifted sum", sum_odd(o));
    }

    struct odd local;
    write_odd(&local, 5);
    local.d -= 1;
    local.i = local.s * 7;
    show_odd("local", &local);
    struct odd copy = local;
    copy.l += 1;
    show_odd("copy", &copy);

    struct even e;
    write_even(&e, 3);
    show("even", read_even(&e));
    struct even *ep = (struct even *)(raw.bytes + 2);
    write_even(ep, 4);
    show("even shifted", read_even(ep));

    struct one one = {1, 0x7fff0001, -4};
    show("one", read_one(&one));
    show("one sizes", sizeof(struct one) * 100 + _Alignof(struct one));

    show("pragma", read_pragma(&gp));
    write_pragma(&gp, 2);
    show("pragma changed", read_pragma(&gp));
    show("pragma size", sizeof(struct pragma));

    struct bits b;
    for (unsigned k = 0; k < sizeof b; k++)
        ((unsigned char *)&b)[k] = 0;
    write_bits(&b, 5);
    show("bits", read_bits(&b));
    struct bits *bp = (struct bits *)(raw.bytes + 5);
    write_bits(bp, 6);
    show("bits shifted", read_bits(bp));

    struct holder h = {9, {1, 2, 3.0}, {4, 5, 6}};
    struct point q = {10, 20, 30.5};
    move_point(&h, &q);
    struct point r = take_point(&h);
    show("holder", (u64)r.x + (u64)r.y + double_bits(r.z) + (u64)sum_tail(&h, 3));
    struct holder *hp = (struct holder *)(raw.bytes + 3);
    *hp = h;
    hp->tail[2] = 77;
    show("holder shifted", (u64)take_point(hp).y + (u64)sum_tail(hp, 3));

    for (int shift = 0; shift < 4; shift++) {
        write_any(raw.bytes + shift, shift);
        show("any", read_any(raw.bytes + shift));
    }
    u32_any *up = (u32_any *)(raw.bytes + 1);
    for (int k = 0; k < 5; k++)
        up[k] = 0x10203040u * (unsigned)(k + 1);
    show("any sum", sum_any(up, 5));
    volatile u32_any *vp = (volatile u32_any *)(raw.bytes + 2);
    *vp = 0x01020304;
    show("any volatile", *vp);

    flush();
    return 0;
}
