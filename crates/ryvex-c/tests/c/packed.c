/* The members of packed structures, out of their alignment: integers of
   16, 32 and 64 bits, floats, doubles and pointers read and written at odd
   places, in globals, in locals, through pointers, in arrays of such
   structures, in a structure aligned to 2, through `#pragma pack`, in
   bit-fields, volatile, by compound assignments and by copies; through
   pointers to names of types aligned below their types, as zstd reads
   memory, and in the objects and the members declared with such names,
   which are aligned as the names say (structures that hold them are laid
   out so). A processor that refuses a misaligned access (SPARC64, MIPS64,
   ARM before ARMv7) stops the program where the compiler does not split
   it. A packed enumeration has the narrowest type that holds its values.
   Needs no C library. */
#include "free.h"

typedef unsigned long long u64;

/* The compiler of Microsoft's targets has no narrow enumerations. */
#ifndef _WIN32
enum __attribute__((packed)) e8 { E8 = 255 };
enum es8 { ES8 = -1, ES8_MAX = 127 } __attribute__((__packed__));
enum es16 { ES16 = -1, ES16_MAX = 128 } __attribute__((packed));
enum e16 { E16 = 256 } __attribute__((packed));
enum e32 { E32 = 65536 } __attribute__((packed));
enum es32 { ES32 = -32769 } __attribute__((packed));
enum e64 { E64 = 0x100000000 } __attribute__((packed));
struct enums { enum e8 a; enum es16 b; enum es8 c; enum e8 bits : 3; };
_Static_assert(sizeof(enum e8) == 1 && sizeof(enum es8) == 1 && sizeof(enum es16) == 2 && sizeof(enum e16) == 2, "");
_Static_assert(sizeof(enum e32) == 4 && sizeof(enum es32) == 4 && sizeof(enum e64) == 8, "");
_Static_assert(sizeof(struct enums) == 6 && (enum e8)-1 > 0 && (enum es8)255 == -1 && (enum es16)-1 < 0, "");
_Static_assert(__builtin_types_compatible_p(enum e8, unsigned char), "");
#endif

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

/* Members of those names, aligned as the names say: the structure is
   aligned to 1, its members are at 1, 5, 7, 15... and its arrays of them at
   any place too. A name may raise the alignment as well. */
struct named_members {
    char c;
    u32_any u;
    u16_any h;
    u64_any l;
    double_any d;
    char t;
    u32_any a[3];
};

typedef unsigned u32_wide __attribute__((aligned(8)));
struct wide_member { char c; u32_wide w; };

/* Bit-fields of such a name start at any byte. */
struct named_bits { char a; u32_any b : 20; u32_any c : 30; char d; };

/* Variables of those names: aligned to 1 between bytes, as is a variable
   an attribute aligns below its type. */
static char named_pad1 = 1;
static u32_any named_g = 0x11223344u;
static char named_pad2 = 2;
static u64_any named_g64 = 0x0102030405060708ULL;
static char named_pad3 = 3;
static u32_any named_garr[5] = {10, 20, 30, 40, 50};
static char named_pad4 = 4;
static unsigned named_attr __attribute__((aligned(1))) = 77;
static struct named_members named_gm = {1, 0x01020304u, 0x0506, 0x0708090a0b0c0d0eULL, 2.5, 3, {7, 8, 9}};
static struct named_members named_gms[3];

__attribute__((noinline)) static u64 read_named(const struct named_members *m) {
    u64 x = m->u + ((u64)m->h << 32);
    x ^= m->l ^ double_bits(m->d) ^ (u64)(unsigned char)m->c ^ ((u64)(unsigned char)m->t << 56);
    return x + ((u64)(m->a[0] + m->a[1] * 3 + m->a[2] * 5) << 8);
}

__attribute__((noinline)) static void write_named(struct named_members *m, int k) {
    m->c = (char)k;
    m->u = 0x89abcdefu + (unsigned)k;
    m->h = (unsigned short)(0x1357 * (k + 1));
    m->l = 0x1122334455667788ULL ^ (u64)k;
    m->d = 0.5 * k - 3;
    m->t = (char)(k + 1);
    for (int i = 0; i < 3; i++)
        m->a[i] = (unsigned)(k * 100 + i);
}

__attribute__((noinline)) static u64 named_bits_of(struct named_bits *b, int k) {
    b->b = 0xabcde + (unsigned)k;
    b->c = 0x2bcdef01u + (unsigned)k;
    b->d = (char)k;
    return b->b + ((u64)b->c << 20) + ((u64)(unsigned char)b->d << 56);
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

    show("named layout", sizeof(struct named_members) * 100 + _Alignof(struct named_members));
    show("named offsets",
         __builtin_offsetof(struct named_members, u) * 1000000 + __builtin_offsetof(struct named_members, h) * 10000
             + __builtin_offsetof(struct named_members, l) * 100 + __builtin_offsetof(struct named_members, a));
    show("named sizes", sizeof(struct wide_member) * 10000 + _Alignof(struct wide_member) * 1000
                            + __builtin_offsetof(struct wide_member, w) * 100 + sizeof(struct named_bits) * 10
                            + _Alignof(struct named_bits));
    show("named types", _Alignof(u32_any) * 1000 + _Alignof(u32_any[3]) * 100 + _Alignof(u64_any) * 10
                            + _Alignof(u32_wide));
    show("named global", read_named(&named_gm));
    write_named(&named_gm, 4);
    named_gm.u += 3;
    named_gm.a[1] *= 7;
    show("named global changed", read_named(&named_gm));
    for (int k = 0; k < 3; k++) {
        write_named(&named_gms[k], k + 5);
        named_gms[k].l <<= 3;
        show("named array", read_named(&named_gms[k]));
    }
    for (int shift = 0; shift < 4; shift++) {
        struct named_members *m = (struct named_members *)(raw.bytes + shift);
        *m = named_gms[shift % 3];
        m->h ^= 0xffff;
        show("named shifted", read_named(m) + sum_any(m->a, 3));
    }
    named_g += (unsigned)named_pad1;
    named_g64 ^= (u64)named_pad2 << 60;
    named_garr[3] = named_garr[1] + (unsigned)named_pad3;
    named_attr *= (unsigned)named_pad4;
    show("named variables", named_g + named_g64 + sum_any(named_garr, 5) + named_attr);
    __typeof__(&named_gm.u) pu = &named_gm.u;
    *pu ^= 0xff00ff00u;
    __typeof__(&named_g) pg = &named_g;
    *pg -= 1;
    show("named addresses", *pu + (u64)*pg * 3 + sum_any(named_gm.a, 3));

    char lpad = 5;
    u32_any lnamed = 0xdeadbeefu;
    u64_any lnamed64 = 0x1122334455667788ULL;
    u32_any larr[4] = {1, 2, 3, 4};
    unsigned lattr __attribute__((aligned(1))) = 9;
    struct named_members lm;
    write_named(&lm, 9);
    lnamed += (unsigned)lpad;
    lnamed64 >>= lpad;
    larr[2] += lnamed;
    lattr <<= 2;
    lm.u = lnamed;
    show("named locals", lnamed + lnamed64 + larr[2] + lattr + read_named(&lm));
    show("named local array", sum_any(larr, 4));
    show("named alignments",
         _Alignof(lnamed) * 10000 + _Alignof(larr) * 1000 + _Alignof(named_attr) * 100 + _Alignof(lattr) * 10
             + _Alignof(named_gm.u));

    struct named_bits nb;
    for (unsigned k = 0; k < sizeof nb; k++)
        ((unsigned char *)&nb)[k] = 0;
    show("named bits", named_bits_of(&nb, 3));
    struct named_bits *nbp = (struct named_bits *)(raw.bytes + 3);
    show("named bits shifted", named_bits_of(nbp, 4));
    struct wide_member wm = {1, 0x55u};
    wm.w += (unsigned)wm.c;
    show("named wide", wm.w);

    flush();
    return 0;
}
