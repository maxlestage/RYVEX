/* Names of structures and unions aligned below or above their types
   (`typedef struct s t __attribute__((aligned(n)))`), as GCC and clang lay
   them out: the size stays that of the type, the alignment is that of the
   name, for the objects (global and local), the members of that type,
   which may land between bytes, and the arrays of them; what a pointer to
   such a name points to is at any address. `__typeof__` of a variable of
   such a name keeps its alignment; an attribute `aligned` of a variable
   replaces the alignment of its type, below or above it. Objects of those
   names are filled with zeros and copied whole, at every misalignment. A
   processor that refuses a misaligned access (SPARC64, MIPS64, ARM before
   ARMv7) stops the program where the compiler does not split it. Needs no
   C library. */
#include "free.h"

typedef unsigned long long u64;

struct pair {
    int a;
    char b;
};

struct wide {
    double d;
    int i;
};

typedef struct pair pair1 __attribute__((aligned(1)));
typedef struct pair pair2 __attribute__((aligned(2)));
typedef struct pair pair16 __attribute__((aligned(16)));
typedef __attribute__((aligned(1))) struct wide wide1;
typedef union {
    int i;
    short s[3];
} any1 __attribute__((aligned(1)));
typedef union {
    int i;
    short s[3];
} any32 __attribute__((aligned(32)));
typedef pair1 pair1b;
typedef pair1 pair4 __attribute__((aligned(4)));
typedef pair16 pair8 __attribute__((aligned(8)));

/* Members of those names. */
struct in1 { char c; pair1 p; char d; };
struct in2 { char c; pair2 p; };
struct in16 { char c; pair16 p; char d; };
struct inu { char c; any1 u; char d; any32 v; };
struct inw { char c; wide1 w[2]; short s; };
struct in4 { char c; pair4 p; pair1b q; };

/* Under `#pragma pack` and `packed`: the Microsoft layout keeps the
   alignment a name raises, the others do not. */
#pragma pack(push, 2)
struct pack16 { char c; pair16 p; };
struct pack1 { char c; pair1 p; };
#pragma pack(pop)
struct __attribute__((packed)) packed16 { char c; pair16 p; };

/* A record of such a member, a member of a packed one in turn. */
struct outer { char c; struct in16 in; };
#pragma pack(push, 1)
struct pack_outer { char c; struct outer o; };
#pragma pack(pop)

/* Variables of those names, between bytes, and an attribute of a variable
   that lowers or raises the alignment of its type. */
static char pad1 = 1;
static pair1 g1 = {0x01020304, 5};
static char pad2 = 2;
static pair1 garr[3] = {{1, 2}, {3, 4}, {5, 6}};
static char pad3 = 3;
static wide1 gw = {2.5, 7};
static char pad4 = 4;
static pair16 g16 = {16, 17};
static struct pair gattr1 __attribute__((aligned(1))) = {9, 10};
static pair16 gattr4 __attribute__((aligned(4)));
static pair1 gattr8 __attribute__((aligned(8)));
static struct in1 gin1[2] = {{1, {2, 3}, 4}, {5, {6, 7}, 8}};
static any1 gu = {0x7f};

/* `__typeof__` keeps the name: an unsigned aligned to 1 stays so. */
typedef unsigned u32a __attribute__((aligned(1)));
static u32a gv = 0xa1b2c3d4u;
static __typeof__(gv) gtv = 0x55667788u;
struct typed_member { char c; __typeof__(gv) x; };
struct typed_record { char c; __typeof__(g1) p; };

/* Bytes whose first ones put the structures at every misalignment. */
static union {
    u64 align;
    unsigned char bytes[128];
} raw;

static void show(const char *what, u64 v) {
    put_str(what);
    put_str(": ");
    put_long((long)v);
    put_char('\n');
}

__attribute__((noinline)) static u64 read_pair(const pair1 *p) {
    return (u64)(unsigned)p->a * 256 + (unsigned char)p->b;
}

__attribute__((noinline)) static void write_pair(pair1 *p, int k) {
    p->a = 0x10203040 + k;
    p->b = (char)(k + 1);
}

__attribute__((noinline)) static u64 read_wide(const wide1 *w) {
    return (u64)(w->d * 4) * 1000 + (unsigned)w->i;
}

__attribute__((noinline)) static void write_wide(wide1 *w, int k) {
    w->d = 0.25 * k + 1;
    w->i = k * 3;
}

__attribute__((noinline)) static u64 sum_pairs(const pair1 *p, int n) {
    u64 s = 0;
    for (int k = 0; k < n; k++)
        s += read_pair(&p[k]) * (u64)(k + 1);
    return s;
}

/* The bytes of an object, in an order of no importance (the byte order of
   the target). */
__attribute__((noinline)) static u64 bytes_of(const void *p, unsigned n) {
    const unsigned char *b = p;
    u64 s = 0;
    for (unsigned k = 0; k < n; k++)
        s += b[k] + (b[k] != 0) * 1000;
    return s;
}

/* The zeros of a local of such a name, and of an array of them, written
   where the initializer says nothing. */
__attribute__((noinline)) static u64 zeroed(int k) {
    pair1 a = {0};
    pair1 b = {.b = (char)k};
    pair1 arr[3] = {{k, 1}};
    wide1 w = {0};
    struct in1 m = {.d = (char)k};
    any1 u = {0};
    pair16 h = {0};
    struct pair attr __attribute__((aligned(1))) = {0};
    return bytes_of(&a, sizeof a) + bytes_of(&b, sizeof b) * 3 + bytes_of(arr, sizeof arr) * 5
           + bytes_of(&w, sizeof w) * 7 + bytes_of(&m, sizeof m) * 11 + bytes_of(&u, sizeof u) * 13
           + bytes_of(&h, sizeof h) * 17 + bytes_of(&attr, sizeof attr) * 19;
}

int main(void) {
    show("sizes", sizeof(pair1) * 1000000 + sizeof(pair2) * 10000 + sizeof(pair16) * 100 + sizeof(wide1));
    show("alignments", _Alignof(pair1) * 1000000 + _Alignof(pair2) * 100000 + _Alignof(pair16) * 1000
                           + _Alignof(wide1) * 100 + _Alignof(pair4) * 10 + _Alignof(pair1b));
    show("unions", sizeof(any1) * 1000000 + _Alignof(any1) * 10000 + sizeof(any32) * 100 + _Alignof(any32));
    show("lowered high", _Alignof(pair8));
    show("arrays", sizeof(pair1[3]) * 10000 + _Alignof(pair1[3]) * 1000 + sizeof(wide1[2]) * 10 + _Alignof(wide1[2]));
    show("strides", (u64)((char *)&garr[2] - (char *)&garr[0]) * 100 + (u64)((char *)&gin1[1] - (char *)&gin1[0]));

    show("in1", sizeof(struct in1) * 10000 + _Alignof(struct in1) * 1000 + __builtin_offsetof(struct in1, p) * 100
                    + __builtin_offsetof(struct in1, d));
    show("in2", sizeof(struct in2) * 100 + _Alignof(struct in2) * 10 + __builtin_offsetof(struct in2, p));
    show("in16", sizeof(struct in16) * 10000 + _Alignof(struct in16) * 100 + __builtin_offsetof(struct in16, p));
    show("inu", sizeof(struct inu) * 1000000 + _Alignof(struct inu) * 10000 + __builtin_offsetof(struct inu, u) * 100
                    + __builtin_offsetof(struct inu, v));
    show("inw", sizeof(struct inw) * 10000 + _Alignof(struct inw) * 1000 + __builtin_offsetof(struct inw, w) * 100
                    + __builtin_offsetof(struct inw, s));
    show("in4", sizeof(struct in4) * 10000 + __builtin_offsetof(struct in4, p) * 100 + __builtin_offsetof(struct in4, q));
    show("pack16", sizeof(struct pack16) * 1000 + _Alignof(struct pack16) * 10 + __builtin_offsetof(struct pack16, p));
    show("pack1", sizeof(struct pack1) * 1000 + _Alignof(struct pack1) * 10 + __builtin_offsetof(struct pack1, p));
    show("packed16",
         sizeof(struct packed16) * 1000 + _Alignof(struct packed16) * 10 + __builtin_offsetof(struct packed16, p));
    show("outer", sizeof(struct outer) * 100 + __builtin_offsetof(struct outer, in));
    show("pack outer", sizeof(struct pack_outer) * 10000 + _Alignof(struct pack_outer) * 100
                           + __builtin_offsetof(struct pack_outer, o));

    show("variables", _Alignof(g1) * 100000 + _Alignof(garr) * 10000 + _Alignof(g16) * 100 + _Alignof(gattr1) * 10
                          + _Alignof(gattr4));
    show("raised", _Alignof(gattr8) * 100 + _Alignof(gin1[1].p) * 10 + _Alignof(gu));
    show("aligned addresses", ((unsigned long)&g16 % 16) * 10 + (unsigned long)&gattr8 % 8);
    show("typeof", _Alignof(gtv) * 1000 + sizeof(struct typed_member) * 100 + sizeof(struct typed_record) * 10
                       + _Alignof(__typeof__(gv)));

    /* The globals between bytes, read and written. */
    show("global", read_pair(&g1) + (u64)(unsigned char)pad1);
    g1.a += 0x100;
    g1.b ^= 0x40;
    write_pair(&garr[1], 7);
    garr[2] = g1;
    garr[0].a <<= 4;
    show("global changed", read_pair(&g1) + sum_pairs(garr, 3) + (u64)(unsigned char)pad2);
    write_wide(&gw, 5);
    gw.i += pad3;
    show("global wide", read_wide(&gw) + (u64)(unsigned char)pad4);
    gattr1.a *= 3;
    gattr4 = g16;
    gattr4.a += 1;
    gattr8 = g1;
    show("attributes", (u64)gattr1.a * 1000 + (u64)gattr4.a * 10 + (unsigned char)gattr8.b);
    gin1[1].p = garr[1];
    gin1[0].p.a = gin1[1].p.a + 1;
    show("members", read_pair(&gin1[0].p) + read_pair(&gin1[1].p) * 3 + (unsigned char)gin1[1].d);
    gu.s[2] = 0x1234;
    show("union", (u64)(unsigned)gu.i + (u64)(unsigned short)gu.s[2]);
    gtv += gv;
    show("typeof variable", gtv);

    /* Through pointers at every misalignment. */
    for (int shift = 0; shift < 8; shift++) {
        pair1 *p = (pair1 *)(raw.bytes + shift);
        write_pair(p, shift);
        p->a ^= 0x0f0f;
        p[1] = *p;
        p[1].b += 1;
        wide1 *w = (wide1 *)(raw.bytes + 32 + shift);
        write_wide(w, shift);
        w->d *= 2;
        struct in1 *m = (struct in1 *)(raw.bytes + 64 + shift);
        m->p = p[1];
        m->d = (char)shift;
        show("shifted", read_pair(p) + sum_pairs(p, 2) + read_wide(w) * 7 + read_pair(&m->p) * 11 + m->d);
    }

    /* Locals of those names. */
    char lpad = 6;
    pair1 l1 = {0x0a0b0c0d, 1};
    pair1 larr[4] = {{1, 1}, {2, 2}};
    wide1 lw = {1.5, 2};
    pair16 l16 = {3, 4};
    any32 l32 = {5};
    struct pair lattr1 __attribute__((aligned(1))) = {6, 7};
    pair16 lattr4 __attribute__((aligned(4))) = {8, 9};
    __typeof__(gv) ltv = 0x01020304u;
    __typeof__(l1) ltp = l1;
    l1.a += lpad;
    larr[3] = l1;
    larr[2].b = lpad;
    lw.i *= lpad;
    l16.a += lpad;
    l32.s[2] = lpad;
    lattr1.a -= lpad;
    lattr4.b += lpad;
    ltv += (unsigned)lpad;
    ltp.b += lpad;
    show("locals", read_pair(&l1) + sum_pairs(larr, 4) + read_wide(&lw) + (u64)l16.a * 3 + (u64)l32.s[2]
                       + (u64)lattr1.a * 5 + (u64)lattr4.b * 7 + ltv + read_pair(&ltp));
    show("local alignments", _Alignof(l1) * 1000000 + _Alignof(larr) * 100000 + _Alignof(l16) * 1000
                                 + _Alignof(l32) * 10 + _Alignof(lattr1));
    show("local raised and lowered", _Alignof(lattr4) * 100 + _Alignof(ltv) * 10 + _Alignof(ltp));
    show("local addresses", ((unsigned long)&l16 % 16) * 10 + (unsigned long)&l32 % 32);
    show("zeroed", zeroed(3));
    show("zeroed again", zeroed(-2));

    flush();
    return 0;
}
