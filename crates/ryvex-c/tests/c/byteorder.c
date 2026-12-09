/* What depends on the byte order of the target, written so that every
   target prints the same: data read back byte by byte, bit-fields set by an
   initializer and by assignments, wide strings, unions read through another
   member, at run time and where the compiler computes them. Needs no C
   library. */
#include "free.h"
#include <stddef.h>
#include <stdint.h>

#define BIG (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)

void *memcpy(void *, const void *, unsigned long);

/* The byte of weight 256^i of an object of n bytes. */
#define BYTE(p, n, i) (((const unsigned char *)(p))[BIG ? (n) - 1 - (i) : (i)])

static void line(const char *what, unsigned long v) {
    put_str(what);
    put_str(": ");
    put_hex(v);
    put_char('\n');
}

static unsigned long weigh(const void *p, int n) {
    unsigned long v = 0;
    for (int i = n - 1; i >= 0; i--) v = v << 8 | BYTE(p, n, i);
    return v;
}

static int same(const void *a, const void *b, unsigned long n) {
    const unsigned char *x = a, *y = b;
    for (unsigned long i = 0; i < n; i++)
        if (x[i] != y[i]) return 0;
    return 1;
}

static void clear(void *p, unsigned long n) {
    volatile unsigned char *x = p;
    while (n--) *x++ = 0;
}

/* Data of every width. */
static const uint16_t g16 = 0x1234;
static const uint32_t g32 = 0x12345678;
static const uint64_t g64 = 0x123456789abcdef0;
static const int16_t gneg = -2;
static const float gf = 1.5f;
static const double gd = -2.25;
static const void *const gnull = 0;
static const short gshorts[3] = { 1, -2, 0x7fff };
static const struct { char c; int i; short s; long long l; } grecord = { 'x', 0x01020304, 0x0506, 0x0708090a0b0c0d0e };

struct fields {
    unsigned a : 4;
    unsigned b : 4;
    signed c : 7;
    unsigned d : 13;
    long long e : 40;
    signed char f;
    unsigned short g : 9;
    _Bool h : 1;
    unsigned long long i : 50;
};

static const struct fields gfields = { 1, 2, -3, 0x1abc, -0x123456789, -5, 0x155, 1, 0x2aaaa55555555 };

struct crossing {
    unsigned a : 30;
    unsigned b : 3;
    int : 0;
    signed c : 2;
    unsigned char d;
};

static struct crossing gcrossing = { 0x2bcdef01, 5, -1, 0xee };

union views {
    uint64_t u64;
    uint32_t u32[2];
    uint16_t u16[4];
    unsigned char b[8];
    double d;
    float f;
    struct { uint32_t first, second; } halves;
};

static const union views gview = { 0x0102030405060708 };
static const union views gfloat = { .f = 2.5f };
static const union views gdouble = { .d = 2.5 };

static const wchar_t gwide[] = L"a€z";
static const uint16_t g16s[] = u"b€";
static const uint32_t g32s[] = U"c\U0001f600";
static const int gints[2][2] = { { 1, 2 }, { 3, 0x04050607 } };

static void data(void) {
    line("u16", weigh(&g16, 2));
    line("u32", weigh(&g32, 4));
    line("u64", weigh(&g64, 8));
    line("i16", weigh(&gneg, 2));
    line("float", weigh(&gf, 4));
    line("double", weigh(&gd, 8));
    line("null", weigh(&gnull, 8));
    for (int i = 0; i < 3; i++) line("short", weigh(&gshorts[i], 2));
    line("record.c", (unsigned long)grecord.c);
    line("record.i", weigh(&grecord.i, 4));
    line("record.s", weigh((const char *)&grecord + offsetof(__typeof__(grecord), s), 2));
    line("record.l", (unsigned long)grecord.l);
    line("first byte", *(const unsigned char *)&g32 == (BIG ? 0x12 : 0x78));
    line("ints", weigh(&gints[1][1], 4) + (unsigned long)gints[1][0]);
}

static struct fields set_fields(int k) {
    struct fields v;
    clear(&v, sizeof v);
    v.a = (unsigned)k;
    v.b = (unsigned)k + 1;
    v.c = -3 * k;
    v.d = 0x1abc * (unsigned)k;
    v.e = -0x123456789 * (long long)k;
    v.f = (signed char)(-5 * k);
    v.g = 0x155 * (unsigned)k;
    v.h = k;
    v.i = 0x2aaaa55555555 * (unsigned long long)k;
    return v;
}

static void bit_fields(int k) {
    struct fields v = set_fields(k);
    line("fields by an initializer and by assignments", (unsigned long)same(&v, &gfields, sizeof v));
    line("a", v.a);
    line("b", v.b);
    line("c", (unsigned long)(long)v.c);
    line("d", v.d);
    line("e", (unsigned long)v.e);
    line("f", (unsigned long)(long)v.f);
    line("g", v.g);
    line("h", v.h);
    line("i", v.i);
    line("ga", gfields.a + gfields.b * 16u);
    line("ge", (unsigned long)gfields.e);
    line("gi", gfields.i);
    /* The first field takes the first bits in the order of the bytes. */
    line("first byte", *(const unsigned char *)&gfields == (BIG ? 0x12 : 0x21));
    v.c += 60;
    v.d++;
    v.e *= 8;
    v.g |= 0x1ff;
    v.i ^= ~0ull;
    v.a = v.b = 9;
    line("c", (unsigned long)(long)v.c);
    line("d", v.d);
    line("e", (unsigned long)v.e);
    line("g", v.g);
    line("i", v.i);
    line("a", v.a * 16u + v.b);

    struct crossing w;
    clear(&w, sizeof w);
    w.a = 0x2bcdef01u * (unsigned)k;
    w.b = 5u * (unsigned)k;
    w.c = -k;
    w.d = (unsigned char)(0xee * k);
    line("crossing", (unsigned long)same(&w, &gcrossing, sizeof w));
    gcrossing.a >>= 4;
    gcrossing.b ^= 7;
    gcrossing.c = 1;
    line("crossing", gcrossing.a + gcrossing.b + (unsigned long)gcrossing.c + gcrossing.d + sizeof gcrossing);
    struct crossing local = { 0x3fffffff, 2, -2, 3 };
    line("local", local.a + local.b + (unsigned long)(long)local.c + local.d);
}

static void unions(int k) {
    union views v;
    v.u64 = 0x0102030405060708 * (uint64_t)k;
    line("byte 0", BYTE(&v, 8, 0));
    line("byte 7", BYTE(&v, 8, 7));
    line("low half", v.u32[BIG ? 1 : 0]);
    line("high half", v.u32[BIG ? 0 : 1]);
    line("low quarter", v.u16[BIG ? 3 : 0]);
    line("first of two", (BIG ? v.halves.first : v.halves.second) == 0x01020304);
    v.d = 2.5 * k;
    line("double", v.u64);
    v.u64 = 0;
    v.f = 2.5f * (float)k;
    line("float", v.u32[0]);
    v.u32[0] = 0x3fc00000;
    line("from bits", (unsigned long)(v.f * 4));
    line("data", weigh(&gview, 8));
    line("data low half", gview.u32[BIG ? 1 : 0]);
    line("data float", gfloat.u32[0]);
    line("data double", gdouble.u64);
    /* The same where the compiler knows the values. */
    union views c = { 0x1122334455667788 };
    line("known byte", c.b[BIG ? 7 : 0]);
    line("known half", c.u32[BIG ? 0 : 1]);
    line("known quarter", c.u16[BIG ? 2 : 1]);
    unsigned word = 0xa1b2c3d4;
    unsigned char *p = (unsigned char *)&word;
    line("through a pointer", p[BIG ? 3 : 0] + 256u * p[BIG ? 0 : 3]);
    unsigned short narrow;
    memcpy(&narrow, (char *)&word + (BIG ? 2 : 0), 2);
    line("copied", narrow);
    long long wide = -2;
    line("narrowed in place", (unsigned long)(long)*(int *)((char *)&wide + (BIG ? 4 : 0)));
    line("narrowed in place", (unsigned long)(long)*(signed char *)((char *)&wide + (BIG ? 7 : 0)));
}

static void strings(void) {
    line("wide", (unsigned long)gwide[0] + (unsigned long)gwide[1] * 3 + (unsigned long)gwide[2] * 5 + sizeof gwide);
    line("wide byte", BYTE(&gwide[1], sizeof(wchar_t), 0));
    line("utf-16", g16s[0] + g16s[1] * 3u + sizeof g16s);
    line("utf-16 byte", BYTE(&g16s[1], 2, 1));
    line("utf-32", g32s[0] + g32s[1] * 3u + sizeof g32s);
    line("utf-32 byte", BYTE(&g32s[1], 4, 2));
    wchar_t local[] = L"été";
    line("local wide", (unsigned long)local[0] + (unsigned long)local[2] * 3 + sizeof local);
    const wchar_t *p = L"xyz";
    line("wide through a pointer", (unsigned long)p[1]);
    line("characters", 'ab' + L'€' + u'é');
    /* A structure of constants, written at once. */
    struct { char a; short b; int c; long long d; char e[3]; float f; } s = { 1, 0x0203, 0x04050607, 0x08090a0b0c0d0e0f, "xy", 0.5f };
    line("constants", (unsigned long)(s.a + s.b + s.c) + (unsigned long)s.d + (unsigned long)s.e[1]);
    line("constants", weigh(&s.c, 4) + weigh(&s.b, 2) + weigh(&s.f, 4));
    line("literal", weigh(&(struct { int x; short y; }){ 0x11223344, 0x5566 }.y, 2));
}

/* One, which the compiler does not know. */
static volatile int one = 1;

int main(void) {
    data();
    bit_fields(one);
    unions(one);
    strings();
    flush();
    return 0;
}
