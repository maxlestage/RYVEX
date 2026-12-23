/* __int128 and unsigned __int128: the usual arithmetic conversions, every
   operator, conversions to and from every integer and float type,
   constants, objects with static storage, structures, switch, and the
   divisions and conversions RYVEX does with functions of its own. Needs
   no C library: it runs as a static executable on every target of 64
   bits. */
#include "free.h"

typedef __int128 i128;
typedef long v2 __attribute__((vector_size(16)));
typedef unsigned __int128 u128;

static void put_u128(u128 v) {
    char tmp[48];
    int n = 0;
    do tmp[n++] = (char)('0' + (int)(v % 10)); while (v /= 10);
    while (n) put_char(tmp[--n]);
}

static void put_i128(i128 v) {
    if (v < 0) {
        put_char('-');
        put_u128(-(u128)v);
    } else {
        put_u128((u128)v);
    }
}

static void put_hex128(u128 v) {
    put_hex((unsigned long)(v >> 64));
    put_char(':');
    put_hex((unsigned long)v);
}

static void show(const char *what, i128 v) {
    put_str(what);
    put_char(' ');
    put_i128(v);
    put_char('\n');
}

static void showu(const char *what, u128 v) {
    put_str(what);
    put_char(' ');
    put_u128(v);
    put_char(' ');
    put_hex128(v);
    put_char('\n');
}

static void show_long(const char *what, long v) {
    put_str(what);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

/* A double as the integer of its bits, which says it exactly. */
static void show_double(const char *what, double d) {
    union { double d; unsigned long u; } x = {d};
    put_str(what);
    put_char(' ');
    put_hex(x.u);
    put_char('\n');
}

static unsigned float_bits(float f) {
    union { float f; unsigned u; } x = {f};
    return x.u;
}

static void show_float(const char *what, float f) {
    put_str(what);
    put_char(' ');
    put_hex(float_bits(f));
    put_char('\n');
}

#define BIG(hi, lo) ((u128)(hi) << 64 | (unsigned long)(lo))

static const u128 table[] = {
    0,
    1,
    2,
    3,
    7,
    10,
    0xffffffff,
    0x100000000,
    0x123456789,
    0xffffffffffffffff,
    BIG(1, 0),
    BIG(1, 1),
    BIG(0x7fffffffffffffff, 0xffffffffffffffff),
    BIG(0x8000000000000000, 0),
    BIG(0xffffffffffffffff, 0xffffffffffffffff),
    BIG(0xffffffffffffffff, 0xfffffffffffffffe),
    BIG(0x0123456789abcdef, 0xfedcba9876543210),
    BIG(0x00000000ffffffff, 0x00000000ffffffff),
    BIG(0x8000000000000000, 1),
    BIG(0xfffffffffffffffe, 0x1234),
    BIG(0x40000000, 0x5),
    BIG(0x1, 0xffffffffffffffff),
};
#define COUNT (int)(sizeof table / sizeof table[0])

static i128 sglobal = -((i128)1 << 100) + 12345;
static u128 uglobal = BIG(0xdeadbeef, 0xcafebabe12345678);
static i128 arr[3] = {-1, (i128)1 << 64, -((i128)1 << 126)};

struct mixed {
    char c;
    i128 s;
    short h;
    u128 u;
    int i;
};

static struct mixed m_global = {'m', -77, 3, BIG(5, 6), 9};

__attribute__((noinline)) static i128 sum3(i128 a, i128 b, i128 c) { return a + b + c; }

__attribute__((noinline)) static u128 fib(int n) {
    u128 a = 0, b = 1;
    while (n--) {
        u128 t = a + b;
        a = b;
        b = t;
    }
    return a;
}

__attribute__((noinline)) static u128 factorial(int n) { return n <= 1 ? 1 : (u128)n * factorial(n - 1); }

static const char *kind(i128 v) {
    switch (v) {
    case -1:
        return "minus-one";
    case 0:
        return "zero";
    case 1 ... 9:
        return "digit";
    case 0x7fffffffffffffff:
        return "long-max";
    case -0x7fffffffffffffff - 1:
        return "long-min";
    default:
        return "other";
    }
}

static unsigned long hash = 17;

static void mix(u128 v) {
    hash = hash * 1000003 ^ (unsigned long)v;
    hash = hash * 1000003 ^ (unsigned long)(v >> 64);
}

int main(void) {
    /* Aligned to 16 bytes, but to 8 on s390x. */
    int a16 = _Alignof(u128) == 16;
    put_str("sizes ");
    put_long(sizeof(i128));
    put_char(' ');
    put_long(_Alignof(u128) == 16 || _Alignof(u128) == 8);
    put_char(' ');
    put_long(sizeof(struct mixed) == (a16 ? 80 : 56));
    put_char(' ');
    put_long(__builtin_offsetof(struct mixed, u) == (a16 ? 48 : 32));
    put_char(' ');
    put_long(sizeof(__int128_t) + sizeof(__uint128_t) + sizeof(signed __int128) + sizeof(__int128 unsigned));
    put_char('\n');

    /* Every operator on every pair of the table, signed and unsigned. */
    for (int i = 0; i < COUNT; i++) {
        for (int j = 0; j < COUNT; j++) {
            u128 a = table[i], b = table[j];
            i128 sa = (i128)a, sb = (i128)b;
            mix(a + b);
            mix(a - b);
            mix(a * b);
            mix(a & b);
            mix(a | b);
            mix(a ^ b);
            mix((u128)(a < b) | (u128)(a <= b) << 1 | (u128)(a > b) << 2 | (u128)(a >= b) << 3 |
                (u128)(a == b) << 4 | (u128)(a != b) << 5);
            mix((u128)(sa < sb) | (u128)(sa <= sb) << 1 | (u128)(sa > sb) << 2 | (u128)(sa >= sb) << 3);
            if (b != 0) {
                mix(a / b);
                mix(a % b);
                if (!(a == BIG(0x8000000000000000, 0) && b == ~(u128)0)) {
                    mix((u128)(sa / sb));
                    mix((u128)(sa % sb));
                }
            }
        }
        for (int s = 0; s < 128; s += 7) {
            mix(table[i] << s);
            mix(table[i] >> s);
            mix((u128)((i128)table[i] >> s));
        }
        mix(~table[i]);
        mix(-table[i]);
        mix((u128)!table[i]);
    }
    showu("hash", hash);

    /* Divisions shown. */
    show("div", (i128)-1000000000000000000 * 1000000000000000000 / 7);
    show("rem", (i128)-1000000000000000000 * 1000000000000000000 % 7);
    show("div-neg", (i128)1000000000000000000 * 1000000000000000000 / -13);
    show("rem-neg", (i128)1000000000000000000 * 1000000000000000000 % -13);
    showu("udiv-wide", BIG(0xffffffffffffffff, 0) / BIG(0, 0xfffffffffff));
    showu("udiv-big", BIG(0xffffffffffffffff, 0x1234) / BIG(0x10000, 0x5678));
    showu("umod-big", BIG(0xffffffffffffffff, 0x1234) % BIG(0x10000, 0x5678));
    showu("factorial 34", factorial(34));
    showu("fib 186", fib(186));
    showu("fib/fact", fib(150) / factorial(20));

    /* The usual arithmetic conversions. */
    long l = -5;
    unsigned long ul = 0xffffffffffffffff;
    int si = -7;
    unsigned u32 = 0xfffffff0u;
    signed char c = -3;
    show("long+i128", l + (i128)10);
    showu("long+u128", l + (u128)10);
    show("ulong+i128", ul + (i128)1);
    show("int*i128", si * ((i128)1 << 80));
    show("unsigned+i128", u32 + (i128)-1);
    show("char-i128", c - (i128)100);
    show("i128<<int", (i128)3 << si + 107);
    showu("u128>>long", ~(u128)0 >> (l + 70));
    show_long("cmp-mixed", (l < (i128)0) + 2 * (ul > (i128)0) + 4 * ((u128)l > ul) + 8 * (-1 < (u128)0));

    /* Conversions to and from the other integers. */
    i128 big = BIG(0x123456789abcdef0, 0xfedcba9876543210);
    show_long("to-char", (signed char)big);
    show_long("to-uchar", (unsigned char)big);
    show_long("to-short", (short)big);
    show_long("to-ushort", (unsigned short)big);
    show_long("to-int", (int)big);
    show_long("to-uint", (unsigned)big);
    show_long("to-long", (long)big);
    show_long("to-ulong-hi", (long)((unsigned long)(big >> 64) >> 4));
    show_long("to-bool", (_Bool)(big >> 127) + 2 * (_Bool)((u128)1 << 100) + 4 * (_Bool)(i128)0);
    show("from-char", (signed char)-100);
    show("from-uchar", (unsigned char)200);
    show("from-short", (short)-30000);
    show("from-int", (int)-2000000000);
    showu("from-uint", (unsigned)4000000000u);
    show("from-long", (long)-9000000000000000000);
    showu("from-ulong", (unsigned long)18000000000000000000ul);
    showu("from-neg-long", (u128)(long)-1);
    showu("from-bool", (u128)(_Bool)5);

    /* Floats. */
    double d1 = 1e30, d2 = -1.5e25, d3 = 0.75, d4 = -0.75, d5 = 1.7e38, d6 = 3.4e38;
    float f1 = 1e20f, f2 = -3e30f, f3 = 1.5f;
    show("d1", (i128)d1);
    show("d2", (i128)d2);
    show("d3", (i128)d3);
    show("d4", (i128)d4);
    show("d5", (i128)d5);
    showu("d6", (u128)d6);
    showu("d1u", (u128)d1);
    show("f1", (i128)f1);
    show("f2", (i128)f2);
    showu("f3", (u128)f3);
    show("two-100", (i128)1267650600228229401496703205376.0);
    u128 odd = BIG(0x0020000000000000, 0x8000000000000001);
    show_double("odd->double", (double)odd);
    show_double("odd-1->double", (double)(odd - 1));
    show_double("half->double", (double)BIG(0, 0x20000000000001));
    show_double("half2->double", (double)BIG(0, 0x60000000000001));
    show_double("even->double", (double)BIG(0, 0x60000000000003));
    show_double("max->double", (double)~(u128)0);
    show_double("smin->double", (double)(i128)BIG(0x8000000000000000, 0));
    show_double("neg->double", (double)(i128)-123456789012345678);
    show_double("negbig->double", (double)-(i128)odd);
    show_float("odd->float", (float)odd);
    show_float("max->float", (float)~(u128)0);
    show_float("small->float", (float)(u128)0x1000001);
    show_float("small2->float", (float)(u128)0x1000003);
    show_float("neg->float", (float)-(i128)BIG(0x100, 0x123));
    show_double("zero->double", (double)(i128)0);
    double acc = 0;
    for (int i = 0; i < COUNT; i++) {
        acc = acc * 0.5 + (double)table[i] + (double)(i128)table[i];
        mix(float_bits((float)table[i]) + float_bits((float)(i128)table[i]));
    }
    show_double("acc", acc);
    showu("hash2", hash);

    /* Assignments. */
    i128 x = sglobal;
    x += 5;
    x -= (i128)1 << 64;
    x *= -3;
    x /= 7;
    x %= (i128)1 << 90;
    x <<= 3;
    x >>= 2;
    x &= ~(i128)0xff;
    x |= 0x81;
    x ^= (i128)((u128)-1 << 120);
    show("compound", x);
    u128 y = uglobal;
    y /= 3;
    y %= BIG(1, 0);
    y += 1.5;
    show("compound-u", (i128)y);
    int narrow = 1000;
    narrow += (i128)5;
    narrow *= (u128)3;
    show_long("narrow", narrow);
    double fl = 2.5;
    fl *= (i128)4;
    show_double("float-compound", fl);
    show("post", x++);
    show("pre", ++x);
    show("post-dec", x--);
    show("pre-dec", --x);
    show("cond", x > 0 ? x : -x);
    show_long("logic", (x && 0) + 2 * (x || 0) + 4 * !x + 8 * !(i128)0);
    if (y)
        put_str("y true\n");
    while (y > 1000)
        y >>= 9;
    showu("y", y);

    /* Static storage, arrays, structures. */
    show("arr0", arr[0]);
    show("arr1", arr[1]);
    show("arr2", arr[(i128)2]);
    show("m.s", m_global.s);
    showu("m.u", m_global.u);
    show_long("m.c", m_global.c + m_global.h + m_global.i);
    struct mixed m = {'a', sglobal, -2, ~(u128)0, 7};
    m.s = sum3(m.s, m.u, 4);
    show("m.s+", m.s);
    struct mixed copy = m;
    copy.u >>= 100;
    showu("copy.u", copy.u);
    volatile i128 v = 42;
    v = v * v;
    show("volatile", v);

    /* Constants. */
    const i128 k = (((i128)1 << 64) - 1) * 3;
    show("const", k);
    enum { E = (int)(((i128)1 << 70) >> 68) };
    show_long("enum", E);
    char sized[(int)(sizeof(i128) * ((u128)1 << 64 >> 63))];
    show_long("sized", sizeof sized);
    show_long("const-cmp", ((i128)-1 < 0) + 2 * ((u128)-1 > 0) + 4 * (((u128)1 << 127) > 0));

    /* A vector and an integer of its size: the same bytes. */
    union { v2 lanes; u128 whole; } both = {{0x1122334455667788, x > 0 ? 5 : -5}};
    show_long("whole", (u128)both.lanes == both.whole);
    v2 lanes = (v2)((i128)both.lanes + 1);
    both.whole++;
    show_long("lane 0", lanes[0] == both.lanes[0]);
    show_long("lane 1", lanes[1] == both.lanes[1]);

    /* switch */
    i128 cases[] = {-1, 0, 5, 0x7fffffffffffffff, -0x7fffffffffffffff - 1, (i128)1 << 64, -((i128)1 << 64), 10};
    for (int i = 0; i < 8; i++) {
        put_str(kind(cases[i]));
        put_char(' ');
    }
    put_char('\n');

    flush();
    return (int)(hash % 200);
}
