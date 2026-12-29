/* The halves of a word, the number of its highest bit, and bytes whose
   register has more above them. */
#include <stdio.h>
#include <string.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

struct pair {
    int d;
    u32 n;
};
struct small {
    short a, b;
    u8 c, e;
    signed char f, g;
};

__attribute__((noinline)) static long long by_value(const struct pair *t, int i, long long v) {
    struct pair x = t[i];
    return ((v + x.n) >> 16) + x.d;
}
__attribute__((noinline)) static int members(const struct small *t, int i) {
    struct small x = t[i];
    return x.a * 3 + x.b * 5 + x.c * 7 + x.e * 11 + x.f * 13 + x.g * 17;
}
__attribute__((noinline)) static u64 ends(const u64 *p) { return (*p & 0xffff) + (*p >> 56); }
__attribute__((noinline)) static long long signed_end(const long long *p) { return (*p >> 40) ^ (int)*p; }
__attribute__((noinline)) static u32 only_high(const u64 *p) { return *p >> 32; }
__attribute__((noinline)) static u64 stored_between(u64 *p, u32 *q) {
    u64 x = *p;
    *q = 7;
    return (x >> 32) * 3 + (u32)x;
}
#pragma pack(1)
struct odd {
    char c;
    u64 x;
};
#pragma pack()
__attribute__((noinline)) static u64 packed(const struct odd *p) { return (p->x >> 32) + (p->x & 0xffffffff); }

__attribute__((noinline)) static int highest(u32 x) { return 31 - __builtin_clz(x); }
__attribute__((noinline)) static int highest64(u64 x) { return 63 - __builtin_clzll(x); }
__attribute__((noinline)) static int flipped(u32 x) { return 31 ^ __builtin_clz(x); }
__attribute__((noinline)) static int flipped64(u64 x) { return 63 ^ __builtin_clzll(x); }
__attribute__((noinline)) static int length(u32 x) { return x ? 32 - __builtin_clz(x) : 0; }
__attribute__((noinline)) static int length64(u64 x) { return 64 - __builtin_clzll(x | 1); }
__attribute__((noinline)) static u64 power(u64 x) { return 1ull << (64 - __builtin_clzll(x)); }
__attribute__((noinline)) static int both(u32 x) { return (31 - __builtin_clz(x)) * 100 + __builtin_clz(x); }

/* A byte or two of an integer that is read for them alone. */
__attribute__((noinline)) static u32 byte0(const u32 *p, int i) { return p[i] & 0xff; }
__attribute__((noinline)) static u32 byte1(const u32 *p, int i) { return p[i] >> 8 & 0xff; }
__attribute__((noinline)) static u32 byte3(const u32 *p, int i) { return p[i] >> 24; }
__attribute__((noinline)) static int top(const int *p, int i) { return p[i] >> 24; }
__attribute__((noinline)) static int top16(const int *p, int i) { return p[i] >> 16; }
__attribute__((noinline)) static u32 middle(const u64 *p) { return (u16)(*p >> 24); }
__attribute__((noinline)) static u64 last16(const u64 *p) { return *p >> 48; }
__attribute__((noinline)) static int is(const u32 *p, u32 k) {
    return ((p[0] & 0xff) == 0x78) + ((p[0] >> 8 & 0xff) > 0x80) * 2 + ((p[1] & 0xffff) < k) * 4 + ((p[1] & 0xff) == 0) * 8
        + ((int)(p[1] >> 24) - 200 > 0) * 16;
}

/* Truncated values stored, compared, added, chosen. */
__attribute__((noinline)) static void store_bytes(u32 x, u8 *p, u16 *q) {
    p[0] = (u8)x;
    p[1] = (u8)(x >> 8);
    p[2] = (u8)(x + 200);
    *q = (u16)(x * 3);
}
__attribute__((noinline)) static int compare_bytes(int x, int y) {
    signed char a = (signed char)x, b = (signed char)(y + 1);
    return (a < b) * 2 + (a >= 0);
}
__attribute__((noinline)) static int compare_unsigned(int x, int y) {
    u8 a = (u8)x, b = (u8)(y + 1);
    return (a < b) * 4 + (a == b) * 2 + (a != 0);
}
__attribute__((noinline)) static u32 chosen(int x, int y, int c) {
    u8 a = (u8)x, b = (u8)(y * 5);
    u8 r = c > 3 ? a : b;
    return r;
}
__attribute__((noinline)) static void chosen_stored(int x, int y, int c, u8 *p) {
    u8 a = (u8)x, b = (u8)(y * 5);
    *p = (u8)((c > 3 ? a : b) ^ (a & b));
}
__attribute__((noinline)) static int shifted(int x, int n) {
    signed char a = (signed char)x;
    u8 b = (u8)(x << (n & 7));
    return (a >> (n & 7)) * 1000 + (b >> 1) + (u8)(b << 1);
}
__attribute__((noinline)) static int divided(int x, int y) {
    u8 a = (u8)(x + 1), b = (u8)(y | 1);
    signed char c = (signed char)x, d = (signed char)(y | 1);
    return a / b * 10000 + a % b * 100 + c / (d == -1 ? 1 : d);
}
__attribute__((noinline)) static u32 over_loop(const u8 *p, int n) {
    u8 s = 1;
    u16 t = 1;
    for (int i = 0; i < n; i++) {
        s = (u8)(s * 31 + p[i]);
        t = (u16)((t << 1 | t >> 15) + s);
    }
    return s | (u32)t << 8;
}

int main(void) {
    int bad = 0;
    struct pair t[3] = {{1, 2}, {-5, 0xfffffff0u}, {2147483647, 65536}};
    if (by_value(t, 0, 65534) != 2 || by_value(t, 1, 0x7fffffff0ll) != ((0x7fffffff0ll + 0xfffffff0ll) >> 16) - 5
        || by_value(t, 2, -65536 * 3) != 2147483647ll - 2)
        bad++;
    struct small s[2] = {{-1, 300, 200, 255, -100, 5}, {32767, -32768, 1, 2, 3, -128}};
    if (members(s, 0) != -3 + 1500 + 1400 + 2805 - 1300 + 85 || members(s, 1) != 98301 - 163840 + 7 + 22 + 39 - 2176) bad++;
    u64 w = 0x8182838405060708ull;
    long long sw;
    memcpy(&sw, &w, 8);
    if (ends(&w) != 0x0708 + 0x81 || signed_end(&sw) != ((sw >> 40) ^ 0x05060708) || only_high(&w) != 0x81828384u) bad++;
    u64 v = w;
    u32 seven = 0;
    if (stored_between(&v, &seven) != 0x81828384ull * 3 + 0x05060708 || seven != 7) bad++;
    struct odd o = {1, w};
    if (packed(&o) != 0x81828384ull + 0x05060708ull) bad++;
    printf("halves: %d wrong\n", bad);

    for (int i = 0; i < 64; i++) {
        for (u64 low = 0; low < 3; low++) {
            u64 x = 1ull << i | (low * 0x1234567 & ((1ull << i) - 1));
            if (highest64(x) != i || flipped64(x) != i || length64(x) != i + 1) bad++;
            if (i < 63 && power(x) != 2ull << i) bad++;
            if (i < 32 && (highest((u32)x) != i || flipped((u32)x) != i || length((u32)x) != i + 1 || both((u32)x) != i * 100 + 31 - i))
                bad++;
        }
    }
    if (length(0) || length64(0) != 1) bad++;
    printf("bits: %d wrong\n", bad);

    u32 words[2] = {0xf2345678u, 0xfe00ba00u};
    int ints[2] = {-2, 0x12345678};
    if (byte0(words, 0) != 0x78 || byte1(words, 0) != 0x56 || byte1(words, 1) != 0xba || byte3(words, 0) != 0xf2) bad++;
    if (top(ints, 0) != -1 || top(ints, 1) != 0x12 || top16(ints, 0) != -1 || top16(ints, 1) != 0x1234) bad++;
    if (middle(&w) != 0x8405 || last16(&w) != 0x8182) bad++;
    if (is(words, 0xbb00) != 1 + 4 + 8 + 16 || is(words, 0xba00) != 1 + 8 + 16) bad++;

    u32 sum = 0;
    for (int x = -300; x < 300; x += 7) {
        for (int y = -290; y < 300; y += 13) {
            u8 p[4] = {0};
            u16 q = 0;
            store_bytes((u32)x * 257, p, &q);
            if (p[0] != ((u32)x * 257 & 255) || p[1] != ((u32)x * 257 >> 8 & 255) || p[2] != (((u32)x * 257 + 200) & 255)
                || q != ((u32)x * 771 & 65535))
                bad++;
            int c = (y & 7), a = x & 255, b = y * 5 & 255;
            if (chosen(x, y, c) != (u32)(c > 3 ? a : b)) bad++;
            chosen_stored(x, y, c, p);
            if (p[0] != ((c > 3 ? a : b) ^ (a & b))) bad++;
            sum = sum * 31 + (u32)compare_bytes(x, y);
            sum = sum * 31 + (u32)compare_unsigned(x, y);
            sum = sum * 31 + (u32)shifted(x, y & 7);
            sum = sum * 31 + (u32)divided(x, y);
        }
    }
    u8 d[100];
    for (int i = 0; i < 100; i++) d[i] = (u8)(i * 37);
    sum = sum * 31 + over_loop(d, 100);
    printf("bytes: %d wrong, %u\n", bad, sum);
    return bad != 0 || sum != 1477069957u;
}
