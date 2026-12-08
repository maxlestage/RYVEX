/* Bit operations: counts, swaps, rotations, overflow checks, bit fields. */
#include "common.h"

unsigned long long words[] = {0, 1, 0x8000000000000000ULL, 0xdeadbeefcafebabeULL, 0x00ff00ff00ff00ffULL, 12345};

struct Flags { unsigned a : 3; unsigned b : 5; signed c : 6; unsigned d : 18; unsigned long long e : 40; signed f : 24; };
struct Packed { unsigned char x; unsigned y : 24; } __attribute__((packed));

__attribute__((noinline)) static unsigned rotl32(unsigned x, int n) { return (x << (n & 31)) | (x >> ((32 - n) & 31)); }
__attribute__((noinline)) static unsigned long long rotr64(unsigned long long x, int n) {
    return (x >> (n & 63)) | (x << ((64 - n) & 63));
}
__attribute__((noinline)) static int imin(int a, int b) { return a < b ? a : b; }
__attribute__((noinline)) static unsigned umax(unsigned a, unsigned b) { return a > b ? a : b; }
__attribute__((noinline)) static int iabs(int a) { return a < 0 ? -a : a; }

int main(void) {
    unsigned long long acc = 0;
    for (int i = 0; i < 6; i++) {
        unsigned long long w = words[i];
        acc = acc * 131 + (unsigned long long)__builtin_popcountll(w);
        if (w) {
            acc = acc * 131 + (unsigned long long)__builtin_clzll(w) + 7 * (unsigned long long)__builtin_ctzll(w);
            acc = acc * 131 + (unsigned long long)__builtin_clz((unsigned)w | 1) + (unsigned long long)__builtin_ctz((unsigned)w | 0x100);
        }
        acc ^= __builtin_bswap64(w) + __builtin_bswap32((unsigned)w) + __builtin_bswap16((unsigned short)w);
        acc += rotl32((unsigned)w, i * 5) + rotr64(w, i * 9);
    }
    print_str("acc=");
    print_hex(acc);
    putchar('\n');
    int r;
    int ov = __builtin_add_overflow(2147483647, (int)words[1], &r) + 2 * __builtin_sub_overflow(-5, 3, &r) +
             4 * __builtin_mul_overflow(65536, (int)words[1] + 65535, &r);
    unsigned ur;
    ov += 8 * __builtin_add_overflow(4000000000u, (unsigned)words[5], &ur) + 16 * __builtin_mul_overflow(70000u, 70000u, &ur);
    long long lr;
    ov += 32 * __builtin_mul_overflow((long long)words[3], 3LL, &lr) + 64 * __builtin_sub_overflow(0LL, (long long)words[2], &lr);
    show("overflow", ov);
    show("minmax", imin(-3, 7) * 100 + (int)umax(5u, 4000000000u) % 1000 + iabs(-42));
    struct Flags f = {5, 17, -9, 200000, 0x123456789aULL, -1000000};
    f.a += 3;
    f.c -= 30;
    f.d *= 3;
    f.e += 1;
    f.f = f.f * 2;
    show("flags", (long long)f.a + f.b * 10 + f.c * 100 + f.d + (long long)(f.e & 0xffff) + f.f);
    struct Packed p[3];
    for (int i = 0; i < 3; i++) {
        p[i].x = (unsigned char)(i + 1);
        p[i].y = (unsigned)(0xabcdef * (i + 1)) & 0xffffff;
    }
    show("packed", (long long)p[0].y + p[1].y + p[2].y + p[2].x + (long long)sizeof p);
    return (int)(acc & 0x7f);
}
