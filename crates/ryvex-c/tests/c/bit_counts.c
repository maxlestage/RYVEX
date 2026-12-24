/* The builtins that count bits and turn bytes, on values the compiler does
   not know, alone and in loops. Needs no C library. */
#include "free.h"
#include <stdint.h>

#ifndef __has_builtin
#define __has_builtin(x) 0
#endif

static void show(const char *label, unsigned long v) {
    put_str(label);
    put_char(' ');
    put_hex(v);
    put_char('\n');
}

static const uint64_t values[] = {
    1, 2, 3, 0x80, 0xff00, 0x12345678, 0x80000000, 0xffffffff, 1ull << 32,
    0x0123456789abcdefull, 1ull << 63, ~0ull, 0xffffffff00000000ull, 0x8000000080000000ull,
};
#define COUNT (sizeof values / sizeof values[0])

/* What the headers of projects write: an expected answer for 0. */
static int zeros_below(uint64_t x) { return x ? __builtin_ctzll(x) : 64; }
static int zeros_above(uint32_t x) { return x == 0 ? 32 : __builtin_clz(x); }

/* The length of the common start of two strings of bytes, as compressors
   find it. */
static unsigned common(const unsigned char *a, const unsigned char *b, unsigned n) {
    unsigned i = 0;
    while (i + 8 <= n) {
        uint64_t x = 0, y = 0;
        for (int k = 0; k < 8; k++) {
            x |= (uint64_t)a[i + k] << (8 * k);
            y |= (uint64_t)b[i + k] << (8 * k);
        }
        if (x != y) return i + (__builtin_ctzll(x ^ y) >> 3);
        i += 8;
    }
    while (i < n && a[i] == b[i]) i++;
    return i;
}

static uint64_t sum(uint64_t x, int n) {
    uint64_t r = 0;
    while (n-- > 0) {
        r += __builtin_ctzll(x) * 3 + __builtin_clzll(x | 1) * 5 + __builtin_bswap64(x);
        uint32_t w = (uint32_t)(x >> 7) | 1;
        r ^= __builtin_ctz(w ^ 2) + (uint64_t)__builtin_clz(w) * 256 + __builtin_bswap32(w);
        r += __builtin_bswap16((uint16_t)x) + __builtin_ffsll((long long)(x & 0xf0)) + __builtin_clrsbll((long long)x);
        x = x * 6364136223846793005ull + 1;
        x |= 1ull << 40;
    }
    return r;
}

int main(void) {
    for (unsigned i = 0; i < COUNT; i++) {
        volatile uint64_t v = values[i];
        uint64_t x = v;
        uint32_t w = (uint32_t)x | (uint32_t)(x >> 32);
        show("ctz", __builtin_ctzll(x) * 100ul + __builtin_ctz(w));
        show("clz", __builtin_clzll(x) * 100ul + __builtin_clz(w));
        show("ffs", __builtin_ffsll((long long)x) * 100ul + __builtin_ffs((int)w));
        show("clrsb", __builtin_clrsbll((long long)x) * 100ul + __builtin_clrsb((int)w));
        show("bswap", __builtin_bswap64(x));
        show("bswap32", __builtin_bswap32((uint32_t)x));
        show("bswap16", __builtin_bswap16((uint16_t)x));
        show("zeros", zeros_below(x & 0xffff0000) * 100ul + zeros_above((uint32_t)x));
    }
    volatile uint64_t none = 0;
    show("none", zeros_below(none) * 100ul + zeros_above((uint32_t)none));
    show("ffs none", __builtin_ffsll((long long)none) * 100ul + __builtin_ffs((int)none));
    unsigned char a[64], b[64];
    for (unsigned at = 0; at < 64; at += 5) {
        for (unsigned i = 0; i < 64; i++) a[i] = b[i] = (unsigned char)(i * 7);
        b[at] ^= 0x10;
        show("common", common(a, b, 61));
    }
    show("sum", sum(12345, 500));
    flush();
    return 0;
}
