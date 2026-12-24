/* Shifts put together that turn a value, by constants and by counts, those
   that only look so, and addresses a constant away from a pointer. Needs no
   C library. */
#include "free.h"
#include <stdint.h>

static void show(const char *label, unsigned long v) {
    put_str(label);
    put_char(' ');
    put_hex(v);
    put_char('\n');
}

static uint32_t turn7(uint32_t x) { return x << 7 | x >> 25; }
static uint32_t turn31(uint32_t x) { return (x >> 1) | (x << 31); }
static uint64_t turn1(uint64_t x) { return (x << 1) ^ (x >> 63); }
static uint64_t turn45(uint64_t x) { return x >> 19 | x << 45; }
/* The two shifts do not make 32 bits, or 64, or are of two values. */
static uint32_t less(uint32_t x) { return x << 7 | x >> 24; }
static uint64_t half(uint64_t x) { return x << 7 | x >> 25; }
static uint32_t two(uint32_t x, uint32_t y) { return x << 7 | y >> 25; }
static uint32_t sign(int32_t x) { return (uint32_t)x << 7 | (uint32_t)(x >> 25); }
static uint32_t by(uint32_t x, unsigned n) { return x << (n & 31) | x >> (-n & 31); }
static uint64_t by64(uint64_t x, unsigned n) { return x << (n & 63) | x >> (-n & 63); }

/* One of the shifts read elsewhere too. */
static uint32_t shared(uint32_t x) {
    uint32_t up = x << 11;
    return (up | x >> 21) + up;
}

/* The rounds of a hash: the value turned is the one of the last turn. */
static uint32_t rounds(const uint32_t *w, int n) {
    uint32_t a = 0x6a09e667, b = 0xbb67ae85;
    for (int i = 0; i < n; i++) {
        uint32_t s = (a >> 2 | a << 30) ^ (a >> 13 | a << 19) ^ (a >> 22 | a << 10);
        uint32_t t = b + s + w[i & 7] + (w[(i + 3) & 7] >> 3 | w[(i + 3) & 7] << 29);
        b = a;
        a = t;
    }
    return a ^ b;
}

struct pair { long v; unsigned char t; };
typedef uint16_t __attribute__((may_alias)) any16;
typedef int __attribute__((may_alias)) any32;

/* Reads and writes before and after a pointer, the same in both byte
   orders. */
static void around(struct pair *p, unsigned char *s, long i) {
    p[-1] = p[i];
    s[-1] = s[3];
    *(any16 *)(s + 2 * i) = (uint16_t)(*(any16 *)(s - 2) ^ *(any16 *)(s + 4));
    *(any32 *)((uintptr_t)s + 8) = *(signed char *)((uintptr_t)s - 1) >> 7;
}

/* Called through memory: GCC 14 loses the write of p[-1] otherwise. */
static void (*volatile call)(struct pair *, unsigned char *, long) = around;

/* The byte before each match, as a compressor looks back. */
__attribute__((noinline)) static unsigned back(const unsigned char *a, const unsigned char *b, unsigned n) {
    unsigned same = 0;
    while (same < n && *(a - 1) == *(b - 1)) {
        a--;
        b--;
        same++;
    }
    return same;
}

int main(void) {
    static const uint64_t values[] = {1, 0x80000001, 0x12345678, 0xfedcba9876543210ull, 1ull << 63, ~0ull};
    for (unsigned i = 0; i < sizeof values / sizeof values[0]; i++) {
        volatile uint64_t v = values[i];
        uint64_t x = v;
        uint32_t w = (uint32_t)x;
        show("7", turn7(w));
        show("31", turn31(w));
        show("1", turn1(x));
        show("45", turn45(x));
        show("less", less(w));
        show("half", half(x));
        show("two", two(w, (uint32_t)(x >> 32)));
        show("sign", sign((int32_t)w));
        show("shared", shared(w));
        for (unsigned n = 0; n < 64; n += 9) {
            show("by", by(w, n));
            show("by64", by64(x, n));
        }
    }
    uint32_t w[8];
    for (int i = 0; i < 8; i++) w[i] = (uint32_t)i * 0x9e3779b9u;
    show("rounds", rounds(w, 100));
    struct pair p[4] = {{1, 2}, {3, 4}, {5, 6}, {7, 8}};
    union { uint32_t words[8]; unsigned char bytes[32]; } s;
    for (int i = 0; i < 32; i++) s.bytes[i] = (unsigned char)(i * 37 + 5);
    call(p + 1, s.bytes + 4, 2);
    show("pair", (unsigned long)p[0].v * 100 + p[0].t);
    for (int i = 0; i < 32; i++) show("byte", s.bytes[i]);
    show("back", back(s.bytes + 20, s.bytes + 20, 9) * 100 + back(s.bytes + 20, s.bytes + 12, 9));
    flush();
    return 0;
}
