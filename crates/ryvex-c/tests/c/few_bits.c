/* Operations on bits that some processors have as one instruction: a value
   under the inverse of another, its lowest bit, its low bits by a count,
   and shifts by what is left of the width. Each is checked against the same
   thing done bit by bit. Needs no C library. */
#include "free.h"
#include <stdint.h>

#define BOTH(name, args32, args64, expr)                                   \
    __attribute__((noinline)) static uint32_t name##32 args32 { return expr; } \
    __attribute__((noinline)) static uint64_t name##64 args64 { return expr; }

BOTH(and_not, (uint32_t x, uint32_t y), (uint64_t x, uint64_t y), x & ~y)
BOTH(or_not, (uint32_t x, uint32_t y), (uint64_t x, uint64_t y), ~y | x)
BOTH(xor_not, (uint32_t x, uint32_t y), (uint64_t x, uint64_t y), x ^ ~y)
BOTH(no_lowest, (uint32_t x), (uint64_t x), x & (x - 1))
BOTH(lowest, (uint32_t x), (uint64_t x), x & -x)
BOTH(to_lowest, (uint32_t x), (uint64_t x), x ^ (x - 1))
__attribute__((noinline)) static uint32_t low32(uint32_t x, int n) { return x & ((1u << n) - 1); }
__attribute__((noinline)) static uint64_t low64(uint64_t x, int n) { return x & (((uint64_t)1 << n) - 1); }
__attribute__((noinline)) static uint64_t low64_masked(uint64_t x, unsigned n) {
    return x & (((uint64_t)1 << (n & 63)) - 1);
}
__attribute__((noinline)) static uint64_t top64(uint64_t x, unsigned char n) { return x >> (64 - n); }
__attribute__((noinline)) static uint32_t top32(uint32_t x, uint64_t n) { return x >> (32 - n); }
__attribute__((noinline)) static uint64_t twice(uint64_t x, int n) { return x << (64 - n) >> (64 - n); }
__attribute__((noinline)) static int64_t sign_of(int64_t x, int n) { return (int64_t)((uint64_t)x << (63 - n)) >> 63; }
__attribute__((noinline)) static int none_left(uint32_t x, uint32_t y) { return (x & ~y) == 0; }
__attribute__((noinline)) static int some_left(uint32_t x, uint32_t y) { return (~y & x) ? 5 : 1; }
__attribute__((noinline)) static int some_left64(const int16_t *p, uint64_t x) {
    if (~(uint64_t)p[1] & x) return none_left(1, (uint32_t)x);
    return 7;
}
__attribute__((noinline)) static int neither(uint32_t x, uint32_t y) { return (~y & ~x) ? 5 : 1; }
__attribute__((noinline)) static int kept_not(uint32_t x, uint32_t y, uint32_t *z) { return *z = ~y, (~y & x) ? 5 : 1; }
__attribute__((noinline)) static uint64_t from_memory(const uint64_t *p, uint64_t y) { return *p & ~y; }
/* The operation is done in memory. */
__attribute__((noinline)) static void in_memory(uint64_t *p, uint32_t *q, uint64_t y) {
    *p &= ~y;
    *q ^= ~(uint32_t)y;
}
/* The count is kept for something else. */
__attribute__((noinline)) static uint64_t kept(uint64_t x, int n, int *left) {
    *left = 64 - n;
    return x >> (64 - n);
}
/* A loop whose count of the shift does not change. */
__attribute__((noinline)) static uint64_t hashes(const uint32_t *p, int n, int bits) {
    uint64_t h = 0;
    for (int i = 0; i < n; i++) h = h * 31 + (p[i] * 2654435761u >> (32 - bits));
    return h;
}

static uint64_t bit(uint64_t x, int i) { return x >> i & 1; }

static int lowest_at(uint64_t x, int width) {
    int i = 0;
    while (i < width && !bit(x, i)) i++;
    return i;
}

static int bad;

static void same(const char *what, uint64_t got, uint64_t want) {
    if (got == want) return;
    put_str(what);
    put_char(' ');
    put_hex(got);
    put_str(" for ");
    put_hex(want);
    put_char('\n');
    bad++;
}

int main(void) {
    uint64_t k = 88172645463325252u;
    for (int r = 0; r < 3000; r++) {
        k ^= k << 13;
        k ^= k >> 7;
        k ^= k << 17;
        uint64_t x = r % 7 == 0 ? k & 0xff00 : r % 11 == 0 ? 0 : k, y = r % 5 == 0 ? x : k * 0x9e3779b97f4a7c15u;
        int n = 1 + r % 63, m = 1 + r % 31, left = 0;
        uint64_t and_not = 0, or_not = 0, xor_not = 0, low = 0, low_small = 0, top = 0, top_small = 0;
        for (int i = 0; i < 64; i++) {
            and_not |= (bit(x, i) && !bit(y, i) ? (uint64_t)1 : 0) << i;
            or_not |= (bit(x, i) || !bit(y, i) ? (uint64_t)1 : 0) << i;
            xor_not |= (bit(x, i) == bit(y, i) ? (uint64_t)1 : 0) << i;
            if (i < n) low |= bit(x, i) << i, top |= bit(x, 64 - n + i) << i;
            if (i < m) low_small |= bit(x, i) << i, top_small |= bit(x, 32 - m + i) << i;
        }
        same("x & ~y", and_not64(x, y), and_not);
        same("x & ~y of 32 bits", and_not32((uint32_t)x, (uint32_t)y), (uint32_t)and_not);
        same("x | ~y", or_not64(x, y), or_not);
        same("x | ~y of 32 bits", or_not32((uint32_t)x, (uint32_t)y), (uint32_t)or_not);
        same("x ^ ~y", xor_not64(x, y), xor_not);
        same("x ^ ~y of 32 bits", xor_not32((uint32_t)x, (uint32_t)y), (uint32_t)xor_not);
        same("*p & ~y", from_memory(&x, y), and_not);
        uint64_t place = x;
        uint32_t small = (uint32_t)x;
        in_memory(&place, &small, y);
        same("*p &= ~y", place, and_not);
        same("*p ^= ~y of 32 bits", small, (uint32_t)xor_not);
        same("no bit left", none_left((uint32_t)x, (uint32_t)y), (uint32_t)and_not == 0);
        same("a bit left", some_left((uint32_t)x, (uint32_t)y), (uint32_t)and_not ? 5 : 1);
        const int16_t halves[2] = {0, (int16_t)y};
        int any = 0, none = 1;
        for (int i = 0; i < 64; i++) {
            any |= bit(x, i) && !bit(y, i < 15 ? i : 15);
            none &= bit(x, i) || bit(y, i) || i > 31;
        }
        same("a bit left of 64", some_left64(halves, x), any ? (int)bit(x, 0) : 7);
        same("a bit of neither", neither((uint32_t)x, (uint32_t)y), none ? 1 : 5);
        uint32_t inverted;
        same("a bit left, kept", kept_not((uint32_t)x, (uint32_t)y, &inverted), (uint32_t)and_not ? 5 : 1);
        same("~y", inverted, ~(uint32_t)y);
        int at = lowest_at(x, 64), at32 = lowest_at(x, 32);
        uint64_t one = at < 64 ? (uint64_t)1 << at : 0, below = one ? one - 1 : ~(uint64_t)0;
        uint32_t one32 = at32 < 32 ? 1u << at32 : 0, below32 = one32 ? one32 - 1 : ~0u;
        same("x & -x", lowest64(x), one);
        same("x & -x of 32 bits", lowest32((uint32_t)x), one32);
        same("x & (x - 1)", no_lowest64(x), x ? x - one : 0);
        same("x & (x - 1) of 32 bits", no_lowest32((uint32_t)x), (uint32_t)x ? (uint32_t)x - one32 : 0);
        same("x ^ (x - 1)", to_lowest64(x), one | below);
        same("x ^ (x - 1) of 32 bits", to_lowest32((uint32_t)x), one32 | below32);
        same("the low bits", low64(x, n), low);
        same("the low bits, a mask on the count", low64_masked(x, n + 64), low);
        same("no low bit", low64_masked(x, 64), 0);
        same("the low bits of 32", low32((uint32_t)x, m), low_small);
        same("the high bits", top64(x, (unsigned char)n), top);
        same("the high bits of 32", top32((uint32_t)x, m), top_small);
        same("two shifts", twice(x, n), low);
        same("a sign", (uint64_t)sign_of((int64_t)x, n), bit(x, n) ? ~(uint64_t)0 : 0);
        same("a count kept", kept(x, n, &left), top);
        same("the count", (uint64_t)left, (uint64_t)(64 - n));
        uint32_t p[3] = {(uint32_t)k, (uint32_t)y, (uint32_t)r};
        uint64_t h = 0;
        for (int i = 0; i < 3; i++) {
            uint32_t v = 0, w = p[i] * 2654435761u;
            for (int j = 0; j < m; j++) v |= (w >> (32 - m + j) & 1) << j;
            h = h * 31 + v;
        }
        same("hashes", hashes(p, 3, m), h);
    }
    put_str(bad ? "bad\n" : "all as bit by bit\n");
    flush();
    return bad != 0;
}
