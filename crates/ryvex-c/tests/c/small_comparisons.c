/* memcmp of a constant size, made in place where only its being zero is
   read: every size to 34, a difference at every byte, at addresses of
   every alignment; and the order, which stays that of the bytes. And the
   comparisons made again after a jump on the same values. */
#include <stdio.h>
#include <string.h>

typedef unsigned char u8;

#define SIZES(X)                                                                                                       \
    X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15) X(16) X(17) X(18) X(19)      \
    X(20) X(21) X(22) X(23) X(24) X(25) X(26) X(27) X(28) X(29) X(30) X(31) X(32) X(33) X(34)

#define ONE(n)                                                                                                         \
    __attribute__((noinline)) static int same##n(const void *a, const void *b) { return memcmp(a, b, n) == 0; }        \
    __attribute__((noinline)) static int differ##n(const void *a, const void *b) {                                     \
        if (memcmp(a, b, n)) return 3;                                                                                 \
        return 5;                                                                                                      \
    }                                                                                                                  \
    __attribute__((noinline)) static int order##n(const void *a, const void *b) {                                      \
        int c = memcmp(a, b, n);                                                                                       \
        return (c > 0) - (c < 0);                                                                                      \
    }
SIZES(ONE)

struct test {
    int (*same)(const void *, const void *), (*differ)(const void *, const void *), (*order)(const void *, const void *);
};
#define ROW(n) {same##n, differ##n, order##n},
static const struct test tests[] = {SIZES(ROW)};

struct aligned {
    long long a, b;
};
__attribute__((noinline)) static int alike(const struct aligned *a, const struct aligned *b) {
    return !memcmp(a, b, sizeof *a);
}

/* What a jump on a comparison leaves. */
__attribute__((noinline)) static int three_ways(int a, int b) {
    if (a == b) return 0;
    return a < b ? -1 : 1;
}
__attribute__((noinline)) static int three_ways_of(const unsigned char *a, const unsigned char *b) {
    if (*a != *b) return *a > *b;
    return 7;
}
__attribute__((noinline)) static int below(const signed char *a, const signed char *b) {
    if (*a != *b) return *a < *b;
    return 7;
}
__attribute__((noinline)) static int sum_sign(int a, int b, int *p) {
    int x = (int)((unsigned)a + (unsigned)b);
    *p = x;
    if (x == 0) return 0;
    if (x < 0) return -1;
    return 1;
}
__attribute__((noinline)) static int shifted_sign(unsigned a) {
    int x = (int)(a << 3);
    if (x) return x > 0;
    return 9;
}
__attribute__((noinline)) static long ranges(long a, long b) {
    if (a < b) return 1;
    if (a > b) return 2;
    return 3;
}
__attribute__((noinline)) static unsigned chosen(unsigned a, unsigned b, unsigned x, unsigned y) {
    if (a != b) {
        unsigned z = a > b ? x : y;
        return z * 3 + (a > b);
    }
    return x + y;
}

/* Two arrays at one index. */
__attribute__((noinline)) static int both(const int *a, const int *b, long i, int far) {
    int x = a[i];
    if (far) return x - b[i];
    return x + b[i + 1] + ((const short *)b)[i * 2];
}

int main(void) {
    u8 a[64], b[64];
    int bad = 0;
    for (int n = 0; n <= 34; n++) {
        for (int at = 0; at < 9; at++) {
            for (int i = 0; i < 64; i++) a[i] = b[i] = (u8)(i * 7 + 128);
            const struct test *t = &tests[n];
            if (!t->same(a + at, b + at) || t->differ(a + at, b + at) != 5 || t->order(a + at, b + at)) bad++;
            for (int k = 0; k <= n; k++) {
                for (int bit = 0; bit < 8; bit++) {
                    u8 was = b[at + k];
                    b[at + k] ^= (u8)(1 << bit);
                    int in = k < n;
                    int want = in ? (a[at + k] > b[at + k] ? 1 : -1) : 0;
                    if (t->same(a + at, b + at) != !in || t->differ(a + at, b + at) != (in ? 3 : 5)
                        || t->order(a + at, b + at) != want)
                        bad++;
                    b[at + k] = was;
                }
            }
        }
    }
    struct aligned x = {1, 2}, y = {1, 2}, z = {1, 3}, w = {0, 2};
    if (!alike(&x, &y) || alike(&x, &z) || alike(&x, &w)) bad++;
    printf("memcmp: %d wrong\n", bad);

    static const int v[] = {0, 1, -1, 5, 2147483647, -2147483647 - 1, 1 << 29, 1 << 28};
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            int p = 0;
            long long l = v[i], r = v[j];
            if (three_ways(v[i], v[j]) != (l > r) - (l < r)) bad++;
            int s = sum_sign(v[i], v[j], &p);
            if (s != (p > 0) - (p < 0) || p != (int)((unsigned)v[i] + (unsigned)v[j])) bad++;
            if (ranges(v[i], v[j]) != (l < r ? 1 : l > r ? 2 : 3)) bad++;
            unsigned m = (unsigned)v[i], n = (unsigned)v[j];
            if (chosen(m, n, 10, 20) != (m == n ? 30u : m > n ? 31u : 60u)) bad++;
        }
        int q = (int)((unsigned)v[i] << 3);
        if (shifted_sign((unsigned)v[i]) != (q ? q > 0 : 9)) bad++;
    }
    for (int i = 0; i < 256; i++) {
        for (int j = 0; j < 256; j++) {
            u8 m = (u8)i, n = (u8)j;
            signed char c = (signed char)i, d = (signed char)j;
            if (three_ways_of(&m, &n) != (i == j ? 7 : i > j)) bad++;
            if (below(&c, &d) != (c == d ? 7 : c < d)) bad++;
        }
    }
    int p[] = {1, 2, 3, 4}, q[] = {0x10001 * 5, 0x10001 * 6, 0x10001 * 7, 0x10001 * 8};
    if (both(p, q, 2, 1) != 3 - 0x10001 * 7 || both(p, q, 2, 0) != 3 + 0x10001 * 8 + 7) bad++;
    printf("%d wrong\n", bad);
    return bad != 0;
}
