/* __int128: arithmetic in pairs of 64-bit words, divisions through libgcc. */
#include "common.h"

typedef __int128 i128;
typedef unsigned __int128 u128;

static void print_u128(u128 x) {
    char buf[48];
    int n = 0;
    do {
        buf[n++] = (char)('0' + (int)(x % 10));
        x /= 10;
    } while (x);
    while (n)
        putchar(buf[--n]);
}

__attribute__((noinline)) static u128 factorial(int n) {
    u128 r = 1;
    for (int i = 2; i <= n; i++)
        r *= (u128)i;
    return r;
}

__attribute__((noinline)) static i128 mix(i128 a, i128 b) { return (a << 3) - (b >> 2) + (a ^ b) - (a & ~b); }

int main(void) {
    u128 f = factorial(30);
    print_u128(f);
    putchar('\n');
    i128 a = -((i128)1 << 100) + 12345, b = ((i128)7 << 70) | 99;
    i128 m = mix(a, b);
    print_str(m < 0 ? "neg " : "pos ");
    print_u128((u128)(m < 0 ? -m : m));
    putchar('\n');
    u128 q = f / 1000000007u, r = f % 1000000007u;
    print_u128(q);
    putchar(' ');
    print_u128(r);
    putchar('\n');
    show("cmp", (a < b) + 2 * (a > b) + 4 * ((u128)a > (u128)b) + 8 * (a == a));
    unsigned long long hi = (unsigned long long)(f >> 64), lo = (unsigned long long)f;
    show("words", (long long)((hi ^ lo) % 1000));
    double d = (double)(f >> 40);
    show("double", (long long)(d / 1e20));
    return (int)(r % 256);
}
