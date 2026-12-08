/* Integer arithmetic of every type: promotions, conversions, unsigned wrap. */
#include <stdio.h>
#include <limits.h>
#include <stdint.h>

static signed char sc(int x) { return (signed char)x; }

int main(void) {
    unsigned char uc = 250;
    signed char s = -100;
    unsigned short us = 65530;
    short ss = -30000;
    unsigned u = 4294967290u;
    int i = INT_MAX;
    long l = LONG_MAX;
    unsigned long ul = ULONG_MAX;
    long long ll = LLONG_MIN;
    unsigned long long ull = 18446744073709551615ULL;

    uc += 10;
    printf("uc %u\n", uc);
    s -= 100;
    printf("s %d\n", s);
    us += 10;
    printf("us %u\n", us);
    ss -= 10000;
    printf("ss %d\n", ss);
    u += 10;
    printf("u %u\n", u);
    printf("i+1 as unsigned %u\n", (unsigned)i + 1u);
    printf("l %ld ul %lu\n", l, ul);
    ul += 2;
    printf("ul wrap %lu\n", ul);
    printf("ll %lld ull %llu\n", ll, ull);

    /* Promotions: char * char is int. */
    unsigned char a = 200, b = 200;
    int prod = a * b;
    printf("prod %d\n", prod);
    printf("sizeof promo %d %d\n", (int)sizeof(a + b), (int)sizeof(a));
    /* Comparison of signed and unsigned. */
    int neg = -1;
    printf("cmp %d %d\n", neg < 1u, neg < 1);
    printf("cmp long %d\n", neg < 1ul);
    printf("cmp short %d\n", (short)-1 < (unsigned short)1);

    /* Division and remainder rounding toward zero. */
    printf("div %d %d %d %d\n", 7 / 2, -7 / 2, 7 % -2, -7 % 2);
    printf("udiv %u %u\n", 4000000000u / 3u, 4000000000u % 7u);
    printf("ldiv %ld %ld\n", -9000000000L / 7, -9000000000L % 7);

    /* Shifts. */
    printf("shl %d %u %ld\n", 1 << 30, 1u << 31, 1L << 40);
    printf("shr %d %u %ld\n", -16 >> 2, 0x80000000u >> 4, -1L >> 60);
    printf("char shift %d\n", (unsigned char)0x81 >> 1);

    /* Bitwise. */
    printf("bits %x %x %x %x\n", 0xf0f0 & 0x0ff0, 0xf0f0 | 0x0f0f, 0xffff ^ 0x0f0f, ~0x0f);

    /* Conversions. */
    printf("conv %d %d %u %d\n", sc(300), (int)(unsigned char)-1, (unsigned)(signed char)-1, (int)(short)70000);
    long long big = 0x123456789abcdefLL;
    printf("trunc %x %hx %hhx\n", (unsigned)big, (unsigned short)big, (unsigned char)big);
    int64_t i64 = -5;
    uint32_t u32 = (uint32_t)i64;
    printf("u32 %u\n", u32);
    printf("sext %lld\n", (long long)(int)0xfffffffe);

    /* Increment and decrement of every type. */
    char c = 'a';
    c++;
    ++c;
    short sh = 32767;
    sh++;
    unsigned short ush = 0;
    ush--;
    long lv = 0;
    lv--;
    printf("incdec %c %d %u %ld\n", c, sh, ush, lv);

    /* Compound assignments that convert. */
    int x = 10;
    x *= 2.5;
    printf("x %d\n", x);
    unsigned char m = 7;
    m <<= 6;
    printf("m %u\n", m);
    x = 100;
    x /= 7;
    x %= 5;
    x ^= 0x55;
    x |= 0x100;
    x &= 0x1f0;
    x >>= 2;
    printf("x %d\n", x);

    /* Boolean results. */
    _Bool t = 5;
    _Bool f = 0;
    printf("bool %d %d %d\n", t, f, t + t);
    printf("logic %d %d %d\n", 3 && 0, 3 || 0, !7);

    /* Overflow of unsigned arithmetic wraps. */
    unsigned w = 0;
    w -= 1;
    unsigned long long q = 1;
    for (int k = 0; k < 70; k++) q *= 3;
    printf("wrap %u %llu\n", w, q);
    return (int)(q & 0x3f);
}
