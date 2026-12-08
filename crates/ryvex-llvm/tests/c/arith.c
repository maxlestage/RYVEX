/* Integer arithmetic of every width, signed and unsigned. */
#include "common.h"

signed char sc[] = {1, -2, 127, -128, 45, -77};
unsigned char uc[] = {1, 2, 255, 128, 200, 13};
short ss[] = {1, -300, 32767, -32768, 1234, -999};
unsigned short us[] = {1, 300, 65535, 32768, 4321, 999};
int si[] = {1, -70000, 2147483647, -2147483647 - 1, 123456, -98765};
unsigned ui[] = {1, 70000, 4294967295u, 2147483648u, 3000000000u, 17};
long long sl[] = {1, -5000000000LL, 9223372036854775807LL, -9223372036854775807LL - 1, 77777777777LL, -3};
unsigned long long ul[] = {1, 5000000000ULL, 18446744073709551615ULL, 9223372036854775808ULL, 12345678901234ULL, 7};

__attribute__((noinline)) static long long mix8(signed char a, signed char b, unsigned char c, unsigned char d) {
    signed char s = (signed char)(a + b);
    signed char m = (signed char)(a * b);
    unsigned char us_ = (unsigned char)(c + d);
    unsigned char um = (unsigned char)(c * d);
    long long r = s + m * 3 + us_ * 5 + um * 7;
    if (b != 0 && !(a == -128 && b == -1))
        r += a / b + a % b;
    if (d != 0)
        r += c / d + c % d;
    r += (a < b) + 2 * (c < d) + 4 * (a >> 1) + 8 * (c >> 3) + (signed char)(a << 2);
    return r;
}

__attribute__((noinline)) static long long mix16(short a, short b, unsigned short c, unsigned short d) {
    long long r = (short)(a + b) + (short)(a - b) * 3 + (unsigned short)(c * d) * 5;
    if (b != 0 && !(a == -32768 && b == -1))
        r += a / b - a % b;
    if (d != 0)
        r += c / d + c % d;
    r += (a <= b) + (c >= d) * 2 + (a >> 3) + (c >> 5) + (short)(a << 3) + (a ^ b) + (c | d) + (c & d);
    return r;
}

__attribute__((noinline)) static long long mix32(int a, int b, unsigned c, unsigned d) {
    long long r = (int)((unsigned)a + (unsigned)b) + (int)((unsigned)a * 3u) + (c * d) + (c - d);
    if (b != 0 && !(a == -2147483647 - 1 && b == -1))
        r += a / b + a % b;
    if (d != 0)
        r += c / d + c % d;
    r += (a > b) + (c > d) * 2 + (a >> 7) + (c >> 9) + (int)((unsigned)a << 4) + (~a) + (c ^ 0x5a5a5a5au);
    return r;
}

__attribute__((noinline)) static unsigned long long mix64(long long a, long long b, unsigned long long c,
                                                          unsigned long long d) {
    unsigned long long r = (unsigned long long)a + (unsigned long long)b * 31u + c * d - (c >> 1);
    if (b != 0 && !(a == -9223372036854775807LL - 1 && b == -1))
        r += (unsigned long long)(a / b + a % b);
    if (d != 0)
        r += c / d + c % d;
    r += (a < b) + (c < d) * 2 + (unsigned long long)(a >> 11) + (c >> 13) + ((unsigned long long)a << 5);
    return r;
}

__attribute__((noinline)) static long long conversions(long long x) {
    signed char c = (signed char)x;
    unsigned char uc_ = (unsigned char)x;
    short s = (short)x;
    unsigned short us_ = (unsigned short)x;
    int i = (int)x;
    unsigned u = (unsigned)x;
    _Bool b = x != 0;
    return c + uc_ * 3 + s * 5 + us_ * 7 + (long long)i * 11 + (long long)u * 13 + b * 17;
}

int main(void) {
    unsigned long long total = 0;
    for (int i = 0; i < 6; i++)
        for (int j = 0; j < 6; j++) {
            long long a = mix8(sc[i], sc[j], uc[i], uc[j]);
            long long b = mix16(ss[i], ss[j], us[i], us[j]);
            long long c = mix32(si[i], si[j], ui[i], ui[j]);
            unsigned long long d = mix64(sl[i], sl[j], ul[i], ul[j]);
            total = total * 1000003u + (unsigned long long)a + (unsigned long long)b * 7 + (unsigned long long)c * 13 + d;
        }
    for (int i = 0; i < 6; i++)
        total += (unsigned long long)conversions(sl[i] ^ (long long)ul[i]);
    show("i8", mix8(sc[1], sc[4], uc[2], uc[5]));
    show("i16", mix16(ss[1], ss[4], us[2], us[5]));
    show("i32", mix32(si[1], si[4], ui[2], ui[5]));
    print_str("i64=");
    print_uint(mix64(sl[1], sl[4], ul[2], ul[5]));
    putchar('\n');
    print_str("total=");
    print_hex(total);
    putchar('\n');
    return (int)(total % 251);
}
