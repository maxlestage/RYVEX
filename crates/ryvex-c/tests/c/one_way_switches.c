/* Switches whose cases all go to one place: a comparison, or a bit of a
   number, and the bit of a value whose number is computed. */
#include <stdio.h>

#define ONE __attribute__((noinline))

static ONE int vowel(char c) {
    switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': return 1;
    default: return 7;
    }
}
static ONE int digit(int c) {
    switch (c) {
    case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9': return 1;
    default: return 7;
    }
}
static ONE int around(long long c) {
    int r = 3;
    switch (c) {
    case -5: case -1: case 9: case 4: case 50: r = 11; break;
    case 8: break;
    }
    return r;
}
static ONE int sign(signed char c) {
    switch (c) {
    case -128: case -127: case 127: case 126: return 1;
    }
    return 0;
}
static ONE int two(unsigned c, int x) {
    int r = x;
    switch (c) {
    case 41: case 42: r = x + 1; break;
    default: r = x * 2;
    }
    return r;
}
static ONE int few(unsigned short c) { return c == 0 || c == 3 || c == 31 ? 2 : 5; }
static ONE int bit(unsigned long long m, unsigned i) { return m >> i & 1 ? 4 : 3; }
static ONE int flag(unsigned m, unsigned i) { return m & 1u << i ? 5 : 3; }
static ONE int clear(unsigned long long m, unsigned char i) { return !(m & 1ull << i) ? 5 : 3; }
static ONE unsigned long long pick(unsigned long long m, int i, unsigned long long x, unsigned long long y) {
    return m >> i & 1 ? x : y;
}

int main(void) {
    unsigned long long sum = 0;
    int right = 0, i;
    for (i = -300; i < 300; i++) {
        char c = (char)i;
        int v = c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u';
        unsigned long long m = 0x8123456789abcdefULL * (unsigned long long)(i + 1000);
        unsigned n = (unsigned)(i + 300);
        right += vowel(c) == (v ? 1 : 7);
        right += digit(i) == (i >= 48 && i < 58 ? 1 : 7);
        right += around(i) == (i == -5 || i == -1 || i == 9 || i == 4 || i == 50 ? 11 : 3);
        right += around(i + (1LL << 32)) == 3;
        right += sign((signed char)i) == ((unsigned char)((signed char)i + 130) < 4);
        right += two((unsigned)i, i) == (i == 41 || i == 42 ? i + 1 : i * 2);
        right += few((unsigned short)i) == (i == 0 || i == 3 || i == 31 ? 2 : 5);
        sum = sum * 31 + (unsigned)bit(m, n % 64);
        sum = sum * 31 + (unsigned)flag((unsigned)m, n % 32);
        sum = sum * 31 + (unsigned)clear(m, (unsigned char)(n % 64));
        sum = sum * 31 + pick(m, (int)(n % 64), m, n);
    }
    printf("%d right, %llu\n", right, sum);
    return right != 4200;
}
