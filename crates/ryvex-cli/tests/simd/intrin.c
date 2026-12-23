/* The functions of `<intrin.h>`, for Windows on x86-64: it checks itself,
   against the same things computed in C. */
#include <intrin.h>
#include <stdio.h>
#include <string.h>

static int bad;
#define CHECK(x) ((x) ? 0 : (bad++, printf("line %d: %s\n", __LINE__, #x)))

static const unsigned __int64 values[] = {0, 1, 2, 3, 0x80, 0xffff, 0x12345678, 0x80000000, 0xffffffff, 0x123456789abcdef0,
                                          0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff};
#define COUNT (int)(sizeof values / sizeof *values)

int main(void) {
    for (int i = 0; i < COUNT; i++) {
        unsigned __int64 x = values[i], high;
        unsigned long n = 99, low = (unsigned long)x;
        int first = 0, last = 63, ones = 0;
        for (int k = 0; k < 64; k++) ones += (int)(x >> k & 1);
        while (x && !(x >> first & 1)) first++;
        while (x && !(x >> last & 1)) last--;
        CHECK(_BitScanForward64(&n, x) == (x != 0) && (!x || n == (unsigned long)first));
        CHECK(_BitScanReverse64(&n, x) == (x != 0) && (!x || n == (unsigned long)last));
        CHECK(_BitScanForward(&n, low) == (low != 0));
        CHECK(!low || (low >> n & 1 && (low & ((1ul << n) - 1)) == 0));
        CHECK(_BitScanReverse(&n, low) == (low != 0));
        CHECK(!low || low >> n == 1);
        CHECK(__popcnt64(x) == (unsigned)ones);
        CHECK(__popcnt(low) + __popcnt((unsigned)(x >> 32)) == (unsigned)ones);
        CHECK(_byteswap_uint64(_byteswap_uint64(x)) == x && _byteswap_ulong(low) == _byteswap_uint64(x) >> 32);
        CHECK(_byteswap_ushort((unsigned short)x) == (unsigned short)(_byteswap_uint64(x) >> 48));
        CHECK(_rotl64(x, 13) == (x << 13 | x >> 51) && _rotr64(x, 0) == x);
        CHECK(_rotl8((unsigned char)x, 3) == (unsigned char)((unsigned char)x << 3 | (unsigned char)x >> 5));
        CHECK(_rotr16((unsigned short)x, 4) == (unsigned short)((unsigned short)x >> 4 | (unsigned short)x << 12));
        for (int j = 0; j < COUNT; j++) {
            unsigned __int64 y = values[j];
            unsigned __int128 p = (unsigned __int128)x * y;
            CHECK(_umul128(x, y, &high) == (unsigned __int64)p && high == (unsigned __int64)(p >> 64));
            CHECK(__umulh(x, y) == (unsigned __int64)(p >> 64));
            __int128 q = (__int128)(__int64)x * (__int64)y;
            __int64 top;
            CHECK(_mul128((__int64)x, (__int64)y, &top) == (__int64)q && top == (__int64)(q >> 64));
            CHECK(__mulh((__int64)x, (__int64)y) == (__int64)(q >> 64));
            CHECK(__emulu((unsigned)x, (unsigned)y) == (unsigned __int64)(unsigned)x * (unsigned)y);
            CHECK(__emul((int)x, (int)y) == (__int64)(int)x * (int)y);
            for (int k = 0; k < 64; k += 9) {
                CHECK(__shiftleft128(x, y, (unsigned char)k) == (k ? y << k | x >> (64 - k) : y));
                CHECK(__shiftright128(x, y, (unsigned char)k) == (k ? x >> k | y << (64 - k) : x));
            }
            if (x < y) {
                unsigned __int64 rest, by = _udiv128(x, 77, y, &rest);
                CHECK((unsigned __int128)by * y + rest == ((unsigned __int128)x << 64 | 77) && rest < y);
            }
            unsigned __int64 sum;
            unsigned char carry = _addcarry_u64(1, x, y, &sum);
            CHECK(sum == x + y + 1 && carry == (unsigned char)(((unsigned __int128)x + y + 1) >> 64));
        }
    }

    long bits[2] = {5, 0};
    CHECK(_bittest(bits, 2) == 1 && _bittest(bits, 1) == 0);
    CHECK(_bittestandset(bits, 33) == 0 && bits[1] == 2);
    CHECK(_bittestandreset(bits, 0) == 1 && bits[0] == 4);
    CHECK(_interlockedbittestandset(bits, 31) == 0 && bits[0] == (long)0x80000004);

    long n = 5;
    CHECK(_InterlockedIncrement(&n) == 6 && _InterlockedExchangeAdd(&n, 4) == 6 && n == 10);
    CHECK(_InterlockedExchange(&n, 3) == 10 && _InterlockedCompareExchange(&n, 8, 3) == 3 && n == 8);
    CHECK(_InterlockedCompareExchange(&n, 9, 3) == 8 && n == 8);
    CHECK(_InterlockedOr(&n, 3) == 8 && _InterlockedAnd(&n, 9) == 11 && _InterlockedXor(&n, 1) == 9 && n == 8);
    __int64 w = 1ll << 40;
    CHECK(_InterlockedDecrement64(&w) == (1ll << 40) - 1);
    void *p = 0;
    CHECK(_InterlockedExchangePointer(&p, &n) == 0 && _InterlockedCompareExchangePointer(&p, 0, &n) == &n && p == 0);

    unsigned char from[20], to[20];
    __stosb(from, 0x41, 20);
    __movsb(to, from, 19);
    CHECK(from[19] == 0x41 && memcmp(from, to, 19) == 0);
    unsigned __int64 many[4];
    __stosq(many, 0x1122334455667788, 4);
    CHECK(many[3] == 0x1122334455667788);

    int regs[4];
    __cpuid(regs, 0);
    CHECK(regs[0] >= 1);
    __cpuidex(regs, 1, 0);
    CHECK(regs[3] >> 26 & 1);
    /* The block of the thread names itself. */
    CHECK(__readgsqword(0x30) != 0 && *(unsigned __int64 *)(__readgsqword(0x30) + 0x30) == __readgsqword(0x30));
    _ReadWriteBarrier();
    __nop();
    CHECK(__rdtsc() != 0);
    char *a = _mm_malloc(64, 64);
    CHECK(((unsigned __int64)a & 63) == 0);
    _mm_store_si128((__m128i *)a, _mm_set1_epi8(1));
    CHECK(a[15] == 1);
    _mm_free(a);

    printf("%d bad\n", bad);
    return 0;
}
