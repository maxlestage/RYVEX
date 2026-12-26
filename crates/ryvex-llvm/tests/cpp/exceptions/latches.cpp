// Loops whose steps go around a call that throws: the counter, the pointer
// and the sum of the next turn are the same whether the call returned or
// the handler of the loop went on.
#include <cstdio>

using u64 = unsigned long long;

static unsigned calls;
__attribute__((noinline)) static void may_throw(long x) {
    calls = calls * 31 + static_cast<unsigned>(x);
    if (x % 3 == 0) throw x;
}

// The handler goes on with the loop: every step is made.
__attribute__((noinline)) static long down(const unsigned char* p, int n, long sum) {
    while (n--) {
        sum = (sum * 7 + *p++) & 0xffffff;
        try {
            may_throw(sum);
        } catch (long) {
        }
    }
    return sum;
}

// The values of the turn are read by the handler and after the loop.
__attribute__((noinline)) static long up(const unsigned char* p, long n) {
    long caught = 0;
    long i = 0;
    for (; i != n; i++) {
        try {
            may_throw(p[i] * i);
        } catch (long x) {
            caught += x + i;
            if (caught > 900) break;
        }
    }
    return caught * 100 + i;
}

// The way in is a call that throws, and masks and rotations are in the loop.
__attribute__((noinline)) static u64 bits(u64 x) {
    u64 r = 0;
    try {
        may_throw(static_cast<long>(x & 0xffff));
        r = 1;
    } catch (long) {
        r = 2;
    }
    for (int n = 20; n; n--) {
        r += static_cast<u64>(__builtin_ctzll(x | 1ull << 40)) * static_cast<u64>(n);
        r ^= static_cast<u64>(__builtin_clzll(x | 1)) << 7;
        r = __builtin_bswap64(r) + 1;
        x = x << 9 | x >> 55;
        x += r;
    }
    return r;
}

int main() {
    unsigned char data[24];
    for (int i = 0; i < 24; i++) data[i] = static_cast<unsigned char>(i * 37 + 5);
    for (int n = 0; n <= 24; n += 6) std::printf("%ld %ld\n", down(data, n, n), up(data, n));
    for (u64 x = 1; x < 8; x++) std::printf("%llx\n", bits(x * 0x1234567890ull));
    std::printf("%u\n", calls);
}
