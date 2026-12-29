/* The high half of the products of two numbers of 64 bits, and what is made
   of it: products of 128 bits, tests of overflow, hashes. */
#include "free.h"

typedef unsigned long long u;
typedef long long s;

/* From the products of the halves: what the compiler is to give. */
static u by_halves(u a, u b) {
    u a0 = (unsigned)a, a1 = a >> 32, b0 = (unsigned)b, b1 = b >> 32;
    u low = a0 * b0, one = a1 * b0 + (low >> 32), two = a0 * b1 + (unsigned)one;
    return a1 * b1 + (one >> 32) + (two >> 32);
}

static const u some[] = {0, 1, 2, 3, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x100000001, 0xb504f334, 3037000499ull, 3037000500ull,
                         0x7fffffffffffffff, 0x8000000000000000, 0x8000000000000001, 0xffffffffffffffff, 0xfffffffffffffffe,
                         0xffffffff80000000, 0xffffffff7fffffff, 0x9e3779b97f4a7c15, 0x0123456789abcdef, 0x5555555555555555, 0x4000000000000000,
                         0xc000000000000000};
#define N ((int)(sizeof some / sizeof *some))

#define OVERFLOWS(name, A, B, R)                                    \
    __attribute__((noinline)) static int name(A a, B b, u *r) {     \
        R wrapped;                                                  \
        int over = __builtin_mul_overflow(a, b, &wrapped);          \
        *r = (u)wrapped;                                            \
        return over;                                                \
    }
OVERFLOWS(sss, s, s, s)
OVERFLOWS(uuu, u, u, u)
OVERFLOWS(sus, s, u, s)
OVERFLOWS(usu, u, s, u)
OVERFLOWS(ssu, s, s, u)
OVERFLOWS(uus, u, u, s)
OVERFLOWS(ssi, s, s, int)
OVERFLOWS(uui, u, u, unsigned)
OVERFLOWS(suc, s, u, signed char)
OVERFLOWS(sis, s, int, s)
OVERFLOWS(uis, unsigned, s, s)
OVERFLOWS(uuh, u, unsigned, unsigned short)

/* A branch reads the test, and a constant is known. */
__attribute__((noinline)) static s ten_times(s x) {
    s r;
    if (__builtin_mul_overflow(x, 10, &r)) return x < 0 ? -0x7fffffffffffffff - 1 : 0x7fffffffffffffff;
    return r;
}
__attribute__((noinline)) static u bytes_of(u n, u size) {
    u r;
    if (__builtin_umulll_overflow(n, size, &r) || __builtin_uaddll_overflow(r, 16, &r)) return 0;
    return r;
}

static u hash = 1469598103934665603ull;
static void mix(u x) { hash = (hash ^ x) * 1099511628211ull; }

#ifdef __SIZEOF_INT128__
__attribute__((noinline)) static u high(u a, u b) { return (unsigned __int128)a * b >> 64; }
__attribute__((noinline)) static s high_signed(s a, s b) { return (__int128)a * b >> 64; }
__attribute__((noinline)) static s high_mixed(s a, u b) { return (__int128)a * b >> 64; }
__attribute__((noinline)) static u folded(u a, u b) {
    unsigned __int128 r = (unsigned __int128)a * b;
    return (u)r ^ (u)(r >> 64);
}
__attribute__((noinline)) static u by_constants(u a) {
    return high(a, 1) + ((unsigned __int128)a * 4096 >> 64) + ((__int128)(s)a * 4096 >> 64) * 3 +
           ((unsigned __int128)a * 0x9e3779b97f4a7c15 >> 64) * 5 + ((__int128)(s)a * -7 >> 64) * 7 + ((unsigned __int128)a * a >> 64);
}
/* The words of a long number times one, with their carries. */
__attribute__((noinline)) static u times(u *words, int n, u by) {
    u carry = 0;
    for (int i = 0; i < n; i++) {
        unsigned __int128 t = (unsigned __int128)words[i] * by + carry;
        words[i] = (u)t;
        carry = (u)(t >> 64);
    }
    return carry;
}
#endif

int main(void) {
    int wrong = 0, over = 0;
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            u a = some[i], b = some[j], r, low = a * b;
            u h = by_halves(a, b), hs = h - ((s)a < 0 ? b : 0) - ((s)b < 0 ? a : 0), hm = h - ((s)a < 0 ? b : 0);
#ifdef __SIZEOF_INT128__
            wrong += high(a, b) != h;
            wrong += high_signed(a, b) != (s)hs;
            wrong += high_mixed(a, b) != (s)hm;
            wrong += folded(a, b) != (low ^ h);
#endif
            u sign = (s)low < 0 ? -1ull : 0;
            wrong += uuu(a, b, &r) != (h != 0) || r != low;
            wrong += sss(a, b, &r) != (hs != sign) || r != low;
            wrong += sus(a, b, &r) != (hm != sign) || r != low;
            wrong += usu(b, a, &r) != (hm != 0) || r != low;
            wrong += ssu(a, b, &r) != (hs != 0) || r != low;
            wrong += uus(a, b, &r) != (h != 0 || (s)low < 0) || r != low;
            wrong += ssi(a, b, &r) != (hs != sign || (s)low != (int)low) || r != (u)(int)low;
            wrong += uui(a, b, &r) != (h != 0 || low >> 32) || r != (unsigned)low;
            over += suc(a, b, &r), mix(r);
            over += sis(a, (int)b, &r), mix(r);
            over += uis((unsigned)a, b, &r), mix(r);
            over += uuh(a, (unsigned)b, &r), mix(r);
            mix(bytes_of(a, b));
        }
        mix(ten_times(some[i]));
        mix(ten_times(some[i] / 10));
    }
    put_long(wrong);
    put_char(' ');
    put_long(over);
    put_char('\n');
#ifdef __SIZEOF_INT128__
    u number[6] = {1, 2, 3, 0, -1ull, 5};
    for (int i = 0; i < N; i++) {
        mix(times(number, 6, some[i] | 1));
        hash ^= by_constants(some[i]);
        wrong += by_constants(some[i]) == 12345;
    }
    for (int i = 0; i < 6; i++) mix(number[i]);
    put_long((long)(hash >> 40));
    put_char('\n');
#endif
    put_long(wrong);
    put_char('\n');
    flush();
    return wrong != 0;
}
