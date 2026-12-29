/* The builtins GCC has and clang has not, each against the same computed
   another way. A compiler without them has nothing to check. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__has_builtin)
#if __has_builtin(__builtin_stdc_bit_width) && __has_builtin(__builtin_shuffle) && __has_builtin(__builtin_ffsg)
#define THERE 1
#endif
#endif

#ifdef THERE
static int bad;
static void same(const char *what, unsigned long long a, unsigned long long b) {
    if (a != b) printf("%s: %llx, not %llx\n", what, a, b), bad++;
}

#define BITS(T, name)                                                                                                  \
    __attribute__((noinline)) static void name(T x) {                                                                  \
        int w = sizeof(T) * 8, ones = 0, high = -1, low = -1, high0 = -1, low0 = -1;                                   \
        for (int i = 0; i < w; i++) {                                                                                  \
            if (x >> i & 1) {                                                                                          \
                ones++, high = i;                                                                                      \
                if (low < 0) low = i;                                                                                  \
            } else {                                                                                                   \
                high0 = i;                                                                                             \
                if (low0 < 0) low0 = i;                                                                                \
            }                                                                                                          \
        }                                                                                                              \
        same("leading zeros", __builtin_stdc_leading_zeros(x), w - 1 - high);                                          \
        same("leading ones", __builtin_stdc_leading_ones(x), w - 1 - high0);                                           \
        same("trailing zeros", __builtin_stdc_trailing_zeros(x), low < 0 ? w : low);                                   \
        same("trailing ones", __builtin_stdc_trailing_ones(x), low0 < 0 ? w : low0);                                   \
        same("first leading zero", __builtin_stdc_first_leading_zero(x), high0 < 0 ? 0 : w - high0);                   \
        same("first leading one", __builtin_stdc_first_leading_one(x), high < 0 ? 0 : w - high);                       \
        same("first trailing zero", __builtin_stdc_first_trailing_zero(x), low0 + 1);                                  \
        same("first trailing one", __builtin_stdc_first_trailing_one(x), low + 1);                                     \
        same("count zeros", __builtin_stdc_count_zeros(x), w - ones);                                                  \
        same("count ones", __builtin_stdc_count_ones(x), ones);                                                        \
        same("single bit", __builtin_stdc_has_single_bit(x), ones == 1);                                               \
        same("width", __builtin_stdc_bit_width(x), high + 1);                                                          \
        same("floor", __builtin_stdc_bit_floor(x), x ? (T)((T)1 << high) : 0);                                         \
        same("ceil", __builtin_stdc_bit_ceil(x), x <= 1 ? 1 : ones == 1 ? x : high == w - 1 ? 0 : (T)((T)2 << high));  \
        same("parity", __builtin_parityg(x), ones & 1);                                                                \
        same("count", __builtin_popcountg(x), ones);                                                                   \
    }
BITS(unsigned char, bits8)
BITS(unsigned short, bits16)
BITS(unsigned, bits32)
BITS(unsigned long long, bits64)

static int calls;
static unsigned once(unsigned x) { return calls++, x; }
_Static_assert(__builtin_stdc_bit_width(8u) == 4, "a constant");
_Static_assert(__builtin_stdc_bit_ceil((unsigned char)200) == 0, "a constant");
_Static_assert(__builtin_add_overflow_p(2147483647, 1, 0), "a constant");
_Static_assert(!__builtin_mul_overflow_p(16, 15, (unsigned char)0), "a constant");
_Static_assert(__builtin_sub_overflow_p(1u, 2, 0ull), "a constant");

__attribute__((noinline)) static int over(int a, int b) {
    return __builtin_add_overflow_p(a, b, 0) | __builtin_sub_overflow_p(a, b, (short)0) << 1 |
           __builtin_mul_overflow_p(a, b, 0u) << 2;
}

typedef int v4si __attribute__((vector_size(16)));
typedef float v4sf __attribute__((vector_size(16)));
typedef unsigned char v16 __attribute__((vector_size(16)));
__attribute__((noinline)) static v4sf turned(v4sf a) { return __builtin_shuffle(a, (v4si){1, 2, 3, 4}); }
__attribute__((noinline)) static v4si mixed(v4si a, v4si b) { return __builtin_shuffle(a, b, (v4si){0, 4, 1, 13}); }
__attribute__((noinline)) static v4si one(v4si a, v4si m) { return __builtin_shuffle(a, m); }
__attribute__((noinline)) static v16 two(v16 a, v16 b, v16 m) { return __builtin_shuffle(a, b, m); }

struct inner {
    char a;
    short b;
};
struct holes {
    char a;
    int b;
    struct inner c[2];
    unsigned d : 3, : 4, e : 6;
    long long f;
    union {
        char g;
        struct {
            char h, i;
            int j;
        } k;
    } l;
    char m;
};
struct whole {
    unsigned char bytes[sizeof(struct holes)];
};
__attribute__((noinline)) static void cleared(struct holes *p) { __builtin_clear_padding(p); }

__attribute__((noinline)) static int signaling(double x) { return __builtin_issignaling(x); }
__attribute__((noinline)) static int signaling_float(float x) { return __builtin_issignaling(x); }
__attribute__((noinline)) static int signaling_long(long double x) { return __builtin_issignaling(x); }
__attribute__((noinline)) static int equal(double x, double y) { return __builtin_iseqsig(x, y); }
__attribute__((noinline)) static int safe(int x, int n) { return x < n ? __builtin_speculation_safe_value(x) : 0; }
__attribute__((noinline)) static int width(long x) { return __builtin_clrsbg(x) + 100 * __builtin_ffsg((short)x); }
__attribute__((noinline)) static void *room(int n) {
    static char kept[64];
    char *p = __builtin_alloca_with_align_and_max(n, 256, 1024);
    memset(p, n, n);
    same("aligned", (uintptr_t)p % 32, 0);
    return memcpy(kept, p, n < 64 ? n : 64);
}

int main(void) {
    unsigned long long x = 0x9e3779b97f4a7c15ull;
    for (int i = 0; i < 300; i++) {
        unsigned long long y = i < 64 ? 1ull << i : i < 128 ? (1ull << (i - 64)) - 1 : i < 192 ? ~(1ull << (i - 128)) : x;
        bits8(y), bits16(y), bits32(y), bits64(y);
        x ^= x << 13, x ^= x >> 7, x ^= x << 17;
    }
    bits64(~0ull), bits32(~0u), bits16(0xffff), bits8(0xff);
    same("once", __builtin_stdc_bit_ceil(once(5)) + 10 * calls, 18);

    same("over", over(2147483647, 1), 5 - 4 + 2);
    same("over 2", over(-1, 1), 4);
    same("over 3", over(70000, 70000), 4);
    same("over 4", over(30000, -30000), 6);

    v4sf t = turned((v4sf){1, 2, 3, 4});
    same("turned", t[0] == 2 && t[1] == 3 && t[2] == 4 && t[3] == 1, 1);
    v4si m = mixed((v4si){10, 11, 12, 13}, (v4si){20, 21, 22, 23});
    same("mixed", m[0] == 10 && m[1] == 20 && m[2] == 11 && m[3] == 21, 1);
    v4si o = one((v4si){10, 11, 12, 13}, (v4si){3, -1, 6, 0});
    same("one", o[0] == 13 && o[1] == 13 && o[2] == 12 && o[3] == 10, 1);
    v16 a, b, k;
    for (int i = 0; i < 16; i++) a[i] = i, b[i] = 100 + i, k[i] = i * 37;
    v16 r = two(a, b, k);
    for (int i = 0; i < 16; i++) {
        int at = (i * 37) % 32;
        same("two", r[i], at < 16 ? at : 84 + at);
    }

    struct holes h, z;
    memset(&h, 0xff, sizeof h), memset(&z, 0, sizeof z);
    h.a = z.a = 1, h.b = z.b = -2, h.d = z.d = 5, h.e = z.e = 33, h.f = z.f = -3, h.m = z.m = 9;
    for (int i = 0; i < 2; i++) h.c[i].a = z.c[i].a = i, h.c[i].b = z.c[i].b = -i;
    h.l.k.h = z.l.k.h = 3, h.l.k.i = z.l.k.i = 4, h.l.k.j = z.l.k.j = 5;
    cleared(&h);
    same("no padding", memcmp(&h, &z, sizeof h), 0);

    union {
        unsigned long long b;
        double d;
    } u = {0x7ff0000000000001ull};
    same("signaling", signaling(u.d), 1);
    same("quiet", signaling(__builtin_nan("")) + signaling(1.5) + signaling(-__builtin_inf()), 0);
    union {
        unsigned b;
        float f;
    } w = {0xff800123u};
    same("signaling float", signaling_float(w.f), 1);
    same("quiet float", signaling_float(-__builtin_nanf("")) + signaling_float(0), 0);
    same("quiet long", signaling_long(__builtin_nanl("")) + signaling_long(0) + signaling_long(__builtin_infl()), 0);
    same("signaling long", signaling_long(__builtin_nansl("")), 1);
    same("equal", equal(1, 1) + 2 * equal(1, 2) + 4 * equal(__builtin_nan(""), 1), 1);
    same("finite", __builtin_finite(x * 1.0) + 2 * __builtin_finitef(1e30f) + 4 * __builtin_isinfl(1.0L), 3);
    same("safe", safe(3, 4) + safe(5, 4), 3);
    same("width", width(-1), (int)sizeof(long) * 8 - 1 + 100);
    same("room", ((char *)room(40))[39], 40);
    same("line", __builtin_LINE(), __LINE__);
    same("function", strcmp(__builtin_FUNCTION(), "main") || strcmp(__builtin_FILE(), __FILE__), 0);
#ifdef __SIZEOF_INT128__
    unsigned __int128 s = __builtin_bswap128((unsigned __int128)0x0102030405060708ull << 64 | x);
    same("bswap", (unsigned long long)(s >> 64) == __builtin_bswap64(x) && (unsigned long long)s == 0x0807060504030201ull, 1);
#endif
    printf("%d wrong\n", bad);
    return bad != 0;
}
#else
int main(void) { return puts("0 wrong") < 0; }
#endif
