/* Values aligned to 16 bytes past the registers: `__int128` and structures
   aligned to 16, by value, with an even and an odd number of words of the
   stack before them, with one register left, and with integers after them
   that may still take it; named, and variable. Compiled twice, as side A
   (-DSIDE_A) and as side B, like abi.c: each side calls the functions of
   the other side and its own, directly and through a pointer, and every
   result goes to check(). */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

typedef unsigned long long u64;
typedef long long i64;
typedef __int128 i128;
typedef unsigned __int128 u128;

void check(u64 value);

/* Two words, four and ten, aligned to 16. */
struct a2 { _Alignas(16) i64 v[2]; };
struct a4 { _Alignas(16) i64 v[4]; };
struct a10 { _Alignas(16) i64 v[10]; };
struct word { i64 v[3]; };

static u64 mix(u64 h, u64 v) { return (h ^ v) * 0x100000001b3ULL + (h >> 29); }
static u64 mix128(u64 h, i128 v) { return mix(mix(h, (u64)v), (u64)((u128)v >> 64)); }
static u64 mix_words(u64 h, const i64 *v, int n) {
    for (int i = 0; i < n; i++)
        h = mix(h, v[i]);
    return h;
}

#define FIVE i64 a, i64 b, i64 c, i64 d, i64 e
#define SEVEN FIVE, i64 f, i64 g
#define EIGHT SEVEN, i64 h
#define MIX5 mix(mix(mix(mix(mix(1, a), b), c), d), e)
#define MIX7 mix(mix(MIX5, f), g)
#define MIX8 mix(MIX7, h)

/* The names and the parameters of each function, and how it folds them. */
#define FUNCTIONS(F) \
    F(after5, (FIVE, i128 x, i64 y, i64 z), mix(mix(mix128(MIX5, x), y), z)) \
    F(after6, (FIVE, i64 f, i128 x, i64 y), mix(mix128(mix(MIX5, f), x), y)) \
    F(after7, (SEVEN, i128 x, i64 y), mix(mix128(MIX7, x), y)) \
    F(after8, (EIGHT, i128 x, i64 y), mix(mix128(MIX8, x), y)) \
    F(after9, (EIGHT, i64 i, i128 x, i64 y), mix(mix128(mix(MIX8, i), x), y)) \
    F(after10, (EIGHT, i64 i, i64 j, i128 x, i128 w, i64 y), \
      mix(mix128(mix128(mix(mix(MIX8, i), j), x), w), y)) \
    F(narrow, (int a, int b, int c, int d, int e, int f, int g, int h, int i, i128 x, char y), \
      mix(mix128(mix(MIX8, i), x), y)) \
    F(two_first, (int a, struct a2 s, i64 b), mix(mix_words(mix(1, a), s.v, 2), b)) \
    F(two_late, (SEVEN, struct a2 s, i64 h), mix(mix_words(MIX7, s.v, 2), h)) \
    F(two_later, (EIGHT, i64 i, struct a2 s, i64 j), mix(mix_words(mix(MIX8, i), s.v, 2), j)) \
    F(four_first, (int a, struct a4 s, i64 b), mix(mix_words(mix(1, a), s.v, 4), b)) \
    F(four_late, (SEVEN, struct a4 s, i64 h), mix(mix_words(MIX7, s.v, 4), h)) \
    F(four_later, (EIGHT, i64 i, struct a4 s, i64 j), mix(mix_words(mix(MIX8, i), s.v, 4), j)) \
    F(ten_first, (int a, struct a10 s, i64 b), mix(mix_words(mix(1, a), s.v, 10), b)) \
    F(ten_late, (SEVEN, struct a10 s, i64 h), mix(mix_words(MIX7, s.v, 10), h)) \
    F(mixed, (struct word p, double r, SEVEN, struct a4 s, double t, i128 x, float u, struct a2 q, i64 h), \
      mix(mix_words(mix(mix128(mix(mix_words(mix(mix_words(MIX7, p.v, 3), (i64)r), s.v, 4), (i64)t), x), (i64)u), \
                    q.v, 2), h))

#define DECLARE(name, params, value) u64 THEIRS(name) params;
FUNCTIONS(DECLARE)
#define DEFINE(name, params, value) \
    __attribute__((noinline)) u64 MINE(name) params { return value; } \
    static u64 (*volatile name##_ours) params = MINE(name); \
    static u64 (*volatile name##_theirs) params = THEIRS(name);
FUNCTIONS(DEFINE)

/* `n` groups of an integer, an __int128 and a structure aligned to 16. */
u64 THEIRS(variable)(int n, ...);
__attribute__((noinline)) u64 MINE(variable)(int n, ...) {
    va_list list;
    u64 h = 3;
    va_start(list, n);
    for (int i = 0; i < n; i++) {
        h = mix(h, va_arg(list, i64));
        h = mix128(h, va_arg(list, i128));
#ifndef NO_VARIABLE_RECORDS
        struct a4 s = va_arg(list, struct a4);
        h = mix_words(h, s.v, 4);
#endif
    }
    va_end(list);
    return h;
}

#define CALL(name, args) \
    check(THEIRS(name) args); \
    check(MINE(name) args); \
    check(name##_theirs args); \
    check(name##_ours args)

void MINE(run)(i64 k) {
    i128 x = ((i128)(k * 0x1122334455667LL) << 64) | (u64)(k * 0x99aabbccddeeffLL + 5), w = -x + 9;
    struct a2 two = { { k + 1, -k } };
    struct a4 four = { { k * 3, k + 7, -k - 5, k ^ 0x5555 } };
    struct a10 ten = { { k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, k + 7, k + 8, k + 9 } };
    struct word word = { { k - 1, k - 2, k - 3 } };
#define K(n) k * 1000 + n
#define K5 K(1), K(2), K(3), K(4), K(5)
#define K7 K5, K(6), K(7)
#define K8 K7, K(8)
    CALL(after5, (K5, x, K(8), K(9)));
    CALL(after6, (K5, K(6), x, K(7)));
    CALL(after7, (K7, x, K(8)));
    CALL(after8, (K8, x, K(9)));
    CALL(after9, (K8, K(9), x, K(10)));
    CALL(after10, (K8, K(9), K(10), x, w, K(11)));
    CALL(narrow, (1, 2, 3, 4, 5, 6, 7, 8, (int)k, x, (char)k));
    CALL(two_first, ((int)k, two, K(1)));
    CALL(two_late, (K7, two, K(8)));
    CALL(two_later, (K8, K(9), two, K(10)));
    CALL(four_first, ((int)k, four, K(1)));
    CALL(four_late, (K7, four, K(8)));
    CALL(four_later, (K8, K(9), four, K(10)));
    CALL(ten_first, ((int)k, ten, K(1)));
    CALL(ten_late, (K7, ten, K(8)));
    CALL(mixed, (word, (double)k, K7, four, (double)k + 2, w, (float)k - 1, two, K(8)));
#ifdef NO_VARIABLE_RECORDS
#define GROUP(n) K(n), x + n
#else
#define GROUP(n) K(n), x + n, four
#endif
    check(THEIRS(variable)(1, GROUP(1)));
    check(MINE(variable)(1, GROUP(1)));
    check(THEIRS(variable)(4, GROUP(1), GROUP(2), GROUP(3), GROUP(4)));
    check(MINE(variable)(4, GROUP(1), GROUP(2), GROUP(3), GROUP(4)));
}
