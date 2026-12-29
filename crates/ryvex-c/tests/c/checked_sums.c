/* Sums, differences and products whose overflow a branch asks for, in the
   shapes programs give them: the result read after the branch, before it,
   not at all, carried around a loop, or put in memory. */
#include "free.h"

typedef long long i64;
typedef unsigned long long u64;
typedef int i32;
typedef unsigned u32;

/* What each is to give, by other ways. */
static u64 high(u64 a, u64 b) {
    u64 a0 = (u32)a, a1 = a >> 32, b0 = (u32)b, b1 = b >> 32;
    u64 one = a1 * b0 + (a0 * b0 >> 32), two = a0 * b1 + (u32)one;
    return a1 * b1 + (one >> 32) + (two >> 32);
}
static int over_i64_add(i64 a, i64 b) { return b >= 0 ? a > 0x7fffffffffffffffll - b : a < -0x7fffffffffffffffll - 1 - b; }
static int over_i64_sub(i64 a, i64 b) { return b >= 0 ? a < -0x7fffffffffffffffll - 1 + b : a > 0x7fffffffffffffffll + b; }
static int over_i64_mul(i64 a, i64 b) {
    u64 x = a < 0 ? -(u64)a : (u64)a, y = b < 0 ? -(u64)b : (u64)b;
    return high(x, y) != 0 || x * y > 0x7fffffffffffffffull + ((a < 0) != (b < 0));
}
static int over_u64_add(u64 a, u64 b) { return a > ~b; }
static int over_u64_sub(u64 a, u64 b) { return a < b; }
static int over_u64_mul(u64 a, u64 b) { return high(a, b) != 0; }
static int out_i32(i64 r) { return r > 0x7fffffff || r < -0x7fffffffll - 1; }
static int over_i32_add(i32 a, i32 b) { return out_i32((i64)a + b); }
static int over_i32_sub(i32 a, i32 b) { return out_i32((i64)a - b); }
static int over_i32_mul(i32 a, i32 b) { return out_i32((i64)a * b); }
static int over_u32_add(u32 a, u32 b) { return a > ~b; }
static int over_u32_sub(u32 a, u32 b) { return a < b; }
static int over_u32_mul(u32 a, u32 b) { return (u64)a * b >> 32 != 0; }

static int times;
__attribute__((noinline)) static void again(void) { times++; }

/* `a op b` in the type of the results, wrapped. */
#define WRAPPED(T, op, a, b) ((T)((u64)(a)op(u64)(b)))

#define SHAPES(T, NAME, op)                                                                                         \
    __attribute__((noinline)) static T NAME##_after(T a, T b) {                                                     \
        T r;                                                                                                        \
        if (__builtin_##NAME(a, b, &r)) again();                                                                    \
        return r;                                                                                                   \
    }                                                                                                               \
    __attribute__((noinline)) static T NAME##_unless(T a, T b) {                                                    \
        T r;                                                                                                        \
        return !__builtin_##NAME(a, b, &r) ? r : 77;                                                                \
    }                                                                                                               \
    __attribute__((noinline)) static int NAME##_alone(T a, T b) {                                                   \
        T r;                                                                                                        \
        if (__builtin_##NAME(a, b, &r)) return 3;                                                                   \
        return 4;                                                                                                   \
    }                                                                                                               \
    __attribute__((noinline)) static T NAME##_stored(T a, T *p) {                                                   \
        if (__builtin_##NAME(a, *p, p)) again();                                                                    \
        return *p ^ a;                                                                                              \
    }                                                                                                               \
    __attribute__((noinline)) static T NAME##_same(T a) {                                                           \
        T r;                                                                                                        \
        if (__builtin_##NAME(a, a, &r)) again();                                                                    \
        return r;                                                                                                   \
    }                                                                                                               \
    __attribute__((noinline)) static T NAME##_constants(T a) {                                                      \
        T r, q, z;                                                                                                  \
        if (__builtin_##NAME(a, (T)5, &r)) again();                                                                 \
        if (__builtin_##NAME((T)-4096, a, &q)) again();                                                             \
        if (__builtin_##NAME(a, (T)0x123456789all, &z)) again();                                                    \
        return r ^ q ^ z;                                                                                           \
    }                                                                                                               \
    __attribute__((noinline)) static T NAME##_around(T a, T s) {                                                    \
        for (int i = 0; i < 5; i++) {                                                                               \
            if (__builtin_##NAME(s, a, &s)) return s ^ (T)i;                                                        \
            s ^= (T)i;                                                                                              \
        }                                                                                                           \
        return s;                                                                                                   \
    }

/* One type and one operation: the shapes, and their check. */
#define CHECK(T, OP, op)                                                                                            \
    static int check_##T##_##OP(T a, T b) {                                                                         \
        const T r = WRAPPED(T, op, a, b);                                                                           \
        const int over = over_##T##_##OP(a, b);                                                                     \
        T cell = b, want;                                                                                           \
        times = 0;                                                                                                  \
        if (T##_##OP##_overflow_after(a, b) != r || times != over) return 1;                                        \
        if (T##_##OP##_overflow_unless(a, b) != (over ? (T)77 : r)) return 2;                                       \
        if (T##_##OP##_overflow_alone(a, b) != 4 - over) return 3;                                                  \
        times = 0;                                                                                                  \
        if (T##_##OP##_overflow_stored(a, &cell) != (T)(r ^ a) || cell != r || times != over) return 4;             \
        times = 0;                                                                                                  \
        if (T##_##OP##_overflow_same(a) != WRAPPED(T, op, a, a) || times != over_##T##_##OP(a, a)) return 5;        \
        times = 0;                                                                                                  \
        want = WRAPPED(T, op, a, (T)5) ^ WRAPPED(T, op, (T)-4096, a) ^ WRAPPED(T, op, a, (T)0x123456789all);        \
        if (T##_##OP##_overflow_constants(a) != want) return 6;                                                     \
        if (times != over_##T##_##OP(a, (T)5) + over_##T##_##OP((T)-4096, a) + over_##T##_##OP(a, (T)0x123456789all)) \
            return 7;                                                                                               \
        want = b;                                                                                                   \
        for (int i = 0; i < 5; i++) {                                                                               \
            const int out = over_##T##_##OP(want, a);                                                               \
            want = WRAPPED(T, op, want, a) ^ (T)i;                                                                  \
            if (out) break;                                                                                         \
        }                                                                                                           \
        return T##_##OP##_overflow_around(a, b) != want ? 8 : 0;                                                    \
    }

#define __builtin_i32_add_overflow __builtin_add_overflow
#define __builtin_i32_sub_overflow __builtin_sub_overflow
#define __builtin_i32_mul_overflow __builtin_mul_overflow
#define __builtin_u32_add_overflow __builtin_add_overflow
#define __builtin_u32_sub_overflow __builtin_sub_overflow
#define __builtin_u32_mul_overflow __builtin_mul_overflow
#define __builtin_i64_add_overflow __builtin_add_overflow
#define __builtin_i64_sub_overflow __builtin_sub_overflow
#define __builtin_i64_mul_overflow __builtin_mul_overflow
#define __builtin_u64_add_overflow __builtin_add_overflow
#define __builtin_u64_sub_overflow __builtin_sub_overflow
#define __builtin_u64_mul_overflow __builtin_mul_overflow

#define ALL(T)                          \
    SHAPES(T, T##_add_overflow, +)      \
    SHAPES(T, T##_sub_overflow, -)      \
    SHAPES(T, T##_mul_overflow, *)      \
    CHECK(T, add, +)                    \
    CHECK(T, sub, -)                    \
    CHECK(T, mul, *)
ALL(i32)
ALL(u32)
ALL(i64)
ALL(u64)

/* A difference made with the comparison before it, and a condition itself
   where the branch leads. */
__attribute__((noinline)) static u64 distance(u64 a, u64 b, u64 *p) {
    u64 r = a - b;
    if (a < b) return 1;
    if (r) *p = r;
    return r ? r ^ 6 : 9;
}

static const i64 some[] = {0, 1, 2, 3, 5, -1, -2, -5, 4096, -4096, 46340, 46341, -46341, 0x7fffffff, -0x7fffffffll - 1, 0x80000000ll,
                           0xffffffffll, 0x100000000ll, 3037000499ll, 3037000500ll, -3037000500ll, 0x7fffffffffffffffll,
                           -0x7fffffffffffffffll - 1, -0x7fffffffffffffffll, 0x4000000000000000ll, -0x4000000000000000ll};
#define N ((int)(sizeof some / sizeof *some))

int main(void) {
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++) {
            const i64 a = some[i], b = some[j];
            int bad = check_i32_add((i32)a, (i32)b);
            if (bad) return bad;
            u64 seen = 5;
            const u64 u = (u64)a, v = (u64)b, d = distance(u, v, &seen);
            if (d != (u < v ? 1 : u == v ? 9 : (u - v) ^ 6) || seen != (u > v ? u - v : 5)) return 9;
            if ((bad = check_i32_sub((i32)a, (i32)b))) return 10 + bad;
            if ((bad = check_i32_mul((i32)a, (i32)b))) return 20 + bad;
            if ((bad = check_u32_add((u32)a, (u32)b))) return 30 + bad;
            if ((bad = check_u32_sub((u32)a, (u32)b))) return 40 + bad;
            if ((bad = check_u32_mul((u32)a, (u32)b))) return 50 + bad;
            if ((bad = check_i64_add(a, b))) return 60 + bad;
            if ((bad = check_i64_sub(a, b))) return 70 + bad;
            if ((bad = check_i64_mul(a, b))) return 80 + bad;
            if ((bad = check_u64_add((u64)a, (u64)b))) return 90 + bad;
            if ((bad = check_u64_sub((u64)a, (u64)b))) return 100 + bad;
            if ((bad = check_u64_mul((u64)a, (u64)b))) return 110 + bad;
        }
    put_str("every overflow is said\n");
    flush();
    return 0;
}
