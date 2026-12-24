/* `__builtin_setjmp` and `__builtin_longjmp` between two compilers. Compiled
   twice like abi.c, with the same program around: each side comes back to
   functions of its own from jumps of the other and of its own, through
   frames of both. Only the frame register and the stack pointer come back:
   every value read after the second return is in memory, and the registers
   a function keeps for its caller are given back by the function that came
   back, whatever the frames in between had put there. (GCC keeps other
   values in the same buffer on x86-64: its jumps come back to its own
   functions only.) */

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

void check(u64 value);

#if defined(__aarch64__) && !defined(__RYVEX__)
/* clang has neither there: the same, by hand. */
#define SETJMP(buffer) ({ \
    register i64 how_ __asm__("x0"); \
    register void *at_ __asm__("x1") = (buffer); \
    __asm__ volatile( \
        "str x29, [x1]\n adr x0, 1f\n str x0, [x1, 8]\n mov x0, sp\n str x0, [x1, 16]\n mov x0, 0\n b 2f\n" \
        "1: mov x0, 1\n2:" \
        : "=r"(how_), "+r"(at_) : : "memory", "cc", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", \
        "x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", \
        "x28", "x30", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", \
        "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", \
        "v29", "v30", "v31"); \
    (int)how_; })
#define LONGJMP(buffer) ({ \
    __asm__ volatile("mov x3, %0\n ldr x29, [x3]\n ldr x1, [x3, 8]\n ldr x2, [x3, 16]\n mov sp, x2\n br x1" \
        : : "r"(buffer) : "x1", "x2", "x3", "memory"); \
    __builtin_unreachable(); })
#elif defined(PLAIN)
/* Those of the C library of Windows, to know what must be printed. */
int _setjmp(void *, void *);
_Noreturn void longjmp(void *, int);
#define BUFFER _Alignas(16) void *buffer[32]
#define SETJMP(buffer) _setjmp(buffer, 0)
#define LONGJMP(buffer) longjmp(buffer, 1)
#else
#define SETJMP(buffer) __builtin_setjmp(buffer)
#define LONGJMP(buffer) __builtin_longjmp(buffer, 1)
#endif

#ifndef BUFFER
#define BUFFER void *buffer[5]
#endif

struct s24 { i64 a, b, c; };

/* Everything the declarations of the two sides need. */
#define DECLARE(name) \
    i64 name(thrower)(void **buffer, int depth, i64 x, double y); \
    i64 name(counted)(int n); \
    double name(unchanged)(i64 a, i64 b, i64 c, int d, int e, i64 f, i64 g, double x, float y, double z); \
    i64 name(moving)(int n); \
    struct s24 name(large)(i64 k); \
    i64 name(variadic)(int n, ...); \
    i64 name(nested)(int depth, void **outer); \
    int name(never)(void **buffer); \
    i64 name(wide_frame)(int n); \
    void name(run)(i64 k);
DECLARE(MINE)
DECLARE(THEIRS)

/* Values in every register a function keeps for its caller, then the jump
   from the bottom, through the frames of both sides. */
i64 MINE(thrower)(void **buffer, int depth, i64 x, double y) {
    i64 a = x * 3, b = x ^ 77, c = x + depth, d = x * x, e = x - 9, f = x << 3, g = x | 5;
    double p = y * 2, q = y + 1, r = y - 3, s = y * y, t = y / 2, u = y + depth, v = y * 7, w = 1 - y, z = y * 11;
    if (depth == 0)
        LONGJMP(buffer);
    i64 got = THEIRS(thrower)(buffer, depth - 1, x + 1, y + 0.5);
    return got + a * b - c * d + e * f - g + (i64)(p * q + r * s + t * u + v * w + z);
}

/* clang takes no care of the second return when it optimizes: the place of a
   value its second path reads may hold another by then. Its functions that
   have one are compiled as at -O0. */
#if defined(__clang__) && !defined(__RYVEX__)
#pragma clang optimize off
#endif

/* The second return again and again, and a variable changed since. */
i64 MINE(counted)(int n) {
    BUFFER;
    volatile i64 times = 0, sum = 0;
    int how = SETJMP(buffer);
    sum += how ? 100 : 1;
    if (times < n) {
        times++;
        THEIRS(thrower)(buffer, (int)times % 4, times, 1.5);
        return -1;
    }
    return sum * 1000 + times;
}

/* What did not change since the first return: arguments, and what was
   computed before it. */
double MINE(unchanged)(i64 a, i64 b, i64 c, int d, int e, i64 f, i64 g, double x, float y, double z) {
    BUFFER;
    i64 before = a * b + c;
    double half = x / 2 + z;
    if (SETJMP(buffer) == 0) {
        i64 h = a + 1, i = b + 2, j = c + 3, k = f + 4, l = g + 5;
        double m = x + 1, n = z + 2;
        h += THEIRS(thrower)(buffer, 3, h, m);
        return h + i + j + k + l + m + n;
    }
    return (double)(before + a + b + c + d + e + f + g) + half + x + y + z;
}

/* Memory of the stack of a size known when the function runs, taken before
   the first return: the stack pointer is above what was taken since. */
i64 MINE(moving)(int n) {
    BUFFER;
    volatile int turns = 0;
    i64 *memory = __builtin_alloca(n * sizeof(i64));
    for (int i = 0; i < n; i++)
        memory[i] = i * 7;
    if (SETJMP(buffer) || turns) {
        if (++turns < 4)
            THEIRS(thrower)(buffer, turns, n, 2.5);
    } else {
        int more[n + 3];
        for (int i = 0; i < n + 3; i++)
            more[i] = i;
        turns = more[1];
        THEIRS(thrower)(buffer, 2, more[n], 2.5);
    }
    i64 sum = turns;
    for (int i = 0; i < n; i++)
        sum = sum * 3 + memory[i];
    return sum;
}

/* A result written where the caller says: the address comes back too. */
struct s24 MINE(large)(i64 k) {
    BUFFER;
    struct s24 out = {k, k + 1, k + 2};
    if (SETJMP(buffer) == 0) {
        THEIRS(thrower)(buffer, 5, k, 0.25);
        out.a = 0;
    }
    out.c *= 5;
    return out;
}

i64 MINE(variadic)(int n, ...) {
    BUFFER;
    volatile i64 sum = 0;
    va_list ap;
    va_start(ap, n);
    sum += va_arg(ap, i64);
    if (SETJMP(buffer) == 0)
        THEIRS(thrower)(buffer, 1, n, 0.25);
    for (int i = 1; i < n; i++)
        sum = sum * 10 + (i & 1 ? (i64)va_arg(ap, double) : va_arg(ap, i64));
    va_end(ap);
    return sum;
}

/* A jump past a function that has a buffer too, then one to its own. */
i64 MINE(nested)(int depth, void **outer) {
    BUFFER;
    volatile i64 seen = depth;
    if (depth == 0)
        LONGJMP(outer);
    if (SETJMP(buffer) == 0) {
        seen += 10;
        return THEIRS(nested)(depth - 1, buffer);
    }
    seen += 100;
    if (outer && depth % 2)
        LONGJMP(outer);
    return seen;
}

/* No call, and no second return. */
int MINE(never)(void **buffer) {
    volatile int local = 3;
    if (SETJMP(buffer))
        return local;
    return local + 1;
}

i64 MINE(wide_frame)(int n) {
    char many[20000];
    BUFFER;
    many[n] = 5;
    many[19999] = 6;
    if (SETJMP(buffer) == 0)
        THEIRS(thrower)(buffer, 2, n, 9);
    return many[n] * 10 + many[19999];
}

#if defined(__clang__) && !defined(__RYVEX__)
#pragma clang optimize on
#endif

static void number(double x) {
    union { double x; u64 bits; } u = {x};
    check(u.bits);
}

/* The values of this function are in registers that every call must keep. */
void MINE(run)(i64 k) {
    i64 a = k * 3, b = k ^ 77, c = k + 1, d = k * k, e = k - 9;
    double p = k * 2, q = k + 0.5, r = k - 3, s = p * q, t = q / 2, u = r + 1, v = p * 7, w = 1 - q;
    for (int i = 1; i < 4; i++) {
        check(THEIRS(counted)(i * 3)), check(MINE(counted)(i));
        number(THEIRS(unchanged)(a, b, c, i, 9, d, e, p, 1.5f, r));
        number(MINE(unchanged)(a, b, c, i, 9, d, e, p, 1.5f, r));
        check(THEIRS(moving)(i * 5)), check(MINE(moving)(i * 50));
        struct s24 l = THEIRS(large)(k + i), m = MINE(large)(k - i);
        check(l.a * l.b + l.c), check(m.a * m.b + m.c);
        check(THEIRS(variadic)(4, a, p, b, q)), check(MINE(variadic)(3, c, r, d));
        check(THEIRS(nested)(i + 1, 0)), check(MINE(nested)(i, 0));
        BUFFER;
        check(THEIRS(never)(buffer)), check(MINE(never)(buffer));
        check(THEIRS(wide_frame)(i)), check(MINE(wide_frame)(i * 100));
        a += b - c, b ^= d, c += e, d -= a, e += i;
        p += q, q -= r, r += s / 8, s -= t, t += u, u -= v / 4, v += w, w -= p;
    }
    check(a), check(b), check(c), check(d), check(e);
    number(p), number(q), number(r), number(s), number(t), number(u), number(v), number(w);
}
