/* Structures and unions of 16 bytes aligned to 16 by their members, across
   calls on AArch64 Linux, where `long double` is the binary128 of IEEE 754:
   a union of a long double and a long (not a homogeneous aggregate), a
   structure of an __int128, one whose member asks for 16 bytes, and one
   aligned to 16 by an attribute of its own alone. AAPCS64 places the first
   three as an __int128, in an even pair of integer registers or at a
   multiple of 16 bytes of the stack, and so does va_arg; the last in the
   next two registers, or 8 bytes apart on the stack, as clang counts its
   alignment. As a result, all are in x0 and x1. Compiled twice, as side A
   (-DSIDE_A) and as side B, like abi.c: each side calls the functions of
   the other side and its own, and every result goes to check().

   No arithmetic on long double: the values are made of their bits and
   folded from them, so no function of the compiler's library is called,
   and the program needs no C library. A function of the module receives
   16 words of variable arguments on the stack (`VA_STACK_WORDS`): the
   lists stay within them. */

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

union mixed {
    long double v;
    long l;
    u64 w[2];
};
struct wide {
    __int128 x;
};
struct asked {
    _Alignas(16) long a;
    long b;
};
struct attribute {
    long a, b;
} __attribute__((aligned(16)));

_Static_assert(sizeof(union mixed) == 16 && _Alignof(union mixed) == 16, "mixed");
_Static_assert(sizeof(struct asked) == 16 && _Alignof(struct asked) == 16, "asked");
_Static_assert(sizeof(struct attribute) == 16 && _Alignof(struct attribute) == 16, "attribute");

static union mixed mixed(i64 k, int salt) {
    union mixed u;
    u.w[0] = (u64)k * 0x9e3779b97f4a7c15ull + (u64)salt * 0x100000001b3ull;
    u.w[1] = 0x3fff000000000000ull ^ ((u64)(unsigned)salt << 24) ^ ((u64)k & 0xffffff);
    return u;
}
static struct wide wide(i64 k, int salt) { return (struct wide){(__int128)k * 0x123456789abcdefll + salt}; }
static struct asked asked(i64 k, int salt) { return (struct asked){k * 31 + salt, k - salt}; }
static struct attribute attribute(i64 k, int salt) { return (struct attribute){k * 17 - salt, k + salt * 3}; }

static u64 foldm(union mixed u) { return u.w[0] * 3 + u.w[1] * 5; }
static u64 foldw(struct wide s) { return (u64)s.x * 7 + (u64)(s.x >> 64) * 11; }
static u64 folda(struct asked s) { return (u64)s.a * 13 + (u64)s.b; }
static u64 foldt(struct attribute s) { return (u64)s.a * 17 + (u64)s.b; }

/* After an odd number of integer registers: x1 is left empty. */
u64 MINE(odd)(int a, union mixed b, struct wide c, struct asked d) {
    return (u64)a + foldm(b) * 3 + foldw(c) * 5 + folda(d) * 7;
}

/* By an attribute alone: in x1 and x2, after a. */
u64 MINE(next)(int a, struct attribute b, int c, union mixed d) { return (u64)a + foldt(b) * 3 + (u64)c * 5 + foldm(d); }

/* x7 left: the union goes to the stack at a multiple of 16 bytes, and no
   later argument takes x7. */
u64 MINE(seventh)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, union mixed h, i64 i, struct wide j, int k) {
    return (u64)(a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g) + foldm(h) * 11 + (u64)i * 13 + foldw(j) * 17 +
           (u64)k;
}

/* On the stack after a word: a hole before it. */
u64 MINE(stacked)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, i64 h, int i, struct asked j, int k,
                  struct attribute l, union mixed m) {
    return (u64)(a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h) + (u64)i * 9 + folda(j) * 11 +
           (u64)k * 13 + foldt(l) * 17 + foldm(m);
}

/* Floats beside them take the vector registers. */
u64 MINE(floats)(double a, union mixed b, float c, long double d, struct wide e) {
    union mixed u;
    u.v = d;
    return (u64)(i64)(a * 4) + foldm(b) * 3 + (u64)(i64)(c * 8) + foldm(u) * 5 + foldw(e);
}

union mixed MINE(retm)(i64 k) { return mixed(k, 1); }
struct wide MINE(retw)(i64 k) { return wide(k, 2); }
struct asked MINE(reta)(i64 k) { return asked(k, 3); }
struct attribute MINE(rett)(i64 k) { return attribute(k, 4); }

/* Passed back, after an odd number of registers. */
union mixed MINE(again)(int n, union mixed u) {
    u.w[0] += (u64)n;
    return u;
}

/* The values after `kinds`, one hexadecimal digit each, from the lowest:
   1 an int, 2 a union mixed, 3 a struct wide, 4 a struct asked, 5 a struct
   attribute, 6 a long double, 7 a double. */
static u64 walk(u64 kinds, va_list ap) {
    u64 h = 7;
    for (; kinds; kinds >>= 4) {
        switch (kinds & 15) {
        case 1:
            h = h * 31 + (u64)va_arg(ap, int);
            break;
        case 2:
            h = h * 31 + foldm(va_arg(ap, union mixed));
            break;
        case 3:
            h = h * 31 + foldw(va_arg(ap, struct wide));
            break;
        case 4:
            h = h * 31 + folda(va_arg(ap, struct asked));
            break;
        case 5:
            h = h * 31 + foldt(va_arg(ap, struct attribute));
            break;
        case 6: {
            union mixed u;
            u.v = va_arg(ap, long double);
            h = h * 31 + foldm(u);
            break;
        }
        default:
            h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
            break;
        }
    }
    return h;
}

u64 MINE(variable)(u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap);
    va_end(ap);
    return h;
}

/* Named ones before the variable arguments, after an odd register. */
u64 MINE(named)(int a, union mixed b, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap) * 3 + (u64)a + foldm(b);
    va_end(ap);
    return h;
}

/* A va_list passed on, and read on both sides. */
u64 MINE(walk_list)(u64 kinds, va_list ap) { return walk(kinds, ap); }

typedef union mixed (*again_function)(int, union mixed);
again_function MINE(pick)(void) { return MINE(again); }

u64 THEIRS(odd)(int, union mixed, struct wide, struct asked);
u64 THEIRS(next)(int, struct attribute, int, union mixed);
u64 THEIRS(seventh)(i64, i64, i64, i64, i64, i64, i64, union mixed, i64, struct wide, int);
u64 THEIRS(stacked)(i64, i64, i64, i64, i64, i64, i64, i64, int, struct asked, int, struct attribute, union mixed);
u64 THEIRS(floats)(double, union mixed, float, long double, struct wide);
union mixed THEIRS(retm)(i64);
struct wide THEIRS(retw)(i64);
struct asked THEIRS(reta)(i64);
struct attribute THEIRS(rett)(i64);
union mixed THEIRS(again)(int, union mixed);
u64 THEIRS(variable)(u64, ...);
u64 THEIRS(named)(int, union mixed, u64, ...);
u64 THEIRS(walk_list)(u64, va_list);
again_function THEIRS(pick)(void);

/* The list of variable arguments passed on to walk_list of both sides. */
static void both_lists(u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    check(THEIRS(walk_list)(kinds, ap));
    va_end(ap);
    va_start(ap, kinds);
    check(MINE(walk_list)(kinds, ap));
    va_end(ap);
}

#define CALLS(side)                                                                                                \
    do {                                                                                                           \
        union mixed u = mixed(k, 5);                                                                               \
        union bits {                                                                                               \
            long double v;                                                                                         \
            u64 w[2];                                                                                              \
        } ld = {.w = {(u64)k * 77, 0x4001000000000000ull ^ (u64)(k & 0xff)}};                                     \
        check(side(odd)((int)k, u, wide(k, 6), asked(k, 7)));                                                      \
        check(side(next)((int)k * 3, attribute(k, 8), -(int)k, mixed(k, 9)));                                      \
        check(side(seventh)(k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, u, k * 9, wide(k, 10), 11));              \
        check(side(stacked)(k, 2, 3, 4, 5, 6, 7, 8, 9, asked(k, 12), 13, attribute(k, 14), mixed(k, 15)));         \
        check(side(floats)(0.5 * (double)k, u, 2.25f, ld.v, wide(k, 16)));                                         \
        check(foldm(side(retm)(k)));                                                                               \
        check(foldw(side(retw)(k)));                                                                               \
        check(folda(side(reta)(k)));                                                                               \
        check(foldt(side(rett)(k)));                                                                               \
        check(foldm(side(again)((int)k + 1, u)));                                                                  \
        check(side(variable)(0x21, (int)k, u));                                                                    \
        check(side(variable)(0x5432, mixed(k, 17), wide(k, 18), asked(k, 19), attribute(k, 20)));                 \
        check(side(variable)(0x2121212, u, 1, u, 2, u, 3, u));                                                     \
        check(side(variable)(0x7613, wide(k, 21), 4, ld.v, 0.75));                                                 \
        check(side(named)((int)k, u, 0x52, mixed(k, 22), attribute(k, 23)));                                       \
        check(side(named)(5, mixed(k, 24), 0x3131, 6, wide(k, 25), 7, wide(k, 26)));                               \
        check(side(pick)()((int)k, u).w[0]);                                                                       \
    } while (0)

void MINE(run)(i64 k) {
    CALLS(THEIRS);
    CALLS(MINE);
    both_lists(0x432, mixed(k, 27), wide(k, 28), asked(k, 29));
    both_lists(0x21212, mixed(k, 30), 8, mixed(k, 31), 9, mixed(k, 32));
}
