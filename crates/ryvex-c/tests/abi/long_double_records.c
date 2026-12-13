/* long double and the structures that hold it, across calls, on AArch64
   Linux and RISC-V 32 (ILP32D), and the 80-bit type of x87 on x86-64 and
   i686 Linux. Compiled twice, as side A (-DSIDE_A) and as
   side B, like abi.c: each side calls the functions of the other side and
   its own, and every result goes to check().

   No arithmetic on long double: the values are made of their bits and
   folded from them, so no function of the compiler's library is called,
   and the program needs no C library. AArch64: a long double, and a
   homogeneous aggregate of up to four of them, whole in the vector
   registers q0 to q7, then on the stack at a multiple of 16 bytes; a
   larger structure by the address of a copy. RISC-V 32: every one by the
   address of a copy, and a result through the address the caller gives.
   x86-64: a long double on the stack at a multiple of 16 bytes, whatever
   registers are left, a structure that holds one too (the class MEMORY),
   returned in st0, and a structure of a lone one as well, the others
   through the address the caller gives; i686: all on the stack, a long
   double in 12 bytes, returned in st0, a structure through the address the
   caller gives. The 80 bits of x87 are made with their integer bit and
   folded without the padding after them.

   A function of the module receives 16 words of variable arguments on the
   stack (`VA_STACK_WORDS`): the lists stay within them, shorter ones on
   x86-64, where every long double and structure that holds one is on the
   stack. */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

typedef long double ld;
typedef unsigned long long u64;
typedef long long i64;

#if __LDBL_MANT_DIG__ == 64
#define X87 1
#else
#define X87 0
#endif
#if X87 && defined(__x86_64__)
#define LONG_LISTS 0
#else
#define LONG_LISTS 1
#endif

void check(u64 value);

union bits {
    ld v;
    u64 w[2];
};

static u64 fold(ld x) {
    union bits u;
    u.v = x;
    return u.w[0] * 3 + (X87 ? u.w[1] & 0xffff : u.w[1]) * 5;
}

/* A value of its bits, a finite number. */
static ld make(i64 k, int salt) {
    union bits u;
    u.w[0] = (u64)k * 0x9e3779b97f4a7c15ull + (u64)salt * 0x100000001b3ull;
    if (X87) {
        u.w[0] |= 1ull << 63;
        u.w[1] = 0x3fffull ^ ((u64)(unsigned)salt << 4) ^ ((u64)k & 0xf) ^ ((u64)(k < 0) << 15);
    } else {
        u.w[1] = 0x3fff000000000000ull ^ ((u64)(unsigned)salt << 24) ^ ((u64)k & 0xffffff);
    }
    return u.v;
}

/* Homogeneous aggregates of 1 to 4, through an array and a structure. */
struct one {
    ld a;
};
struct two {
    ld a, b;
};
struct three {
    ld a[3];
};
struct four {
    struct two x;
    ld c, d;
};
/* Not homogeneous: by the address of a copy on both targets. */
struct five {
    ld a, b, c, d, e;
};
struct mixed {
    char c;
    ld v;
    int i;
};
struct with_double {
    double d;
    ld v;
};

static u64 fold1(struct one s) { return fold(s.a); }
static u64 fold2(struct two s) { return fold(s.a) * 7 + fold(s.b); }
static u64 fold3(struct three s) { return fold(s.a[0]) * 7 + fold(s.a[1]) * 11 + fold(s.a[2]); }
static u64 fold4(struct four s) { return fold2(s.x) * 13 + fold(s.c) * 17 + fold(s.d); }
static u64 fold5(struct five s) { return fold(s.a) + 3 * fold(s.b) + 5 * fold(s.c) + 7 * fold(s.d) + 11 * fold(s.e); }
static u64 foldm(struct mixed s) { return (u64)s.c * 19 + fold(s.v) * 23 + (u64)s.i; }
static u64 foldw(struct with_double s) {
    union {
        double d;
        u64 w;
    } u = {s.d};
    return u.w * 29 + fold(s.v);
}

ld MINE(ret)(i64 k) { return make(k, 1); }

ld MINE(id)(ld x) { return x; }

ld MINE(second)(i64 a, ld b, double c) { return c == 0.5 ? make(a, 2) : b; }

u64 MINE(scalars)(ld a, double b, ld c, float d, ld e, int f, ld g) {
    return fold(a) + fold(c) * 3 + fold(e) * 5 + fold(g) * 7 + (u64)(i64)(b * 4) + (u64)(i64)(d * 8) + (u64)f;
}

/* Eight in the vector registers, the rest on the stack. */
u64 MINE(spill)(ld a, ld b, ld c, ld d, ld e, ld f, ld g, ld h, ld i, int j, ld k, double l) {
    return fold(a) + 2 * fold(b) + 3 * fold(c) + 4 * fold(d) + 5 * fold(e) + 6 * fold(f) + 7 * fold(g) + 8 * fold(h) +
           9 * fold(i) + 10 * (u64)j + 11 * fold(k) + (u64)(i64)(l * 2);
}

/* The last vector registers, then an aggregate too large for those left,
   on the stack, and one that fits none of them after it. */
u64 MINE(aggregates)(struct one a, struct two b, struct three c, double d, struct four e, struct one f) {
    return fold1(a) + 3 * fold2(b) + 5 * fold3(c) + (u64)(i64)(d * 2) + 7 * fold4(e) + 11 * fold1(f);
}

u64 MINE(large)(int a, struct five b, struct mixed c, ld d, struct with_double e) {
    return (u64)a + 3 * fold5(b) + 5 * foldm(c) + 7 * fold(d) + 11 * foldw(e);
}

struct one MINE(ret1)(i64 k) { return (struct one){make(k, 3)}; }
struct two MINE(ret2)(i64 k) { return (struct two){make(k, 4), make(k, 5)}; }
struct three MINE(ret3)(i64 k) { return (struct three){{make(k, 6), make(k, 7), make(k, 8)}}; }
struct four MINE(ret4)(i64 k) { return (struct four){{make(k, 9), make(k, 10)}, make(k, 11), make(k, 12)}; }
struct five MINE(ret5)(i64 k) { return (struct five){make(k, 13), make(k, 14), make(k, 15), make(k, 16), make(k, 17)}; }
struct mixed MINE(retm)(i64 k) { return (struct mixed){(char)k, make(k, 18), (int)k * 3}; }

/* An aggregate passed back: the caller's copy is not changed. */
struct two MINE(swap)(struct two s, int n) {
    for (int i = 0; i < n; i++) {
        ld t = s.a;
        s.a = s.b;
        s.b = t;
    }
    return s;
}

/* The values after `kinds`, one hexadecimal digit each, from the lowest:
   1 a long long, 2 a long double, 3 a double, 4 a struct two, 5 a struct
   four, 6 a struct five, 7 a struct mixed. */
static u64 walk(u64 kinds, va_list ap) {
    u64 h = 7;
    for (; kinds; kinds >>= 4) {
        switch (kinds & 15) {
        case 1:
            h = h * 31 + (u64)va_arg(ap, i64);
            break;
        case 2:
            h = h * 31 + fold(va_arg(ap, ld));
            break;
        case 3:
            h = h * 31 + (u64)(i64)(va_arg(ap, double) * 4);
            break;
        case 4:
            h = h * 31 + fold2(va_arg(ap, struct two));
            break;
        case 5:
            h = h * 31 + fold4(va_arg(ap, struct four));
            break;
        case 6:
            h = h * 31 + fold5(va_arg(ap, struct five));
            break;
        default:
            h = h * 31 + foldm(va_arg(ap, struct mixed));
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

/* Named long doubles before the variable arguments. */
u64 MINE(named)(ld x, struct two y, u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = walk(kinds, ap) * 3 + fold(x) + fold2(y);
    va_end(ap);
    return h;
}

/* A va_list passed on, and read on both sides. */
u64 MINE(walk_list)(u64 kinds, va_list ap) { return walk(kinds, ap); }

ld MINE(variable_result)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    ld r = make(n, 20);
    for (int i = 0; i < n; i++)
        r = va_arg(ap, ld);
    va_end(ap);
    return r;
}

typedef struct two (*pair_function)(struct two, int);
pair_function MINE(pick)(void) { return MINE(swap); }

ld THEIRS(ret)(i64);
ld THEIRS(id)(ld);
ld THEIRS(second)(i64, ld, double);
u64 THEIRS(scalars)(ld, double, ld, float, ld, int, ld);
u64 THEIRS(spill)(ld, ld, ld, ld, ld, ld, ld, ld, ld, int, ld, double);
u64 THEIRS(aggregates)(struct one, struct two, struct three, double, struct four, struct one);
u64 THEIRS(large)(int, struct five, struct mixed, ld, struct with_double);
struct one THEIRS(ret1)(i64);
struct two THEIRS(ret2)(i64);
struct three THEIRS(ret3)(i64);
struct four THEIRS(ret4)(i64);
struct five THEIRS(ret5)(i64);
struct mixed THEIRS(retm)(i64);
struct two THEIRS(swap)(struct two, int);
u64 THEIRS(variable)(u64, ...);
u64 THEIRS(named)(ld, struct two, u64, ...);
u64 THEIRS(walk_list)(u64, va_list);
ld THEIRS(variable_result)(int, ...);
pair_function THEIRS(pick)(void);

/* The list of variable arguments passed on to walk_list of both sides. */
static void both_lists(u64 kinds, ...) {
    va_list ap, aq;
    va_start(ap, kinds);
    va_copy(aq, ap);
    check(THEIRS(walk_list)(kinds, ap));
    check(MINE(walk_list)(kinds, aq));
    va_end(aq);
    va_end(ap);
}

#define BOTH(call)            \
    do {                      \
        check(THEIRS call);   \
        check(MINE call);     \
    } while (0)
#define BOTH_LD(call)               \
    do {                            \
        check(fold(THEIRS call));   \
        check(fold(MINE call));     \
    } while (0)

void MINE(run)(i64 k) {
    ld x = make(k, 30), y = make(k + 1, 31), z = make(k + 2, 32);
    double half = (double)k / 2;
    struct one o = {make(k, 40)};
    struct two t = {make(k, 41), make(k, 42)};
    struct three th = {{make(k, 43), make(k, 44), make(k, 45)}};
    struct four f = {{make(k, 46), make(k, 47)}, make(k, 48), make(k, 49)};
    struct five fv = {make(k, 50), make(k, 51), make(k, 52), make(k, 53), make(k, 54)};
    struct mixed m = {(char)(k + 60), make(k, 55), (int)k * 7};
    struct with_double w = {half + 0.25, make(k, 56)};
    check(sizeof(ld) + 100 * _Alignof(ld) + 10000 * sizeof(struct mixed) + 1000000 * sizeof(struct with_double));
    BOTH_LD((ret)(k));
    BOTH_LD((id)(x));
    BOTH_LD((second)(k, y, half));
    BOTH_LD((second)(k, y, 0.5));
    BOTH((scalars)(x, half, y, (float)half, z, (int)k, x));
    BOTH((spill)(x, y, z, x, y, z, x, y, z, (int)k, x, half));
    BOTH((aggregates)(o, t, th, half, f, o));
    BOTH((large)((int)k, fv, m, z, w));
    check(fold1(THEIRS(ret1)(k)));
    check(fold1(MINE(ret1)(k)));
    check(fold2(THEIRS(ret2)(k)));
    check(fold2(MINE(ret2)(k)));
    check(fold3(THEIRS(ret3)(k)));
    check(fold3(MINE(ret3)(k)));
    check(fold4(THEIRS(ret4)(k)));
    check(fold4(MINE(ret4)(k)));
    check(fold5(THEIRS(ret5)(k)));
    check(fold5(MINE(ret5)(k)));
    check(foldm(THEIRS(retm)(k)));
    check(foldm(MINE(retm)(k)));
    check(fold2(THEIRS(swap)(t, 1)) * 3 + fold2(t));
    check(fold2(MINE(swap)(t, 3)) * 3 + fold2(t));
    check(fold2(THEIRS(pick)()(t, 1)));
    check(fold2(MINE(pick)()(t, 2)));
    BOTH((variable)(0x2, x));
    BOTH((variable)(0x21, k, x));
    BOTH((variable)(0x2323, half, x, half + 1, y));
    BOTH((variable)(0x222222, x, y, z, x, y, z));
    BOTH((variable)(0x4, t));
    BOTH((variable)(0x5, f));
#if LONG_LISTS
    BOTH((variable)(0x2545, f, t, f, x));
    BOTH((variable)(0x3762, x, fv, m, half));
#else
    BOTH((variable)(0x245, f, t, x));
    BOTH((variable)(0x376, fv, m, half));
#endif
    BOTH((variable)(0x67, m, fv));
    BOTH((variable)(0x2121212, x, k, y, k + 1, z, k + 2, x));
    BOTH((named)(x, t, 0x42, y, t));
    BOTH_LD((variable_result)(3, x, y, z));
    BOTH_LD((variable_result)(5, x, y, z, x, y));
    both_lists(0x2132, x, half, k, y);
#if LONG_LISTS
    both_lists(0x7654, t, f, fv, m);
#else
    both_lists(0x74, t, m);
    both_lists(0x25, f, x);
    both_lists(0x6, fv);
#endif
}
