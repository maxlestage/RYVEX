/* Structures of 16 bytes whose second eightbyte is not that of a member of
   its own, across calls on x86-64 System V: a structure of an __int128,
   which fills both, and structures aligned to 16 bytes with one member of 8
   bytes or fewer, whose padding is of no class and takes no register, among
   integers and floats, past the registers, among variable arguments and as
   results. Compiled twice, as side A (-DSIDE_A) and as side B, like abi.c:
   each side calls the functions of the other side and its own, and every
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

void check(u64 value);

struct wide {
    __int128 x;
};
struct __attribute__((aligned(16))) integer {
    i64 a;
};
struct __attribute__((aligned(16))) real {
    double d;
};
struct __attribute__((aligned(16))) small {
    char c;
    float f;
};
typedef int quad16[1] __attribute__((aligned(16)));
struct array {
    quad16 v;
};

static u64 of_wide(struct wide w) { return (u64)w.x * 3 + (u64)(w.x >> 64) * 5; }

u64 MINE(first)(struct integer s, double d, struct real r, double e, i64 b, struct wide w) {
    return (u64)s.a * 3 + (u64)(i64)(d * 5 + r.d * 7 + e * 11) + (u64)b * 13 + of_wide(w);
}
u64 MINE(mixed)(double a, struct small s, i64 b, struct array v, float c, struct wide w, i64 d) {
    return (u64)(i64)(a * 2 + s.f * 4 + c * 8) + (u64)s.c + (u64)b * 3 + (u64)v.v[0] * 5 + of_wide(w) + (u64)d * 7;
}
u64 MINE(past)(i64 a, i64 b, i64 c, i64 d, i64 e, struct wide w, i64 f, struct integer s, i64 g, struct integer t,
               struct real r, i64 h) {
    return (u64)(a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h) + of_wide(w) + (u64)s.a * 9
         + (u64)t.a * 10 + (u64)(i64)(r.d * 11);
}
struct integer MINE(ret_integer)(i64 k) { return (struct integer){ k * 3 }; }
struct real MINE(ret_real)(i64 k) { return (struct real){ (double)k / 4 }; }
struct small MINE(ret_small)(i64 k) { return (struct small){ (char)k, (float)k / 2 }; }
struct wide MINE(ret_wide)(i64 k) { return (struct wide){ (__int128)k * 0x123456789abcdefll * 0x1000001 }; }

/* The values after `kinds`, one hexadecimal digit each, from the lowest. */
u64 MINE(variable)(u64 kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    u64 h = 7;
    for (; kinds; kinds >>= 4) {
        u64 x;
        switch (kinds & 15) {
        case 1: x = (u64)va_arg(ap, i64); break;
        case 2: x = (u64)(i64)(va_arg(ap, double) * 4); break;
        case 3: x = (u64)va_arg(ap, struct integer).a; break;
        case 4: x = (u64)(i64)(va_arg(ap, struct real).d * 8); break;
        case 5: x = of_wide(va_arg(ap, struct wide)); break;
        default: {
            struct small s = va_arg(ap, struct small);
            x = (u64)s.c + (u64)(i64)(s.f * 2);
        }
        }
        h = h * 31 + x;
    }
    va_end(ap);
    return h;
}

u64 THEIRS(first)(struct integer, double, struct real, double, i64, struct wide);
u64 THEIRS(mixed)(double, struct small, i64, struct array, float, struct wide, i64);
u64 THEIRS(past)(i64, i64, i64, i64, i64, struct wide, i64, struct integer, i64, struct integer, struct real, i64);
struct integer THEIRS(ret_integer)(i64);
struct real THEIRS(ret_real)(i64);
struct small THEIRS(ret_small)(i64);
struct wide THEIRS(ret_wide)(i64);
u64 THEIRS(variable)(u64, ...);

#define BOTH(call)          \
    do {                    \
        check(THEIRS call); \
        check(MINE call);   \
    } while (0)

void MINE(run)(i64 k) {
    struct integer s = { k + 1 }, t = { k * 5 };
    struct real r = { (double)k / 2 };
    struct small c = { (char)k, (float)k + 0.5f };
    struct array v = { { (int)k * 3 } };
    struct wide w = MINE(ret_wide)(k + 9);
    double d = (double)k * 0.25;
    BOTH((first)(s, d, r, d + 1, k, w));
    BOTH((mixed)(d, c, k, v, (float)d + 2, w, k + 4));
    BOTH((past)(k, k + 1, k + 2, k + 3, k + 4, w, k + 5, s, k + 6, t, r, k + 7));
    check((u64)THEIRS(ret_integer)(k).a);
    check((u64)(i64)(THEIRS(ret_real)(k).d * 4));
    check((u64)(i64)(THEIRS(ret_small)(k).f * 2) + (u64)THEIRS(ret_small)(k).c);
    check(of_wide(THEIRS(ret_wide)(k)));
    BOTH((variable)(0x654321, k, d, s, r, w, c));
    BOTH((variable)(0x333333333, s, t, s, t, s, t, s, t, s));
    BOTH((variable)(0x35311111, k, k + 1, k + 2, k + 3, s, w, t));
    BOTH((variable)(0x4444444442, d, r, r, r, r, r, r, r, r, r));
    BOTH((variable)(0x1316161, k, c, k + 1, c, k + 2, s, k + 3));
}
