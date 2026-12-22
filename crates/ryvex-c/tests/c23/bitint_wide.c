/* _BitInt(N) of more than 64 bits, up to 128 (those the targets of 64 bits
   have): the arithmetic in N bits, wrapped for the unsigned types, the
   shifts, the comparisons, the conversions from and to the integers, the
   other widths, __int128 and the floats, the constants of wb and uwb, the
   usual arithmetic conversions, arguments, results, variable arguments
   and layout. */
#include <limits.h>
#include <stdarg.h>
#include "../c/free.h"

typedef _BitInt(100) i100;
typedef unsigned _BitInt(100) u100;
typedef _BitInt(65) i65;
typedef unsigned _BitInt(65) u65;
typedef _BitInt(128) i128;
typedef unsigned _BitInt(128) u128;

static_assert(BITINT_MAXWIDTH >= 128);

struct holder {
    char c;
    i100 a;
    char d;
    u65 b[2];
};
union shared {
    u128 whole;
    unsigned long long half[2];
};

/* Every bit of a value, extended to 128. */
static void line(const char *name, u128 v) {
    put_str(name);
    put_char(' ');
    for (int shift = 124; shift >= 0; shift -= 4) put_char("0123456789abcdef"[(int)(v >> shift & 15)]);
    put_char('\n');
}
static void number(const char *name, long v) {
    put_str(name);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

/* The operations of a type, on values the compiler does not know. */
#define OPERATIONS(T, NAME) \
    __attribute__((noinline)) static T NAME##_add(T a, T b) { return a + b; } \
    __attribute__((noinline)) static T NAME##_mul(T a, T b) { return a * b; } \
    __attribute__((noinline)) static T NAME##_mix(T a, T b, int n) { \
        T r = (a & b) ^ (a | ~b); \
        r -= a / (b | 1) - b % (a | 1); \
        r ^= (a & 255) << n % 50; \
        r += b >> n; \
        return -r; \
    } \
    __attribute__((noinline)) static int NAME##_order(T a, T b) { \
        return (a < b) * 100000 + (a <= b) * 10000 + (a > b) * 1000 + (a >= b) * 100 + (a == b) * 10 + (a != b); \
    } \
    __attribute__((noinline)) static T NAME##_steps(T a) { \
        T before = a++; \
        ++a; \
        a -= 1; \
        before ^= a--; \
        --a; \
        return a * 3 + before; \
    } \
    __attribute__((noinline)) static T NAME##_of_double(double d) { return (T)d; } \
    __attribute__((noinline)) static T NAME##_of_float(float f) { return (T)f; } \
    __attribute__((noinline)) static double NAME##_to_double(T a) { return (double)a; } \
    __attribute__((noinline)) static float NAME##_to_float(T a) { return (float)a; }

OPERATIONS(i65, s65)
OPERATIONS(u65, u65)
OPERATIONS(i100, s100)
OPERATIONS(u100, u100)
OPERATIONS(i128, s128)
OPERATIONS(u128, u128)

#define EACH(T, NAME, signs) \
    do { \
        static const T values[] = { 0, 1, (T)-1, (T)5000000000, (T)0x123456789abcdef0fedcba9876543210uwb, (T)1 << 62, \
                                    (T)-((T)77 << 40) }; \
        T sum = 0, product = 1, mixed = 0, steps = 0; \
        long order = 0; \
        for (int i = 0; i < 7; i++) { \
            steps ^= NAME##_steps(values[i] >> 3) >> i; \
            for (int j = 0; j < 7; j++) { \
                /* Within the type: a signed one does not overflow. */ \
                sum ^= NAME##_add(values[i] >> 8, values[j] >> 8) * (T)(i + 8 * j + 1); \
                product += NAME##_mul(values[i] >> 12, (T)(int)(j - 3)); \
                mixed ^= NAME##_mix(values[i] >> 3, values[j] >> 3, i * 9 + j) >> (j & 3); \
                order = order * 7 % 1000003 + NAME##_order(values[i], values[j]); \
            } \
        } \
        line(#NAME " add", sum); \
        line(#NAME " mul", product); \
        line(#NAME " mix", mixed); \
        line(#NAME " steps", steps); \
        number(#NAME " order", order); \
        line(#NAME " of floats", NAME##_of_double(signs 1.5e19) ^ NAME##_of_float(signs 3.0e9f) << 7); \
        union { double d; unsigned long long u; } d; \
        union { float f; unsigned u; } f; \
        unsigned long long bits = 0; \
        for (int i = 0; i < 7; i++) { \
            d.d = NAME##_to_double(values[i]); \
            f.f = NAME##_to_float(values[i]); \
            bits = bits * 31 + d.u * 7 + f.u; \
        } \
        line(#NAME " to floats", bits); \
    } while (0)

/* Arguments in registers, on the stack, between others; results. */
__attribute__((noinline)) static i100 many(int a, i100 b, long c, u65 d, double e, i128 f, i100 g, char h, u65 i) {
    return a + b * 3 - c + (i100)d * 5 + (i100)e + (i100)(f >> 28) - g * h + (i100)i;
}
__attribute__((noinline)) static struct holder passed(struct holder h, i100 by) {
    h.a += by;
    h.b[1] = h.b[0] + (u65)by;
    h.c++;
    h.d--;
    return h;
}
__attribute__((noinline)) static u128 variable(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u128 sum = 0;
    for (int i = 0; i < n; i++) {
        sum = sum * 3 + (u128)va_arg(ap, i100);
        sum ^= (u128)va_arg(ap, int);
        sum += va_arg(ap, u65);
    }
    va_end(ap);
    return sum;
}

int main(void) {
    EACH(i65, s65, -);
    EACH(u65, u65, );
    EACH(i100, s100, -);
    EACH(u100, u100, );
    EACH(i128, s128, -);
    EACH(u128, u128, );

    /* Constants: of the least width that holds them. */
    number("widths", sizeof(0xffffffffffffffffwb) * 100 + sizeof(0x7fffffffffffffffwb) * 10
                         + sizeof(340282366920938463463374607431768211455uwb));
    number("type of a constant", _Generic(0x1'0000'0000'0000'0000wb, _BitInt(66): 1, default: 0)
                                     + _Generic(18446744073709551616uwb, u65: 2, default: 0));
    line("constant", 0x123456789abcdef0'fedcba9876543210uwb);
    line("negative", (u128)(i128)-170141183460469231731687303715884105727wb);
    constexpr i100 folded = ((i100)1 << 98) / 7 * -3 + 0xfffffffffffffffffwb % 1000;
    static const u65 wrapped = (u65)-1 * 3 + 1;
    line("folded", (u128)(i128)folded);
    line("wrapped", wrapped);
    static_assert((u65)-1 == 0x1ffffffffffffffffuwb);
    static_assert((i65)0x1ffffffffffffffffuwb == -1);

    /* The usual arithmetic conversions: by width, no promotion. */
    i100 x = -123456789012345678901234567wb;
    u65 w = 0x1fedcba9876543210uwb;
    number("conversions", _Generic(x + 1, i100: 1, default: 0) + _Generic(x + 1ull, i100: 2, default: 0)
                              + _Generic(x + w, i100: 4, default: 0) + _Generic((u100)1 + x, u100: 8, default: 0)
                              + _Generic((i128)1 + (__int128)1, __int128: 16, default: 0)
                              + _Generic(w << 1, u65: 32, default: 0) + _Generic(x + 1.0f, float: 64, default: 0));
    line("mixed", (u128)(i128)(x + w * 2 + 5u - 7ll));
    line("to __int128", (u128)((__int128)x * 3));
    line("of __int128", (u128)(i128)(i65)((__int128)x * 3));
    line("narrowed", (u65)x);
    number("to small", (_BitInt(5))x);
    number("to int", (int)x);
    number("to long long", (long)((long long)x >> 33));
    number("to _Bool", (bool)((i100)1 << 80) + !x * 2 + (x && w) * 4 + (x ? 8 : 0));
    line("of small", (u128)(i128)(i100)(_BitInt(7))-5wb);
    line("of unsigned", (u128)(i100)0xfffffff0u);

    struct holder h = { 'a', x, 'z', { w, 0 } };
    h = passed(h, -(i100)w);
    line("member", (u128)(i128)h.a);
    line("element", h.b[1]);
    number("chars", h.c * 1000 + h.d);
    /* 8 or 16 bytes with the target. */
    number("aligned", _Alignof(struct holder) == _Alignof(i65) && sizeof(struct holder) % _Alignof(u100) == 0);
    union shared s = { .whole = 1 };
    s.half[0] += s.half[1];
    number("words", s.half[0] == 1);

    line("many", (u128)(i128)many(1, x, -3, w, 4.5e10, (i128)x << 20, 77, 'c', w >> 3));
    line("variable", variable(3, x, -1, w, (i100)5, 6, (u65)7, -x, 8, w / 9));
    line("one variable", variable(1, x, 1, w));

    volatile i100 v = x;
    v += 9;
    v *= 4;
    line("volatile", (u128)(i128)v);
    i100 *p = &h.a;
    *p /= 1000;
    p[0] %= 77777;
    line("through a pointer", (u128)(i128)*p);
    int laps = 0;
    for (u65 i = (u65)-3; i != 4; i++) laps++;
    number("laps", laps);
    switch ((i100)-9) {
    case 9: number("switch", 9); break;
    case -9: number("switch", -9); break;
    }
    line("choice", (u128)(laps > 5 ? x : (i100)w));
    flush();
    return 0;
}
