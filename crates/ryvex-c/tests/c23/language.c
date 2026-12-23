/* The language of C23: bool, true and false, nullptr, constexpr,
   static_assert of one argument, alignas and alignof, typeof and
   typeof_unqual, auto, enumerations of a fixed type, separators of digits
   and binary constants, u8 character constants, the empty initializer,
   labels before declarations and at the end of blocks, parameters without
   names, attributes, and int f() as a prototype. */
#include <stddef.h>
#include "../c/free.h"

static_assert(sizeof(int) == 4);
static_assert(true && !false, "true and false");

enum Small : unsigned char { S0, S1, S_MAX = 255 };
enum Wide : long long { W_BIG = 0x1'0000'0000LL, W_NEG = -2 };
enum Forward : short;
enum Forward : short { F_A = -300, F_B };
enum : unsigned { ANON = 4'000'000'000u };
struct Packed {
    enum Small kind : 3;
    unsigned rest : 5;
};

struct [[deprecated("not this one")]] Old {
    int a;
    [[maybe_unused]] int b;
};

static int proto();
static int proto() { return 42; }

static int unnamed(int, int b, double) { return b; }

[[nodiscard]] static int twice(int x [[maybe_unused]]) { return 2 * x; }
[[gnu::noinline, gnu::unused]] static int noinline(int x) { return x + 1; }
[[reproducible]] static int square(int x) { return x * x; }
[[unsequenced]] static int cube(int x) { return x * x * x; }
[[noreturn]] void never_called(void);

constexpr int SIZE = 4;
constexpr unsigned char UC = 200;
constexpr long long BIG = 1LL << 40;
constexpr double HALF = 0.5;
struct Point {
    int x, y;
};
constexpr struct Point ORIGIN = { 3, -4 };
static int table[SIZE * 2];

alignas(32) static char aligned32[3];
static alignas(long long) char aligned_ll[8];

static int labels(int v) {
    int sum = 0;
    switch (v) {
    case 0:
        int zero = 100;
        sum += zero;
        [[fallthrough]];
    case SIZE:
        sum += SIZE;
        break;
    default:
        sum = -1;
    }
    if (v > 10)
        goto out;
    sum += 1;
out:
    return sum;
}

static int end_label(int n) {
    int r = 0;
    for (int i = 0; i < n; i++) {
        if (i == 3)
            goto next;
        r += i;
    next:
    }
    return r;
}

static const char *what(const void *p) { return p == nullptr ? "null" : "set"; }

static void line(const char *name, long v) {
    put_str(name);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

int main(void) {
    /* bool, true, false. */
    bool t = true, f = false;
    bool five = 5, half = HALF;
    line("bool", t * 1000 + f * 100 + five * 10 + half);
    line("sizeof true", sizeof(true));
    line("generic true", _Generic(true, bool: 1, int: 2, default: 3));

    /* nullptr. */
    int x = 7;
    int *p = nullptr;
    void *vp = nullptr;
    nullptr_t np = nullptr;
    int *q = t ? nullptr : &x;
    int *r = f ? nullptr : &x;
    char *s = np;
    line("nullptr", (p == nullptr) + 2 * (vp == nullptr) + 4 * (q == nullptr) + 8 * (r == &x) + 16 * !s);
    line("nullptr_t", _Generic(nullptr, nullptr_t: 1, void *: 2, default: 3) * 10 + _Generic(vp, nullptr_t: 1, void *: 2, default: 3));
    line("sizeof nullptr", sizeof(nullptr) == sizeof(void *));
    put_str(what(nullptr));
    put_char(' ');
    put_str(what(&x));
    put_char('\n');
    line("bool of nullptr", (bool)nullptr + 2 * !nullptr);

    /* constexpr. */
    int local[SIZE] = {};
    static_assert(sizeof local == SIZE * sizeof(int));
    constexpr int K = SIZE * 3;
    static_assert(K == 12);
    static_assert(_Generic((typeof(K) *)0, const int *: 1, default: 0));
    static_assert(_Generic((typeof(+K) *)0, int *: 1, default: 0));
    static_assert(_Generic((typeof((int)SIZE) *)0, int *: 1, default: 0));
    const int *ps = &SIZE;
    line("constexpr", *ps + UC + K + (BIG >> 40) + (int)(HALF * 10));
    line("constexpr struct", ORIGIN.x * 10 + ORIGIN.y);
    line("constexpr array", sizeof table / sizeof table[0]);
    switch (x) {
    case K - 5:
        line("case K - 5", x);
        break;
    default:
        line("default", x);
    }

    /* alignas, alignof. */
    line("alignof", alignof(aligned32) * 100 + alignof(int) * 10 + (alignof(aligned_ll) >= 4));
    line("aligned", ((unsigned long)aligned32 & 31) == 0);

    /* typeof, typeof_unqual, auto. */
    const volatile int cv = 9;
    typeof_unqual(cv) u = cv;
    u += 1;
    typeof(x) y = x * 2;
    auto d = 1.25;
    auto i = 3;
    auto ptr = &i;
    auto arr = local;
    auto fn = &labels;
    line("inferred", u + y + (int)(d * 4) + *ptr + (int)(sizeof arr == sizeof(int *)) + fn(SIZE));
    line("generic auto", _Generic(d, double: 1, default: 0) + 2 * _Generic(i, int: 1, default: 0));
    for (auto k = 0; k < 2; k++)
        line("loop", k);

    /* Enumerations of a fixed type. */
    enum Small e = S_MAX;
    e++;
    line("enum small", e);
    line("enum sizes", sizeof(enum Small) * 100 + sizeof(enum Wide) * 10 + sizeof(enum Forward));
    line("enum values", W_BIG / 65536 + W_NEG + F_B);
    line("enum anon", ANON / 1000);
    line("enum generic", _Generic(S1, unsigned char: 1, int: 2, default: 3));
    struct Packed pk = { S1, 31 };
    line("bit-field", pk.kind * 100 + pk.rest);

    /* Constants. */
    line("binary", 0b1010'1010);
    line("separators", 1'000'000 + 0x7f'ff + 0'7'7);
    unsigned long long ull = 18'446'744'073'709'551'615ULL;
    line("ull", (long)(ull >> 40));
    double dd = 1'000.5e1'0;
    line("double", (long)(dd / 1e10));
    line("u8", u8'a' + sizeof(u8'b') * 1000 + _Generic(u8'c', unsigned char: 10000, default: 0));

    /* The empty initializer. */
    struct Old o = {};
    int z = {};
    double zd[3] = {};
    struct { int a[2]; double b; } nested = {};
    line("empty", o.a + o.b + z + (int)zd[2] + nested.a[1] + (int)nested.b);

    /* Labels, parameters without names, prototypes. */
    line("labels", labels(0) * 1000 + labels(SIZE) * 10 + labels(11));
    line("end label", end_label(6));
    line("unnamed", unnamed(1, 2, 3.0));
    line("proto", proto());
    line("attributes", twice(4) + noinline(1) + square(3) + cube(2));
    flush();
    return 0;
}
