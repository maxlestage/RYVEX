/* The calls of the functions of libgcc for long double, on a target whose
   libgcc is not at hand (RISC-V 32 here), and on AArch64 without its
   libgcc: the definitions that receive the operands. Compiled twice, as side A
   (-DSIDE_A) and as side B, like abi.c. Side A defines the functions in
   place of libgcc, of the bits of their operands alone: not the arithmetic
   of IEEE 754, but a result that tells which function was called with
   which operands, as far as a compiler may not change them (it may swap
   those of an addition, a multiplication or a comparison). Both sides
   compute with long double, every operation, comparison and conversion:
   whatever compiles a side and the functions, the results are the same
   when the compilers call the same functions with the same values, passed
   as the convention has it (by address on RISC-V 32, a result through the
   address given first). */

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

void check(u64 value);

union bits {
    ld v;
    u64 w[2];
};

static u64 fold(ld x) {
    union bits u;
    u.v = x;
    return u.w[0] * 3 + u.w[1] * 5;
}

static ld of(u64 lo, u64 hi) {
    union bits u;
    u.w[0] = lo;
    u.w[1] = hi;
    return u.v;
}

static ld make(i64 k, int salt) {
    return of((u64)k * 0x9e3779b97f4a7c15ull + (u64)salt, 0x3fff000000000000ull ^ ((u64)(unsigned)salt << 20) ^ (u64)k);
}

#ifdef SIDE_A
/* Of both operands; the same for a and b swapped where the operation
   commutes, as a compiler may swap them. */
static ld mix(ld a, ld b, u64 op, int commutes) {
    union bits x, y;
    x.v = a;
    y.v = b;
    u64 lo = commutes ? x.w[0] * 31 + y.w[0] * 31 + (x.w[1] ^ y.w[1]) : x.w[0] * 31 + y.w[1] * 7;
    u64 hi = commutes ? (x.w[1] + y.w[1]) ^ (x.w[0] * y.w[0]) : x.w[1] ^ (y.w[0] * 13);
    return of(lo + op, hi ^ (op << 40));
}
/* An order of the values, which a compiler may ask either way round. */
static int order(ld a, ld b) {
    u64 x = fold(a), y = fold(b);
    return (x > y) - (x < y);
}

ld __addtf3(ld a, ld b) { return mix(a, b, 1, 1); }
ld __subtf3(ld a, ld b) { return mix(a, b, 2, 0); }
ld __multf3(ld a, ld b) { return mix(a, b, 3, 1); }
ld __divtf3(ld a, ld b) { return mix(a, b, 4, 0); }
int __eqtf2(ld a, ld b) { return order(a, b); }
int __netf2(ld a, ld b) { return order(a, b); }
int __lttf2(ld a, ld b) { return order(a, b); }
int __letf2(ld a, ld b) { return order(a, b); }
int __gttf2(ld a, ld b) { return order(a, b); }
int __getf2(ld a, ld b) { return order(a, b); }
int __unordtf2(ld a, ld b) { return 0; }
ld __extendsftf2(float f) {
    union {
        float f;
        unsigned w;
    } u = {f};
    return of(u.w, 11);
}
ld __extenddftf2(double d) {
    union {
        double d;
        u64 w;
    } u = {d};
    return of(u.w, 12);
}
float __trunctfsf2(ld a) {
    union {
        unsigned w;
        float f;
    } u = {(unsigned)(fold(a) % 1000003) + 0x3f800000u};
    return u.f;
}
double __trunctfdf2(ld a) {
    union {
        u64 w;
        double d;
    } u = {fold(a) % 1000000007 + 0x3ff0000000000000ull};
    return u.d;
}
ld __floatsitf(int i) { return of((u64)(i64)i, 13); }
ld __floatunsitf(unsigned i) { return of(i, 14); }
ld __floatditf(i64 i) { return of((u64)i, 15); }
ld __floatunditf(u64 i) { return of(i, 16); }
int __fixtfsi(ld a) { return (int)(fold(a) % 100003); }
unsigned __fixunstfsi(ld a) { return (unsigned)(fold(a) % 100019); }
i64 __fixtfdi(ld a) { return (i64)(fold(a) % 1000033); }
u64 __fixunstfdi(ld a) { return fold(a) % 1000037; }
#endif

/* What one side computes with two values and a few integers. */
u64 MINE(compute)(ld x, ld y, i64 k, double d, float f) {
    u64 h = fold(x + y) * 3 + fold(x - y) * 5 + fold(x * y) * 7 + fold(x / y) * 11;
    h = h * 31 + (x < y) + 2 * (x <= y) + 4 * (x > y) + 8 * (x >= y) + 16 * (x == y) + 32 * (x != y);
    h = h * 31 + fold((ld)d) + fold((ld)f) + fold((ld)(int)k) + fold((ld)(unsigned)k) + fold((ld)k) + fold((ld)(u64)k);
    union {
        double d;
        u64 w;
    } dd = {(double)x};
    union {
        float f;
        unsigned w;
    } ff = {(float)y};
    h = h * 31 + dd.w + ff.w;
    h = h * 31 + (u64)(int)x + (u64)(unsigned)y + (u64)(i64)x + (u64)y;
    ld z = x;
    z += y;
    z *= x;
    z -= y;
    z /= x;
    h = h * 31 + fold(z) + fold(-z);
    return h;
}

ld MINE(sum)(ld a, ld b, ld c) { return a + b * c; }

u64 THEIRS(compute)(ld, ld, i64, double, float);
ld THEIRS(sum)(ld, ld, ld);

void MINE(run)(i64 k) {
    ld x = make(k, 1), y = make(k + 1, 2), z = make(k + 2, 3);
    double d = (double)k * 0.75;
    float f = (float)k * 1.5f;
    check(THEIRS(compute)(x, y, k, d, f));
    check(MINE(compute)(x, y, k, d, f));
    check(THEIRS(compute)(y, z, -k, -d, f));
    check(MINE(compute)(y, z, -k, -d, f));
    check(fold(THEIRS(sum)(x, y, z)));
    check(fold(MINE(sum)(x, y, z)));
}
