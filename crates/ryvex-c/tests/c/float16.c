/* _Float16 where the target has it, against roundings computed with
   integers: every value to float and double and back, the values near the
   middle of two neighbours, the arithmetic, the integers, the calls. The
   program counts what is wrong, so that it prints the same everywhere; of
   clang alone (without the functions of its library, on the targets of 32
   bits) nothing is asked. */
int printf(const char *, ...);

typedef unsigned long long u64;

#if defined __FLT16_MANT_DIG__ && !(defined __clang__ && __SIZEOF_POINTER__ == 4)
typedef _Float16 H;

static int errors;

static void check(int good, const char *what, u64 value) {
    if (!good && ++errors <= 10) printf("wrong: %s %llx\n", what, value);
}

static unsigned bits(H h) {
    union { H h; unsigned short b; } u = { h };
    return u.b;
}

static H half(unsigned b) {
    union { unsigned short b; H h; } u = { (unsigned short)b };
    return u.h;
}

static u64 bits_of(double d) {
    union { double d; u64 b; } u = { d };
    return u.b;
}

/* The double nearest to a half: it holds every one. */
static double wide(unsigned b) {
    int exponent = b >> 10 & 31;
    double m = (b & 1023) + (exponent ? 1024 : 0);
    for (int e = exponent ? exponent : 1; e < 25; e++) m /= 2;
    for (int e = 25; e < exponent; e++) m *= 2;
    return b & 0x8000 ? -m : m;
}

/* The half nearest to a double, the even one of two, by its bits. */
static unsigned nearest(double d) {
    u64 b = bits_of(d), m = (b & 0xfffffffffffff) | 1ULL << 52;
    unsigned sign = (unsigned)(b >> 48 & 0x8000);
    int e = (int)(b >> 52 & 2047) - 1023, cut = e < -14 ? 42 - 14 - e : 42;
    if (e > 15) return sign | 0x7c00;
    if (cut > 54) return sign;
    u64 kept = m >> cut, rest = m & ((1ULL << cut) - 1), middle = 1ULL << (cut - 1);
    kept += rest > middle || (rest == middle && (kept & 1));
    /* The implicit bit of `kept` adds one to the exponent. */
    return sign | (unsigned)((e < -14 ? 0 : (u64)(e + 14) << 10) + kept);
}

struct pair { H a; H b; };
struct mixed { char c; H h; float f; };

__attribute__((noinline)) H from_double(double d) { return (H)d; }
__attribute__((noinline)) H from_float(float f) { return (H)f; }
__attribute__((noinline)) double to_double(H h) { return h; }
__attribute__((noinline)) float to_float(H h) { return h; }
__attribute__((noinline)) H add(H a, H b) { return a + b; }
__attribute__((noinline)) H subtract(H a, H b) { return a - b; }
__attribute__((noinline)) H multiply(H a, H b) { return a * b; }
__attribute__((noinline)) H divide(H a, H b) { return a / b; }
__attribute__((noinline)) int order(H a, H b) { return (a < b) + 2 * (a == b) + 4 * (a > b) + 8 * (a != b); }
__attribute__((noinline)) struct pair swap(struct pair p) { return (struct pair){ p.b, p.a }; }
__attribute__((noinline)) struct mixed mix(struct mixed m, H h) {
    m.f += m.h;
    m.h = h;
    return m;
}

__attribute__((noinline)) double sum(int n, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, n);
    double total = 0;
    while (n--) total = total * 2 + (double)__builtin_va_arg(ap, H);
    __builtin_va_end(ap);
    return total;
}

static void near(double d) {
    check(bits(from_double(d)) == nearest(d), "double", bits_of(d));
    check(bits(from_double(-d)) == nearest(-d), "double", bits_of(-d));
    float f = (float)d;
    check(bits(from_float(f)) == nearest(f), "float", bits_of(f));
}

static void values(void) {
    for (unsigned b = 0; b < 65536; b++) {
        H h = half(b);
        /* The payload of a NaN too; gcc makes a signalling one quiet. */
        unsigned quiet = (b & 0x7fff) > 0x7c00 ? 0x200 : 0, size = (b & 0x7fff) | quiet;
        check((bits(__builtin_copysignf16(h, -1)) | quiet) == (size | 0x8000), "copysign", b);
        check((bits(__builtin_copysignf16(h, 1)) | quiet) == size, "copysign", b);
        check((bits(__builtin_fabsf16(h)) | quiet) == size, "fabs", b);
        check(bits(__builtin_copysignf16(1, h)) == (0x3c00 | (b & 0x8000)), "copysign", b);
        if ((b & 0x7fff) > 0x7c00) {
            check(h != h && to_double(h) != to_double(h) && to_float(h) != to_float(h), "nan", b);
            check((bits(from_double(to_double(h))) & 0x7c00) == 0x7c00, "nan", b);
            continue;
        }
        if ((b & 0x7fff) < 0x7c00) check(bits_of(to_double(h)) == bits_of(wide(b)), "value", b);
        check(bits_of(to_float(h)) == bits_of(to_double(h)), "float of", b);
        check(bits(from_double(to_double(h))) == b, "double and back", b);
        check(bits(from_float(to_float(h))) == b, "float and back", b);
        if (b >= 0x7bff || b % 5) continue;
        double low = wide(b), high = wide(b + 1), middle = (low + high) / 2, step = middle * 0x1p-52;
        near(middle);
        near(middle + step);
        near(middle - step);
        near(low + (high - low) * 0.499999);
        near(low + (high - low) * 0.500001);
    }
    near(65519.999999999);
    near(65520);
    near(1e300);
    near(0x1p-25);
    near(0x1.0000000000001p-25);
    near(1e-300);
}

static void arithmetic(void) {
    unsigned seed = 12345;
    for (int i = 0; i < 20000; i++) {
        seed = seed * 1103515245 + 12345;
        unsigned a = seed >> 16 & 0xffff;
        seed = seed * 1103515245 + 12345;
        unsigned b = seed >> 16 & 0xffff;
        /* Half of the time, of near exponents. */
        if (i & 1) b = (a & 0x7c00) ^ (b & 0x87ff);
        if ((a & 0x7c00) == 0x7c00 || (b & 0x7c00) == 0x7c00) continue;
        double x = wide(a), y = wide(b);
        H p = half(a), q = half(b);
        u64 both = (u64)a << 16 | b;
        check(bits(add(p, q)) == nearest(x + y) || x + y == 0, "sum", both);
        check(bits(subtract(p, q)) == nearest(x - y) || x - y == 0, "difference", both);
        check(bits(multiply(p, q)) == nearest(x * y) || x * y == 0, "product", both);
        if (y != 0) check(bits(divide(p, q)) == nearest(x / y) || x == 0, "quotient", both);
        check(order(p, q) == (x < y) + 2 * (x == y) + 4 * (x > y) + 8 * (x != y), "order", both);
    }
}

static void integers(void) {
    for (int i = -70000; i <= 70000; i += 7) {
        volatile int n = i;
        volatile long long l = i;
        check(bits((H)n) == nearest(n) || !i, "int", (u64)i);
        check(bits((H)l) == nearest(n) || !i, "long long", (u64)i);
        if (i > -65504 && i < 65504) {
            H h = (H)n;
            double d = to_double(h);
            check((int)h == (int)d && (long long)h == (long long)d, "to int", (u64)i);
        }
    }
    volatile unsigned long long huge = ~0ULL;
    check(bits((H)huge) == 0x7c00, "unsigned long long", huge);
    volatile H small = -3.75f16;
    check((signed char)small == -3 && (short)small == -3 && (_Bool)small, "to small integers", 0);
    small = 1e-7f16;
    check((_Bool)small && !(int)small, "to bool", 0);
}

int main(void) {
    values();
    arithmetic();
    integers();
    struct pair p = swap((struct pair){ 1.5f16, -2.25f16 });
    check(p.a == -2.25f16 && p.b == 1.5f16, "pair", 0);
    struct mixed m = mix((struct mixed){ 'c', 0.5f16, 2.5f }, p.a);
    check(m.c == 'c' && m.h == -2.25f16 && m.f == 3, "mixed", 0);
    check(sum(10, p.a, p.b, 1.0f16, 2.0f16, 3.0f16, 4.0f16, 5.0f16, 6.0f16, 7.0f16, 8.0f16) == -266, "variable", 0);
    H array[4] = { 1, 2.5f16, 3 };
    array[3] = array[1]++;
    array[2] -= array[3] * 4;
    check(array[1] == 3.5f16 && array[2] == -7 && array[3] == 2.5f16 && sizeof array == 8, "array", 0);
    static const H constants[] = { 0.1f16, 65504.0f16, 6e-8f16, 1.0f16 / 3 };
    check(bits(constants[0]) == 0x2e66 && bits(constants[1]) == 0x7bff && bits(constants[2]) == 1, "constant", 0);
    check(bits(constants[3]) == 0x3555, "constant", 3);
    check(_Generic(p.a + 1, H: 1, default: 0) && _Generic(p.a + 1.0f, float: 1, default: 0), "type", 0);
    printf("%d errors\n", errors);
    return errors != 0;
}
#else
int main(void) {
    printf("0 errors\n");
    return 0;
}
#endif
