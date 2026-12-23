/* The builtins that stand for something else: the functions of the C
   library under `__builtin_`, with their prototypes though nothing here
   declares them, the ones on the bits of integers, the overflows with a type
   in their name, and those that tell or choose something of an expression. */
typedef __SIZE_TYPE__ size_t;
typedef __builtin_va_list va_list;
#define SAME(e, t) _Static_assert(__builtin_types_compatible_p(__typeof__(e), t), #e)

/* Each function has the type of the library. */
SAME(__builtin_malloc(1), void *);
SAME(__builtin_strlen("x"), size_t);
SAME(__builtin_strchr("x", 'x'), char *);
SAME(__builtin_sinf(1), float);
SAME(__builtin_powl(1, 2), long double);
SAME(__builtin_llrint(1), long long);
SAME(__builtin_wcslen(L"x"), size_t);
SAME(__builtin_wmemchr(L"x", 'x', 1), __WCHAR_TYPE__ *);
SAME(__builtin_frexp(1, 0), double);
SAME(__builtin_labs(1), long);
SAME(__builtin_llabs(1), long long);
SAME(__builtin_bitreverse8(1), unsigned char);
SAME(__builtin_rotateleft16(1, 1), unsigned short);
SAME(__builtin_addcl(1, 1, 0, 0), unsigned long);
int called;
SAME(__builtin_choose_expr(1, 'c' + 0L, "x"), long);
SAME(__builtin_choose_expr(0, 'c' + 0L, 1.0f), float);
SAME(__builtin_assume_aligned((int *)0, 16), void *);
SAME(__builtin_align_up((int *)0, 16), int *);

/* What has the value of a constant. */
_Static_assert(__builtin_popcount(7) == 3 && __builtin_popcountll(-1) == 64 && __builtin_parityl(7) == 1, "count");
_Static_assert(__builtin_clz(1) == 31 && __builtin_clzll(1) == 63 && __builtin_ctz(8) == 3, "zeros");
_Static_assert(__builtin_ffs(0) == 0 && __builtin_ffsll(1ll << 40) == 41, "first");
_Static_assert(__builtin_clrsb(0) == 31 && __builtin_clrsb(-1) == 31 && __builtin_clrsbll(1) == 62, "sign");
_Static_assert(__builtin_clrsb(-2147483647 - 1) == 0 && __builtin_clrsb(0x40000000) == 0, "no copy of the sign");
_Static_assert(__builtin_bswap16(0x1234) == 0x3412 && __builtin_bswap64(1) == 1ull << 56, "bytes");
_Static_assert(__builtin_bitreverse8(1) == 0x80 && __builtin_bitreverse32(6) == 0x60000000, "bits");
_Static_assert(__builtin_rotateleft8(0x81, 1) == 3 && __builtin_rotateright16(1, 1) == 0x8000, "turn");
_Static_assert(__builtin_rotateleft32(5, 0) == 5 && __builtin_rotateright32(5, 32) == 5, "no turn");
_Static_assert(__builtin_abs(-3) == 3 && __builtin_llabs(-1ll << 40) == 1ll << 40, "absolute");
_Static_assert(__builtin_constant_p("x") && __builtin_constant_p(3) && !__builtin_constant_p(&called), "constant");

/* What `__builtin_constant_p` asks is not evaluated: neither the read nor
   the division stops the program. */
__attribute__((noinline)) int asked(const int *p, int n) {
    return __builtin_constant_p(p[12345]) + __builtin_constant_p(n / *p) + __builtin_constant_p(1 / (n - n));
}

struct s {
    int x;
};
union u {
    int x;
};
enum e { ONE = 1 };
int call(void) {
    called++;
    return 3;
}

void classes(void) {
    struct s s;
    union u u;
    int a[2];
    /* `_Bool` has a class of its own in clang, not in GCC. */
    __builtin_printf("classes %d %d %d %d %d %d %d %d %d %d %d\n", __builtin_classify_type(1),
                     __builtin_classify_type('c'), __builtin_classify_type(ONE), __builtin_classify_type((enum e)1),
                     __builtin_classify_type(a), __builtin_classify_type(&s), __builtin_classify_type(1.0f),
                     __builtin_classify_type(1.0L), __builtin_classify_type(s), __builtin_classify_type(u),
                     __builtin_classify_type(classes));
}

/* The operand chosen may be assigned to; the other is not evaluated. */
void choices(void) {
    int a = 1;
    long b = 2;
    __builtin_choose_expr(sizeof(int) == 4, a, b) = 7;
    __builtin_choose_expr(0, call(), b)++;
    __builtin_printf("choices %d %ld %d\n", a, b, called);
}

/* The arguments of a hint have their effects. */
void hints(int *p) {
    int *q = p;
    __builtin_prefetch(q++);
    __builtin_prefetch(q++, 1);
    __builtin_prefetch(q++, 0, 3);
    __builtin_prefetch(0);
    __builtin_assume(p != 0);
    int *r = __builtin_assume_aligned(q++, 4);
    __builtin_printf("hints %d %d %ld\n", (int)(q - p), (int)(r - p), __builtin_unpredictable(5));
}

void library(void) {
    /* An `int` where the library takes a `size_t`, a `double` or a `long`. */
    int n = 5;
    char *p = __builtin_malloc(n + 11);
    __builtin_memset(p, 'a', n);
    __builtin_strcpy(p + n, "bc");
    __builtin_printf("library %s %d %d %d\n", p, (int)__builtin_strlen(p), __builtin_strcmp(p, "aaaaabc"),
                     (int)(__builtin_strstr(p, "b") - p));
    p = __builtin_realloc(p, 2 * n + 20);
    int k = __builtin_snprintf(p, 2 * n + 20, "%s-%d", "text", n);
    int got = 0;
    __builtin_sscanf(p + 5, "%d", &got);
    __builtin_printf("%s %d %d %d %d\n", p, k, got, __builtin_abs(-n), (int)__builtin_labs(-7l * n));
    __builtin_free(p);
    int *z = __builtin_calloc(n, sizeof *z);
    __builtin_printf("%d %d\n", z[4], __builtin_memcmp(z, z + 1, 16));
    __builtin_free(z);
}

int formatted(char *to, const char *format, ...) {
    va_list l;
    __builtin_va_start(l, format);
    int n = __builtin_vsnprintf(to, 32, format, l);
    __builtin_va_end(l);
    return n;
}

void bits(int i, long l, long long q, unsigned short h, unsigned char c, unsigned u, unsigned long long w) {
    __builtin_printf("signs %d %d %d %d\n", __builtin_clrsb(i), __builtin_clrsb(~i), __builtin_clrsbll(q),
                     __builtin_clrsbl(l) == (int)(8 * sizeof l) - 7);
    __builtin_printf("absolute %d %ld %lld\n", __builtin_abs(i), __builtin_labs(l), __builtin_llabs(q));
    __builtin_printf("turns %x %x %x %llx\n", __builtin_rotateleft8(c, 3), __builtin_rotateright16(h, 5),
                     __builtin_rotateleft32(u, 13), (unsigned long long)__builtin_rotateright64(w, 77));
    __builtin_printf("reversed %x %x %x %llx\n", __builtin_bitreverse8(c), __builtin_bitreverse16(h),
                     __builtin_bitreverse32(u), (unsigned long long)__builtin_bitreverse64(w));
    __builtin_printf("short %d %d\n", __builtin_clzs(h), __builtin_ctzs(h));
}

void carries(unsigned a, unsigned b, unsigned long long c, unsigned long long d, unsigned char e) {
    unsigned o;
    unsigned long long p;
    unsigned char r;
    unsigned s = __builtin_addc(a, b, 1, &o);
    __builtin_printf("carries %x %x", s, o);
    s = __builtin_subc(a, b, 1, &o);
    __builtin_printf(" %x %x", s, o);
    unsigned long long t = __builtin_addcll(c, d, 0, &p);
    __builtin_printf(" %llx %llx", t, p);
    t = __builtin_subcll(d, c, 1, &p);
    __builtin_printf(" %llx %llx", t, p);
    e = __builtin_addcb(e, 0xff, 1, &r);
    __builtin_printf(" %x %x\n", e, r);
}

void overflows(int i, unsigned u, long long q, unsigned long long w) {
    int a;
    unsigned b;
    long long c;
    unsigned long long d;
    int x = __builtin_sadd_overflow(i, 1, &a), y = __builtin_usub_overflow(u, 7, &b);
    __builtin_printf("overflows %d %d %d %u", x, a, y, b);
    x = __builtin_smull_overflow(1, 2, &(long){0});
    y = __builtin_smulll_overflow(q, 3, &c);
    __builtin_printf(" %d %d %lld", x, y, c);
    x = __builtin_umulll_overflow(w, 2, &d);
    /* An operand is converted to the type of the name first. */
    y = __builtin_uadd_overflow(-1ll, 1, &b);
    __builtin_printf(" %d %llu %d %u\n", x, d, y, b);
}

void alignments(unsigned n) {
    static _Alignas(64) char bytes[256];
    char *p = bytes + 70;
    __builtin_printf("aligned %d %d %d %d %u %u\n", (int)(__builtin_align_up(p, 64) - bytes),
                     (int)(__builtin_align_down(p, 32) - bytes), __builtin_is_aligned(p, 2), __builtin_is_aligned(p, 64),
                     __builtin_align_up(n, 16), __builtin_align_down(n, 16u));
}

int main(void) {
    int values[8] = {0};
    char text[32];
    classes();
    choices();
    hints(values);
    library();
    __builtin_printf("%d %s\n", formatted(text, "%d %s %.1f", 3, "words", 2.5), text);
    bits(-1000, 33, -(1ll << 40), 0x1230, 0x96, 0x12345678, 0x123456789abcdef0);
    carries(0xffffffff, 1, ~0ull, 5, 1);
    overflows(2147483647, 3, 1ll << 62, 1ull << 63);
    alignments(1000);
    __builtin_printf("asked %d\n", asked(0, 7));
    return 0;
}
