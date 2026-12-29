/* __float128 and _Complex numbers of it: with -DSIDE=1 the functions, with
   -DSIDE=2 the program that calls them, without it both. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef __float128 quad;
typedef _Complex float cquad __attribute__((mode(TC)));
struct one { quad q; };
struct two { quad a, b; };
struct mixed { int i; quad q; };
struct both { long double l; quad q; };

#define N __attribute__((noinline))
N quad add(quad a, quad b);
N quad sub(quad a, quad b);
N quad mul(quad a, quad b);
N quad quotient(quad a, quad b);
N int compare(quad a, quad b);
N int truth(quad a);
N long double to_long_double(quad a);
N quad of_long_double(long double a);
N double to_double(quad a);
N quad of_double(double a);
N float to_float(quad a);
N quad of_float(float a);
N long to_long(quad a);
N quad of_long(long a);
N unsigned long to_ulong(quad a);
N quad of_ulong(unsigned long a);
N __int128 to_int128(quad a);
N quad of_int128(__int128 a);
N int to_int(quad a);
N quad of_uint(unsigned a);
N quad variable(int n, ...);
N quad many(quad a, quad b, quad c, quad d, quad e, quad f, quad g, quad h, int i, quad j, quad k);
N long double named(int i, quad a, long double b, double c);
N struct one of_one(struct one x);
N struct two of_two(struct two x);
N struct mixed of_mixed(struct mixed x);
N struct both of_both(struct both x);
N cquad cmul(cquad a, cquad b);
N cquad cdiv(cquad a, cquad b);
N _Bool sign(quad a);

#if SIDE != 2
quad add(quad a, quad b) { return a + b; }
quad sub(quad a, quad b) { return a - b; }
quad mul(quad a, quad b) { return a * b; }
quad quotient(quad a, quad b) { return a / b; }
int compare(quad a, quad b) {
    return (a < b) | (a <= b) << 1 | (a > b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a != b) << 5;
}
int truth(quad a) { return (a ? 1 : 0) + 2 * !a + 4 * (_Bool)a; }
long double to_long_double(quad a) { return a; }
quad of_long_double(long double a) { return a; }
double to_double(quad a) { return a; }
quad of_double(double a) { return a; }
float to_float(quad a) { return a; }
quad of_float(float a) { return a; }
long to_long(quad a) { return a; }
quad of_long(long a) { return a; }
unsigned long to_ulong(quad a) { return a; }
quad of_ulong(unsigned long a) { return a; }
__int128 to_int128(quad a) { return a; }
quad of_int128(__int128 a) { return a; }
int to_int(quad a) { return a; }
quad of_uint(unsigned a) { return a; }
quad variable(int n, ...) {
    va_list list;
    va_start(list, n);
    quad sum = 0;
    for (int i = 0; i < n; i++) {
        sum += va_arg(list, quad);
        sum += va_arg(list, int);
        sum += va_arg(list, long double);
    }
    va_end(list);
    return sum;
}
quad many(quad a, quad b, quad c, quad d, quad e, quad f, quad g, quad h, int i, quad j, quad k) {
    return a - b + c - d + e - f + g - h + i + j * 2 - k;
}
long double named(int i, quad a, long double b, double c) { return i + a + b + c; }
struct one of_one(struct one x) { return x.q *= 2, x; }
struct two of_two(struct two x) { return x.a += x.b, x; }
struct mixed of_mixed(struct mixed x) { return x.q += x.i, x; }
struct both of_both(struct both x) { return x.q += x.l, x.l = x.q, x; }
cquad cmul(cquad a, cquad b) { return a * b; }
cquad cdiv(cquad a, cquad b) { return a / b; }
_Bool sign(quad a) { return __builtin_signbit(a); }
#endif

#if SIDE != 1
static void hex(const char *name, quad q) {
    unsigned long w[2];
    memcpy(w, &q, 16);
    printf("%s %016lx%016lx\n", name, w[1], w[0]);
}

quad global = 1.5Q;
quad list[] = {1, 0.1Q, 0.1, 0.1L, 1 / 3.0Q, -0.0Q, 1e4000Q, 0x1.8p-16400Q, 7 % 4 + 1e-4950Q, __builtin_infq()};
const quad rounded = (quad)(long double)(1 / 3.0Q);
long double extended = 1 / 3.0Q;
int number = 3.7Q > 3 ? (int)3.7Q : 0;

int main(void) {
    volatile quad x = 1 / 3.0Q, y = -2.25Q;
    volatile long double l = 1 / 7.0L;
    hex("add", add(x, y)), hex("sub", sub(x, y)), hex("mul", mul(x, y)), hex("div", quotient(x, y)), hex("neg", -x);
    printf("%d %d %d %d\n", compare(x, y), compare(y, x), compare(x, x), compare(x, __builtin_nan("")));
    printf("%d %d %d\n", truth(x), truth(-0.0Q), truth(__builtin_nan("")));
    printf("%La %a %a\n", to_long_double(x), to_double(x), to_float(x));
    hex("long double", of_long_double(l)), hex("double", of_double(0.1)), hex("float", of_float(0.1f));
    printf("%ld %lu %d\n", to_long(y * 1e15), to_ulong(-y * 4e18), to_int(y));
    hex("long", of_long(-7)), hex("ulong", of_ulong(~0ul)), hex("uint", of_uint(~0u));
    __int128 w = to_int128(y * 1e30Q);
    printf("%lx %lx\n", (long)(w >> 64), (long)w);
    hex("int128", of_int128(-w));
    hex("variable", variable(5, x, 1, l, y, 2, l, x, 3, l, y, 4, l, global, 5, l));
    hex("many", many(x, y, x, x, y, y, x, global, 3, x, y));
    printf("%La\n", named(1, x, l, 0.5));
    struct one one = {x};
    hex("one", of_one(one).q);
    struct two two = of_two((struct two){x, y});
    hex("two", two.a), hex("two", two.b);
    struct mixed mixed = of_mixed((struct mixed){4, y});
    hex("mixed", mixed.q);
    struct both both = of_both((struct both){l, y});
    hex("both", both.q);
    printf("%La\n", both.l);
    cquad a, b;
    __real__ a = x, __imag__ a = y;
    b = a + 1;
    a = cmul(a, b);
    hex("re", __real__ a), hex("im", __imag__ a);
    a = cdiv(a, b);
    hex("re", __real__ a), hex("im", __imag__ a);
    for (unsigned i = 0; i < sizeof list / sizeof *list; i++) hex("list", list[i]);
    hex("rounded", rounded);
    printf("%La %d\n", extended, number);
    quad s = x;
    s += 1, s *= y, s++, --s, s /= 3;
    hex("s", s);
    int k = 5;
    k *= 1.5Q;
    l += x;
    float f = 2;
    f -= x;
    printf("%d %La %a\n", k, (long double)l, f);
    printf("%d %d %d %d\n", !!__builtin_isnan(x), !!__builtin_isinf(x / 0), sign(y), sign(x));
    printf("%d %d %d\n", (int)sizeof(quad), (int)_Alignof(struct mixed), (int)sizeof(struct both));
    printf("%d\n", _Generic(x, long double: 1, quad: 2, default: 3));
    hex("larger", x > y ? x : y);
    hex("either", l > 0 ? x : l);
    hex("absolute", __builtin_fabsq(y));
    return 0;
}
#endif
