// The `long double` of C on x86-64 and i686: through calls, exceptions,
// variable arguments, conversions, comparisons and the C library.
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <initializer_list>
typedef long double L;
struct Holder { int a; L x; char c; };
__attribute__((noinline)) L mix(int a, L x, double d, L y, long b, Holder h) { return a * x - d / y + b * h.x + h.c; }
__attribute__((noinline)) L many(long a, long b, long c, long d, long e, long f, long g, L x, int h, L y) { return a + b + c + d + e + f + g * x + h * y; }
__attribute__((noinline)) L thrower(L x) { if (x > 3) throw x * 2; return x + 1; }
__attribute__((noinline)) L sum(int n, ...) {
  va_list ap; va_start(ap, n); L s = 0;
  for (int i = 0; i < n; i++) { s += va_arg(ap, int); s *= va_arg(ap, L); s -= va_arg(ap, double); }
  va_end(ap); return s;
}
template <class T> L from(T x) { return x; }
template <class T> T to(L x) { return (T)x; }
static void show(const char *what, L x) { unsigned char b[16] = {0}; memcpy(b, &x, 10); printf("%s %.21Lg ", what, x); for (int i = 9; i >= 0; i--) printf("%02x", b[i]); puts(""); }
L table[3] = {1.25L, -3.5e300L, 0x1p-16000L};
static const Holder held = {3, 2.75L, 'x'};
int classes(L x) { return std::isnan(x) | std::isinf(x) << 1 | std::isfinite(x) << 2 | std::isnormal(x) << 3 | std::signbit(x) << 4 | (__builtin_fpclassify(1, 2, 3, 4, 5, x) << 5); }
int main() {
  volatile L a = 1.1L, b = -7.25L, z = 0; volatile double d = 0.1; volatile float f = 0.3f; volatile int64_t big = INT64_MIN + 5; volatile uint64_t ub = UINT64_MAX - 3;
  show("mix", mix(3, a, d, b, 9, held)); show("many", many(1, 2, 3, 4, 5, 6, 7, a, 8, b));
  L (*volatile p)(int, L, double, L, long, Holder) = mix; show("ind", p(-3, b, d, a, -9, {1, a, 2}));
  for (L x : {(L)a, (L)5}) try { show("ret", thrower(x)); } catch (L t) { show("caught", t); }
  show("sum", sum(3, 1, (L)a, 2.5, 3, (L)b, 4.5, 5, (L)2, 0.25));
  for (L x : table) show("table", x);
  show("d", from(d)); show("f", from(f)); show("i64", from(big)); show("u64", from(ub)); show("i8", from((signed char)(b)));  show("u32", from((unsigned)4000000000u + (unsigned)a)); show("bool", from((bool)a));
  printf("%g %g %lld %llu %u %d %d %u\n", to<double>(a), to<float>(b), (long long)to<int64_t>(-1e18L * a), (unsigned long long)to<uint64_t>(1e19L + a), to<unsigned>(4e9L), to<int>(b), to<signed char>(b), to<unsigned short>(60000 + a));
  const L inf = std::numeric_limits<L>::infinity(), nan = std::numeric_limits<L>::quiet_NaN();
  const L all[] = {a, b, z, -(L)z, inf, -inf, nan, std::numeric_limits<L>::denorm_min(), std::numeric_limits<L>::max()};
  for (L x : all) { for (L y : all) printf("%d%d%d%d%d%d%d%d ", x == y, x != y, x < y, x <= y, x > y, x >= y, std::isunordered(x, y), std::islessgreater(x, y)); printf("%d\n", classes(x)); }
  show("fmod", std::fmod(b, a)); show("sqrt", std::sqrt(a)); show("pow", std::pow(a, 3.5L)); show("floor", std::floor(b)); show("ceil", std::ceil(b)); show("trunc", std::trunc(b)); show("round", std::round(b)); show("rint", std::rint(b));
  show("fabs", std::fabs(b)); show("copysign", std::copysign(a, b)); show("min", std::fmin(a, b)); show("max", std::fmax(a, b)); show("fma", std::fma(a, b, a)); show("exp", std::exp(a)); show("log", std::log(a)); show("sin", std::sin(a)); show("neg", -a); show("div", a / b); int e; show("frexp", std::frexp(b, &e)); show("ldexp", std::ldexp(a, 70)); printf("%d %ld\n", e, lrintl(b));
  L acc = 0; for (int i = 1; i < 2000; i++) acc += (i & 1 ? a : -b) / i; show("acc", acc);
}
