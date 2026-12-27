/* __builtin_va_arg_pack and __builtin_va_arg_pack_len: the variable arguments
   of a function handed whole to another, once, twice, with structures. */
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
struct P { double x, y; }; struct B { char c[40]; };
static char last[400];
__attribute__((noinline)) int note(int n, const char *fmt, ...) {
  va_list ap; va_start(ap, fmt); int r = vsnprintf(last, sizeof last, fmt, ap); va_end(ap);
  printf("%d:%s\n", n, last); return r + n;
}
__attribute__((noinline)) int structs(int n, ...) {
  va_list ap; va_start(ap, n); struct P p = va_arg(ap, struct P); struct B b = va_arg(ap, struct B); long double l = va_arg(ap, long double);
  printf("%g %g %s %Lg\n", p.x, p.y, b.c, l); va_end(ap); return n;
}
static inline __attribute__((always_inline)) int log2_(int n, const char *fmt, ...) {
  return note(n + 100 * __builtin_va_arg_pack_len(), fmt, __builtin_va_arg_pack());
}
static inline __attribute__((always_inline)) int log1_(const char *fmt, ...) {
  static int calls; calls++;
  if (__builtin_va_arg_pack_len() > 3) return log2_(calls, fmt, __builtin_va_arg_pack());
  return note(calls, fmt, __builtin_va_arg_pack());
}
static inline __attribute__((always_inline)) int pass(int n, ...) { return structs(n, __builtin_va_arg_pack()); }
static inline __attribute__((always_inline)) int len(int a, ...) { return a + __builtin_va_arg_pack_len(); }
static inline __attribute__((always_inline)) int more(int a, ...) { return note(a, "%d %s %d %g", 7, "x", __builtin_va_arg_pack()); }
int main(void) {
  float f = 1.5f; char c = 'c'; short s = -3; struct P p = {1, 2}; struct B b = {"forty"};
  int r = log1_("none");
  r += log1_("%g %c %d", f, c, s);
  r += log1_("%s %ld %d %g %g %g %g %g %g %g %g %g %d", "s", 1L << 40, 3, 1., 2., 3., 4., 5., 6., 7., 8., 9., 10);
  r += pass(3, p, b, 2.5L) + len(1) + len(1, p) + len(1, 2, 3, "4") + more(9, s, f);
  int i = 0; r += log1_("%d %d", i++, i ? 5 : 5); r += i;
  printf("%d\n", r);
  return 0;
}
