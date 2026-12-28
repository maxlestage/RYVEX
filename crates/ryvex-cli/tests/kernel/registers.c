/* The functions of registers.h. */
#include "registers.h"
IN int f1(int a) { return a * 3; }
IN int f2(int a, int b) { return a * 3 + b; }
IN int f3(int a, int b, int c) { return a * 3 + b * 5 + c; }
IN int f4(int a, int b, int c, int d) { return a * 3 + b * 5 + c * 7 + d; }
IN int f5(wide a, int b, int c) { return (a >> 30) * 3 + b * 5 + c; }
IN int f6(int a, wide b, int c) { return a * 3 + (b >> 20) * 5 + c; }
IN int f7(int a, int b, wide c, int d) { return a * 3 + b * 5 + (c >> 25) * 7 + d; }
IN int f8(byte a, short b, signed char c, byte d) { return a * 3 + b * 5 + c * 7 + d; }
IN int f9(double a, int b, float c, int d, int e, int f) { return a * 3 + b * 5 + c * 7 + d + e * 11 + f * 13; }
IN wide f10(wide a, wide b) { return a * 3 - b; }
IN double f11(int a, double b, int c) { return a + b * c; }
IN struct big f12(int a, int b, int c) { struct big s = {{ a, b, c, a + b, b + c, a + c, 1 }}; return s; }
IN int f13(struct one a, int b) { return a.a * 3 + b; }
IN int f14(struct two a, int b, int c) { return a.a + a.b * 3 + a.c * 5 + b * 7 + c * 11; }
IN int f15(struct three a, int b) { return a.a[0] + a.a[1] * 3 + a.a[2] * 5 + b * 7; }
IN int f16(struct big a, int b) { return a.a[0] + a.a[6] * 3 + b * 5; }
IN struct two f17(int a, struct one b, int c) { struct two s = { a, b.a, c }; return s; }
IN void f18(int *a, int b) { *a += b; }
IN int f19(int n, ...) {
  __builtin_va_list l;
  int s = 0;
  __builtin_va_start(l, n);
  while (n--) s = s * 3 + __builtin_va_arg(l, int);
  __builtin_va_end(l);
  return s;
}
__attribute__((regparm(1))) int one_in(int a, int b, int c) { return a + b * 3 + c * 5; }
__attribute__((regparm(2))) int two_in(int a, wide b, int c) { return a + (b >> 8) * 3 + c * 5; }
STACK int none_in(int a, int b) { return a - b; }
