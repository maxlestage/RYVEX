/* The calls of the functions of registers.h, from another file. */
#include "registers.h"
STACK int say(const char *, ...) __asm__("printf");
static int bad;
#define CHECK(c) do { if (!(c)) { bad++; say("%d: %s\n", __LINE__, #c); } } while (0)

static __attribute__((noinline)) int own(int a, int b, int c, int d) { return a - b * c + d; }

STACK int main(void) {
  volatile int k = 1;
  int z = 5;
  IN int (*volatile by_four)(int, int, int, int) = f4;
  IN int (*volatile by_wide)(int, int, wide, int) = f7;
  IN struct big (*volatile by_big)(int, int, int) = f12;
  CHECK(f1(k) == 3 && f2(k, 2) == 5 && f3(k, 2, 3) == 16 && f4(k, 2, 3, 4) == 38);
  CHECK(f5(k + (77LL << 32), 2, 3) == 308 * 3 + 13 && f6(k, 99LL << 30, 4) == 99 * 1024 * 5 + 7);
  CHECK(f7(k, 2, 5LL << 33, 4) == 5 * 256 * 7 + 17 && f8(300, -5, 200, 257) == 44 * 3 - 25 - 56 * 7 + 1);
  CHECK(f9(1.5, k, 2.5f, 4, 5, 6) == 164 && f10(k * 5000000000LL, 3) == 14999999997LL && f11(k, 2.5, 4) == 11);
  struct big b = f12(k, 2, 3), c = by_big(4, 5, 6);
  CHECK(b.a[0] == 1 && b.a[2] == 3 && b.a[5] == 4 && c.a[1] == 5 && c.a[3] == 9 && c.a[6] == 1);
  struct two t = { 1, 2, 3 }, u = f17(k, (struct one){ 9 }, 8);
  struct three h = {{ 1, 2, 3 }};
  CHECK(f13((struct one){ k }, 4) == 7 && f14(t, 4, 5) == 105 && f15(h, 5) == 57 && f16(b, 3) == 19);
  CHECK(u.a == 1 && u.b == 9 && u.c == 8);
  f18(&z, 9);
  CHECK(z == 14 && one_in(1, 2, 3) == 22 && two_in(1, 77777, 3) == 303 * 3 + 16 && none_in(9, 4) == 5);
  CHECK(by_four(4, 3, 2, 1) == 42 && by_wide(1, 2, 3LL << 40, 4) == 98304 * 7 + 17);
  CHECK(f19(4, 1, 2, 3, 4) == 58 && own(k, 2, 3, 4) == -1);
  say("%d bad\n", bad);
  return bad != 0;
}
