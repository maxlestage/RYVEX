// The C ABI of WebAssembly, in a module that has no library: structures,
// variable arguments, 128-bit integers, complex numbers, memory of a size
// known at run time, and functions called through pointers.
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

void put_i32(int);
void put_i64(long long);
void put_f64(double);
void put_text(const char *);
__attribute__((import_module("host"), import_name("half"))) int by_two(int);

#define APART __attribute__((noinline))

typedef struct {
  char c;
  int *p;
  short s;
  long long l;
  double d;
  char t[3];
} Mixed;
typedef struct {
  float x;
} One;
typedef struct {
  int a, b;
} Pair;
typedef struct {
  unsigned char b[5];
} __attribute__((packed)) Bytes;
typedef struct {
  char pad;
  union {
    double d;
    int i[2];
  } u;
  _Complex float c;
} Union;
struct large {
  int v[3000];
};

static int seven = 7;
Mixed table[3] = {{1, &seven, -2, 1LL << 40, .5, "ab"}, {2, 0, 3, -4, 1.5, "cd"}};
int *pointer = &seven;
int (*volatile imported)(int) = by_two;
int (*steps[4])(int);
_Alignas(64) static char aligned[64];

APART Mixed mixed(int i, Mixed s) {
  s.c += i;
  s.l *= i;
  s.d += i;
  s.s -= i;
  return s;
}
APART One one(One a, float b) {
  a.x *= b;
  return a;
}
APART Pair pair(Pair a, Pair b) { return (Pair){a.a + b.b, a.b * b.a}; }
APART int bytes(Bytes k) {
  int r = 0;
  for (int i = 0; i < 5; i++) r = r * 3 + k.b[i];
  return r;
}
APART __int128 wide(__int128 a, unsigned long long b) { return a * b + 1; }
APART __int128 divided(__int128 a, __int128 b) { return a / b + a % b; }
APART signed char narrow(signed char a, unsigned short b, _Bool c) { return a * b + c; }
APART _Complex double complex(_Complex double a, _Complex float b) {
  return __real__ a * __real__ b - __imag__ a * __imag__ b + 1.0i * (__real__ a * __imag__ b + __imag__ a * __real__ b);
}
APART long long variable(int n, ...) {
  va_list a, again;
  va_start(a, n);
  va_copy(again, a);
  long long r = 0;
  for (int i = 0; i < n; i++) {
    switch (i % 6) {
      case 0: r += va_arg(a, int); break;
      case 1: r += va_arg(a, long long) * 2; break;
      case 2: r += va_arg(a, double) * 3; break;
      case 3: {
        Mixed s = va_arg(a, Mixed);
        r += s.l + s.s;
        break;
      }
      case 4: {
        Pair p = va_arg(a, Pair);
        r += p.a * p.b;
        break;
      }
      case 5: r += (long long)(va_arg(a, __int128) >> 32); break;
    }
  }
  r += va_arg(again, int);
  va_end(a);
  va_end(again);
  return r;
}
APART int dynamic(int n) {
  int a[n];
  for (int i = 0; i < n; i++) a[i] = i * i;
  int s = 0;
  for (int i = 0; i < n; i++) {
    char *q = __builtin_alloca(i + 1);
    q[i] = a[i];
    s += q[i];
  }
  return s;
}
static int next(int x) { return x + 1; }
static int twice(int x) { return x * 2; }
// Offsets below the address, which the offset of an instruction cannot give.
APART int around(int *a, int i) { return a[i + 2] + a[i - 1] + a[(unsigned)i - 1]; }
APART int large(struct large b, int i) {
  b.v[2999] = i;
  return b.v[i] + b.v[2999 - i] + b.v[2999];
}

int main(void) {
  Mixed s = mixed(3, table[0]);
  put_i32(s.c);
  put_i32(*s.p);
  put_i32(s.s);
  put_i64(s.l);
  put_f64(s.d);
  put_text(s.t);
  put_f64(one((One){2.5f}, 4).x);
  Pair p = pair((Pair){1, 2}, (Pair){3, 4});
  put_i32(p.a);
  put_i32(p.b);
  put_i32(bytes((Bytes){{1, 2, 3, 250, 255}}));
  __int128 m = wide(((__int128)-5 << 70) + 12345, 0xfffffffffffffffull);
  put_i64((long long)m);
  put_i64((long long)(m >> 64));
  m = divided(m, ((__int128)3 << 65) + 11);
  put_i64((long long)m);
  put_i64((long long)(m >> 64));
  put_i32(narrow(-100, 3, 1));
  _Complex double c = complex(1 + 2.0i, 3 - 1.0fi);
  put_f64(__real__ c);
  put_f64(__imag__ c);
  put_i64(variable(6, 1, 2LL, 3.5, s, p, ((__int128)77 << 32)));
  put_i64(variable(1, 41));
  put_i32(dynamic(37));
  put_i32(imported(10));
  steps[0] = next;
  steps[1] = twice;
  steps[2] = by_two;
  int r = 5;
  for (int i = 0; i < 9; i++) r = steps[i % 3](r);
  put_i32(r);
  int w[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  put_i32(around(w, 3));
  put_i32(around(w + 3, -2 + 3));
  static struct large b;
  for (int i = 0; i < 3000; i++) b.v[i] = i * 7;
  put_i32(large(b, 1234));
  put_i32((uintptr_t)aligned % 64);
  put_i32(sizeof(Mixed));
  put_i32(offsetof(Union, u));
  put_i32(*pointer);
  volatile double low = -3e9, high = 2.9e9, small = -7.75;
  put_i64((long long)low);
  put_i32((unsigned)high);
  put_i32((signed char)small);
  return 42;
}
