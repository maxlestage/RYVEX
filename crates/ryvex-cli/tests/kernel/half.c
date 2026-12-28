/* `half`, what the C of the start of a kernel does with integers, in the code
 * of 16 bits of -m16 or in that of 32: the same number. */
typedef unsigned u32;
typedef unsigned long long u64;
typedef unsigned char u8;
typedef unsigned short u16;

static u32 sum;
static u8 bytes[300];
static u16 words[40];
static u64 longs[8] = { 1, 0x123456789abcdefull, 3 };
static char text[] = "the start of a kernel";
struct bits { u32 a : 3, b : 11, c : 18; int d : 7; u8 e; u16 f; u64 g; };
static struct bits bits;

static __attribute__((noinline)) void mix(u32 x) { sum = (sum << 5 | sum >> 27) ^ x * 0x9e3779b1u; }
static __attribute__((noinline)) int length(const char *s) { int n = 0; while (s[n]) n++; return n; }
static __attribute__((noinline)) u32 fact(u32 n) { return n < 2 ? 1 : n * fact(n - 1); }
static __attribute__((noinline)) int pick(int k) {
  switch (k) {
  case 0: return 11;
  case 1: return 5;
  case 2: return -7;
  case 3: return 90;
  case 4: return 1;
  case 5: return k * 3;
  case 9: return 400000;
  case 77: return 2;
  default: return k;
  }
}
static __attribute__((noinline)) u32 many(u32 a, u32 b, u32 c, u32 d, u32 e, u8 f, short g) {
  return (a + 2 * b - 3 * c) ^ (d * e + f - g);
}
static __attribute__((noinline)) struct bits change(struct bits b, int n) {
  b.b += n, b.d -= n, b.e ^= n, b.f *= 7, b.g = b.g * n + b.c;
  return b;
}
static int by_two(int x) { return x * 2; }
static int less(int x) { return x - 300; }
static int (*const table[2])(int) = { by_two, less };
static __attribute__((noinline)) void copy(void *to, const void *from, u32 n) {
  u8 *t = to;
  const u8 *f = from;
  while (n--) *t++ = *f++;
}
static __attribute__((noinline)) u32 processor(u32 x) {
  u32 eax = x, ebx, ecx = 0, edx;
  __asm__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
  return eax != 0;
}
static __attribute__((noinline)) int carry(u32 a, u32 b) {
  u8 c;
  __asm__("addl %2, %1; setc %0" : "=qm"(c), "+r"(a) : "rm"(b));
  return c + (a > 5);
}
/* The address of a function counts from the start of the segment. */
#ifdef NEAR
extern char into_half[];
#define CALL(f, x) ((int (*)(int))((u32)(f) - ((u32)into_half & ~15u)))(x)
#else
#define CALL(f, x) (f)(x)
#endif
u32 half(void) {
  int i, j;
  sum = 1;
  for (i = 0; i < 300; i++) bytes[i] = i * 7 + (i >> 3);
  for (i = 0; i < 40; i++) words[i] = bytes[i] * bytes[i + 100] - i;
  for (i = 0; i < 300; i += 13) mix(bytes[i]);
  for (i = 0; i < 40; i++) mix(words[i]), mix((short)words[i]), mix((signed char)bytes[i]);
  for (i = 0; i < 8; i++) {
    longs[i] = longs[i] * 1000003 + (longs[(i + 7) & 7] >> i) - ((long long)longs[i] >> 9);
    mix(longs[i]), mix(longs[i] >> 32), mix(longs[i] % 1000 + (longs[i] / 77777));
    mix((int)longs[i] / 13 + (int)longs[i] % 11);
  }
  mix(length(text)), mix(fact(12));
  for (i = -1; i < 80; i++) mix(pick(i));
  mix(many(1, sum, 3, 4, 5, 44, -6));

  bits.a = 5, bits.b = 1999, bits.c = 77777, bits.d = -30, bits.f = 60000, bits.g = 1ull << 40 | 5;
  for (i = 0; i < 5; i++) {
    bits = change(bits, i + 3);
    mix(bits.a), mix(bits.b), mix(bits.c), mix(bits.d), mix(bits.e), mix(bits.f), mix(bits.g), mix(bits.g >> 32);
  }
  for (i = 0; i < 9; i++) mix(CALL(table[i & 1], i * 111));
  copy(bytes + 3, text, 15);
  for (i = 0; i < 20; i++) mix(bytes[i]);
  u32 frame[70];
  for (i = 0; i < 70; i++) frame[i] = sum + i;
  for (i = 0, j = 0; i < 70; i++) j ^= frame[i * 3 % 70] >> (i & 15);
  mix(j);

  mix(processor(0)), mix(carry(~0u, 3) + 4 * carry(9, 9));
  mix(__builtin_popcount(sum) + __builtin_clz(sum | 1)), mix(sum > 5 ? 3 : 9), mix((sum & 0x80) != 0);
  mix(__builtin_bswap32(sum)), mix(sum << (sum & 31)), mix((int)sum >> 7);
  mix(sum / 10), mix(sum % 1000), mix(-(int)sum / 9);
  return sum;
}
