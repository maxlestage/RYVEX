/* Statements that jump to labels of the function (`asm goto`). */
long write(int, const void *, unsigned long);

static void print(long x) {
  char text[21];
  int at = 20;
  unsigned long n = x < 0 ? -(unsigned long)x : (unsigned long)x;
  text[at] = '\n';
  do text[--at] = '0' + n % 10; while (n /= 10);
  if (x < 0) text[--at] = '-';
  write(1, text + at, 21 - at);
}
#if defined(__x86_64__) || defined(__i386__)
#define JNZ(r, l) "test " r ", " r "\n\tjnz " l
#define JMP "jmp"
#elif defined(__aarch64__)
#define JNZ(r, l) "cbnz " r ", " l
#define JMP "b"
#else
#define JNZ(r, l) "bnez " r ", " l
#define JMP "j"
#endif
struct entry { int at, to; };
extern struct entry __start_ag_tab[], __stop_ag_tab[];
#define NOTE(l) "\n\t.pushsection ag_tab,\"a\"\n\t.balign 4\n\t.long 1b - ., " l " - .\n\t.popsection\n"
__attribute__((noinline)) int test(long x) {
  __asm__ goto(JNZ("%0", "%l[yes]") : : "r"(x) : : yes);
  return 10;
yes:
  return 20;
}
static inline __attribute__((always_inline)) int on(void) {
  __asm__ goto("1:\tnop" NOTE("%l[yes]") : : : : yes);
  return 0;
yes:
  return 1;
}
static inline __attribute__((always_inline)) int off(void) {
  __asm__ goto("1:\t" JMP " %l[yes]" NOTE("%l[yes]") : : : : yes);
  return 0;
yes:
  return 1;
}
__attribute__((noinline)) int keys(int a) {
  int r = a;
  if (on()) { print(-1); r += 100; }
  if (!off()) { print(-1); r += 1000; }
  for (int i = 0; i < 5; i++) {
    if (on()) r *= 7;
    if (off()) r += i;
  }
  return r;
}
__attribute__((noinline)) int three(long a, long b, int *p) {
  int k = p[0];
  __asm__ goto(JNZ("%0", "%l2") "\n\t" JNZ("%1", "%l3") : : "r"(a), "r"(b) : "memory" : la, lb);
  k += 1;
  goto end;
la:
  k += 10;
lb:
  k += 100;
end:
  return k + p[1];
}
/* The label is where the code goes anyway. */
__attribute__((noinline)) int same(long a) {
  __asm__ goto(JNZ("%0", "%l1") : : "r"(a) : : here);
here:
  return (int)a + 1;
}
/* A loop whose end is the statement. */
__attribute__((noinline)) long loop(long n) {
  long s = 0;
again:
  s += n;
  n--;
  __asm__ goto(JNZ("%0", "%l1") : : "r"(n) : : again);
  return s;
}
/* More values than there are registers. */
__attribute__((noinline)) long many(long *v) {
  long a = v[0], b = v[1], c = v[2], d = v[3], e = v[4], f = v[5], g = v[6], h = v[7], i = v[8], j = v[9],
       k = v[10], l = v[11], m = v[12], n = v[13], o = v[14], p = v[15], q = v[16], r = v[17], s = v[18],
       t = v[19], u = v[20], w = v[21], x = v[22], y = v[23], z = v[24], aa = v[25], bb = v[26], cc = v[27];
  __asm__ goto(JNZ("%0", "%l1") : : "r"(cc) : "memory" : out);
  v[0] = z;
  __asm__ goto(JNZ("%0", "%l2") "\n\t" JNZ("%1", "%l2") : : "r"(a), "r"(z) : : out);
  a++;
out:
  return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j + 11 * k + 12 * l + 13 * m +
         14 * n + 15 * o + 16 * p + 17 * q + 18 * r + 19 * s + 20 * t + 21 * u + 22 * w + 23 * x + 24 * y +
         25 * z + 26 * aa + 27 * bb + 28 * cc;
}
/* Values that differ from edge to edge. */
__attribute__((noinline)) int phis(long a, int x, int y) {
  int r = x;
  __asm__ goto(JNZ("%0", "%l1") : : "r"(a) : : yes);
  r = y * 3;
yes:
  return r ^ 5;
}
/* A block far away. */
#define X4(a) a a a a
#define X256(a) X4(X4(X4(X4(a))))
__attribute__((noinline)) int far(long a, volatile int *p) {
  __asm__ goto(JNZ("%0", "%l1") : : "r"(a) : : yes);
  X256(X4(*p += 1; *p ^= 3;))
  return *p;
yes:
  return -1;
}
int main(void) {
  long v[28];
  int p[2] = {1, 2}, sum = 0;
  for (int i = 0; i < 28; i++) v[i] = i * i % 13;
  print(test(0));
  print(test(1));
  print(test((long)(1UL << 31)));
  print(keys(3));
  print(three(0, 0, p));
  print(three(1, 0, p));
  print(three(0, 1, p));
  print(three(1, 1, p));
  print(same(0));
  print(same(4));
  print(loop(10));
  print(loop(1));
  print(many(v));
  v[27] = 0;
  print(many(v));
  v[24] = v[0] = v[27] = 0;
  print(many(v));
  print(phis(0, 1, 2));
  print(phis(9, 1, 2));
  p[0] = 0;
  print(far(0, p));
  print(far(1, p));
  for (struct entry *e = __start_ag_tab; e < __stop_ag_tab; e++)
    sum += (char *)&e->to + e->to != (char *)&e->at + e->at;
  print(sum == __stop_ag_tab - __start_ag_tab && sum >= 2);
  return 0;
}
