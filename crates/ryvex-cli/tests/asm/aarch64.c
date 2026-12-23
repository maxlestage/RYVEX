/* Inline assembly on AArch64. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef unsigned long ul;
static int bad;
#define check(c) do { if (!(c)) { printf("line %d: %s\n", __LINE__, #c); bad++; } } while (0)

static inline int add(int a, int b) { int r; __asm__("add %w0, %w1, %w2" : "=r"(r) : "r"(a), "Ir"(b)); return r; }
static long sys(long n, long a, long b, long c) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ __volatile__("svc 0" : "=r"(x0) : "r"(x8), "0"(x0), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}
static inline int cas(volatile int *p, int old, int new) {
    int got, fail;
    __asm__ volatile("1:\tldaxr %w0, %2\n\tcmp %w0, %w3\n\tb.ne 2f\n\tstlxr %w1, %w4, %2\n\tcbnz %w1, 1b\n2:"
                     : "=&r"(got), "=&r"(fail), "+Q"(*p) : "r"(old), "r"(new) : "cc", "memory");
    return got;
}
static inline ul umulh(ul a, ul b) { ul r; asm("umulh %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); return r; }
static inline void addc(ul *h, ul *l, ul ah, ul al, ul bh, ul bl) {
    asm("adds %1, %x4, %5\n\tadc %0, %x2, %x3" : "=r"(*h), "=&r"(*l) : "rZ"(ah), "rZ"(bh), "%r"(al), "rI"(bl) : "cc");
}
static int zero(int x) { int z; asm("cmp %w1, #0" : "=@cceq"(z) : "r"(x)); return z; }
static void barrier(void) { asm volatile("dmb ish" : : : "memory"); }
static ul tls(void) { ul r; asm("mrs %0, tpidr_el0" : "=r"(r)); return r; }
static double root(double x) { double r; asm("fsqrt %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static float addf(float a, float b) { asm("fadd %s0, %s0, %s1" : "+w"(a) : "w"(b)); return a; }
typedef int v4 __attribute__((vector_size(16)));
static v4 vadd(v4 a, v4 b) { v4 r; asm("add %0.4s, %1.4s, %2.4s" : "=w"(r) : "w"(a), "w"(b)); return r; }
static int count(unsigned x) { int r; float t; asm("fmov %s1, %w2\n\tcnt %1.8b, %1.8b\n\taddv %b1, %1.8b\n\tfmov %w0, %s1" : "=r"(r), "=w"(t) : "r"(x)); return r; }
static size_t length(const char *s) {
    const char *p = s; int c;
    asm("1: ldrb %w1, [%0], #1\n\tcbnz %w1, 1b" : "+r"(p), "=&r"(c) : : "memory");
    return p - s - 1;
}
static int jump(int x) {
    asm goto("cmp %w0, #7\n\tb.eq %l[seven]\n\tcbz %w0, %l2" : : "r"(x) : "cc" : seven, nought);
    return 0;
seven:
    return 70;
nought:
    return 80;
}
static ul saved(ul a) {
    ul t = a * 3 + 1, u = a * 5 + 2; double d = a * 1.5;
    asm volatile("mov x19, 0\n mov x20, 0\n mov x21, 0\n mov x28, 0\n movi v8.2d, #0\n movi v15.2d, #0"
                 : : : "x19", "x20", "x21", "x28", "v8", "v15");
    return (t ^ u) + (ul)d;
}
static int callee(int x) { return x * 2 + 1; }
static int call(int x) {
    register int w0 asm("w0") = x;
    asm volatile("blr %1" : "+r"(w0) : "r"(callee) : "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
        "x13", "x14", "x15", "x16", "x17", "x18", "x30", "memory", "cc", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
        "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31");
    return w0;
}
static void *stack(void) { register void *sp asm("sp"); void *r; asm("mov %0, %1" : "=r"(r) : "r"(sp)); return r; }
static int global = 5;
static int table[8] = {1, 2, 3, 4, 5, 6, 7, 8};
/* Its only output is in memory, and it is not volatile. */
static int bump(int n) { int x = n; asm("str wzr, %0" : "=m"(x)); return x; }
static int glob(void) { int r; asm("ldr %w0, %1\n\tadd %w0, %w0, #1\n\tstr %w0, %1" : "=&r"(r), "+m"(global)); return r; }
static int scratch(int a, int b) {
    register int r16 asm("x16") = a, r17 asm("x17") = b;
    asm("add %w0, %w0, %w1\n\tsub %w1, %w0, %w1" : "+r"(r16), "+r"(r17));
    return r16 * 100 + r17;
}
static ul page(void) { ul r; asm("adrp %0, %1\n\tadd %0, %0, :lo12:%1" : "=r"(r) : "S"(&global)); return r; }
static int element(void) { int *p; asm("adrp %0, %1\n\tadd %0, %0, :lo12:%1" : "=r"(p) : "S"(&table[2])); return *p; }
static ul zeros(void) { ul r; asm("orr %0, %x1, %x1" : "=r"(r) : "rZ"(0)); return r; }
struct s { long a, b; };
static long second(struct s *p) { long r; asm("ldr %0, %1" : "=r"(r) : "m"(p->b)); return r; }

int main(int argc, char **argv) {
    check(add(2, 3) == 5 && add(argc, argc) == 2 * argc);
    check(sys(64, 1, (long)"hello\n", 6) == 6);
    int x = 4; check(cas(&x, 4, 9) == 4 && x == 9 && cas(&x, 4, 1) == 9 && x == 9);
    check(umulh(~0ul, 10) == 9);
    ul hi, lo; addc(&hi, &lo, 1, ~0ul, 2, 1); check(hi == 4 && lo == 0);
    addc(&hi, &lo, 0, 5, 0, 6); check(hi == 0 && lo == 11);
    check(zero(0) && !zero(argc)); barrier(); check(tls() != 0);
    check(root(16.0) == 4.0 && addf(1.5f, 2.f) == 3.5f);
    v4 v = vadd((v4){1, 2, 3, 4}, (v4){10, 20, 30, 40}); check(v[0] == 11 && v[3] == 44);
    check(count(0xf0f1) == 9); check(length("four") == 4);
    check(jump(7) == 70 && jump(0) == 80 && jump(9) == 0);
    check(saved(argc) == ((ul)(argc * 3 + 1) ^ (ul)(argc * 5 + 2)) + (ul)(argc * 1.5));
    check(call(20) == 41);
    int local; check((ul)&local - (ul)stack() < 4096);
    check(glob() == 6 && global == 6); check(bump(2) == 0); check(scratch(3, 4) == 703);
    check(page() == (ul)&global); check(element() == 3); check(zeros() == 0);
    struct s p = {1, 2}; check(second(&p) == 2);
    printf("%d bad\n", bad);
    return bad;
}
