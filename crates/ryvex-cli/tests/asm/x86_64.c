/* Inline assembly on x86-64. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef unsigned long ul;
static int bad;
#define check(c) do { if (!(c)) { printf("line %d: %s\n", __LINE__, #c); bad++; } } while (0)

static inline int add(int a, int b) { __asm__("addl %1, %0" : "+r"(a) : "r"(b)); return a; }
static inline ul swap(ul x) { asm("bswapq %0" : "=r"(x) : "0"(x)); return x; }
static inline long sys3(long n, long a, long b, long c) {
    long r;
    asm volatile("syscall" : "=a"(r) : "0"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
static long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 asm("r10") = d;
    register long r8 asm("r8") = e;
    register long r9 asm("r9") = f;
    long r;
    asm volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                 : "rcx", "r11", "memory", "cc");
    return r;
}
static inline void cpuid(unsigned leaf, unsigned *r) {
    asm volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "0"(leaf), "2"(0));
}
static inline int cas(volatile int *p, int old, int new) {
    unsigned char ok;
    asm volatile("lock; cmpxchgl %3, %1\n\tsete %0" : "=q"(ok), "+m"(*p), "+a"(old) : "r"(new) : "memory", "cc");
    return ok;
}
static inline int xadd(int *p, int v) { asm volatile("lock xaddl %0, %1" : "+r"(v), "+m"(*p) : : "memory"); return v; }
static inline void mul(ul a, ul b, ul *lo, ul *hi) { asm("mulq %3" : "=a"(*lo), "=d"(*hi) : "%0"(a), "rm"(b)); }
static inline ul divide(ul hi, ul lo, ul d, ul *r) { ul q; asm("divq %4" : "=a"(q), "=d"(*r) : "0"(lo), "1"(hi), "rm"(d)); return q; }
static inline void addc(ul *h, ul *l, ul ah, ul al, ul bh, ul bl) {
    asm("addq %5,%q1\n\tadcq %3,%q0" : "=r"((ul)(*h)), "=&r"((ul)(*l)) : "%0"(ah), "rme"(bh), "%1"(al), "rme"(bl));
}
static int zero(int x) { int z; asm("testl %1, %1" : "=@ccz"(z) : "r"(x)); return z; }
static int below(unsigned a, unsigned b) { _Bool z; asm("cmpl %2, %1" : "=@ccb"(z) : "r"(a), "ri"(b)); return z; }
static size_t length(const char *s) {
    size_t n = 0;
    asm("1: cmpb $0, (%1,%0)\n\tje 2f\n\tinc %0\n\tjmp 1b\n2:" : "+r"(n) : "r"(s) : "cc", "memory");
    return n;
}
static void *copy(void *d, const void *s, size_t n) {
    void *r = d;
    asm volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
    return r;
}
static double root(double x) { double r; asm("sqrtsd %1, %0" : "=x"(r) : "xm"(x)); return r; }
static float addf(float a, float b) { asm("addss %1, %0" : "+x"(a) : "x"(b)); return a; }
struct pair { int a, b; };
static int named(struct pair *p, int k) {
    int r;
    asm("movl %c[off](%[p]), %[r]\n\timull %[k], %[r]" : [r] "=&r"(r) : [p] "r"(p), [k] "r"(k), [off] "i"(__builtin_offsetof(struct pair, b)));
    return r;
}
static int jump(int x) {
    asm goto("cmpl $7, %0\n\tje %l[seven]\n\tcmpl $8, %0\n\tje %l2" : : "r"(x) : "cc" : seven, eight);
    return 0;
seven:
    return 70;
eight:
    return 80;
}
static ul many(ul a, ul b, ul c, ul d, ul e, ul f, ul g) {
    ul h = a ^ g, i = b * 3, j = c * 5;
    asm("leaq (%0,%1), %0\n\tleaq (%0,%2), %0\n\tleaq (%0,%3), %0\n\tleaq (%0,%4), %0\n\tleaq (%0,%5), %0\n\tleaq (%0,%6),%0"
        : "+r"(a) : "r"(b), "r"(c), "r"(d), "r"(e), "r"(f), "r"(g));
    return a + h * 1000 + i * 7 + j * 11;
}
static ul saved(ul a) {
    ul t = a * 3 + 1, u = a * 5 + 2, w = a * 7 + 3;
    asm volatile("xorl %%ebx, %%ebx\n\txorl %%r12d, %%r12d\n\txorl %%r13d,%%r13d\n\txorl %%r14d,%%r14d\n\txorl %%r15d,%%r15d"
                 : : : "rbx", "r12", "r13", "r14", "r15");
    return t ^ u ^ w;
}
extern int puts(const char *);
static int callee(int x) { return x * 2 + 1; }
static int call(int x) {
    int r;
    asm volatile("call *%1" : "=a"(r) : "r"(callee), "D"(x) : "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "memory", "cc",
                 "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    return r;
}
static unsigned char bytes(unsigned x) {
    unsigned char lo, hi;
    asm("movb %b2, %0\n\tmovb %h2, %1" : "=&q"(lo), "=Q"(hi) : "Q"(x));
    return lo ^ hi;
}
static unsigned rot(unsigned x, int n) { asm("roll %b1, %0" : "+r"(x) : "cI"(n)); return x; }
static unsigned rot9(unsigned x) { asm("roll %1, %0" : "+r"(x) : "cI"(9)); return x; }
typedef int v4 __attribute__((vector_size(16)));
static v4 vadd(v4 a, v4 b) { asm("paddd %1, %0" : "+x"(a) : "xm"(b)); return a; }
static int loops(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        int v = i;
        asm("" : "+r"(v));
        s += v;
        asm volatile("" : : : "memory");
    }
    return s;
}
static void *stack(void) { register void *sp asm("rsp"); asm("" : "+r"(sp)); return sp; }
static ul tsc(void) { unsigned a, d; asm volatile("rdtsc" : "=a"(a), "=d"(d)); return (ul)d << 32 | a; }
static __int128 pairs(ul x) { __int128 r; asm("mulq %1" : "=A"(r) : "r"(x), "a"(x)); return r; }
static int both(int x) { asm("{addl $2, %0|add %0, 2}" : "+r"(x)); return x; }
static const char *text(void) { const char *p; asm("lea %1, %0" : "=r"(p) : "m"("abc"[1])); return p; }
static int global = 5;
/* Constants the language computes, an address in an array and a string among them, at every level. */
static int table[8] = {1, 2, 3, 4, 5, 6, 7, 8};
static struct { int a; long b[4]; } nested = {1, {2, 3, 4, 5}};
static int element(void) { int *p; asm("leaq %c1(%%rip), %0" : "=r"(p) : "i"(&table[2])); return *p; }
static long inside(void) { long *p; asm("leaq %c1(%%rip), %0" : "=r"(p) : "i"(nested.b + 2)); return *p; }
static const char *string(void) { const char *p; asm("leaq %c1(%%rip), %0" : "=r"(p) : "i"("string")); return p; }
static int folded(void) { int r; asm("movl %1, %0\n\taddl %2, %0" : "=r"(r) : "i"(2.5 > 2.0), "i"(3 && sizeof(long) == 8)); return r; }
/* Every register but the frame pointer and the stack pointer. */
static ul all(ul a, ul b, ul c, ul d) {
    ul x = a * 3, y = b * 5, z = c * 7;
    asm volatile("leaq (%0, %1, 2), %0\n\txorq %2, %0\n\taddq %3, %0\n\tnotq %1\n\taddq %4, %2\n\taddq %5, %1"
        : "+&r"(a), "+&r"(b), "+&r"(c) : "r"(d), "r"(x), "r"(y)
        : "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "cc");
    return a + b * 3 + c * 5 + d * 7 + x * 11 + z * 17;
}
/* Its only output is in memory, and it is not volatile. */
static int bump(int n) { int x = n; asm("addl $3, %0" : "+m"(x)); asm("incl %0" : "+m"(global)); return x; }
static int glob(void) { int r; asm("movl %1, %0\n\taddl $1, %1" : "=r"(r), "+m"(global)); return r; }
static int8_t narrow(int8_t x) { asm("negb %0" : "+q"(x)); return x; }
static ul aligned(void) { ul r; asm(".p2align 4\n1:\tleaq 1b(%%rip), %0" : "=r"(r)); return r & 15; }

int main(int argc, char **argv) {
    check(add(2, 3) == 5);
    check(swap(0x0102030405060708) == 0x0807060504030201);
    check(sys3(1, 1, (long)"hello\n", 6) == 6);
    long m = sys6(9, 0, 4096, 3, 0x22, -1, 0);
    check(m > 0); if (m > 0) { *(char *)m = 1; check(sys3(11, m, 4096, 0) == 0); }
    unsigned r[4]; cpuid(0, r); check(r[0] > 0);
    int x = 4; check(cas(&x, 4, 9) && x == 9 && !cas(&x, 4, 1) && x == 9);
    check(xadd(&x, 5) == 9 && x == 14);
    ul lo, hi; mul(~0ul, 10, &lo, &hi); check(hi == 9 && lo == -10ul);
    ul rem; check(divide(hi, lo, 10, &rem) == ~0ul && rem == 0);
    addc(&hi, &lo, 1, ~0ul, 2, 1); check(hi == 4 && lo == 0);
    check(zero(0) && !zero(argc)); check(below(1, 2) && !below(2, 2));
    check(length("four") == 4);
    char buf[16]; copy(buf, "copied", 7); check(!strcmp(buf, "copied"));
    check(root(16.0) == 4.0 && addf(1.5f, 2.f) == 3.5f);
    struct pair p = {3, 4}; check(named(&p, 5) == 20);
    check(jump(7) == 70 && jump(8) == 80 && jump(9) == 0);
    check(many(1, 2, 3, 4, 5, 6, 7) == 28 + 6000 + 42 + 165);
    check(saved(argc) == ((argc * 3 + 1) ^ (argc * 5 + 2) ^ (argc * 7 + 3)));
    check(call(20) == 41); check(bytes(0x1234) == (0x12 ^ 0x34));
    check(rot(0x80000001, 4) == 0x18); check(rot9(1) == 512);
    v4 v = vadd((v4){1, 2, 3, 4}, (v4){10, 20, 30, 40}); check(v[0] == 11 && v[3] == 44);
    check(loops(10) == 45);
    int local; check((ul)&local - (ul)stack() < 4096);
    check(tsc() != 0); check(pairs(1ul << 33) == (__int128)1 << 66); check(both(1) == 3);
    check(!strcmp(text(), "bc")); check(glob() == 5 && global == 6); check(bump(2) == 5 && global == 7); check(narrow(5) == -5); check(aligned() == 0);
    check(element() == 3 && inside() == 4 && !strcmp(string(), "string")); check(folded() == 2);
    check(all(1, 2, 3, 4) == ((5 ^ 3) + 4) + (~2ul + 10) * 3 + (3 + 3) * 5 + 28 + 33 + 21 * 17);
    printf("%d bad\n", bad);
    return bad;
}
