/* Inline assembly on i686. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static int bad;
#define check(c) do { if (!(c)) { printf("line %d: %s\n", __LINE__, #c); bad++; } } while (0)
typedef unsigned long long ull;
static inline int add(int a, int b) { asm("addl %1, %0" : "+r"(a) : "rm"(b)); return a; }
static long sys3(long n, long a, long b, long c) {
    long r;
    asm volatile("int $0x80" : "=a"(r) : "0"(n), "b"(a), "c"(b), "d"(c) : "memory");
    return r;
}
static inline void cpuid(unsigned leaf, unsigned *r) {
    asm volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "0"(leaf), "2"(0));
}
static ull mul(unsigned a, unsigned b) { ull r; asm("mull %2" : "=A"(r) : "a"(a), "rm"(b)); return r; }
static unsigned divide(ull n, unsigned d, unsigned *r) { unsigned q; asm("divl %3" : "=a"(q), "=d"(*r) : "A"(n), "rm"(d)); return q; }
static int cas(volatile int *p, int old, int new) {
    unsigned char ok;
    asm volatile("lock; cmpxchgl %3, %1\n\tsete %0" : "=q"(ok), "+m"(*p), "+a"(old) : "r"(new) : "memory", "cc");
    return ok;
}
static ull cas8(volatile ull *p, ull old, ull new) {
    asm volatile("lock cmpxchg8b %1" : "+A"(old), "+m"(*p) : "b"((unsigned)new), "c"((unsigned)(new >> 32)) : "memory", "cc");
    return old;
}
static void *copy(void *d, const void *s, size_t n) {
    void *r = d;
    asm volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
    return r;
}
static int byte(int x) { int r; asm("movzbl %b1, %0" : "=r"(r) : "q"(x)); return r; }
static int8_t neg(int8_t x) { asm("negb %0" : "+q"(x)); return x; }
static double root(double x) { double r; asm("sqrtsd %1, %0" : "=x"(r) : "xm"(x)); return r; }
static int saved(int a) {
    int t = a * 3 + 1, u = a * 5 + 2;
    asm volatile("xorl %%ebx, %%ebx\n\txorl %%esi, %%esi\n\txorl %%edi, %%edi" : : : "ebx", "esi", "edi");
    return t ^ u;
}
static int jump(int x) {
    asm goto("cmpl $7, %0; je %l1" : : "r"(x) : "cc" : seven);
    return 0;
seven:
    return 70;
}
static int global = 5;
/* Its only output is in memory, and it is not volatile. */
static int bump(int n) { int x = n; asm("addl $3, %0" : "+m"(x)); asm("incl %0" : "+m"(global)); return x; }
static int glob(void) { int r; asm("movl %1, %0\n\taddl $1, %1" : "=r"(r), "+m"(global)); return r; }
static int five(int a, int b, int c, int d, int *m) {
    asm("addl %1, %0\n\taddl %2, %0\n\taddl %3, %0\n\taddl %4, %0\n\taddl %0, %4" : "+r"(a) : "r"(b), "r"(c), "r"(d), "m"(*m) : "memory");
    return a;
}
int main(int argc, char **argv) {
    check(add(2, 3) == 5); check(sys3(4, 1, (long)"hello\n", 6) == 6);
    unsigned r[4], rem; cpuid(0, r); check(r[0] > 0);
    check(mul(~0u, 10) == ~0u * 10ull); check(divide(1000000000001ull, 1000, &rem) == 1000000000 && rem == 1);
    int x = 4; check(cas(&x, 4, 9) && x == 9 && !cas(&x, 4, 1));
    ull w = 5; check(cas8(&w, 5, 0x123456789abcull) == 5 && w == 0x123456789abcull);
    char buf[16]; copy(buf, "copied", 7); check(!strcmp(buf, "copied"));
    check(byte(0x1234) == 0x34); check(neg(5) == -5); check(root(16.0) == 4.0);
    check(saved(argc) == ((argc * 3 + 1) ^ (argc * 5 + 2)));
    check(jump(7) == 70 && !jump(8)); check(glob() == 5 && global == 6); check(bump(2) == 5 && global == 7);
    int m = 5; check(five(1, 2, 3, 4, &m) == 15 && m == 20);
    printf("%d bad\n", bad);
    return bad;
}
