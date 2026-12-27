/* Inline assembly on RISC-V, of 64 and of 32 bits. */
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
int printf(const char *, ...);
typedef unsigned long ul;
static int bad;
#define check(c) do { if (!(c)) { printf("line %d: %s\n", __LINE__, #c); bad++; } } while (0)
#if __riscv_xlen == 64
#define W "d"
#define L "ld"
#define S "sd"
#else
#define W "w"
#define L "lw"
#define S "sw"
#endif

static inline int add(int a, int b) { int r; __asm__("add%i2 %0, %1, %2" : "=r"(r) : "r"(a), "rI"(b)); return r; }
/* As musl has it. */
static long sys(long n, long a, long b, long c) {
    register long a7 __asm__("a7") = n;
    register long a0 __asm__("a0") = a;
    register long a1 __asm__("a1") = b;
    register long a2 __asm__("a2") = c;
    __asm__ __volatile__("ecall\n\t" : "=r"(a0) : "r"(a7), "0"(a0), "r"(a1), "r"(a2) : "memory");
    return a0;
}
#ifdef ALONE
/* Without a C library: %d and %s. */
static int put_text(const char *s) { int n = 0; while (s[n]) n++; return sys(64, 1, (long)s, n); }
int printf(const char *f, ...) {
    va_list l;
    va_start(l, f);
    for (; *f; f++) {
        char s[16], *p = s + 15;
        *p = 0;
        if (*f != '%') { *--p = *f; put_text(p); }
        else if (*++f == 's') put_text(va_arg(l, char *));
        else { int n = va_arg(l, int); unsigned u = n < 0 ? -n : n; do *--p = '0' + u % 10; while (u /= 10); if (n < 0) *--p = '-'; put_text(p); }
    }
    va_end(l);
    return 0;
}
#endif
static inline int cas(volatile int *p, int t, int s) {
    int old, tmp;
    __asm__ __volatile__("\n1:\tlr.w.aqrl %0, (%2)\n\tbne %0, %3, 1f\n\tsc.w.aqrl %1, %4, (%2)\n\tbnez %1, 1b\n1:"
                         : "=&r"(old), "=&r"(tmp) : "r"(p), "r"((long)t), "r"((long)s) : "memory");
    return old;
}
struct pair { long a, b; int c; };
static int fetch(struct pair *p, int n) { int r; asm("amoadd.w.aqrl %0, %z2, %1" : "=r"(r), "+A"(p->c) : "rJ"(n)); return r; }
static long second(struct pair *p) { long r; asm(L " %0, %1" : "=r"(r) : "m"(p->b)); return r; }
static void clear(struct pair *p) { asm(S " %z1, %0" : "=m"(p->a) : "rJ"(0L)); }
static inline ul mulhu(ul a, ul b) { ul r; asm("mulhu %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); return r; }
static void barrier(void) { asm volatile("fence rw, rw" : : : "memory"); asm volatile("fence.i"); asm volatile("pause"); }
static ul thread(void) { ul r; asm("mv %0, tp" : "=r"(r)); return r; }
static ul thread2(void) { register ul tp asm("tp"); asm("" : "=r"(tp)); return tp; }
static double root(double x) { double r; asm("fsqrt.d %0, %1" : "=f"(r) : "f"(x)); return r; }
static float addf(float a, float b) { asm("fadd.s %0, %0, %1" : "+f"(a) : "f"(b)); return a; }
static size_t length(const char *s) {
    const char *p = s; int c;
    asm("1: lbu %1, 0(%0)\n\taddi %0, %0, 1\n\tbnez %1, 1b" : "+r"(p), "=&r"(c) : : "memory");
    return p - s - 1;
}
static int jump(int x) {
    asm goto("addi t0, %0, -7\n\tbeqz t0, %l[seven]\n\tbeqz %0, %l2" : : "r"(x) : "t0" : seven, nought);
    return 0;
seven:
    return 70;
nought:
    return 80;
}
static ul saved(ul a) {
    ul t = a * 3 + 1, u = a * 5 + 2; double d = a * 1.5;
    asm volatile("li s1, 0\n li s2, 0\n li s11, 0\n li t3, 0\n li t4, 0\n li t5, 0\n li t6, 0\n li ra, 0\n"
                 " fmv.w.x fs0, zero\n fmv.w.x fs11, zero\n fmv.w.x ft11, zero"
                 : : : "s1", "s2", "x27", "t3", "t4", "t5", "t6", "ra", "fs0", "f27", "ft11");
    return (t ^ u) + (ul)d;
}
/* s0 is a register as the others where it is not the frame pointer. */
__attribute__((noinline)) static ul frameless(ul a, ul b) {
#ifdef __OPTIMIZE__
    register ul s0 asm("s0") = a ^ b;
    ul t = a * 7 + b;
    asm volatile("addi %0, %0, 1" : "+r"(s0));
    ul u = s0;
    asm volatile("li s0, 0" : : : "s0");
    return u + t;
#else
    return (a ^ b) + 1 + a * 7 + b;
#endif
}
__attribute__((noinline)) static int callee(int x) { return x * 2 + 1; }
#define CALLED "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "memory", \
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "ft8", "ft9", "ft10", "ft11", \
    "fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7"
static int call(int x) {
    register int a0 asm("a0") = x;
    asm volatile("jalr %1" : "+r"(a0) : "r"(callee) : CALLED);
    return a0;
}
static int call_by_name(int x) {
    register int a0 asm("a0") = x;
    asm volatile("call callee_of_name" : "+r"(a0) : : CALLED);
    return a0;
}
int callee_of_name(int x) { return x * 3; }
static ul stack(void) { register ul sp asm("sp"); ul r; asm("mv %0, %1" : "=r"(r) : "r"(sp)); return r; }
int global = 5;
static int table[8] = {1, 2, 3, 4, 5, 6, 7, 8};
/* Its only output is in memory, and it is not volatile. */
static int bump(int n) { int x = n; asm("sw zero, %0" : "=m"(x)); return x; }
static int glob(void) { int r; asm("lw %0, %1\n\taddi %0, %0, 1\n\tsw %0, %1" : "=&r"(r), "+m"(global)); return r; }
static int scratch(int a, int b) {
    register int t5 asm("t5") = a, t6 asm("t6") = b;
    register int t3 asm("t3") = 1, t4 asm("t4") = 2;
    asm("add %0, %0, %1\n\tsub %1, %0, %1\n\taddi %2, %2, 6\n\tadd %3, %3, %2" : "+r"(t5), "+r"(t6), "+r"(t3), "+r"(t4));
    return t5 * 1000 + t6 * 100 + t3 * 10 + t4;
}
static ul named(void) { ul r; asm("lla %0, global" : "=r"(r)); return r; }
static ul loaded(void) { ul r; asm("la %0, global" : "=r"(r)); return r; }
static ul halves(void) { ul r; asm("1: auipc %0, %%pcrel_hi(%1)\n\taddi %0, %0, %%pcrel_lo(1b)" : "=r"(r) : "S"(&global)); return r; }
static int element(void) { int r; asm("1: auipc %0, %%pcrel_hi(%1)\n\tlw %0, %%pcrel_lo(1b)(%0)" : "=r"(r) : "i"(&table[2])); return r; }
static void put(int n) { asm("sw %0, global, t1" : : "r"(n) : "t1", "memory"); }
/* Registers of the instructions of 16 bits. */
static long compressed(long a, long b) {
    asm(".option push\n.option rvc\n\tc.sub %0, %1\n\tc.addi %0, 3\n\tc.xor %0, %1\n.option pop" : "+cr"(a) : "cr"(b));
    return a;
}
static ul number(void) { ul r; asm("li %0, %1" : "=r"(r) : "i"(0x12345678)); return r; }
static int encoded(int a, int b) { int r; asm(".insn r 0x33, 0, 0, %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); return r; }
static int raw(int a) { register int a0 asm("a0") = a; asm(".word 0x00150513" : "+r"(a0)); return a0; }
static ul bits(ul a, ul b) {
    ul r;
    asm(".option push\n\t.option arch, +zbb\n\tandn %0, %1, %2\n\t.option pop" : "=r"(r) : "r"(a), "r"(b));
    return r;
}
static int narrow(int x) { unsigned char c; short s; asm("li %0, -1\n\tli %1, -2" : "=&r"(c), "=r"(s)); return x + c + s; }
static unsigned flags(void) {
    unsigned r;
    asm volatile("csrw fflags, zero\n\tfdiv.d %1, %2, %3\n\tcsrr %0, fflags" : "=r"(r), "=&f"((double){0}) : "f"(1.0), "f"(0.0));
    asm volatile("csrwi fcsr, 0");
    return r;
}
static long many(long a) {
    long r[10];
    asm("addi %0, %10, 0\n\taddi %1, %10, 1\n\taddi %2, %10, 2\n\taddi %3, %10, 3\n\taddi %4, %10, 4\n\taddi %5, %10, 5\n\t"
        "addi %6, %10, 6\n\taddi %7, %10, 7\n\taddi %8, %10, 8\n\taddi %9, %10, 9"
        : "=&r"(r[0]), "=&r"(r[1]), "=&r"(r[2]), "=&r"(r[3]), "=&r"(r[4]), "=&r"(r[5]), "=&r"(r[6]), "=&r"(r[7]), "=&r"(r[8]), "=&r"(r[9])
        : "r"(a));
    long s = 0;
    for (int i = 0; i < 10; i++) s = s * 3 + r[i];
    return s;
}
/* A table of jumps after a statement of 16 bits. */
__attribute__((noinline)) static int cases(int n) {
    asm volatile(".option push\n.option rvc\n\tc.nop\n.option pop");
    switch (n) {
    case 0: return callee(5); case 1: return 17; case 2: return callee(9); case 3: return 23; case 4: return n * 31;
    case 5: return callee(n); case 6: return 41; case 7: return 1000; default: return -1;
    }
}

static ul aligned(void) { ul r; asm(".balign 64\n1:\tlla %0, 1b" : "=r"(r)); return r; }

int main(int argc, char **argv) {
    check(add(2, 3) == 5 && add(argc, argc) == 2 * argc && add(argc, -2048) == argc - 2048);
    int x = 4; check(cas(&x, 4, 9) == 4 && x == 9 && cas(&x, 4, 1) == 9 && x == 9);
    x = -4; check(cas(&x, -4, -9) == -4 && x == -9);
    struct pair p = {1, 2, 30}; check(second(&p) == 2 && fetch(&p, argc) == 30 && fetch(&p, 0) == 30 + argc);
    clear(&p); check(p.a == 0 && p.b == 2);
    check(mulhu(~0ul, 10) == 9); barrier(); check(thread() == thread2());
    check(root(16.0) == 4.0 && addf(1.5f, 2.f) == 3.5f); check(length("four") == 4);
    check(jump(7) == 70 && jump(0) == 80 && jump(9) == 0);
    check(saved(argc) == ((ul)(argc * 3 + 1) ^ (ul)(argc * 5 + 2)) + (ul)(argc * 1.5));
    ul kept = argc * 9;
    check(frameless(argc, 4) + kept == (ul)((argc ^ 4) + 1 + argc * 7 + 4 + argc * 9));
    check(call(20) == 41); check(call_by_name(argc) == 3 * argc);
    int local; check((ul)&local - stack() < 4096);
    check(glob() == 6 && global == 6); check(bump(2) == 0); check(scratch(3, 4) == 7379);
    check(named() == (ul)&global && loaded() == (ul)&global && halves() == (ul)&global); check(element() == 3);
    put(77); check(global == 77);
    check(compressed(40, 5) == ((40 - 5 + 3) ^ 5)); check(number() == 0x12345678);
    check(encoded(argc, 4) == argc + 4); check(raw(argc) == argc + 1);
    if (argc > 100) bits(1, 2);
    check(narrow(1) == 254); check(flags() == 8);
    check(aligned() % 64 == 0);
    long s = 0; for (int i = 0; i < 10; i++) s = s * 3 + argc + i;
    check(many(argc) == s);
    check(cases(0) == 11 && cases(1) == 17 && cases(4) == 124 && cases(7) == 1000 && cases(argc + 7) == -1);
    check(sys(64, 1, (long)"", 0) == 0 && sys(-1, 0, 0, 0) == -38);
    printf("%d bad\n", bad);
    return bad;
}
