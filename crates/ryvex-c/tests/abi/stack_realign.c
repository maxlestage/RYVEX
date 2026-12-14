/* -mstackrealign on i686: a caller that leaves the stack aligned to 4
   bytes only at a call (as old i386 code may, or the callbacks of
   Android), the function of the other side that it calls, and a function
   that one calls in turn, which keeps a vector of SSE in its frame and
   moves it with movaps: aligned to 16 bytes, or a fault.

   Side A (clang): main, the caller that shifts the stack by 0, 4, 8 and
   12 bytes, and the function of vectors. The other side (ryvex-c, with the
   stack realigned): the function in between, with locals, a double among
   its arguments and an array of variable length, read back after the
   call. Without the realignment the vector is not aligned at the second
   call, and the program stops there. */

int sse_user(int x);
int in_between(int x, double y);

#ifdef SIDE_A
int printf(const char *, ...);
int fflush(void *);

typedef float v4 __attribute__((vector_size(16)));

/* Calls f(x, y) with esp `shift` bytes below a multiple of 16 at the call
   (the convention wants it on one). */
int call_shifted(int (*f)(int, double), int x, double y, int shift);
__asm__(".text\n"
        ".globl call_shifted\n"
        "call_shifted:\n"
        "  pushl %ebp\n"
        "  movl %esp, %ebp\n"
        "  andl $-16, %esp\n"
        "  subl 24(%ebp), %esp\n"
        "  subl $16, %esp\n"
        "  movl 12(%ebp), %eax\n"
        "  movl %eax, (%esp)\n"
        "  movl 16(%ebp), %eax\n"
        "  movl %eax, 4(%esp)\n"
        "  movl 20(%ebp), %eax\n"
        "  movl %eax, 8(%esp)\n"
        "  calll *8(%ebp)\n"
        "  movl %ebp, %esp\n"
        "  popl %ebp\n"
        "  retl\n");

__attribute__((noinline)) void keep(v4 *v) {
    __asm__ volatile("" : : "r"(v) : "memory");
}

/* A vector in the frame, which clang aligns to 16 and moves with movaps
   (it takes the stack as aligned at its entry). */
int sse_user(int x) {
    v4 v = {(float)x, (float)x, (float)x, (float)x};
    keep(&v);
    v = v + v;
    keep(&v);
    printf("sse_user(%d): vector at %u modulo 16\n", x, (unsigned)((unsigned long)&v % 16));
    fflush(0);
    return (int)v[0];
}

int main(void) {
    int sum = 0;
    for (int shift = 0; shift < 16; shift += 4) {
        int r = call_shifted(in_between, 10 + shift, 0.5 * shift, shift);
        printf("shift %d: %d\n", shift, r);
        fflush(0);
        sum += r;
    }
    printf("sum %d\n", sum);
    return 0;
}

#else

int in_between(int x, double y) {
    volatile double half = y / 2;
    int n = x % 7 + 1;
    int a[n];
    for (int i = 0; i < n; i++)
        a[i] = x + i;
    int r = sse_user(x);
    int s = 0;
    for (int i = 0; i < n; i++)
        s += a[i];
    return r + s + (int)(half * 4);
}

#endif
