/* The program around the two sides of vectors16.c and of vectors8.c,
   without C library: each value checked printed in hexadecimal. On
   AArch64 it is a static executable of its own, with its entry and the
   memory functions. */

#ifdef __aarch64__
static long sys(long n, long a, long b, long c) {
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}
#define sys_write(fd, p, n) sys(64, fd, (long)(p), n)

void *memcpy(void *d, const void *s, unsigned long n) {
    for (unsigned long i = 0; i < n; i++)
        ((volatile char *)d)[i] = ((const char *)s)[i];
    return d;
}

void *memset(void *d, int c, unsigned long n) {
    for (unsigned long i = 0; i < n; i++)
        ((volatile char *)d)[i] = (char)c;
    return d;
}
#else
long write(int, const void *, unsigned long);
#define sys_write(fd, p, n) write(fd, p, n)
#endif

void a_run(long long);
void b_run(long long);

void check(unsigned long long v) {
    char s[17];
    for (int i = 15; i >= 0; i--) {
        s[i] = "0123456789abcdef"[v & 15];
        v >>= 4;
    }
    s[16] = '\n';
    sys_write(1, s, 17);
}

int main(void) {
    for (long long k = -2; k <= 3; k++) {
        a_run(k);
        b_run(k);
    }
    return 0;
}

#ifdef __aarch64__
void _start(void) {
    sys(93, main(), 0, 0);
    __builtin_unreachable();
}
#endif
