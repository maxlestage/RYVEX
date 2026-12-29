/* Loops that choose by a part of the number of the turn, narrower than all
   they compute. */
#include <stdio.h>

#define N __attribute__((noinline))

N static int down(int n) {
    int m = -5;
    for (int i = n; i > 0; i--) {
        int x = (unsigned char)i ? 1 : i;
        if (x > m) m = x;
    }
    return m;
}
N static int up(int n) {
    int m = -5;
    for (int i = 0; i < n; i++) {
        int x = (unsigned char)i ? i : 77;
        if (x > m) m = x;
    }
    return m;
}
N static unsigned sum(int n) {
    unsigned s = 0;
    for (int i = 0; i < n; i++) s += (unsigned char)i ? 3 : 1000;
    return s;
}
N static unsigned sum16(int n) {
    unsigned s = 0;
    for (int i = 0; i < n; i++) s += (unsigned short)(i * 256) ? 3 : 1000;
    return s;
}
N static long long wide(int n) {
    long long s = 0;
    for (int i = 0; i < n; i++) s += (signed char)(i * 2) ? 5 : 1000;
    return s;
}
N static void fill(int *p, int n) {
    for (int i = 0; i < n; i++) p[i] = (unsigned char)i ? p[i] : -1;
}
N static int bytes(const unsigned char *p, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += p[i] ? 2 : 100;
    return s;
}
N static unsigned both(const unsigned short *p, int n) {
    unsigned s = 0;
    for (int i = 0; i < n; i++) s += ((unsigned char)i ? p[i] : 9) ^ ((unsigned char)p[i] ? 1 : 2);
    return s;
}

int main(void) {
    static int a[600];
    static unsigned char b[600];
    static unsigned short c[600];
    for (int i = 0; i < 600; i++) a[i] = i, b[i] = (unsigned char)(i % 7), c[i] = (unsigned short)(i * 128);
    unsigned h = 0;
    for (int n = 0; n < 600; n += n < 40 ? 1 : 53) {
        fill(a, n);
        h = h * 31 + (unsigned)down(n);
        h = h * 31 + (unsigned)up(n);
        h = h * 31 + sum(n);
        h = h * 31 + sum16(n);
        h = h * 31 + (unsigned)wide(n);
        h = h * 31 + (unsigned)bytes(b, n);
        h = h * 31 + both(c, n);
    }
    printf("%d %d %d\n", a[0], a[255], a[256]);
    printf("%d %d %u %u %lld %u\n", down(512), up(300), sum(600), sum16(600), wide(600), h);
    return h != 4078108574u;
}
