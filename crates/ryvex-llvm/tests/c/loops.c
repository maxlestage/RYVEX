/* Loops of every shape; at -O2 clang vectorizes some of them. */
#include "common.h"

int data[256];
short shorts[100];
unsigned char bytes[300];

__attribute__((noinline)) static long long sum(const int *a, int n) {
    long long s = 0;
    for (int i = 0; i < n; i++)
        s += a[i];
    return s;
}

__attribute__((noinline)) static void saxpy(int *y, const int *x, int a, int n) {
    for (int i = 0; i < n; i++)
        y[i] = a * x[i] + y[i];
}

__attribute__((noinline)) static int count_while(unsigned x) {
    int n = 0;
    while (x != 1) {
        x = x % 2 ? 3 * x + 1 : x / 2;
        n++;
    }
    return n;
}

__attribute__((noinline)) static int find(const int *a, int n, int key) {
    for (int i = 0; i < n; i++) {
        if (a[i] < 0)
            continue;
        if (a[i] == key)
            return i;
    }
    return -1;
}

__attribute__((noinline)) static int nested(int n) {
    int c = 0;
    for (int i = 0; i < n; i++)
        for (int j = i; j < n; j++) {
            if ((i ^ j) & 4)
                continue;
            if (i * j > 300)
                break;
            c += i + j;
        }
    return c;
}

__attribute__((noinline)) static int with_goto(int n) {
    int i = 0, s = 0;
again:
    s += i * i;
    if (++i < n)
        goto again;
    return s;
}

__attribute__((noinline)) static unsigned bytesum(const unsigned char *b, int n) {
    unsigned s = 0;
    for (int i = 0; i < n; i++)
        s += b[i] ^ (unsigned)i;
    return s;
}

__attribute__((noinline)) static int maxof(const short *a, int n) {
    int m = -100000;
    for (int i = 0; i < n; i++)
        m = a[i] > m ? a[i] : m;
    return m;
}

int main(void) {
    for (int i = 0; i < 256; i++)
        data[i] = (i * 37) % 101 - 20;
    for (int i = 0; i < 100; i++)
        shorts[i] = (short)((i * 7919) % 2001 - 1000);
    for (int i = 0; i < 300; i++)
        bytes[i] = (unsigned char)(i * 13 + 7);
    show("sum", sum(data, 256));
    saxpy(data, data, 3, 200);
    show("saxpy", sum(data, 256));
    show("collatz", count_while(27));
    show("find", find(data, 256, data[77]));
    show("nested", nested(40));
    show("goto", with_goto(50));
    show("bytes", bytesum(bytes, 300));
    show("max", maxof(shorts, 100));
    int k = 0;
    do {
        k += 3;
    } while (k < 100);
    show("do", k);
    return (int)(sum(data, 256) & 0x7f);
}
