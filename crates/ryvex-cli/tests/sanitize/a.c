#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
struct s { int a; long b; char tail[3]; };
struct f { int n; int more[1]; };
__attribute__((noinline)) int add(int a, int b) { return a + b; }
__attribute__((noinline)) long mul(long a, long b) { return a * b; }
__attribute__((noinline)) int sub(int a, int b) { return a - b; }
__attribute__((noinline)) int neg(int a) { return -a; }
__attribute__((noinline)) int shl(int a, int b) { return a << b; }
__attribute__((noinline)) unsigned shr(unsigned a, unsigned b) { return a >> b; }
__attribute__((noinline)) int at(int *t, int i) { int u[5] = {1, 2, 3, 4, 5}; return u[i] + t[0]; }
__attribute__((noinline)) char tail(struct s *p, int i) { return p->tail[i]; }
__attribute__((noinline)) int more(struct f *p, int i) { return p->more[i]; }
__attribute__((noinline)) int toint(double d) { return (int)d; }
__attribute__((noinline)) unsigned char touc(float d) { return (unsigned char)d; }
__attribute__((noinline)) int mis(int *p) { return *p; }
__attribute__((noinline)) void mis2(long *p) { *p = 5; }
__attribute__((noinline)) long *mis3(struct s *p) { return &p->b; }
__attribute__((noinline)) int vla(int n) { int a[n]; return sizeof a / 4; }
__attribute__((noinline)) int inc(int *p) { ++*p; (*p)++; return *p; }
__attribute__((noinline)) short sh(short *p) { (*p)++; return *p; }
__attribute__((noinline)) int ctz(unsigned x) { return __builtin_ctz(x) + __builtin_clzl(x); }
__attribute__((noinline)) char *ptr(char *p, unsigned long n) { return p + n; }
__attribute__((noinline)) _Bool boo(_Bool *p) { return *p; }
__attribute__((noinline)) int unr(int n) { if (n == 3) __builtin_unreachable(); return n; }
__attribute__((noinline)) int cmp(int a, long b) { a += b; a <<= 1; a *= 3; return a; }
int grid[3][4];
__attribute__((noinline)) int two(int i, int j) { return grid[i][j]; }
__attribute__((noinline)) int *end(int i) { static int t[4]; return &t[i]; }
int main(void) {
    volatile int r = 0;
    r += add(INT_MAX, 1); r += add(3, 4); r += (int)mul(LONG_MAX, 3); r = 0; r += sub(INT_MIN, 1); r = neg(INT_MIN);
    r = shl(1, 40); r = shl(1, -1); r = shl(-5, 2); r = shl(1, 31); r = (int)shr(1, 33);
    int t[2] = {0, 0}; r = at(t, 5); r = at(t, -1); r = at(t, 2);
    struct s x = {1, 2, "ab"}; r = tail(&x, 3); struct f *g = malloc(40); g->more[4] = 2; r = more(g, 4);
    r = toint(3e9); r = toint(-2147483648.5); r = toint(-1.0 / 0.0); r = touc(256.5f); r = touc(-0.5f);
    char b[32] = {0}; r = mis((int *)(b + 1)); mis2((long *)(b + 3));
    r = mis3((struct s *)(b + 2)) != 0; r = vla(4);
    r = vla(0);
    int m = INT_MAX - 1; r = inc(&m); short q = SHRT_MAX; r = sh(&q);
    r = ctz(0); r = ptr(b, -40UL) != 0; r = ptr(0, 8) != 0; b[0] = 7; r = boo((_Bool *)b);
    r = cmp(5, 9999999999); r = cmp(INT_MAX, 1);
    r = two(1, 4); r = two(3, 0); r = end(4) != 0; r = end(5) != 0;
    printf("done\n"); fflush(stdout);
    r = unr(3);
    return 0;
}
