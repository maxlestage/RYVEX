/* Arrays of a length known only when the program runs (in a loop, in a
   recursive function, beside alloca), and pointers written as integers. */
#include "common.h"

__attribute__((noinline)) static long triangle(int n) {
    long row[n];
    for (int i = 0; i < n; i++)
        row[i] = i == 0 ? 1 : row[i - 1] + i + 1;
    return row[n - 1];
}

__attribute__((noinline)) static long depth(int n, const long *above) {
    long here[n + 1];
    for (int i = 0; i <= n; i++)
        here[i] = (above ? above[i] : 0) + i * n;
    return n == 0 ? here[0] : here[n] + depth(n - 1, here);
}

__attribute__((noinline)) static unsigned long tag(void *p, int shift) { return (unsigned long)p >> shift; }

struct Matrix { int rows, cols; };

__attribute__((noinline)) static double trace(struct Matrix m, double seed) {
    double cells[m.rows][m.cols];
    for (int r = 0; r < m.rows; r++)
        for (int c = 0; c < m.cols; c++)
            cells[r][c] = seed * (r + 1) + c;
    double t = 0;
    for (int i = 0; i < m.rows && i < m.cols; i++)
        t += cells[i][i];
    return t;
}

int main(void) {
    long total = 0;
    for (int n = 1; n <= 2000; n++) {
        /* Each turn frees the array of the turn before. */
        char text[n % 97 + 1];
        memset(text, 'a' + n % 26, sizeof text);
        total += triangle(n % 50 + 1) + text[n % 97] + (long)sizeof text;
    }
    printf("%ld %ld\n", total, depth(40, 0));
    printf("%.2f %.2f\n", trace((struct Matrix){3, 4}, 1.5), trace((struct Matrix){7, 2}, -2));
    /* The low 32 bits of the first are what a target of 32 bits keeps; the
       last shift is by the width of a pointer less 4 bits, whatever it is. */
    void *slots[2] = {(void *)0xed000021646c726fUL, (void *)0x1000};
    printf("%lx %lx %lx\n", tag(slots[0], 8), tag(slots[1], 4), tag((void *)~0xfUL, (int)sizeof(long) * 8 - 4));
    return (int)(total % 100);
}
