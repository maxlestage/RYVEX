/* Arrays of a length known when the program runs and alloca: in loops
   (each turn gives back the memory of the one before), with continue and
   break, in two dimensions, through pointers to them, beside calls with
   arguments on the stack and many values live across the allocations.
   Needs no C library. */
#include "free.h"

__attribute__((noinline)) static long many(long a, long b, long c, long d, long e, long f, long g, long h, long i,
                                           long j, long k) {
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j + 11 * k;
}

__attribute__((noinline)) static long sum(int n) {
    long a[n];
    for (int i = 0; i < n; i++)
        a[i] = i * 3 - 7;
    long s = 0;
    for (int i = 0; i < n; i++)
        s += a[i];
    return s + (long)sizeof a;
}

__attribute__((noinline)) static long grid(int rows, int cols) {
    int m[rows][cols];
    for (int r = 0; r < rows; r++)
        for (int c = 0; c < cols; c++)
            m[r][c] = r * 100 + c;
    int (*p)[cols] = m;
    p += 2;
    p--;
    long t = (*p)[cols - 1] + (long)(p - m) + (long)sizeof m + (long)sizeof m[0] + (long)sizeof *p;
    for (int r = 0; r < rows; r++)
        t += m[r][r % cols];
    return t;
}

/* Values live across the allocations, and a call with arguments on the
   stack below them. */
__attribute__((noinline)) static long live(int n, long x) {
    long v0 = x + 1, v1 = x * 3, v2 = x ^ 5, v3 = x - 9, v4 = x * x, v5 = x + 77, v6 = x * 11, v7 = x - 1234;
    unsigned char *p = __builtin_alloca(n);
    for (int i = 0; i < n; i++)
        p[i] = (unsigned char)(i + x);
    long arr[n + 1];
    arr[n] = many(v0, v1, v2, v3, v4, v5, v6, v7, p[n - 1], n, x);
    char *q = __builtin_alloca_with_align(24, 512);
    long aligned = ((unsigned long)q % 64) == 0;
    q[0] = 3;
    return arr[n] + v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + aligned + q[0];
}

__attribute__((noinline)) static long depth(int n, const long *above) {
    long here[n + 1];
    for (int i = 0; i <= n; i++)
        here[i] = (above ? above[i] : 0) + i * n;
    return n == 0 ? here[0] : here[n] + depth(n - 1, here);
}

/* The memory of the stack the loop takes back at each turn: without it,
   these turns would need hundreds of megabytes. */
__attribute__((noinline)) static long turns(void) {
    long total = 0;
    for (int n = 1; n <= 200000; n++) {
        unsigned char buf[n % 4000 + 1];
        for (unsigned i = 0; i < sizeof buf; i += 512)
            buf[i] = (unsigned char)n;
        total += buf[0] + (long)sizeof buf;
        if (n % 3 == 0)
            continue;
        if (n == 199999)
            break;
    }
    int k = 0;
    while (k < 100000) {
        double d[k % 3000 + 2];
        d[0] = k;
        total += (long)d[0] % 7;
        k++;
    }
    return total;
}

static int counter;
static int next(void) { return ++counter; }

int main(void) {
    put_long(sum(1)), put_char(' '), put_long(sum(1000)), put_char('\n');
    put_long(grid(3, 4)), put_char(' '), put_long(grid(7, 5)), put_char('\n');
    put_long(live(10, 4)), put_char(' '), put_long(live(300, -2)), put_char('\n');
    put_long(depth(40, 0)), put_char('\n');
    put_long(turns()), put_char('\n');
    /* The length is evaluated once, where the type is. */
    int a[next() + 2];
    put_long((long)sizeof a), put_char(' '), put_long(counter), put_char(' ');
    put_long((long)sizeof(int[next()][3])), put_char(' '), put_long(counter), put_char('\n');
    flush();
    return (int)(sizeof a % 256);
}
