/* Memory of the stack taken when the program runs, beside what makes a frame
   hard to address: slots aligned to 16 and 32 bytes, a frame larger than
   the offsets of the instructions, calls with many arguments on the stack
   (integers and floats) made after the allocations, alignments up to 4096
   bytes, values of every kind live across them, and the stack given back
   at the end of each scope. Needs no C library. */
#include "free.h"

__attribute__((noinline)) static long spread(long a, double b, long c, double d, long e, double f, long g, double h,
                                             long i, double j, long k, double l, long m, double n, long o, double p,
                                             long q, double r, long s, double t) {
    return a + c + e + g + i + k + m + o + q + s + (long)(b + d + f + h + j + l + n + p + r + t);
}

struct pair {
    long x;
    double y;
};

__attribute__((noinline)) static long by_value(struct pair p, struct pair q, int n) {
    long v[n];
    for (int i = 0; i < n; i++)
        v[i] = p.x * i + (long)q.y;
    return v[n - 1] + (long)p.y + q.x;
}

/* Slots aligned to 16 bytes (checked where the stack is: 8 bytes on ARMv7)
   and to 32, and a frame of more than 4 KiB, around an array whose length
   is known when the program runs. */
__attribute__((noinline)) static long aligned_slots(int n) {
    _Alignas(16) signed char a16[24];
    _Alignas(32) signed char a32[40];
    volatile signed char big[6000];
    long misaligned = (unsigned long)a16 % (sizeof(long) == 8 ? 16 : 8);
    for (int i = 0; i < 24; i++)
        a16[i] = (signed char)i;
    for (int i = 0; i < 40; i++)
        a32[i] = (signed char)(2 * i);
    big[0] = 1;
    big[5999] = 2;
    int v[n];
    for (int i = 0; i < n; i++)
        v[i] = i * 7;
    long s = 0;
    for (int i = 0; i < n; i++)
        s += v[i];
    double x = 1.5 * n;
    long call = spread(1, 0.5, 2, 0.25, 3, 0.125, 4, 1.0, 5, 2.0, 6, 3.0, 7, 4.0, 8, 5.0, 9, 6.0, 10, x);
    return s + misaligned * 1000 + a16[23] + a32[39] + big[0] + big[5999] + call;
}

/* Alignments up to a page, each checked, the memory written to its end. */
__attribute__((noinline)) static long alignments(int n) {
    long bad = 0, sum = 0;
    char *p16 = __builtin_alloca_with_align(n, 16 * 8);
    char *p64 = __builtin_alloca_with_align(n + 1, 64 * 8);
    char *p512 = __builtin_alloca_with_align(n + 3, 512 * 8);
    char *p4096 = __builtin_alloca_with_align(n + 5, 4096 * 8);
    bad += (unsigned long)p16 % 16 != 0;
    bad += (unsigned long)p64 % 64 != 0;
    bad += (unsigned long)p512 % 512 != 0;
    bad += (unsigned long)p4096 % 4096 != 0;
    for (int i = 0; i < n; i++)
        p16[i] = 1;
    for (int i = 0; i < n + 1; i++)
        p64[i] = 2;
    for (int i = 0; i < n + 3; i++)
        p512[i] = 3;
    for (int i = 0; i < n + 5; i++)
        p4096[i] = 4;
    for (int i = 0; i < n; i++)
        sum += p16[i] + p64[i] + p512[i] + p4096[i];
    sum += p64[n] + p512[n + 2] + p4096[n + 4];
    return bad * 100000 + sum;
}

/* alloca in a loop: kept until the function returns. */
__attribute__((noinline)) static long kept(int turns) {
    long *ptrs[16];
    for (int t = 0; t < turns; t++) {
        long *p = __builtin_alloca(sizeof(long) * (t + 1));
        for (int i = 0; i <= t; i++)
            p[i] = t * 10 + i;
        ptrs[t] = p;
    }
    long s = 0;
    for (int t = 0; t < turns; t++)
        s += ptrs[t][t] - ptrs[t][0];
    return s;
}

/* Floats and integers live across the allocations, and arrays of variable
   length in nested scopes, each scope giving its memory back. */
__attribute__((noinline)) static long nested(int n, double scale) {
    double f0 = scale, f1 = scale * 2, f2 = scale + 3, f3 = scale / 4;
    long total = 0;
    for (int i = 1; i <= n; i++) {
        double row[i];
        for (int j = 0; j < i; j++)
            row[j] = f0 * j + f1;
        {
            long inner[i + 2];
            for (int j = 0; j < i + 2; j++)
                inner[j] = (long)(row[j % i] * 10) + j;
            total += inner[i + 1];
            if (i % 5 == 0)
                continue;
        }
        total += (long)(row[i - 1] + f2 - f3);
    }
    struct pair p = {n, scale}, q = {3, 4.5};
    return total + by_value(p, q, n);
}

/* A deep recursion that takes a little each time: without the memory given
   back when a scope ends, the loop of `main` would need hundreds of
   megabytes. */
__attribute__((noinline)) static long down(int n) {
    if (n == 0)
        return 0;
    signed char here[n % 64 + 1];
    here[0] = (signed char)n;
    return here[0] + down(n - 1);
}

int main(void) {
    put_long(aligned_slots(5)), put_char(' '), put_long(aligned_slots(300)), put_char('\n');
    put_long(alignments(1)), put_char(' '), put_long(alignments(100)), put_char('\n');
    put_long(kept(16)), put_char('\n');
    put_long(nested(20, 0.5)), put_char(' '), put_long(nested(7, -3.25)), put_char('\n');
    long t = 0;
    for (int i = 0; i < 3000; i++) {
        signed char buf[(i % 700) * 64 + 1];
        buf[0] = (signed char)i;
        t += buf[0] + down(i % 100);
    }
    put_long(t), put_char('\n');
    flush();
    return (int)(t % 101);
}
