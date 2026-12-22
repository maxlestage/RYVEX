/* Counters of loops read after them: by the block that follows the loop
   (`a[i & 3]`), and by what comes further, where another way brings another
   value. A counter of 32 bits is one of 64 in the loop, made narrow again
   before each of those readers. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

NOINLINE static long sum(const long *a, int n) {
    long s = 0;
    int i = 0;
    if (n) {
        for (i = 0; i != n; i++) s += a[i];
        s += a[i & 3];
    }
    return s + i;
}

NOINLINE static int last(const int *a, int n, int *out) {
    int i, s = 0;
    if (n > 0) {
        for (i = 0; i < n; i++) s += a[i];
        out[i & 1] = i * 3;
    } else {
        i = -1;
    }
    return s * 100 + i;
}

NOINLINE static int find(const char *s, int c) {
    int i = 0;
    if (s[0]) {
        while (s[i] && s[i] != c) i++;
        if (s[i & 7] == 'z') i += 2;
    }
    return i;
}

NOINLINE static unsigned twice(const unsigned short *a, unsigned n, unsigned *at) {
    unsigned i = 0, s = 0;
    if (n > 1) {
        do s += a[i++]; while (i < n);
        at[0] = i;
        at[1] = i ^ 5;
        s ^= i << 4;
    }
    return s + i;
}

int main(void) {
    long a[] = {21, 300, 4000, 50000, 7};
    int b[] = {1, 2, 3, 4}, o[2] = {0, 0};
    unsigned short h[] = {9, 8, 7, 6, 5};
    unsigned at[2] = {0, 0};
    show("sum", sum(a, 3) * 7 + sum(a, 0) + sum(a, 5));
    show("last", last(b, 4, o) * 10 + last(b, 0, o));
    show("out", o[0] * 100 + o[1]);
    show("find", find("abcdez", 'd') * 100 + find("abzdefgz", 'd') * 10 + find("", 'x'));
    show("twice", twice(h, 5, at) * 10 + twice(h, 1, at));
    show("at", at[0] * 100 + at[1]);
    flush();
    return 0;
}
