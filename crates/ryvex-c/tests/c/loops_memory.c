/* Loops whose test reads memory at the address of the turn that ends
   while the counters and the pointers of the next one are ready: `do { x =
   *p; p++; } while (x != k)`. A processor that compares with memory (`cmp
   dword [p], 7`), or that makes the comparisons of `a && b` in a row
   where the branch is, must read `p` before the copies of the loop give it
   the address of the next turn. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

struct node {
    int key;
    struct node *next;
    short tag;
};

static int words[] = {5, 3, 7, 9, 0, 4, 0, 7, -1, 1, 100};
static long longs[] = {1, 2, 3, 4, 5, 6, 0};
static short shorts[] = {8, -2, 6, 7, 0, 3};
static const char text[] = "hello, world";
static double reals[] = {0.5, 1.5, -2.0, 7.0, 0.0};
static struct node nodes[] = {{1, nodes + 1, 5}, {2, nodes + 2, 6}, {7, nodes + 3, 7}, {9, 0, 8}};

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

NOINLINE static int find(const int *p) {
    int n = 0, x;
    do {
        x = *p;
        p++;
        n++;
    } while (x != 7);
    return n;
}

NOINLINE static long find_long(const long *p, long k) {
    long n = 0, x;
    do {
        x = p[n];
        n++;
    } while (x != k);
    return n;
}

NOINLINE static long until_zero(const int *p) {
    const int *q = p;
    while (*p++ != 0) {
    }
    return p - q;
}

NOINLINE static unsigned length(const char *s) {
    unsigned n = 0;
    while (s[n++] != 0) {
    }
    return n;
}

NOINLINE static int find_short(const short *p, int step) {
    int i = 0, x;
    do {
        x = p[i + 1];
        i += step;
    } while (x > 0);
    return i;
}

NOINLINE static int find_real(const double *p) {
    int n = 0;
    double x;
    do {
        x = *p++;
        n++;
    } while (x < 7.0);
    return n;
}

NOINLINE static int walk(const struct node *n) {
    int sum = 0, tag;
    do {
        tag = n->tag;
        sum = sum * 3 + n->key;
        n = n->next;
    } while (tag != 7);
    return sum + (n ? n->key * 1000 : 0);
}

/* Bits of memory, and the counter itself under the test. */
NOINLINE static int first_odd(const int *p, unsigned bit) {
    int i = 0, x, y;
    do {
        x = p[i];
        y = i;
        i++;
    } while (((x >> bit) & 1) == 0 && (y & 15) != 15);
    return i * 100 + x;
}

/* Comparisons in a row, some of the turn that ends. */
NOINLINE static int row(const int *p, int a, int b) {
    int i = 0, x;
    do {
        x = p[i];
        i++;
    } while (x != a && x != b && i < 9 && x != 100);
    return i * 1000 + x;
}

NOINLINE static int row_of_counters(int a, int b, int n) {
    int i = 0, j = n, k = 0, was;
    do {
        was = i;
        i += 2;
        j -= 1;
        k += j;
    } while ((signed char)was != a && was < b && j > 0 && k != 77);
    return i * 10000 + j * 100 + k;
}

NOINLINE static int either(const int *p, const int *q, int a) {
    int n = 0, x, y;
    do {
        x = *p++;
        y = *q;
        q += 2;
        n++;
    } while (x == a || y > a);
    return n * 100 + x * 10 + y;
}

/* The value of the turn before, still read by the test. */
NOINLINE static int descent(const int *p, int n) {
    int last = 1000, x, before, i = 0;
    do {
        x = p[i];
        before = last;
        last = x;
        i++;
    } while (x < before && i < n);
    return i * 10000 + before * 10 + last;
}

int main(void) {
    show("find", find(words));
    show("find long", find_long(longs, 4) * 10 + find_long(longs, 6));
    show("until zero", until_zero(words) * 10 + until_zero(words + 5));
    show("length", length(text) * 100 + length(text + 12));
    show("find short", find_short(shorts, 1) * 10 + find_short(shorts, 3));
    show("find real", find_real(reals));
    show("walk", walk(nodes));
    show("first odd", first_odd(words, 0) * 7 + first_odd(words, 1) * 5 + first_odd(words + 4, 3));
    show("row", row(words, 9, 4) * 3 + row(words, 4, 9) * 5 + row(words, 1, 2) * 7);
    show("row of counters", row_of_counters(6, 20, 9) * 3 + row_of_counters(1, 8, 30) * 5 + row_of_counters(1, 90, 4));
    show("either", either(words, words + 1, 5) * 3 + either(words, words + 2, 9));
    show("descent", descent(words, 9) * 3 + descent(words + 3, 6));
    flush();
    return 0;
}
