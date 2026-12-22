/* What a loop leaves, read after it: the index of its last turn, the
   address of the last element, a test on the counter of the turn before.
   A compiler that computes such a value where it is read must read what
   the last turn had, not the counter moved on for a turn that never came.
   With them: counters carried from one turn to the next two, two loops
   that follow each other with one counter, a pointer stored at its own
   address, a switch on the highest values of an unsigned type and a
   constant rounded once. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

static int cells[8];
static int values[8] = {10, 11, 12, 13, 14, 15, 16, 17};
static char seen[8];
static long sums[8];

NOINLINE static int last_index(int *a, long n) {
    long i = 0;
    int last;
    do {
        last = (int)i;
        a[i] = 7;
        i++;
    } while (i < n);
    return last + 1;
}

NOINLINE static int last_value(int *a, char *b, long n) {
    long i = 0;
    int *p;
    do {
        p = &a[i];
        b[i] = 1;
        i++;
    } while (i < n);
    return *p;
}

NOINLINE static int last_below(int n, int m, int *a) {
    int x = 0;
    do {
        if (x < m) a[x] = 0;
        x++;
    } while (x < n);
    if (x - 1 < m) return 10;
    return 20;
}

NOINLINE static long last_added(long n) {
    long i = 0;
    int last;
    do {
        last = (int)i;
        sums[i & 7] += i;
        i++;
    } while (i < n);
    return last;
}

static int carried;

/* `p` and `q` are the counter of one and of two turns before. */
NOINLINE static long two_before(const long *a, int n) {
    long s = 0;
    int p = 1, q = 2;
    for (int i = 3; i < n; i++) {
        s += a[i] + 3 * a[p] + 5 * a[q];
        carried += p;
        q = p;
        p = i;
    }
    return s;
}

/* The second loop goes on from where the first stopped. */
NOINLINE static long one_after_the_other(int n, int m) {
    long s = 0;
    int i = 0;
    do {
        s += (long)i * 8;
        i++;
    } while (i < n);
    do {
        s += (long)i * i;
        i++;
    } while (i < m);
    return s;
}

/* A loop whose counter starts from that of the loop around it, plus one:
   both index an array. */
NOINLINE static long pairs_of(const long *a, int n) {
    long s = 0;
    int i, j = 0;
    for (i = 0; i < n; i++)
        for (j = i + 1; j < n; j++) s += a[j] * (i + 1) - a[i];
    return s * 100 + i + j;
}

/* The same around a counter that has no sign. */
NOINLINE static long two_signs(const long *a, int n, unsigned m) {
    long s = 0;
    for (int i = 0; i < n; i++)
        for (unsigned j = (unsigned)i + 1; j < m; j++) s += a[j] + a[i];
    return s;
}

/* The float of the last turn, not the one of the next, and its test. */
NOINLINE static long last_float(const long *a, int n, double limit) {
    double x = 0.5, kept;
    int i = 0, below;
    do {
        kept = x;
        below = x < limit;
        x = x + (double)a[i];
        i++;
    } while (i < n);
    if (below) return (long)(kept * 2) + 1000;
    return (long)(kept * 2);
}

/* Counters of 64 bits, two registers on a processor of 32. */
NOINLINE static long long last_wide(long long from, long long to, long long mid) {
    long long i = from, kept;
    int before;
    do {
        kept = i * 3;
        before = i < mid;
        i++;
    } while (i < to);
    return before ? kept : -kept;
}

/* Two tests of the last turn, of which one reads the counter. */
NOINLINE static int last_tests(const int *a, long n, long m, int k) {
    long i = 0;
    int near, low;
    do {
        near = i < m;
        low = (int)i & 5;
        k += a[i];
        i++;
    } while (i < n);
    if (near && k > 3) return low + 100;
    return low;
}

static void *own[8];

/* Each element holds its own address: the value stored is the base. */
NOINLINE static void fill(void **p, void **end) {
    do {
        *p = p;
        p++;
    } while (p != end);
}

NOINLINE static int high(unsigned long long x) {
    switch (x) {
    case 0x8000000000000000ull: return 2;
    case 0xffffffffffffffffull: return 3;
    case 0xfffffffffffffff0ull ... 0xfffffffffffffff7ull: return 4;
    case 7: return 5;
    default: return -1;
    }
}

/* A range of an unsigned type across 2^63. */
NOINLINE static int across(unsigned long long x) {
    switch (x) {
    case 0x7ffffffffffffff0ull ... 0x8000000000000010ull: return 1;
    case 5: return 2;
    case 0xfffffffffffffffeull ... 0xffffffffffffffffull: return 3;
    default: return 0;
    }
}

/* 2^60 + 2^36 + 1 is above the half between two `float`s; through a
   `double` it would be the half itself, rounded down to 2^60. */
static float rounded_once = (float)0x1000001000000001LL;
static float unsigned_once = (float)0xffffff8000000001ULL;

NOINLINE static float at_run_time(long long v) { return (float)v; }
NOINLINE static float unsigned_at_run_time(unsigned long long v) { return (float)v; }

int main(void) {
    long a[40];
    for (int i = 0; i < 40; i++) a[i] = i * 7 + 1;
    show("last index", last_index(cells, 5));
    show("last value", last_value(values, seen, 5));
    show("last below", last_below(5, 5, cells));
    show("last added", last_added(5));
    show("two before", two_before(a, 30));
    show("carried", carried);
    show("one after the other", one_after_the_other(3, 9));
    show("pairs", pairs_of(a, 9));
    show("two signs", two_signs(a, 5, 9));
    show("last float", last_float(a, 5, 60.0));
    show("last float above", last_float(a, 5, 46.0));
    show("last wide", (long)(last_wide(0xfffffffeLL, 0x100000003LL, 0x100000003LL) - 0x300000000LL));
    show("last wide after", (long)(last_wide(0xfffffffeLL, 0x100000003LL, 0x100000002LL) + 0x300000000LL));
    show("last tests", last_tests(values, 5, 5, 1) * 1000 + last_tests(values, 6, 5, 1));
    fill(own, own + 4);
    show("own", own[0] == (void *)&own[0] && own[3] == (void *)&own[3] && own[4] == 0);
    show("high", high(0x8000000000000000ull) * 1000 + high(~0ull) * 100 + high(0xfffffffffffffff3ull) * 10 + high(7));
    show("high default", high(0x7fffffffffffffffull));
    show("across", across(0x7ffffffffffffff0ull) * 1000 + across(0x8000000000000010ull) * 100 + across(5) * 10 + across(~0ull));
    show("across default", across(0x8000000000000011ull) + across(0x7fffffffffffffefull) + across(0));
    show("rounded once", rounded_once == at_run_time(0x1000001000000001LL) && rounded_once > 0x1p+60f);
    show("unsigned once", unsigned_once == unsigned_at_run_time(0xffffff8000000001ULL));
    flush();
    return 0;
}
