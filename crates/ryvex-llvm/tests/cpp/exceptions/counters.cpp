// Counters of loops around calls that throw: read by the handler (also as a
// number of 64 bits, to index an array), left by one loop to the next, and
// read after the loop on both ways out of a call that may throw.
#include <cstdio>

#define NOINLINE __attribute__((noinline))

static int calls;

NOINLINE static void may_throw(int i, int k) {
    calls++;
    if (i == k) throw i;
}

NOINLINE static int bound(int n) {
    if (n > 30) throw n;
    return n;
}

// The handler reads the counter as an `int` and as an index.
NOINLINE static long handled(const long *a, int n, int k) {
    long s = 0;
    int i = 0;
    try {
        for (i = 0; i < n; i++) {
            may_throw(i, k);
            s += a[i];
        }
    } catch (int e) {
        s += (i ^ 1000) + a[i] * e;
    }
    return s;
}

// The counter after the loop, given to what follows a call that returns.
NOINLINE static long kept(const long *a, int n, int k) {
    long s = 0;
    int i = 0, r = 5;
    do {
        s += a[i];
        i++;
    } while (i < n);
    try {
        if (k > 0) {
            may_throw(k, 3);
            r = i;
        }
    } catch (...) {
        r = -1;
    }
    return s + r;
}

// The end of the loop is what a call that may throw gives.
NOINLINE static long bounded(const long *a, int n) {
    long s = 0;
    try {
        int m = bound(n), i = 0;
        if (n & 1) s = 7;
        do s += a[i] * i;
        while (++i < m);
    } catch (int e) {
        s = -e;
    }
    return s;
}

// A handler inside the loop, a loop inside it that starts from the counter,
// and the counters of the two turns before.
NOINLINE static long nested(const long *a, int n, int k) {
    long s = 0;
    int p = 0, q = 1, last = -1;
    for (int i = 0; i < n; i++) {
        try {
            for (int j = i + 1; j < n; j++) {
                may_throw(j - i, k);
                s += a[j] - a[i];
                last = j;
            }
        } catch (int e) {
            s += last * 3 + e + a[p] - a[q];
        }
        q = p;
        p = i;
    }
    return s * 10 + last + p + q;
}

int main() {
    long a[32];
    for (int i = 0; i < 32; i++) a[i] = i * 3 + 1;
    std::printf("handled %ld %ld %ld\n", handled(a, 20, 7), handled(a, 20, 50), handled(a, 20, 0));
    std::printf("kept %ld %ld %ld\n", kept(a, 20, 0), kept(a, 20, 3), kept(a, 12, 1));
    std::printf("bounded %ld %ld %ld\n", bounded(a, 9), bounded(a, 4), bounded(a, 31));
    std::printf("nested %ld %ld %ld\n", nested(a, 9, 3), nested(a, 9, 99), nested(a, 1, 1));
    std::printf("calls %d\n", calls);
    return 0;
}
