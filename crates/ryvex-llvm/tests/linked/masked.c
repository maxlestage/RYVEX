// Loops whose conditions the vectorizer of clang turns into loads and
// stores under a mask (`@llvm.masked.load`, `@llvm.masked.store`, and with
// AVX-512 `@llvm.masked.gather`, `@llvm.masked.scatter`,
// `@llvm.masked.compressstore`, `@llvm.masked.expandload`): with -mavx2 or
// -march=x86-64-v4 at -O2 and -O3. The arrays end at a page that may not be
// read or written: a lane left out of the mask whose address is past their
// end must not be touched.

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// `n` bytes that end where a page that may not be touched begins.
static void *before_guard(size_t n) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t pages = (n + page - 1) / page;
    char *p = mmap(0, (pages + 1) * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 0;
    mprotect(p + pages * page, page, PROT_NONE);
    return p + pages * page - n;
}

// The elements of `b` below `m` alone: the lanes from `m` on are past the
// end of `b`.
__attribute__((noinline)) static long sum_below(const long *b, int n, int m) {
    long s = 0;
    for (int i = 0; i < n; i++)
        if (i < m) s += b[i];
    return s;
}

__attribute__((noinline)) static void store_below(int *a, int n, int m) {
    for (int i = 0; i < n; i++)
        if (i < m) a[i] = i * 3 + 1;
}

__attribute__((noinline)) static void conditional_add(float *a, const float *b, const int *c, int n) {
    for (int i = 0; i < n; i++)
        if (c[i]) a[i] = b[i] + a[i] * 2.0f;
}

__attribute__((noinline)) static double conditional_doubles(const double *x, const double *y, int n) {
    double s = 0;
    for (int i = 0; i < n; i++)
        if (x[i] > 0.5) s += y[i];
    return s;
}

__attribute__((noinline)) static int gather_sum(const int *a, const int *idx, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += a[idx[i]];
    return s;
}

__attribute__((noinline)) static void conditional_gather(int *out, const int *a, const int *idx, const int *c,
                                                         int n) {
    for (int i = 0; i < n; i++)
        if (c[i]) out[i] = a[idx[i]];
}

__attribute__((noinline)) static void scatter(int *out, const int *idx, int n) {
    for (int i = 0; i < n; i++) out[idx[i]] = i * 7;
}

__attribute__((noinline)) static int compress(int *out, const int *a, int n) {
    int k = 0;
    for (int i = 0; i < n; i++)
        if (a[i] > 0) out[k++] = a[i];
    return k;
}

__attribute__((noinline)) static void expand(int *out, const int *a, const int *c, int n) {
    int k = 0;
    for (int i = 0; i < n; i++)
        if (c[i]) out[i] = a[k++];
}

__attribute__((noinline)) static void bytes_below(unsigned char *a, int n, int m) {
    for (int i = 0; i < n; i++)
        if (i < m) a[i] = (unsigned char)(a[i] * 5 + 3);
}

__attribute__((noinline)) static long long wide_below(const long long *b, int n, int m) {
    long long s = 0;
    for (int i = 0; i < n; i++)
        if (i < m) s ^= b[i] * (i + 1);
    return s;
}

static unsigned hash(const void *p, size_t n) {
    const unsigned char *b = p;
    unsigned h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 16777619u;
    return h;
}

int main(void) {
    for (int m = 0; m <= 37; m += 1) {
        long *b = before_guard(m * sizeof(long));
        int *a = before_guard(m * sizeof(int));
        unsigned char *u = before_guard(m);
        long long *w = before_guard(m * sizeof(long long));
        if (!b || !a || !u || !w) return 1;
        for (int i = 0; i < m; i++) {
            b[i] = (long)i * i - 50;
            u[i] = (unsigned char)(i * 11);
            w[i] = (long long)i * 0x123456789LL;
        }
        store_below(a, m + 21, m);
        bytes_below(u, m + 40, m);
        long s = sum_below(b, m + 13, m);
        long long x = wide_below(w, m + 9, m);
        printf("%d: %ld %08x %08x %lld\n", m, s, hash(a, m * sizeof(int)), hash(u, m), x);
    }

    enum { N = 203 };
    static float fa[N], fb[N];
    static int c[N], idx[N], ia[N], out[N];
    static double dx[N], dy[N];
    for (int i = 0; i < N; i++) {
        fa[i] = (float)i / 4;
        fb[i] = (float)(N - i) / 8;
        c[i] = (i * 7 + 3) % 5 < 2;
        idx[i] = (i * 37 + 11) % N;
        ia[i] = (i % 9) - 4;
        dx[i] = (double)((i * 13) % 17) / 16;
        dy[i] = i * 1.5;
    }
    conditional_add(fa, fb, c, N);
    printf("conditional_add %08x\n", hash(fa, sizeof fa));
    printf("conditional_doubles %g\n", conditional_doubles(dx, dy, N));
    printf("gather_sum %d\n", gather_sum(ia, idx, N));
    memset(out, 0, sizeof out);
    conditional_gather(out, ia, idx, c, N);
    printf("conditional_gather %08x\n", hash(out, sizeof out));
    memset(out, 0, sizeof out);
    scatter(out, idx, N);
    printf("scatter %08x\n", hash(out, sizeof out));
    memset(out, 0, sizeof out);
    int k = compress(out, ia, N);
    printf("compress %d %08x\n", k, hash(out, sizeof out));
    memset(out, 0, sizeof out);
    expand(out, ia, c, N);
    printf("expand %08x\n", hash(out, sizeof out));

    // The source of an expansion that ends at the guard page.
    int *tail = before_guard(10 * sizeof(int));
    for (int i = 0; i < 10; i++) tail[i] = i + 100;
    int sel[N] = {0};
    for (int i = 0; i < 10; i++) sel[i * 19 + 5] = 1;
    memset(out, 0, sizeof out);
    expand(out, tail, sel, N);
    printf("expand at the end %08x\n", hash(out, sizeof out));
    return 0;
}
