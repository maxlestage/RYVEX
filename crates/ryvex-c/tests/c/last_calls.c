// The calls that end a function: jumps where nothing of its frame is read by
// what they call, calls elsewhere.
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

struct big { long v[6]; };
struct two { long a; double b; };

static int *kept;
static jmp_buf back;
static int depth;

NOINLINE static int read_at(int *p) { return *p * 3; }
NOINLINE static int read_kept(int x) { return kept ? *kept + x : x; }
NOINLINE static long sum(long a, long b, long c, long d, long e, long f, long g, long h)
{
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h;
}
NOINLINE static long of_big(struct big b) { return b.v[0] - b.v[5]; }
NOINLINE static struct big make(long x) { struct big b = {{x, x + 1, x + 2, x + 3, x + 4, x + 5}}; return b; }
NOINLINE static struct two pair(long x) { struct two t = {x, x / 2.0}; return t; }
NOINLINE static double real(double x, float y) { return x * y; }

// Not jumps: an address of the frame given, kept, or behind another.
NOINLINE static int given(int x) { int k = x + 1; return read_at(&k); }
NOINLINE static int stays(int x) { int k = x + 1; kept = &k; return read_kept(x); }
NOINLINE static int copied(int x)
{
    int a[8] = {0};
    int *p = memset(a, 1, sizeof a);
    a[3] = x;
    return read_at(p + 3);
}
NOINLINE static int within(int x)
{
    struct { int *p; int k; } s = {0};
    s.k = x;
    s.p = &s.k;
    kept = s.p;
    return read_kept(1);
}
NOINLINE static int moved(int n) { int *a = __builtin_alloca(n * sizeof(int)); a[n - 1] = n; return read_at(&a[n - 1]); }
NOINLINE static int variable(int n) { int a[n]; a[0] = n; kept = a; return read_kept(n); }
NOINLINE static long on_stack(long x) { return sum(x, 1, 2, 3, 4, 5, 6, x); }
NOINLINE static long by_value(long x) { return of_big(make(x)); }

// Jumps, or may be: with values in the registers that a function saves, a
// frame that nobody reads, results of each kind.
NOINLINE static int buffer(int x)
{
    char t[32];
    memset(t, x, sizeof t);
    return read_kept(t[7]);
}
NOINLINE static struct big same(long x) { return make(x + 1); }
NOINLINE static struct two same_pair(long x) { return pair(x * 2); }
NOINLINE static double same_real(double x) { return real(x, 1.5f); }
NOINLINE static int through(int (*f)(int), int x, int y) { int t = f(x); return f(t + y); }
NOINLINE static void none(int x) { if (x > 2) printf("none %d\n", x); else puts("none"); }
NOINLINE static signed char narrow(int x) { return read_kept(x); }
NOINLINE static unsigned char unsigned_narrow(int x) { return read_kept(x); }
NOINLINE static _Bool truth(int x) { return read_kept(x); }
NOINLINE static long wider(int x) { return read_kept(x); }

NOINLINE static int with_list(const char *f, va_list ap) { return vprintf(f, ap); }
NOINLINE static int print(const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int n = with_list(f, ap);
    va_end(ap);
    return n;
}
NOINLINE static int jump_back(int x) { longjmp(back, x); }
NOINLINE static int returns_twice(int x)
{
    volatile int seen = 0;
    int n = setjmp(back);
    if (n > 3)
        return read_kept(n + seen);
    seen = seen + 1;
    return jump_back(n + x);
}

NOINLINE static int odd(int n);
NOINLINE static int even(int n) { depth++; return n ? odd(n - 1) : 1; }
NOINLINE static int odd(int n) { depth++; return n ? even(n - 1) : 0; }
NOINLINE static int choose(int k, int x)
{
    switch (k) {
    case 0: return given(x);
    case 1: return stays(x);
    case 2: return buffer(x);
    case 3: return odd(x);
    default: return through(even, x, k);
    }
}

int main(void)
{
    static int number = 11;
    kept = &number;
    printf("%d %d %d %d %d %d\n", given(4), stays(5), copied(6), within(7), moved(8), variable(9));
    kept = &number;
    printf("%ld %ld %d\n", on_stack(10), by_value(11), buffer(12));
    struct big b = same(13);
    struct two t = same_pair(14);
    printf("%ld %ld %ld %g %g\n", b.v[0], b.v[5], t.a, t.b, same_real(2.5));
    printf("%d %d %d\n", through(even, 5, 6), through(read_kept, 1, 2), even(1000));
    none(1);
    none(3);
    printf("%d %d %d %ld\n", narrow(240), unsigned_narrow(250), truth(-11), wider(-20));
    printf("%d\n", print("%s %d %g\n", "list", 15, 1.25));
    printf("%d\n", returns_twice(2));
    for (int k = 0; k < 6; k++) {
        kept = &number;
        printf("%d ", choose(k, 6));
    }
    printf("%d\n", depth);
    return 0;
}
