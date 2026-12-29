// Functions that return early in the common case, whose rest is a function
// of its own at -O2: what it reads of the head, what both compute, returns
// of every kind, and the calls that end it.
extern int printf(const char *, ...);

#define KEEP __attribute__((noinline))

static int calls;
static long seen[8];

KEEP static long note(long v) {
    seen[calls++ & 7] = v;
    return v + calls;
}

KEEP static void sink(int *p, int n) {
    for (int k = 0; k < n; k++) p[k] = k * n;
}

// The parameters in another order, and one computed in the head.
KEEP long ordered(long a, long b, long c, long d) {
    long s = a * 3 + d;
    if (a > 100) return s;
    long x = note(d);
    long y = note(c + s);
    return x * b + y;
}

// A local array only in the rest.
KEEP int array(int n, unsigned char kind) {
    int t[16];
    if (kind == 0) return -1;
    if (n > 16) return n;
    sink(t, n);
    int s = kind;
    for (int k = 0; k < n; k++) s += t[k];
    return s;
}

// Floats beside integers.
KEEP double mixed(double x, int n, float y, long z) {
    if (n > 90) return x;
    double s = note(z);
    for (int k = 0; k < n; k++) s = s * 0.5 + y;
    return s + x;
}

// Nothing returned, and a loop whose head is the function's.
KEEP void list(const int *p, int n) {
    if (n > 1000) return;
    while (n > 0) {
        note(*p++);
        n -= 2;
    }
}

struct pair { long a, b; };

// A structure in two registers.
KEEP struct pair two(long a, long b) {
    struct pair r = {b, a};
    if (a > 50) return r;
    r.a = note(a) - b;
    r.b += note(b);
    return r;
}

// More arguments than registers: the rest of them stay on the stack.
KEEP long many(long a, long b, long c, long d, long e, long f, long g, long h, long i, long j) {
    if (a) return g + j;
    long s = note(h);
    s = s * 3 + note(i);
    return s + b + c + d + e + f + g + j;
}

// It calls itself from both.
KEEP long depth(long n, long k) {
    if (n <= 0) return k;
    if (n & 1) return depth(n - 1, k + 1);
    long a = depth(n - 2, k * 2);
    return a + note(n) % 5;
}

int main(void) {
    int bad = 0;
#define CHECK(e) do { if (!(e)) { printf("%s\n", #e); bad++; } } while (0)
    CHECK(ordered(101, 2, 3, 4) == 307 && calls == 0);
    CHECK(ordered(1, 2, 3, 4) == (4 + 1) * 2 + (3 + 7 + 2) && calls == 2 && seen[0] == 4 && seen[1] == 10);
    CHECK(array(5, 0) == -1 && array(40, 1) == 40 && array(4, 2) == 2 + 4 * 6 && array(0, 9) == 9);
    CHECK(mixed(1.5, 91, 2.0f, 3) == 1.5 && calls == 2);
    CHECK(mixed(1.5, 2, 2.0f, 5) == (8 * 0.5 + 2) * 0.5 + 2 + 1.5 && calls == 3);
    int numbers[] = {10, 20, 30, 40, 50};
    list(0, 1001);
    CHECK(calls == 3);
    list(numbers, 5);
    CHECK(calls == 6 && seen[3] == 10 && seen[4] == 20 && seen[5] == 30);
    struct pair p = two(51, 7), q = two(3, 9);
    CHECK(p.a == 7 && p.b == 51 && q.a == 3 + 7 - 9 && q.b == 3 + 9 + 8);
    CHECK(many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10) == 17);
    CHECK(many(0, 2, 3, 4, 5, 6, 7, 8, 9, 10) == (8 + 9) * 3 + 9 + 10 + 2 + 3 + 4 + 5 + 6 + 7 + 10);
    CHECK(depth(0, 5) == 5 && depth(1, 5) == 6);
    CHECK(depth(4, 1) == 4 + (2 + 11) % 5 + (4 + 12) % 5);
    printf("early returns: %d calls\n", calls);
    return bad;
}
