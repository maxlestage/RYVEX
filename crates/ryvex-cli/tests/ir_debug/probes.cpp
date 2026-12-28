// The program of `ir_debug.rs` that says itself what its variables hold: before
// each call of `probe`, `seen` has the values of `a`, `b` and `c` there.
struct Pair {
    int low;
    long high;
};
volatile long seen[3];
volatile int input = 5;

__attribute__((noinline)) void probe(int id)
{
    __asm__ volatile("" : : "r"(id) : "memory");
}

#define SHOW(id) (seen[0] = (long)(a), seen[1] = (long)(b), seen[2] = (long)(c), probe(id))

__attribute__((noinline)) long loop(int n)
{
    long a = 0;
    int b = n;
    short c = (short)(n * 3);
    SHOW(1);
    for (int i = 0; i < n; i++) {
        a += i * b;
        c = (short)(c - 7);
        SHOW(2);
        b ^= 1;
    }
    a = a * 2 + 1;
    SHOW(3);
    return a + b + c;
}

static inline __attribute__((always_inline)) long inner(int a, unsigned short b)
{
    bool c = a > 3;
    SHOW(4);
    if (c) {
        long a = b * 100L;
        b = (unsigned short)(b + 250);
        SHOW(5);
        return a;
    }
    a = 77;
    SHOW(6);
    return a + b;
}

__attribute__((noinline)) long outer(int n)
{
    int a = n + 1;
    signed char b = (signed char)(n - 9);
    long c = inner(a, (unsigned short)n);
    SHOW(7);
    a = 12;
    b = -3;
    c += inner(n - 4, 9);
    SHOW(8);
    return a + b + c;
}

__attribute__((noinline)) long parts(int n)
{
    Pair p = {n, n * 1000L};
    int a = p.low;
    if (n > 2) {
        p.low = 4;
        p.high += 5;
    }
    long b = p.high;
    int &c = p.low;
    SHOW(9);
    c = 6;
    b = p.low;
    SHOW(10);
    return a + b + c;
}

__attribute__((noinline)) long choice(int n, long c)
{
    int a;
    long b = 3;
    switch (n & 3) {
    case 0: a = 10; break;
    case 1: a = n * 7; b = -n; break;
    default: a = -1; c = 0;
    }
    SHOW(11);
    while (c > 0) {
        c >>= 1;
        b += c;
        SHOW(12);
    }
    return a + b;
}

int main()
{
    int n = input;
    long r = loop(n) + outer(n) + outer(1) + parts(n) + parts(1) + choice(n, 9) + choice(n - 1, 40) + choice(2, 1);
    return (int)(r & 0x3f);
}
