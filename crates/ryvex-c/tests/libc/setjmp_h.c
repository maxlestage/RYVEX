/* <setjmp.h>: jumps out of calls, out of loops and between functions; what
   was in registers and in memory when setjmp was called is there again,
   and what a volatile variable was given since is kept. */
#include <setjmp.h>
#include <stdio.h>

static jmp_buf top, inner;
static int depth;

static void dive(int n, int value) {
    char pad[64];
    pad[n % 64] = (char)n;
    if (n == 0) longjmp(top, value);
    depth++;
    dive(n - 1, value + pad[n % 64] - (char)n);
}

static double sum(double a, double b, double c, double d) {
    return a + 2 * b + 3 * c + 4 * d;
}

/* Many values live across the call: more than there are registers. */
static int work(int a, int b, int c) {
    int x = a * 3, y = b + 5, z = c ^ 9;
    double f = a * 0.5, g = b * 0.25, h = c * 0.125, k = a + b + c;
    long long big = 1000000007LL * a;
    volatile int count = 0;
    int r = setjmp(top);
    if (r == 0) {
        int t1 = a + b, t2 = b + c, t3 = a + c, t4 = a * b, t5 = b * c, t6 = a * c;
        printf("first time: %d %d %d %d %d %d\n", t1, t2, t3, t4, t5, t6);
        count++;
        dive(t1 + t2 + t3 + t4 + t5 + t6, 7);
        return -1;
    }
    printf("back with %d: x=%d y=%d z=%d count=%d depth=%d\n", r, x, y, z, count, depth);
    printf("floats: %g %g %g %g %g, big %d\n", f, g, h, k, sum(f, g, h, k), (int)(big % 1000));
    return x + y + z;
}

/* The same place is jumped to several times. */
static int loop(void) {
    volatile int turns = 0, total = 0;
    int r = setjmp(inner);
    total += r;
    if (turns < 5) {
        turns++;
        longjmp(inner, turns * 10);
    }
    return total;
}

/* A value of 0 is given as 1. */
static int zero(void) {
    volatile int again = 0;
    int r = setjmp(inner);
    if (!again) {
        again = 1;
        longjmp(inner, 0);
    }
    return r;
}

static void thrower(jmp_buf where, int code) {
    longjmp(where, code);
}

/* A buffer on the stack, in a switch, and a second buffer inside. */
static int nested(int code) {
    jmp_buf outer, in;
    volatile int trace = 0;
    switch (setjmp(outer)) {
    case 0:
        trace = trace * 10 + 1;
        if (setjmp(in) == 0) {
            trace = trace * 10 + 2;
            thrower(in, 1);
        } else {
            trace = trace * 10 + 3;
            thrower(outer, code);
        }
        return -1;
    case 4:
        return trace * 10 + 4;
    default:
        return trace * 10 + 9;
    }
}

int main(int argc, char **argv) {
    (void)argv;
    printf("%d\n", work(argc, argc + 1, argc + 2));
    printf("loop: %d\n", loop());
    printf("zero: %d\n", zero());
    printf("nested: %d %d\n", nested(4), nested(5));
    return 0;
}
