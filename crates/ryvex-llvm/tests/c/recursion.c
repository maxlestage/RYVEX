/* Recursion: direct, mutual, deep. */
#include "common.h"

static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static int ack(int m, int n) {
    if (m == 0)
        return n + 1;
    if (n == 0)
        return ack(m - 1, 1);
    return ack(m - 1, ack(m, n - 1));
}

static int is_odd(unsigned n);
static int is_even(unsigned n) { return n == 0 ? 1 : is_odd(n - 1); }
static int is_odd(unsigned n) { return n == 0 ? 0 : is_even(n - 1); }

static long hanoi(int n, int from, int to, int via, long *moves) {
    if (n == 0)
        return 0;
    hanoi(n - 1, from, via, to, moves);
    *moves += 1;
    hanoi(n - 1, via, to, from, moves);
    return *moves;
}

static long gcd(long a, long b) { return b == 0 ? a : gcd(b, a % b); }

static double power(double x, int n) {
    if (n == 0)
        return 1.0;
    double h = power(x, n / 2);
    return n % 2 ? h * h * x : h * h;
}

static int depth(int n) { return n == 0 ? 0 : 1 + depth(n - 1); }

int main(void) {
    long moves = 0;
    show("fib", fib(24));
    show("ack", ack(2, 3));
    show("even", is_even(1001));
    show("odd", is_odd(777));
    show("hanoi", hanoi(12, 1, 3, 2, &moves));
    show("gcd", gcd(1071 * 97, 462 * 97));
    show("power", (long long)power(1.5, 20));
    show("depth", depth(5000));
    return fib(13) % 256;
}
