/* Recursion: Fibonacci, Ackermann, Hanoi, mutual recursion, permutations. */
#include <stdio.h>

static long fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static int ack(int m, int n) {
    if (m == 0) return n + 1;
    if (n == 0) return ack(m - 1, 1);
    return ack(m - 1, ack(m, n - 1));
}

static int moves;
static void hanoi(int n, char from, char to, char via) {
    if (n == 0) return;
    hanoi(n - 1, from, via, to);
    moves++;
    if (n == 4) printf("move disk %d %c->%c\n", n, from, to);
    hanoi(n - 1, via, to, from);
}

static int is_odd(unsigned n);
static int is_even(unsigned n) { return n == 0 ? 1 : is_odd(n - 1); }
static int is_odd(unsigned n) { return n == 0 ? 0 : is_even(n - 1); }

static int count;
static void permute(char *s, int k, int n) {
    if (k == n) {
        count++;
        if (count <= 3) printf("perm %s\n", s);
        return;
    }
    for (int i = k; i < n; i++) {
        char t = s[k]; s[k] = s[i]; s[i] = t;
        permute(s, k + 1, n);
        t = s[k]; s[k] = s[i]; s[i] = t;
    }
}

static long gcd(long a, long b) { return b ? gcd(b, a % b) : a; }

static double power(double x, int n) {
    if (n == 0) return 1;
    double h = power(x, n / 2);
    return n % 2 ? h * h * x : h * h;
}

int main(void) {
    printf("fib %ld\n", fib(27));
    printf("ack %d\n", ack(2, 3));
    hanoi(6, 'A', 'C', 'B');
    printf("moves %d\n", moves);
    printf("even %d %d\n", is_even(1000), is_odd(777));
    char s[] = "abcd";
    permute(s, 0, 4);
    printf("perms %d\n", count);
    printf("gcd %ld\n", gcd(1071, 462));
    printf("pow %.0f\n", power(3, 13));
    return (int)(fib(20) % 256);
}
