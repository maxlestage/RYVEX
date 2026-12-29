/* Two functions that end by calling each other, by name and through a
   pointer: millions of calls deep, with no more stack than one, where
   the last call of a function is a jump. */
long write(int, const void *, unsigned long);

static void print(long long x) {
    char text[17];
    for (int i = 15; i >= 0; i--, x >>= 4) text[i] = "0123456789abcdef"[x & 15];
    text[16] = '\n';
    write(1, text, 17);
}

struct wide { long long a, b, c, d; };

static long odd(long n, long long sum);
long (*volatile step)(long, long long);

__attribute__((noinline)) long even(long n, long long sum) {
    if (n == 0) return sum % 1000003;
    return odd(n - 1, sum + n);
}

__attribute__((noinline)) static long odd(long n, long long sum) {
    if (n == 0) return 1;
    return step(n - 1, sum ^ n);
}

__attribute__((noinline)) struct wide fill(int n, long long x) {
    struct wide w = {x, x + 1, x + 2, x + 3};
    if (n == 0) return w;
    return fill(n - 1, x * 3 + n);
}

int main(void) {
    step = even;
    print(even(8000000, 5));
    struct wide w = fill(3000000, 7);
    print(w.a ^ w.b * 3 ^ w.c * 5 ^ w.d * 7);
    return 0;
}
