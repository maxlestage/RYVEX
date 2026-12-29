/* Divisions by 0, and those that overflow, where the processor goes on: the
   results are those of its instructions. */
long write(int, const void *, unsigned long);

static void print(long long x) {
    char text[17];
    for (int i = 15; i >= 0; i--, x >>= 4) text[i] = "0123456789abcdef"[x & 15];
    text[16] = '\n';
    write(1, text, 17);
}

__attribute__((noinline)) int quotient(int a, int b) { return a / b; }
__attribute__((noinline)) int remain(int a, int b) { return a % b; }
__attribute__((noinline)) unsigned long whole(unsigned long a, unsigned long b) { return a / b; }
__attribute__((noinline)) long rest(long a, long b) { return a % b; }

int main(void) {
    volatile int zero = 0, least = -2147483647 - 1;
    print(quotient(7, 2));
    print(quotient(5, zero));
    print(quotient(least, zero - 1));
    print(remain(5, zero));
    print(remain(least, zero - 1));
    print(whole(5, zero));
    print(rest(-5, zero));
    return 0;
}
