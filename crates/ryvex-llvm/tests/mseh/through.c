/* C functions that an exception of C++ goes through: nothing of them runs
   then, but the registers they keep for their callers are given back. */
int step(int k, double x);

static int deep(int n, double x, int *list) {
    int here[64], a = n * 3, b = n ^ 5, c = n + 7, d = n - 2, e = n * n;
    double p = x * 2, q = x + n;
    for (int i = 0; i < 64; i++) here[i] = list[i % 8] + i;
    int r = n == 0 ? step(here[9], p) : deep(n - 1, q, here);
    return r + a + b * c - d + e + here[n & 63] + (int)(p * q);
}

/* Memory whose size is known here only, larger than a page: the frame is
   found from the register that holds it, with the stack pointer below. */
static int moves(int n, double x, int *list) {
    int a = n * 7, b = n - 9;
    double p = x + n;
    int more[n + 3000];
    for (int i = 0; i < n + 3000; i++) more[i] = list[i % 8] ^ i;
    int r = deep(n, x, more);
    return r + a * b + (int)p + more[n + 2000];
}

int through(int n, double x) {
    char large[12000];
    int list[8];
    for (int i = 0; i < 12000; i++) large[i] = (char)(i * n);
    for (int i = 0; i < 8; i++) list[i] = n + i;
    int r = deep(n, x, list) + moves(n, x, list);
    return r + large[n + 100];
}
