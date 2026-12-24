// Memory of the stack whose size is known when the program runs, taken in the
// block of a `catch`: it belongs to the function that block becomes, which
// gives it back when it ends, whatever the frame of the function around it
// took before. An exception is thrown and caught above it.
extern "C" int printf(const char *, ...);
extern "C" int program();

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

NOINLINE int fill(char *p, int n, int x) {
    for (int i = 0; i < n; i++) p[i] = (char)(i ^ x);
    if (x) throw n;
    return p[n - 1];
}

NOINLINE int caught(int n) {
    int total = 0;
    char here[40];
    fill(here, 40, 0);
    char *before = (char *)__builtin_alloca(n);
    fill(before, n, 0);
    try {
        fill(here, 40, n);
    } catch (int k) {
        char *inside = (char *)__builtin_alloca(n * 3);
        total += fill(inside, n * 3, 0) + before[n - 1] + k;
        try {
            fill(inside, n * 2, 1);
        } catch (int j) {
            total += j + inside[1] + here[2];
        }
    }
    return total + before[5] + here[7];
}

int program() {
    unsigned sum = 0;
    for (int i = 0; i < 50; i++) sum = sum * 3 + caught(100 + i * 400);
    printf("%d\n", (int)sum);
    return 0;
}
