// Exceptions that go through functions of C (`through.c`).
extern "C" int printf(const char *, ...);
extern "C" int program();
extern "C" int through(int n, double x);

struct Trace {
    int n;
    ~Trace() { printf("-%d\n", n); }
};

extern "C" int step(int k, double x) {
    Trace t{k};
    if (k % 3 == 0) throw k;
    if (k % 3 == 1) throw x;
    return k + (int)x;
}

__declspec(noinline) int calls(int n, int a, int b, int c, int d, double p, double q) {
    int e = a * b, f = c - d, g = a ^ d;
    double s = p * q, t = p - q;
    int r = 0;
    for (int i = 0; i < 6; i++) {
        try {
            Trace u{100 + i};
            r += through(n + i, p + i);
        } catch (int k) {
            r += k + e + f;
            try {
                r += through(i, q);
            } catch (double x) {
                r -= (int)(x * 4);
            } catch (int) {
                r ^= g;
            }
        } catch (double x) {
            r += (int)(x + s) + g;
        }
        e += 3;
        t += 0.5;
    }
    return r + e + f + g + (int)(s * 8) + (int)(t * 8);
}

int program() {
    for (int n = 0; n < 5; n++) printf("%d\n", calls(n, 1, n, 3, 4, 1.5, n * 0.25));
    return 0;
}
