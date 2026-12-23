// One program in three modules, each compiled by clang or by RYVEX: PART 1
// throws, PART 2 has only cleanups, or catches and throws again, PART 3
// catches.
extern "C" int printf(const char *, ...);

struct Error {
    int code;
    char text[24];
    Error(int code);
    Error(const Error &o);
    virtual ~Error();
    virtual int get() const;
};
struct Worse : Error {
    double more;
    Worse(int code) : Error(code), more(code * 0.5) {}
    ~Worse() override;
    int get() const override;
};
struct Guard {
    int n;
    Guard(int n);
    ~Guard();
};

int throws(int k, double x);
int passes(int k, double x, int a, int b, int c);
int again(int k);

#if PART == 1
Error::Error(int code) : code(code), text("error") { printf("Error %d\n", code); }
Error::Error(const Error &o) : code(o.code), text("copied") { printf("Error copy %d\n", code); }
Error::~Error() { printf("~Error %d %s\n", code, text); }
int Error::get() const { return code; }
Worse::~Worse() { printf("~Worse\n"); }
int Worse::get() const { return code + (int)more; }

int throws(int k, double x) {
    Guard g(k + 50);
    switch (k) {
    case 1: throw Error(10);
    case 2: throw Worse(20);
    case 3: throw k * 11;
    case 4: throw x;
    case 5: throw &g == nullptr ? "null" : "text";
    }
    return (int)x + k;
}
#endif

#if PART == 2
Guard::Guard(int n) : n(n) {}
Guard::~Guard() { printf("~Guard %d\n", n); }

int passes(int k, double x, int a, int b, int c) {
    Guard one(a);
    double y = x * a, z = x - b;
    int r = throws(k, x);
    {
        Guard two(b);
        for (int i = 0; i < c; i++) {
            Guard three(i);
            r += throws(k + i, y + z) * (i + 1);
        }
    }
    return r + (int)y;
}

int again(int k) {
    Guard one(1);
    int n = 5 * k;
    try {
        n += throws(k, 1.5);
    } catch (Error &e) {
        Guard two(2);
        e.code++;
        n += e.get();
        throw;
    } catch (int i) {
        Guard two(3);
        throw Error(i + n);
    } catch (...) {
        n += 1000;
    }
    return n;
}
#endif

#if PART == 3
__declspec(noinline) int catches(int k, int c) {
    int a = k + 1, b = k + 2;
    double x = 2.25 * k;
    try {
        Guard g(100);
        a += passes(k, x, a, b, c);
    } catch (Worse w) {
        printf("Worse %d %d\n", w.get(), (int)(w.more * 4));
        return a;
    } catch (const Error &e) {
        printf("%s %d\n", e.text, e.get());
        b = -b;
    } catch (int i) {
        b = i;
    } catch (double d) {
        b = (int)(d * 100);
    } catch (const char *s) {
        printf("%s\n", s);
    }
    try {
        b += again(k);
    } catch (Error e) {
        b += e.get();
    }
    return a * 10000 + b + (int)(x * 8);
}

extern "C" int program() {
    for (int k = 0; k < 6; k++)
        for (int c = 0; c < 4; c++) printf("%d %d = %d\n", k, c, catches(k, c));
    return 0;
}
#endif
