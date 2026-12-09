// Exceptions without any header, so that clang++ can compile this file for
// a target whose C++ library is not installed: classes thrown and caught,
// destructors on the way, a handler for every exception, `noexcept`.
extern "C" int printf(const char*, ...);

struct Error {
    int code;
};

struct Fatal : Error {
    const char* why;
};

struct Guard {
    const char* name;
    ~Guard();
};

Guard::~Guard() { printf("release %s\n", name); }

static int check(int x) {
    Guard g{"check"};
    if (x < 0) throw Error{x};
    if (x == 0) throw "zero";
    if (x > 100) throw x;
    if (x == 13) throw Fatal{{x}, "unlucky"};
    return x * 2;
}

static int sum(const int* values, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        Guard g{"sum"};
        try {
            total += check(values[i]);
        } catch (const Fatal& f) {
            printf("fatal %d: %s\n", f.code, f.why);
            throw;
        } catch (const Error& e) {
            total -= e.code;
        } catch (const char* s) {
            printf("caught %s\n", s);
            total += 1000;
        }
    }
    return total;
}

static int quiet(int x) noexcept { return x > 50 ? x - 50 : check(x + 1); }

int main() {
    int a[] = {1, -5, 0, 7};
    int b[] = {3, 200, 4};
    int c[] = {2, 13, 5};
    int total = 0;
    const int* all[] = {a, b, c};
    for (const int* v : all) {
        try {
            total += sum(v, v == a ? 4 : 3);
        } catch (int big) {
            printf("too big: %d\n", big);
            total += 1;
        } catch (...) {
            printf("something else\n");
            total += 2;
        }
        printf("total %d\n", total);
    }
    printf("quiet %d %d\n", quiet(60), quiet(4));
    return total & 0x7f;
}
