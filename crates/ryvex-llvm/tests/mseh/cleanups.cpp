// The cleanups: the destructors an exception runs, in order, those of
// objects half made, one that throws, one that catches; the functions that
// throw nothing.
extern "C" int printf(const char *, ...);
extern "C" int program();
extern "C" void exit(int);

__declspec(noinline) void fail(int k) {
    if (k == 0) throw 1;
    if (k == 1) throw "one";
}

struct Part {
    int n;
    Part(int n) : n(n) {
        printf("Part %d\n", n);
        fail(n - 10);
    }
    ~Part() { printf("~Part %d\n", n); }
};
struct Whole {
    Part a, b, c;
    int x;
    Whole(int k) : a(1), b(k), c(3), x(k) {
        printf("Whole\n");
        fail(k - 20);
    }
    ~Whole() { printf("~Whole %d\n", x); }
};
struct Many {
    Part parts[3] = {Part(5), Part(6), Part(11)};
};

struct Catches {
    ~Catches() {
        try {
            fail(1);
        } catch (const char *s) {
            printf("~Catches %s\n", s);
        }
    }
};
struct Throws {
    int k;
    ~Throws() noexcept(false) {
        printf("~Throws %d\n", k);
        fail(k);
    }
};

__declspec(noinline) int makes(int k) {
    try {
        Whole w(k);
        Catches c;
        fail(k - 30);
        printf("made\n");
    } catch (int i) {
        return i;
    } catch (const char *) {
        return 2;
    }
    return 0;
}

__declspec(noinline) int array() {
    try {
        Many m;
        return m.parts[0].n;
    } catch (...) {
        return -1;
    }
}

__declspec(noinline) int heap(int k) {
    try {
        Whole *w = new Whole(k);
        delete w;
        return 0;
    } catch (...) {
        return 1;
    }
}

__declspec(noinline) int throwing(int k) {
    try {
        Part p(4);
        Throws t{k};
        printf("body\n");
    } catch (int i) {
        return i;
    } catch (const char *s) {
        return s[0];
    }
    return 0;
}

__declspec(noinline) int temporaries(int k) {
    int r = 0;
    try {
        r = Part(2).n + Part(k).n;
        r += k > 11 ? Part(k + 1).n : 5;
    } catch (...) {
        r = -r - 1;
    }
    return r;
}

__declspec(noinline) void quiet(int k) noexcept {
    Part p(7);
    fail(k);
    printf("quiet\n");
}

int program() {
    int ks1[] = {9, 10, 11, 20, 21, 30, 31};
    for (int k : ks1) printf("makes %d = %d\n", k, makes(k));
    printf("array %d\n", array());
    int ks2[] = {9, 10, 21};
    for (int k : ks2) printf("heap %d = %d\n", k, heap(k));
    for (int k = 0; k < 3; k++) printf("throwing %d\n", throwing(k));
    int ks3[] = {9, 10, 11, 12};
    for (int k : ks3) printf("temporaries %d\n", temporaries(k));
    quiet(5);
    return 0;
}
