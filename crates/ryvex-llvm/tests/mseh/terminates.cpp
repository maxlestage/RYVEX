// Where an exception may not go: out of a function that promises to throw
// none (CASE 1), out of a destructor that another exception runs (CASE 2),
// out of the program (CASE 3), out of a copy of the object caught (CASE 4).
extern "C" int printf(const char *, ...);
extern "C" int fflush(void *);
extern "C" int program();

struct Trace {
    int n;
    ~Trace() { printf("-%d\n", n); }
};
struct Throws {
    ~Throws() noexcept(false) {
        printf("~Throws\n");
        fflush(nullptr);
        throw 2;
    }
};
struct Copied {
    Copied() {}
    Copied(const Copied &) {
        printf("copy\n");
        fflush(nullptr);
        throw 3;
    }
    ~Copied() { printf("~Copied\n"); }
};

__declspec(noinline) void fail(int k) {
    printf("fail %d\n", k);
    fflush(nullptr);
    if (k == 4) throw Copied();
    if (k) throw k;
}

__declspec(noinline) void quiet(int k) noexcept {
    Trace t{1};
    fail(k);
}

__declspec(noinline) int caught(int k) {
    try {
        Trace t{2};
        if (k == 1) quiet(k);
        if (k == 2) {
            Throws u;
            fail(k);
        }
        if (k == 4) fail(k);
    } catch (int i) {
        return i;
    } catch (Copied c) {
        return 4;
    }
    return 0;
}

int program() {
    printf("%d\n", caught(0));
    printf("%d\n", caught(CASE));
    Trace t{3};
    fail(5);
    return 0;
}
