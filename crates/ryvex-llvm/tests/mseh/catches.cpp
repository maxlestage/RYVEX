// The catches: every kind of handler, nested tries, what a catch throws, how
// the code leaves one.
extern "C" int printf(const char *, ...);
extern "C" int program();

struct Trace {
    const char *name;
    Trace(const char *name) : name(name) { printf("+%s\n", name); }
    ~Trace() { printf("-%s\n", name); }
};

struct Base {
    int v;
    Base(int v) : v(v) {}
    Base(const Base &o) : v(o.v + 100) { printf("copy %d\n", o.v); }
    virtual ~Base() { printf("~Base %d\n", v); }
    virtual int get() const { return v; }
};
struct Other {
    long long w = 77;
    virtual int other() const { return 5; }
};
struct Derived : Other, Base {
    Derived(int v) : Base(v) {}
    int get() const override { return 2 * v; }
};
struct Big {
    double d[9];
    int n;
};

__declspec(noinline) void fail(int k) {
    switch (k) {
    case 1: throw 42;
    case 2: throw Base(7);
    case 3: throw Derived(9);
    case 4: throw "text";
    case 5: throw 2.5;
    case 6: throw Big{{1, 2, 3, 4, 5, 6, 7, 8, 9}, 10};
    case 7: throw new Derived(3);
    case 8: throw (const volatile int *)nullptr;
    case 9: throw 'c';
    }
    printf("no fail %d\n", k);
}

__declspec(noinline) int kinds(int k) {
    Trace t("kinds");
    try {
        Trace u("try");
        fail(k);
        return 0;
    } catch (const Base &b) {
        return b.get();
    } catch (int i) {
        return i + 1;
    } catch (const char *s) {
        printf("%s\n", s);
        return 2;
    } catch (Base *p) {
        int v = p->get();
        delete p;
        return v;
    } catch (const volatile int *p) {
        return p == nullptr ? 3 : 4;
    } catch (Big b) {
        return (int)(b.d[0] + b.d[8]) + b.n;
    } catch (...) {
        return -1;
    }
}

__declspec(noinline) int by_value(int k) {
    try {
        fail(k);
    } catch (Base b) {
        b.v++;
        return b.get();
    } catch (double &d) {
        d *= 2;
        try {
            throw;
        } catch (double e) {
            return (int)e;
        }
    }
    return 0;
}

// The values of a function live over its tries, and changed in them.
__declspec(noinline) int nested(int k, int a, int b, int c) {
    int x = a * b, y = b - c, z = a ^ c;
    try {
        x += k;
        try {
            Trace t("inner");
            y += x;
            fail(k);
            z += y;
        } catch (int &i) {
            z += i;
            if (a > 100) throw;
            x++;
        }
        y *= 3;
        fail(k + 1);
        x -= 5;
    } catch (int i) {
        printf("outer int %d\n", i);
        x += i;
    } catch (Base &e) {
        printf("outer base %d\n", e.get());
        try {
            Trace t("in catch");
            fail(k + 3);
        } catch (double d) {
            printf("double %d\n", (int)(d * 10));
            y -= 1;
        } catch (const char *s) {
            printf("%s in a catch\n", s);
            y += 1;
        }
        z = -z;
    }
    return x * 10000 + y * 100 + z;
}

__declspec(noinline) int throws_again(int k) {
    try {
        try {
            fail(k);
        } catch (int i) {
            Trace t("replaces");
            throw Base(i);
        } catch (Base &) {
            Trace t("rethrows");
            throw;
        }
    } catch (Base &b) {
        return b.v;
    }
    return 0;
}

// Loops whose turns end in a try or in a catch.
__declspec(noinline) int loops(int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        Trace t("turn");
        for (int j = 0;; j++) {
            Trace u("step");
            try {
                if (j == 3) break;
                if (i == 1 && j == 1) goto next;
                fail((i + j) % 7);
                sum += 1;
                continue;
            } catch (int v) {
                sum += v;
                if (i == 4) return sum;
                continue;
            } catch (Base &b) {
                sum += b.v;
                break;
            } catch (...) {
                sum += 1000;
                if (j == 2) goto next;
            }
            sum += 10;
        }
        sum += 100000;
    next:;
    }
    return sum;
}

__declspec(noinline) const char *returns(int k) {
    Trace t("outer");
    for (;;) {
        try {
            Trace u("middle");
            try {
                fail(k);
                return "none";
            } catch (int) {
                Trace v("catch");
                return "int";
            } catch (Base &) {
                throw 'x';
            }
        } catch (char c) {
            if (c == 'x') return "x";
            k = 0;
        } catch (...) {
            k++;
        }
    }
}

int program() {
    for (int k = 0; k < 10; k++) printf("kinds %d = %d\n", k, kinds(k));
    for (int k = 0; k < 4; k++) try {
            printf("by_value %d\n", by_value(k == 0 ? 5 : k));
        } catch (int i) {
            printf("out %d\n", i);
        }
    for (int k = 0; k < 7; k++) try {
            printf("nested %d\n", nested(k, 7, 11, 13));
        } catch (...) {
            printf("nested throws\n");
        }
    try {
        nested(1, 200, 3, 4);
        nested(1, 200, 3, 4);
    } catch (int i) {
        printf("%d\n", i);
    }
    for (int k = 0; k < 4; k++) printf("throws_again %d\n", throws_again(k));
    printf("loops %d\n", loops(4));
    printf("loops %d\n", loops(9));
    for (int k = 0; k < 10; k++) printf("returns %s\n", returns(k));
    return 0;
}
