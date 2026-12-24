// The frames: large ones, whose stack is taken page by page, those that
// grow when they run, the registers a function keeps for its caller (the XMM
// ones too), arguments on the stack, objects of every size.
extern "C" int printf(const char *, ...);
extern "C" void *malloc(unsigned long long);
extern "C" void free(void *);
extern "C" int program();

struct Trace {
    int n;
    ~Trace() { printf("-%d\n", n); }
};

__declspec(noinline) double fail(int k, double a, double b) {
    if (k % 3 == 1) throw k;
    if (k % 3 == 2) throw a + b;
    return a * b;
}

__declspec(noinline) int sum(const char *p, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s = s * 31 + p[i];
    return s;
}

__declspec(noinline) int large(int k) {
    char bytes[20000];
    for (int i = 0; i < 20000; i++) bytes[i] = (char)(i * k);
    try {
        Trace t{k};
        fail(k, 1, 2);
        bytes[5]++;
    } catch (int i) {
        char more[9000];
        for (int j = 0; j < 9000; j++) more[j] = (char)(j + i);
        bytes[6] += (char)sum(more, 9000);
        try {
            fail(k + 1, 3, 4);
        } catch (double d) {
            bytes[7] += (char)d;
        }
    } catch (double d) {
        bytes[8] += (char)d;
    }
    return sum(bytes, 20000);
}

__declspec(noinline) int grows(int n) {
    int total = 0;
    for (int i = 0; i < 3; i++) {
        int *p = (int *)__builtin_alloca(n * sizeof(int));
        for (int j = 0; j < n; j++) p[j] = i * j;
        try {
            Trace t{i};
            fail(i, 1, n);
            total += p[n - 1];
        } catch (int k) {
            total += p[n / 2] + k;
        } catch (double d) {
            total += (int)d + p[1];
        }
    }
    return total;
}

// An exception leaves a function that took memory: it is given back, so that
// each call finds it at the same place.
static long long places;
__declspec(noinline) int leaves(int n) {
    char *p = (char *)__builtin_alloca(n);
    p[0] = 1, p[n - 1] = 2;
    long long place = (long long)p;
    if (places == 0) places = place;
    if (place != places) printf("moved by %lld\n", places - place);
    Trace t{p[0] + p[n - 1]};
    fail(p[0], n, 1);
    return p[n - 1];
}
__declspec(noinline) int left(int times) {
    int caught = 0;
    for (int i = 0; i < times; i++) {
        try {
            leaves(100000);
        } catch (int k) {
            caught += k;
        }
    }
    return caught;
}

// More values live over the calls than registers.
__declspec(noinline) double floats(int k, double a, double b, double c, double d, double e, double f, int g, int h) {
    double r = 1;
    for (int i = 0; i < 4; i++) {
        double x = a * i, y = b + i, z = c - i, w = d * d, v = e / (i + 1), u = f + e;
        try {
            Trace t{g + i};
            r += fail(k + i, x, y);
            r *= 1.5;
        } catch (int n) {
            r += x + y * n + z;
        } catch (double n) {
            r -= n + w + v + u;
        }
        r += x + 2 * y + 3 * z + 4 * w + 5 * v + 6 * u + h;
    }
    return r;
}

// The caller finds in its registers what it left there.
__declspec(noinline) int keeps(int n) {
    int a = n + 1, b = n * 3, c = n ^ 5, d = n - 7, e = n | 8, f = n << 2, g = n / 3;
    double p = n * 0.5, q = n * 0.25, s = n + 0.125, t = n - 0.5;
    for (int i = 0; i < 5; i++) {
        int r = (int)floats(i, p, q, s, t, p + q, s * t, a, b);
        a += r % 10;
        b += c ^ d;
        c -= e;
        d += f + g;
        p += q;
        s -= t;
    }
    printf("%d %d %d %d %d %d %d %d %d %d %d\n", a, b, c, d, e, f, g, (int)(p * 64), (int)(q * 64), (int)(s * 64),
           (int)(t * 64));
    return a + b + c;
}

struct alignas(16) Vector {
    float x[4];
    Vector(float a) : x{a, a + 1, a + 2, a + 3} {}
    Vector(const Vector &o) : x{o.x[0] + 1, o.x[1], o.x[2], o.x[3]} {}
};

__declspec(noinline) void throws_vector(float a) { throw Vector(a); }

__declspec(noinline) int vector(int k) {
    alignas(64) char wide[64];
    for (int i = 0; i < 64; i++) wide[i] = (char)(k + i);
    try {
        throws_vector((float)k);
    } catch (Vector v) {
        wide[3] += (char)v.x[3];
        bool aligned = ((unsigned long long)&v % 16 | (unsigned long long)wide % 64) == 0;
        return aligned ? (int)(v.x[0] * 10) + sum(wide, 64) : -1;
    }
    return 0;
}

struct Pair {
    long long a, b, c;
};
__declspec(noinline) Pair makes(Pair p, int k, int x1, int x2, int x3, int x4) {
    Pair r{0, 0, 0};
    try {
        fail(k, x1, x2);
        r.a = p.a + x3;
    } catch (...) {
        r.b = p.b * x4;
        r.c = p.c - x1;
    }
    return r;
}

int program() {
    for (int k = 0; k < 4; k++) printf("large %d\n", large(k));
    printf("grows %d\n", grows(10));
    printf("grows %d\n", grows(3000));
    printf("left %d\n", left(40));
    printf("keeps %d\n", keeps(12));
    printf("keeps %d\n", keeps(-5));
    printf("vector %d\n", vector(6));
    for (int k = 0; k < 3; k++) {
        Pair r = makes({10, 20, 30}, k, 1, 2, 3, 4);
        printf("makes %d %d %d\n", (int)r.a, (int)r.b, (int)r.c);
    }
    return 0;
}
