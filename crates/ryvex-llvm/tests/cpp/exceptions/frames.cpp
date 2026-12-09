// Frames of every kind between the throw and the handler: large, with
// arrays sized when the program runs, with many values kept across calls,
// with arguments on the stack, with floats.
#include <alloca.h>
#include <cstdio>
#include <cstring>

struct Counter {
    int* count;
    explicit Counter(int* c) : count(c) { ++*count; }
    ~Counter() { --*count; }
};

static int objects = 0;

__attribute__((noinline)) static long thrower(long a, long b, long c, long d, long e, long f, long g, long h) {
    if (a + b + c + d + e + f + g + h > 100) throw a + h;
    return a - h;
}

// More than a megabyte of locals.
__attribute__((noinline)) static long large(long seed) {
    Counter c(&objects);
    volatile char buffer[1 << 20];
    for (int i = 0; i < (1 << 20); i += 4096) buffer[i] = (char)(seed + i);
    long r = thrower(seed, 1, 2, 3, 4, 5, 6, 7);
    return r + buffer[4096];
}

// An array whose size is known only when the program runs.
__attribute__((noinline)) static long dynamic(int n, long seed) {
    Counter c(&objects);
    long* values = static_cast<long*>(alloca(n * sizeof(long)));
    for (int i = 0; i < n; i++) values[i] = seed * i;
    long sum = 0;
    try {
        for (int i = 0; i < n; i++) sum += thrower(values[i], 0, 0, 0, 0, 0, 0, i);
    } catch (long e) {
        char* text = static_cast<char*>(alloca(64));
        std::snprintf(text, 64, "stopped at %ld", e);
        std::printf("%s (%zu)\n", text, std::strlen(text));
        return sum + values[n - 1];
    }
    return sum;
}

// Many values alive across the call that throws: more than the registers
// the callee keeps.
__attribute__((noinline)) static long many(long x) {
    long a = x * 3, b = x + 7, c = x ^ 0x55, d = x * x, e = x - 9, f = x << 3, g = x / 3, h = x % 7;
    double p = x * 1.5, q = x / 4.0, r = p * q;
    long out = 0;
    try {
        out = thrower(a, b, c, d, e, f, g, h);
    } catch (long v) {
        out = v + a + b + c + d + e + f + g + h + (long)(p + q + r);
    }
    return out * 2 + a - b + c - d + e - f + g - h + (long)(p - q + r);
}

struct Wide {
    long words[12];
};

__attribute__((noinline)) static Wide by_stack(Wide w, int fail) {
    Counter c(&objects);
    if (fail) throw w;
    w.words[0]++;
    return w;
}

int main() {
    for (long seed = 80; seed <= 84; seed += 4) {
        try {
            std::printf("large %ld\n", large(seed));
        } catch (long e) {
            std::printf("large threw %ld\n", e);
        }
    }
    std::printf("dynamic %ld\n", dynamic(10, 3));
    std::printf("dynamic %ld\n", dynamic(50, 3));
    for (long x = 0; x < 40; x += 13) std::printf("many(%ld) = %ld\n", x, many(x));
    Wide w;
    for (int i = 0; i < 12; i++) w.words[i] = i * i;
    try {
        w = by_stack(w, 0);
        w = by_stack(w, 1);
    } catch (const Wide& e) {
        std::printf("wide %ld %ld\n", e.words[0], e.words[11]);
    }
    std::printf("objects %d\n", objects);
    return objects;
}
