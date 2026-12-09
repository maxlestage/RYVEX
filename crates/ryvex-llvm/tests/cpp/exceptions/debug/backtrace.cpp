// A chain of calls for a debugger to walk: every function keeps values
// across its call, so that its frame saves registers.
#include <cstdio>

extern "C" {
long walk_leaf(long, long);
long walk_level3(long, long, long);
long walk_level2(long, long, long, long);
long walk_level1(long, long);
}

__attribute__((noinline)) long walk_leaf(long a, long b) {
    long r = a;
    for (long i = 0; i < 3; i++) r = r * 31 + b;
    return r;
}

__attribute__((noinline)) long walk_level3(long a, long b, long c) {
    long r = walk_leaf(a + c, b);
    return r * a + b - c;
}

__attribute__((noinline)) long walk_level2(long a, long b, long c, long d) {
    long r = walk_level3(a + d, b, c);
    return r + a * b + c * d;
}

__attribute__((noinline)) long walk_level1(long a, long b) {
    try {
        long r = walk_level2(a, b, a + b, a - b);
        if (r == 12345) throw r;
        return r ^ a ^ b;
    } catch (long e) {
        return e;
    }
}

int main(int argc, char**) {
    long r = walk_level1(argc + 2, argc + 5);
    std::printf("%ld\n", r);
    return 0;
}
