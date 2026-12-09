// The other half: see outer.cpp.
#include <cstdio>
#include <stdexcept>
#include <string>

struct Mark {
    const char* name;
    explicit Mark(const char* n) : name(n) {}
    ~Mark() { std::printf("unwound %s\n", name); }
};

long outer_thrower(long x);

// Passes the exceptions of `f` to its caller, with a destructor on the way
// and five values kept across the calls.
long inner_pass(long (*f)(long), long x, long a, long b, long c, long d) {
    Mark m("inner_pass");
    long r = f(x);
    r += f(x / 2) * a;
    return r + a * b + c * d + x;
}

long inner_catch(long (*f)(long), long x) {
    long a = x * 3, b = x + 11, c = x * x, d = 50 - x, e = x ^ 9, g = x + x;
    long r;
    try {
        r = f(x);
    } catch (const std::out_of_range& ex) {
        std::printf("inner_catch caught %s\n", ex.what());
        r = 1000;
    } catch (...) {
        std::printf("inner_catch caught something\n");
        r = 2000;
    }
    return r + a + b * 2 + c * 3 + d * 4 + e * 5 + g * 6;
}

// The registers a callee preserves hold other values here than in the
// caller when the exception goes through.
long inner_sum(long a, long b, long c, long d, long e, long f, long x) {
    long p = a * x, q = b * x, r = c * x, s = d * x, t = e * x, u = f * x;
    long v = outer_thrower(x);
    try {
        v += outer_thrower(x + 3);
    } catch (const std::out_of_range&) {
        v += p + q + r + s + t + u;
    }
    return v + p - q + r - s + t - u;
}

void inner_throw(int what) {
    Mark m("inner_throw");
    if (what == 1) throw 5;
    if (what == 2) throw std::string("from the other object");
    if (what == 3) throw std::runtime_error("runtime error");
    std::printf("inner_throw returns\n");
}
