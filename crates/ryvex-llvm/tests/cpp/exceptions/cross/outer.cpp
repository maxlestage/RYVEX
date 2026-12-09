// One half of a program in two objects, each compiled by another compiler:
// exceptions cross from one to the other in both directions, through
// frames that keep values in the registers a callee preserves.
#include <cstdio>
#include <stdexcept>
#include <string>

struct Trace {
    const char* name;
    explicit Trace(const char* n) : name(n) { std::printf("enter %s\n", name); }
    ~Trace() { std::printf("leave %s\n", name); }
};

// Defined in the other object.
long inner_pass(long (*f)(long), long x, long a, long b, long c, long d);
long inner_catch(long (*f)(long), long x);
long inner_sum(long a, long b, long c, long d, long e, long f, long x);
void inner_throw(int what);

long outer_thrower(long x) {
    Trace t("outer_thrower");
    if (x > 5) throw std::out_of_range("x is " + std::to_string(x));
    if (x < 0) throw x;
    return x * 7;
}

// Six values alive across a call that unwinds through the other object:
// they are in the registers a callee preserves, or the frame says where.
__attribute__((noinline)) long outer_keep(long x, long a, long b, long c, long d, long e) {
    long r;
    try {
        r = inner_pass(outer_thrower, x, a + 1, b + 2, c + 3, d + 4);
    } catch (const std::exception& ex) {
        std::printf("outer_keep caught %s\n", ex.what());
        r = -1;
    } catch (long v) {
        std::printf("outer_keep caught long %ld\n", v);
        r = -2;
    }
    return r + x + a * 3 + b * 5 + c * 7 + d * 11 + e * 13;
}

int main() {
    for (long x = -1; x <= 7; x += 4) std::printf("outer_keep(%ld) = %ld\n", x, outer_keep(x, x * 2, x - 3, x ^ 21, 100 - x, x << 2));
    for (long x = -1; x <= 7; x += 4) std::printf("inner_catch(%ld) = %ld\n", x, inner_catch(outer_thrower, x));
    for (long x = 0; x <= 4; x += 2) std::printf("inner_sum(%ld) = %ld\n", x, inner_sum(1, 2, 3, 4, 5, 6, x));
    for (int what = 0; what < 4; what++) {
        try {
            Trace t("main");
            inner_throw(what);
        } catch (int e) {
            std::printf("int %d\n", e);
        } catch (const std::string& s) {
            std::printf("string %s\n", s.c_str());
        } catch (const std::exception& e) {
            std::printf("exception %s\n", e.what());
        }
    }
    return 0;
}
