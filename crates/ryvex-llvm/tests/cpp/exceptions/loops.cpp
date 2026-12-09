// Exceptions in loops, through function pointers, virtual calls and
// lambdas: values of the loop are still right in the handlers and after.
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

struct Step {
    virtual ~Step() {}
    virtual long apply(long x) const = 0;
};
struct Add : Step {
    long n;
    explicit Add(long v) : n(v) {}
    long apply(long x) const override { return x + n; }
};
struct Checked : Step {
    long limit;
    explicit Checked(long l) : limit(l) {}
    long apply(long x) const override {
        if (x > limit) throw x - limit;
        return x * 2;
    }
};

static long through_pointer(long (*f)(long), long x) { return f(x) + 1; }

static long odd_only(long x) {
    if (x % 2 == 0) throw std::string("even ") + std::to_string(x);
    return x;
}

static long pipeline(const std::vector<const Step*>& steps, long start) {
    long x = start, failures = 0, last = 0;
    for (std::size_t round = 0; round < 6; round++) {
        for (std::size_t i = 0; i < steps.size(); i++) {
            try {
                x = steps[i]->apply(x);
            } catch (long over) {
                failures++;
                last = over + (long)i;
                x -= over;
            }
        }
    }
    return x * 1000 + failures * 10 + last;
}

static long retry(const std::function<long(long)>& f, long x) {
    for (int attempt = 0;; attempt++) {
        try {
            return f(x + attempt) + attempt * 100;
        } catch (const std::string& s) {
            std::printf("attempt %d: %s\n", attempt, s.c_str());
        }
    }
}

int main() {
    Add a(3);
    Checked c(40);
    Add b(11);
    std::vector<const Step*> steps = {&a, &c, &b, &c};
    for (long start = 0; start < 30; start += 7) std::printf("pipeline(%ld) = %ld\n", start, pipeline(steps, start));
    long sum = 0;
    for (long i = 0; i < 10; i++) {
        try {
            sum += through_pointer(odd_only, i);
        } catch (const std::string& s) {
            sum -= (long)s.size();
        }
    }
    std::printf("sum %ld\n", sum);
    long base = 10;
    std::printf("retry %ld\n", retry([&](long x) { return odd_only(x) + base; }, 4));
    std::printf("retry %ld\n", retry([&](long x) { return through_pointer(odd_only, x * 2 + 2 - (x > 6)); }, 4));
    // An exception that leaves a loop early, with what the loop computed.
    long product = 1;
    int i = 0;
    try {
        for (i = 1; i < 100; i++) {
            product *= i;
            if (product > 1000000) throw i;
        }
    } catch (int at) {
        std::printf("stopped at %d (%d), product %ld\n", at, i, product);
    }
    return (int)(sum & 0x3f);
}
