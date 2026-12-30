// Exceptions that leave calls made inside small functions, which the
// optimizer puts in their callers; variables of blocks that end, whose
// places in the frame may be shared; chains of tests of one number.
#include <cstdio>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

static int now;

struct Loud {
    const char *name;
    explicit Loud(const char *n) : name(n) {}
    ~Loud() { std::printf("  end %s at %d\n", name, now); }
};

struct Other : std::runtime_error {
    int code;
    Other(int c, const std::string &what) : std::runtime_error(what), code(c) {}
};

__attribute__((noinline)) static int may_throw(int n, int at) {
    if (n == at) throw n;
    if (n == at + 100) throw Other(n, "other " + std::to_string(n));
    if (n == at + 200) throw std::string("text");
    return n + 1;
}

static inline int step(int n, int at) {
    Loud outer("outer");
    now += 1;
    int a = may_throw(n, at);
    now += 10;
    try {
        Loud inner("inner");
        now += 100;
        return may_throw(a, at) + n;
    } catch (const Other &e) {
        now += 1000;
        std::printf("  step got %s (%d)\n", e.what(), e.code);
        if (n > 105) throw;
        return e.code;
    }
}

static inline int guarded(int n, int at) {
    try {
        return step(n, at);
    } catch (int k) {
        std::printf("  int %d at %d\n", k, now);
        return -k;
    }
}

static int walk(int at, int from) {
    now = 0;
    int sum = 0;
    for (int n = from; n < from + 9; n += 3) {
        std::string turn = "turn " + std::to_string(n) + " of a name that is long";
        sum += guarded(n, at);
        std::printf("  %s: %d\n", turn.c_str(), sum);
    }
    return sum;
}

struct Big {
    long a[12];
    char text[40];
};

__attribute__((noinline)) static void fill(Big *b, long seed) {
    for (int i = 0; i < 12; i++) b->a[i] = seed * i;
    std::snprintf(b->text, sizeof b->text, "big %ld", seed);
}

__attribute__((noinline)) static long read(const Big *b, const Big *c) {
    return b->a[11] * 100 + c->a[1] + (long)std::strlen(b->text);
}

static long blocks(long n) {
    long sum = 0;
    const Big *kept = nullptr;
    Big long_lived;
    fill(&long_lived, n);
    if (n % 3) {
        Big one;
        fill(&one, n + 1);
        sum += read(&one, &long_lived);
    } else {
        Big two;
        fill(&two, n + 2);
        kept = &long_lived;
        sum += read(&two, kept);
    }
    for (int i = 0; i < 3; i++) {
        Big three = long_lived, four;
        fill(&four, i);
        sum += read(&three, &four) + (&three == &four) + (&four == kept);
        std::swap(long_lived, four);
    }
    return sum + read(&long_lived, &long_lived);
}

static const char *kind(unsigned n) {
    if (n == 3) return "three";
    if (n == 9) return "nine";
    switch (n) {
    case 0: return "zero";
    case 1: return "one";
    case 3: return "never";
    case 12: return "twelve";
    }
    if (n == 40 || n == 41) return "forty";
    if (n == 12) return "never";
    return "many";
}

static int number(int c) {
    switch (c) {
    case 'a': return 7;
    case 'b': return 8;
    case 'c': return 9;
    case 'd': return 10;
    case 'e': return 11;
    default: return c == 'z' ? 1 : 0;
    }
}

int main(int argc, char **) {
    for (int at : {2, 3, 5, 6, 9, 77}) {
        for (int from : {2, 102, 202}) {
            std::printf("at %d from %d\n", at * argc, from);
            try {
                std::printf("  sum %d\n", walk(at * argc, from));
            } catch (const std::exception &e) {
                std::printf("  main got %s at %d\n", e.what(), now);
            } catch (const std::string &s) {
                std::printf("  main got %s at %d\n", s.c_str(), now);
            }
        }
    }
    for (long n = 0; n < 5; n++) std::printf("%ld ", blocks(n * argc));
    std::puts("");
    for (unsigned n = 0; n < 45; n += argc) std::printf("%s ", kind(n));
    std::puts("");
    for (int c : std::string("abcdefz")) std::printf("%d ", number(c));
    std::puts("");
    std::map<std::string, std::vector<int>> all;
    for (int i = 0; i < 20; i++) {
        try {
            all[kind(i)].push_back(may_throw(i, 7));
        } catch (int k) {
            all["thrown"].push_back(k);
        }
    }
    for (auto &[name, list] : all) {
        std::printf("%s", name.c_str());
        for (int x : list) std::printf(" %d", x);
        std::puts("");
    }
}
