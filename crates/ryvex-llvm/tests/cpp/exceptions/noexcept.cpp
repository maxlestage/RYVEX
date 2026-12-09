// An exception that reaches a `noexcept` function ends the program:
// std::terminate, then SIGABRT.
#include <cstdio>
#include <cstdlib>
#include <exception>

struct Guard {
    ~Guard() { std::printf("guard released\n"); }
};

static void thrower(int x) {
    if (x > 2) throw x;
    std::printf("thrower(%d) returns\n", x);
}

static void barrier(int x) noexcept {
    Guard g;
    thrower(x);
}

int main() {
    std::set_terminate([] {
        std::printf("terminate called\n");
        std::fflush(stdout);
        std::abort();
    });
    try {
        for (int i = 0; i < 5; i++) barrier(i);
    } catch (int e) {
        std::printf("never caught %d\n", e);
    }
    return 0;
}
