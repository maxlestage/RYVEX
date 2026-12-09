// An exception nothing catches: std::terminate, then SIGABRT.
#include <cstdio>
#include <stdexcept>

static int level(int n) {
    if (n == 0) throw std::runtime_error("nobody catches this");
    return level(n - 1) + 1;
}

int main() {
    try {
        std::printf("before\n");
        std::fflush(stdout);
        std::printf("%d\n", level(5));
    } catch (int) {
        std::printf("not an int\n");
    }
    return 0;
}
