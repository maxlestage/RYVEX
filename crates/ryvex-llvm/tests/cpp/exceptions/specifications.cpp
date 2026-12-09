// flags: -std=c++14 -Wno-deprecated
// Dynamic exception specifications (C++14): an exception a function does
// not list calls std::unexpected, whose handler may throw one it lists.
#include <cstdio>
#include <cstdlib>
#include <exception>

static void raise(int what) {
    if (what == 1) throw 1;
    if (what == 2) throw 2.5;
    if (what == 3) throw 'c';
}

static void only_int(int what) throw(int) { raise(what); }

static void int_or_double(int what) throw(int, double) { raise(what); }

static void nothing(int what) throw() { raise(what); }

int main() {
    std::set_unexpected([] {
        std::printf("unexpected: an int in its place\n");
        throw 77;
    });
    std::set_terminate([] {
        std::printf("terminate\n");
        std::fflush(stdout);
        std::abort();
    });
    for (int i = 0; i <= 3; i++) {
        try {
            only_int(i);
            std::printf("only_int(%d) returned\n", i);
        } catch (int e) {
            std::printf("only_int(%d) threw %d\n", i, e);
        }
        try {
            int_or_double(i);
            std::printf("int_or_double(%d) returned\n", i);
        } catch (int e) {
            std::printf("int_or_double(%d) threw %d\n", i, e);
        } catch (double e) {
            std::printf("int_or_double(%d) threw %.1f\n", i, e);
        }
    }
    nothing(0);
    std::printf("nothing(0) returned\n");
    std::fflush(stdout);
    nothing(1);
    std::printf("never printed\n");
    return 0;
}
