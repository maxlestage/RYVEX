// Unwinding through several frames: every destructor runs, in order.
#include <cstdio>

static int live = 0;

struct Noisy {
    const char* name;
    int id;
    Noisy(const char* n, int i) : name(n), id(i) {
        live++;
        std::printf("+%s%d ", name, id);
    }
    Noisy(const Noisy& o) : name(o.name), id(o.id + 100) {
        live++;
        std::printf("+%s%d ", name, id);
    }
    ~Noisy() {
        live--;
        std::printf("-%s%d ", name, id);
    }
};

// A constructor that throws: the members and bases already built are destroyed.
struct Pair {
    Noisy first;
    Noisy second;
    Pair(int n) : first("first", n), second("second", n) {
        if (n == 3) throw n;
    }
};

struct Fails {
    Noisy part;
    Fails(int n) : part("part", n) { throw "constructor"; }
};

static int leaf(int depth, int fail_at) {
    Noisy n("leaf", depth);
    if (depth == fail_at) throw depth;
    return depth;
}

static int middle(int depth, int fail_at) {
    Noisy a("a", depth);
    int r = leaf(depth, fail_at);
    Noisy b("b", depth);
    if (depth > 0) r += middle(depth - 1, fail_at);
    Noisy c("c", depth);
    return r + 1;
}

static int array_of_objects(int fail) {
    try {
        Pair pairs[4] = {Pair(0), Pair(1), Pair(fail), Pair(4)};
        return pairs[3].first.id;
    } catch (int e) {
        std::printf("| array failed at %d\n", e);
        return -e;
    }
}

static int heap(int n) {
    try {
        Fails* f = new Fails(n);
        delete f;
        return 0;
    } catch (const char* s) {
        std::printf("| new failed in the %s\n", s);
        return 1;
    }
}

// A destructor that handles an exception of its own while another unwinds.
struct Careful {
    ~Careful() {
        try {
            throw 7;
        } catch (int e) {
            std::printf("(inside destructor %d) ", e);
        }
    }
};

static void by_value(Noisy n) {
    Careful c;
    Noisy local("local", n.id);
    throw n;
}

// A handler that does not take the exception: the objects of its function
// are destroyed all the same, those of the `try` first.
static int passes(int x) {
    Noisy before("before", x);
    try {
        Noisy inside("inside", x);
        if (x == 1) throw 2.5;
        if (x == 2) throw x;
        if (x == 3) throw "text";
    } catch (int e) {
        std::printf("| handled %d ", e);
        return e;
    }
    Noisy after("after", x);
    return 0;
}

int main() {
    for (int fail = -1; fail <= 3; fail++) {
        try {
            int r = middle(3, fail);
            std::printf("| returned %d\n", r);
        } catch (int e) {
            std::printf("| caught %d\n", e);
        }
        std::printf("live %d\n", live);
    }
    std::printf("array %d\n", array_of_objects(2));
    std::printf("array %d\n", array_of_objects(3));
    std::printf("live %d\n", live);
    std::printf("heap %d\n", heap(1));
    std::printf("live %d\n", live);
    try {
        Noisy arg("arg", 1);
        by_value(arg);
    } catch (const Noisy& n) {
        std::printf("| caught %s%d\n", n.name, n.id);
    }
    std::printf("live %d\n", live);
    for (int x = 0; x < 4; x++) {
        try {
            std::printf("| passes %d\n", passes(x));
        } catch (double d) {
            std::printf("| a double %.1f\n", d);
        } catch (...) {
            std::printf("| something else\n");
        }
        std::printf("live %d\n", live);
    }
    return live;
}
