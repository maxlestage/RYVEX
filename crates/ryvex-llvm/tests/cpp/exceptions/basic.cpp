// Exceptions thrown and caught in one program: by value, by reference, by
// base class, catch-all, rethrow, nested try blocks.
#include <cstdio>

struct Shape {
    virtual ~Shape() {}
    virtual const char* name() const { return "shape"; }
};
struct Circle : Shape {
    int radius;
    explicit Circle(int r) : radius(r) {}
    const char* name() const override { return "circle"; }
};
struct Point {
    int x, y;
};

static void raise(int what) {
    switch (what) {
    case 1: throw 42;
    case 2: throw 2.5;
    case 3: throw "text";
    case 4: throw Circle(7);
    case 5: throw Point{3, 4};
    case 6: throw 'c';
    case 7: throw 123456789012345LL;
    case 8: throw static_cast<unsigned char>(200);
    default: break;
    }
}

static int classify(int what) {
    try {
        raise(what);
        return 0;
    } catch (int e) {
        std::printf("int %d\n", e);
        return 1;
    } catch (double e) {
        std::printf("double %.2f\n", e);
        return 2;
    } catch (const char* e) {
        std::printf("string %s\n", e);
        return 3;
    } catch (const Shape& e) {
        std::printf("shape %s\n", e.name());
        return 4;
    } catch (Point e) {
        std::printf("point %d %d\n", e.x, e.y);
        return 5;
    } catch (long long e) {
        std::printf("long long %lld\n", e);
        return 7;
    } catch (...) {
        std::printf("something else\n");
        return 99;
    }
}

static int by_value_copy() {
    try {
        throw Circle(5);
    } catch (Shape s) {
        // Sliced: the copy is a Shape.
        std::printf("sliced %s\n", s.name());
        return 1;
    }
}

static int rethrow(int what) {
    try {
        try {
            raise(what);
        } catch (int e) {
            std::printf("inner int %d, again\n", e);
            throw;
        } catch (...) {
            std::printf("inner other, again\n");
            throw;
        }
    } catch (int e) {
        std::printf("outer int %d\n", e);
        return e + 1;
    } catch (const Circle& c) {
        std::printf("outer circle %d\n", c.radius);
        return c.radius;
    } catch (...) {
        std::printf("outer other\n");
        return -1;
    }
    return 0;
}

static int nested(int a, int b) {
    int r = 0;
    try {
        try {
            raise(a);
            r += 1;
        } catch (double) {
            r += 10;
            try {
                raise(b);
                r += 100;
            } catch (int e) {
                r += 1000 + e;
            }
            r += 10000;
        }
        raise(b);
        r += 100000;
    } catch (int e) {
        r += 1000000 + e;
    } catch (...) {
        r = -r;
    }
    return r;
}

// A new exception thrown from a handler replaces the one being handled.
static int replace() {
    try {
        try {
            throw 1;
        } catch (int e) {
            throw e + 0.5;
        }
    } catch (double d) {
        std::printf("replaced by %.1f\n", d);
        return 1;
    }
    return 0;
}

int main() {
    int sum = 0;
    for (int i = 0; i <= 8; i++) sum = sum * 3 + classify(i);
    std::printf("classify %d\n", sum);
    std::printf("copy %d\n", by_value_copy());
    for (int i = 0; i <= 5; i++) std::printf("rethrow(%d) = %d\n", i, rethrow(i));
    for (int a = 0; a <= 3; a++)
        for (int b = 0; b <= 3; b++) std::printf("nested(%d, %d) = %d\n", a, b, nested(a, b));
    std::printf("replace %d\n", replace());
    return sum & 0x7f;
}
