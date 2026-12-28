// A part of the program of `ir_debug.rs` whose lines are of another file.
namespace geo {

enum class Color : unsigned char { Red = 1, Green, Blue = 7 };

struct Point {
    int x;
    long y;
    long norm() const { return x * x + y * y; }
};

class Shape {
public:
    static int count;
    explicit Shape(Color c) : color(c) { count++; }
    virtual long area() const { return 0; }

protected:
    Color color;
    unsigned flags : 3;
};

template <typename T, int N> struct Box {
    T items[N];
    T sum() const {
        T total = 0;
        for (int i = 0; i < N; i++)
            total += items[i];
        return total;
    }
};

} // namespace geo
