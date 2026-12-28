// The program of `ir_debug.rs`: no library, no exception. It returns 2.
#include "shapes.h"

typedef unsigned long word;
int geo::Shape::count = 0;
word total = 7;
static const char *const label = "shapes";
int table[2][3] = {{1, 2, 3}, {4, 5, 6}};

namespace geo {
class Square : public Shape {
public:
    Square(Point p, int s) : Shape(Color::Blue), corner(p), side(s) { flags = 5; }
    long area() const override
    {
        long a = side;
        return a * side;
    }

private:
    Point corner;
    int side;
};
} // namespace geo

__attribute__((noinline)) int add(int a, int &b)
{
    int c = a + b;
    b = c;
    return c;
}

__attribute__((noinline)) long fact(int n)
{
    static int calls;
    calls++;
    if (n <= 1)
        return 1;
    return n * fact(n - 1);
}

static inline __attribute__((always_inline)) long twice(long v)
{
    long w = v * 2;
    total += fact((int)(w & 3));
    return w;
}

int main()
{
    int nums[4] = {3, 9, 2, 4};
    geo::Point p{3, 4};
    geo::Square square(p, 5);
    const geo::Shape &shape = square;
    geo::Box<short, 3> box = {{10, 20, 30}};
    float f = 1.5f;
    bool ok = total > 2;
    char ch = label[0];
    int m = nums[1];
    if (ok) {
        int m = add(nums[0], nums[2]);
        total += m + (int)(f * 2);
    }
    long s = twice(shape.area());
    total += s + p.norm() + box.sum() + ch + m + (long)fact(5) + table[1][2];
    return (int)(total % 100);
}
