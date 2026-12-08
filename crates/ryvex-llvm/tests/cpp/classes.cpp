// Classes: constructors, destructors, operators, references, new and delete.
#include "../c/common.h"

class Vec2 {
  public:
    Vec2(double x = 0, double y = 0) : x_(x), y_(y) {}
    Vec2 operator+(const Vec2 &o) const { return Vec2(x_ + o.x_, y_ + o.y_); }
    Vec2 operator*(double k) const { return Vec2(x_ * k, y_ * k); }
    Vec2 &operator+=(const Vec2 &o) {
        x_ += o.x_;
        y_ += o.y_;
        return *this;
    }
    double dot(const Vec2 &o) const { return x_ * o.x_ + y_ * o.y_; }
    double x() const { return x_; }
    double y() const { return y_; }

  private:
    double x_, y_;
};

static int live = 0;

class Buffer {
  public:
    explicit Buffer(int n) : n_(n), data_(new int[n]) {
        live++;
        for (int i = 0; i < n; i++)
            data_[i] = i * i;
    }
    Buffer(const Buffer &o) : n_(o.n_), data_(new int[o.n_]) {
        live++;
        for (int i = 0; i < n_; i++)
            data_[i] = o.data_[i];
    }
    ~Buffer() {
        live--;
        delete[] data_;
    }
    int &operator[](int i) { return data_[i]; }
    int sum() const {
        int s = 0;
        for (int i = 0; i < n_; i++)
            s += data_[i];
        return s;
    }

  private:
    int n_;
    int *data_;
};

struct Counter {
    int count = 0;
    void bump(int &out) { out = ++count; }
};

static void swap_refs(int &a, int &b) {
    int t = a;
    a = b;
    b = t;
}

int main() {
    Vec2 a(1, 2), b(3, -1);
    Vec2 c = a + b * 2;
    c += Vec2(0.5, 0.5);
    printf("vec %.2f %.2f dot %.2f\n", c.x(), c.y(), a.dot(b));
    int total = 0;
    {
        Buffer buf(10);
        Buffer copy = buf;
        copy[3] = 100;
        total = buf.sum() + copy.sum();
        printf("live %d sums %d %d\n", live, buf.sum(), copy.sum());
    }
    printf("live after %d\n", live);
    Counter k;
    int out = 0;
    for (int i = 0; i < 5; i++)
        k.bump(out);
    int x = 1, y = 2;
    swap_refs(x, y);
    Buffer *heap = new Buffer(4);
    int hs = heap->sum();
    delete heap;
    printf("counter %d swap %d %d heap %d live %d\n", out, x, y, hs, live);
    return (total + out) % 256;
}
