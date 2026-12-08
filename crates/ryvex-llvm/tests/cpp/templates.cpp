// Templates: functions, classes, specializations, a small container.
#include "../c/common.h"

template <typename T> T max_of(const T *v, int n) {
    T m = v[0];
    for (int i = 1; i < n; i++)
        if (v[i] > m)
            m = v[i];
    return m;
}

template <typename T, int N> struct Array {
    T items[N];
    int size() const { return N; }
    T &operator[](int i) { return items[i]; }
    template <typename F> T reduce(F f, T init) const {
        for (int i = 0; i < N; i++)
            init = f(init, items[i]);
        return init;
    }
};

template <typename T> class Stack {
  public:
    Stack() : data_(nullptr), size_(0), cap_(0) {}
    ~Stack() { free(data_); }
    void push(const T &x) {
        if (size_ == cap_) {
            cap_ = cap_ ? cap_ * 2 : 4;
            data_ = static_cast<T *>(realloc(data_, sizeof(T) * cap_));
        }
        data_[size_++] = x;
    }
    T pop() { return data_[--size_]; }
    bool empty() const { return size_ == 0; }
    int size() const { return size_; }

  private:
    T *data_;
    int size_, cap_;
};

template <typename T> struct Describe { static const char *name() { return "other"; } };
template <> struct Describe<int> { static const char *name() { return "int"; } };
template <> struct Describe<double> { static const char *name() { return "double"; } };

struct Point {
    int x, y;
    bool operator>(const Point &o) const { return x * x + y * y > o.x * o.x + o.y * o.y; }
};

template <typename T> constexpr T square(T x) { return x * x; }

int main() {
    int iv[] = {4, 9, 2, 7};
    double dv[] = {1.5, -3.0, 8.25};
    Point pv[] = {{1, 1}, {3, 4}, {-5, 0}, {2, 2}};
    Point pm = max_of(pv, 4);
    printf("%d %.2f (%d,%d)\n", max_of(iv, 4), max_of(dv, 3), pm.x, pm.y);
    Array<long, 6> arr;
    for (int i = 0; i < arr.size(); i++)
        arr[i] = (i + 1) * 10;
    long s = arr.reduce([](long a, long b) { return a + b; }, 0L);
    long p = arr.reduce([](long a, long b) { return a * b % 1000003; }, 1L);
    printf("reduce %ld %ld\n", s, p);
    Stack<int> st;
    for (int i = 0; i < 20; i++)
        st.push(square(i));
    long popped = 0;
    while (!st.empty())
        popped = popped * 3 % 1000000 + st.pop();
    Stack<double> ds;
    ds.push(1.25);
    ds.push(2.5);
    double dsum = ds.pop() + ds.pop();
    printf("stack %ld %.2f %s %s %s\n", popped, dsum, Describe<int>::name(), Describe<double>::name(),
           Describe<char>::name());
    return (int)(popped % 256);
}
