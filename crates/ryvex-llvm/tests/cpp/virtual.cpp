// Virtual calls: abstract bases, overrides, multiple inheritance, destructors.
#include "../c/common.h"

static int destroyed = 0;

struct Shape {
    virtual ~Shape() { destroyed++; }
    virtual double area() const = 0;
    virtual const char *name() const { return "shape"; }
    double twice() const { return 2 * area(); }
};

struct Rect : Shape {
    Rect(double w, double h) : w(w), h(h) {}
    double area() const override { return w * h; }
    const char *name() const override { return "rect"; }
    double w, h;
};

struct Square : Rect {
    explicit Square(double s) : Rect(s, s) {}
    const char *name() const override { return "square"; }
};

struct Circle : Shape {
    explicit Circle(double r) : r(r) {}
    double area() const override { return 3.0 * r * r; }
    double r;
};

struct Printable {
    virtual ~Printable() {}
    virtual int code() const = 0;
};

struct Tagged : Shape, Printable {
    explicit Tagged(int t) : tag(t) {}
    double area() const override { return tag * 1.5; }
    int code() const override { return tag * 7; }
    int tag;
};

static int code_of(const Printable &p) { return p.code(); }

int main() {
    Shape *shapes[] = {new Rect(2, 3), new Square(4), new Circle(1.5), new Tagged(6)};
    double total = 0;
    for (Shape *s : shapes) {
        printf("%s %.2f %.2f\n", s->name(), s->area(), s->twice());
        total += s->area();
    }
    Tagged *t = static_cast<Tagged *>(shapes[3]);
    int c = code_of(*t);
    for (Shape *s : shapes)
        delete s;
    printf("total %.2f code %d destroyed %d\n", total, c, destroyed);
    return c + destroyed;
}
