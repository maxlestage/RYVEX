// Run-time type information with exceptions: dynamic_cast, typeid,
// std::bad_cast, handlers chosen by the dynamic type, pointers.
#include <cstdio>
#include <cstring>
#include <typeinfo>

struct Animal {
    virtual ~Animal() {}
    virtual int legs() const = 0;
};
struct Dog : Animal {
    int legs() const override { return 4; }
};
struct Bird : Animal {
    int legs() const override { return 2; }
};
struct Robot {
    virtual ~Robot() {}
};
struct RoboDog : Dog, Robot {};

static int describe(Animal& a) {
    try {
        Dog& d = dynamic_cast<Dog&>(a);
        return d.legs() * 10;
    } catch (const std::bad_cast&) {
        std::printf("not a dog\n");
        return a.legs();
    }
}

static void raise(int which) {
    static Dog dog;
    static Bird bird;
    static RoboDog robodog;
    switch (which) {
    case 0: throw &dog;
    case 1: throw &bird;
    case 2: throw &robodog;
    case 3: throw static_cast<Animal*>(&bird);
    case 4: throw static_cast<Robot*>(&robodog);
    case 5: throw nullptr;
    default: throw RoboDog();
    }
}

static int handle(int which) {
    try {
        raise(which);
    } catch (Dog* d) {
        if (d == nullptr) return 300;
        return 100 + d->legs() + (dynamic_cast<Robot*>(d) != nullptr);
    } catch (Animal* a) {
        return 200 + a->legs() + (typeid(*a) == typeid(Bird));
    } catch (Robot* r) {
        return 400 + (dynamic_cast<Animal*>(r) != nullptr);
    } catch (const Robot& r) {
        return 500 + (typeid(r) == typeid(RoboDog));
    }
    return 0;
}

int main() {
    Dog d;
    Bird b;
    std::printf("%d %d\n", describe(d), describe(b));
    for (int i = 0; i <= 6; i++) std::printf("handle(%d) = %d\n", i, handle(i));
    Animal* a = &b;
    std::printf("%d %d\n", typeid(*a) == typeid(Bird), typeid(*a) == typeid(Dog));
    try {
        Animal* null = nullptr;
        std::printf("%s\n", typeid(*null).name());
    } catch (const std::bad_typeid&) {
        std::printf("bad_typeid\n");
    }
    return std::strlen(typeid(RoboDog).name()) > 0 ? 0 : 1;
}
