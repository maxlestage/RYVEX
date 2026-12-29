#include <cstdio>
#include <vector>
#include <climits>
enum class Color { red, green };
enum Small { one = 1, two = 2 };
struct Base { virtual ~Base() {} int x = 3; };
struct Derived : Base { int y = 4; };
int noret(int a) { if (a) return 1; }
int deref(Derived *d) { return d->y; }
int *nn(int *p) __attribute__((returns_nonnull));
int *nn(int *p) { return p; }
void take(int *p) __attribute__((nonnull));
void take(int *) {}
int main(int c, char **v) {
    int a = INT_MAX; a += c;
    std::printf("%d\n", a);
    int sh = 32 * c; std::printf("%d\n", 1 << (sh - 1 + 1) ? 1 : 2);
    int t[4] = {1, 2, 3, 4}; int i = 3 + c; std::printf("%d\n", t[i] ? 1 : 1);
    Small s; int raw = 77 * c; __builtin_memcpy(&s, &raw, 4); std::printf("%d\n", (int)s);
    bool b; char k = 5; __builtin_memcpy(&b, &k, 1); std::printf("%d\n", b ? 1 : 0);
    nn(c == 1 ? nullptr : &a); take(c == 1 ? nullptr : &a);
    alignas(8) char buf[16] = {}; std::printf("%d\n", *(int *)(buf + c));
    double big = 1e30 * c; std::printf("%d\n", (int)big);
    try { throw 5; } catch (int e) { std::printf("caught %d\n", e); }
    if (c > 5) std::printf("%d\n", deref(nullptr));
    return 0;
}
