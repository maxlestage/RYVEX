// Throws through the functions of cleanup.c.
#include <cstdio>
#include <cstdarg>
#include <initializer_list>
struct big { long a[5]; };
struct pair { double a, b; };
extern "C" {
int one(int), nested(int), init(int), in_cleanup(int), array(int), pointer(int (*)(int), int), outer(int);
long results(int);
void thrower(int x) { if (!x) throw 42; }
int maybe(int x) { if (!x) throw 43L; return x; }
big make(int x) { if (!x) throw 1.5; return big{{1, 2, 3, 4, x}}; }
pair two(int x) { thrower(x); return pair{x + .5, 2}; }
double sum(int n, ...) { va_list l; va_start(l, n); double r = 0; while (n--) r += va_arg(l, double); va_end(l); return r; }
}
template <class F> void run(const char *name, int x, F f) {
    try { long r = f(x); std::printf("%s(%d) = %ld\n", name, x, r); }
    catch (int e) { std::printf("%s(%d) throws int %d\n", name, x, e); }
    catch (long e) { std::printf("%s(%d) throws long %ld\n", name, x, e); }
    catch (double e) { std::printf("%s(%d) throws double %g\n", name, x, e); }
}
int main() {
    for (int x : {0, 1, 2, 3, 4, 5, 6, 7, 50, 60, 70}) {
        run("one", x, one);
        run("nested", x, nested);
        run("init", x, init);
        run("in_cleanup", x, in_cleanup);
        run("results", x, results);
        run("array", x, array);
        run("pointer", x, [](int x) { return pointer(maybe, x); });
        run("outer", x, outer);
    }
}
