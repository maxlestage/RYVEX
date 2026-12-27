/* The scopes of variables with `cleanup` that an exception of C++ leaves:
   what each cleans, in which order, once each. */
int printf(const char *, ...);
void thrower(int);
int maybe(int);
struct big { long a[5]; };
struct big make(int);
struct pair { double a, b; } two(int);
double sum(int n, ...);
static void done(int *p) { printf("done %d\n", *p); }
static void last(int *p) { printf("last %d\n", *p); }
static void throws(int *p) { printf("throws %d\n", *p); thrower(*p); }
#define CLEAN __attribute__((cleanup(done)))
int one(int x) { CLEAN int a = x; thrower(x); a++; return a; }
int nested(int x) {
    CLEAN int a = 1;
    a += maybe(x);
    {
        CLEAN int b = 2;
        b += maybe(x - 1);
        for (int i = 0; i < 3; i++) {
            __attribute__((cleanup(last))) int c = 10 * i;
            if (i == 1) continue;
            thrower(x - 2 - i);
            if (x == 50) break;
            if (x == 60) goto out;
            if (x == 70) return a + b + c;
        }
        maybe(x - 5);
    }
out:
    maybe(x - 6);
    return a;
}
int init(int x) { CLEAN int a = maybe(x); CLEAN int b = maybe(x - 1); return a + b; }
int in_cleanup(int x) {
    CLEAN int a = 1;
    __attribute__((cleanup(throws))) int b = x;
    CLEAN int c = 3;
    return a + b + c;
}
long results(int x) {
    CLEAN int a = 7;
    struct big b = make(x);
    struct pair p = two(x - 1);
    long double l = sum(3, 1.0, 2.0, (double)x);
    a += (int)l;
    thrower(x - 2);
    return b.a[4] + (long)(p.a + p.b) + a;
}
int array(int x) {
    CLEAN int a = x;
    int v[x + 3];
    CLEAN int b = x + 1;
    int w[x + 5];
    for (int i = 0; i < x + 3; i++) v[i] = w[i] = i;
    thrower(x);
    return v[x] + w[1];
}
int pointer(int (*f)(int), int x) { CLEAN int a = x; int r = ({ CLEAN int b = 5; f(x) + b; }); return r + a; }
static inline int inlined(int x) { CLEAN int a = x; return maybe(x) + 1; }
int outer(int x) { CLEAN int a = 100; return inlined(x) + inlined(x - 1); }
