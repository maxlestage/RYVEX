/* Functions the loader chooses (ifunc): global, static and hidden, called,
   called last, by their addresses, in tables. */
int printf(const char *, ...);
int f(int) __attribute__((ifunc("choose_f")));
static long g(long, double) __attribute__((ifunc("choose_g")));
extern int hid(void) __attribute__((ifunc("choose_h"), visibility("hidden")));
static int resolved;
static int f1(int x) { return x + 1; }
static int f2(int x) { return x * 2; }
void *choose_f(void) { resolved++; return resolved ? (void *)f2 : (void *)f1; }
static long g1(long a, double b) { return a + (long)b; }
static void *choose_g(void) { resolved++; return g1; }
static int h1(void) { return 77; }
static int (*choose_h(void))(void) { resolved++; return h1; }
typedef int fn(int);
fn *table[] = { f, f1 };
long (*const gs)(long, double) = g;
fn *address(void) { return f; }
long (*address_g(void))(long, double) { return g; }
int call(int x) { return f(x) + f(x + 1); }
int tail(int x) { return f(x); }
long callg(long x) { return g(x, 2.5); }
int callh(void) { return hid(); }
int same(fn *p) { return p == f; }
int counted(void) { return resolved; }
