/* The symbols of a shared library (LIBRARY) and of its program: what the
   library defines weakly and the program defines too (STRONG), what the
   library only asks for and the program may not have, other names the
   library exports, and records and constructors placed in sections. The
   tests compile each side with RYVEX and with the compilers of the target:
   every program prints the same. The numbers with two names do not change: a
   program of fixed address has its own copy of those it names, as another
   name of the library does not. */
#include <stdio.h>

#ifdef LIBRARY
__attribute__((weak)) int hook(int x) { return x + 1; }
int level __attribute__((weak)) = 3;

/* Of the program, when it has them. */
extern int callback(int) __attribute__((weak));
extern int setting __attribute__((weak));
static int through(int) __attribute__((weakref("callback")));

int first(int x) { return x * 2; }
int other(int) __attribute__((alias("first")));
int weak_other(int) __attribute__((weak, alias("first")));
static int numbers[4] = {1, 2, 3, 4};
extern int shown[4] __attribute__((alias("numbers")));
#pragma weak by_pragma = first
int by_pragma(int);

struct record { const char *name; int value; };
#define RECORD(name, value) \
    static struct record name __attribute__((section("records"), used)) = {#name, value}
RECORD(red, 1);
RECORD(green, 20);
RECORD(blue, 300);
extern struct record __start_records[] __attribute__((visibility("hidden")));
extern struct record __stop_records[] __attribute__((visibility("hidden")));

static int ready;
static void setup(void) { ready = 5; }
static void (*at_start)(void) __attribute__((section(".init_array"), used)) = setup;
__attribute__((section("placed_here"), noinline)) static int placed(int x) { return x + ready; }

int run(void) {
    printf("hook %d, level %d\n", hook(1), level);
    printf("callback %d, setting %d, weakref %d\n", callback ? callback(1) : -1, &setting ? setting : -1,
           through ? through(2) : -1);
    printf("names %d %d %d %d\n", other(4), weak_other(5), by_pragma(6), shown[2]);
    int sum = 0;
    for (struct record *r = __start_records; r < __stop_records; r++) sum += r->value + r->name[0];
    printf("records %d: %d\n", (int)(__stop_records - __start_records), sum);
    printf("placed %d\n", placed(1));
    return 0;
}
#else
int run(void);
int first(int), other(int), by_pragma(int);
extern int shown[4];
extern int not_there(int) __attribute__((weak));
#ifdef STRONG
int hook(int x) { return x + 100; }
int level = 44;
int callback(int x) { return x + 1000; }
int setting = 55;
int weak_other(int x) { return x + 7; }
#else
int hook(int);
extern int level;
int weak_other(int);
#endif

int main(void) {
    run();
    printf("the program: %d %d %d %d, %d\n", hook(2), level, weak_other(1), shown[2], not_there == 0);
    printf("the program: %d %d %d\n", first(1), other(2), by_pragma(3));
    fflush(stdout);
    return 0;
}
#endif
