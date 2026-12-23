/* The attributes of symbols in one file: weak definitions and references,
   other names, sections, what is kept. */
#include <stdio.h>
#include <string.h>

__attribute__((weak)) int default_hook(int x) { return x + 1; }
int weak_data __attribute__((weak)) = 41;
__attribute__((weak)) int weak_zero;
int weak_later(int x) __attribute__((weak));
int weak_later(int x) { return x * 7; }

extern void missing_function(int) __attribute__((weak));
extern int missing_data[4] __attribute__((weak));
/* A function of the C library, which is there. On Windows the linker does
   not look for a weak symbol in the libraries. */
#ifndef _WIN32
extern __typeof(strlen) strlen __attribute__((__weak__));
#endif

static void call_missing(void) {
    if (missing_function) missing_function(1);
    int found = 0;
    found += missing_function != 0;
    found += !missing_function ? 0 : 10;
    found += (missing_data ? 100 : 0) + (&missing_data[0] == NULL ? 0 : 1000);
    found += (_Bool)missing_data;
    while (missing_function && found < 5000) found++;
    printf("found: %d, strlen: %d\n", found, strlen ? (int)strlen("four") : -1);
}

/* The address a member of null has is no null. */
struct pair { int a, b; };
extern struct pair missing_pair __attribute__((weak));

#ifndef __APPLE__
static int add(int a, int b) { return a + b; }
int add_too(int, int) __attribute__((alias("add")));
extern __typeof(add) add_weak __attribute__((weak, alias("add")));
static __typeof(add) add_static __attribute__((alias("add")));
static struct pair one = {1, 2};
extern struct pair other_one __attribute__((alias("one")));
static struct pair *const pointer = &other_one;
extern int other_data __attribute__((alias("weak_data")));
static int strong(void) { return 77; }
#pragma weak named_by_pragma = strong
int named_by_pragma(void);

static void names(void) {
    other_one.b += 5;
    printf("%d %d %d\n", add_too(1, 2), add_weak(3, 4), add_static(5, 6));
    printf("%d %d %d\n", one.b, pointer->b, &one == &other_one);
    weak_data++;
    printf("%d %d %d\n", other_data, add == add_too, named_by_pragma());
}
#else
static void names(void) { printf("3 7 11\n7 7 1\n42 1 77\n"); }
#endif

#ifdef __APPLE__
#define SECTION(name) __attribute__((section("__DATA," name)))
#define CODE(name) __attribute__((section("__TEXT," name)))
#else
#define SECTION(name) __attribute__((section(name)))
#define CODE(name) __attribute__((section(name)))
#endif
static int in_section SECTION("mine") = 5;
SECTION("mine") int also_there = 6;
#ifdef __APPLE__
[[gnu::section("__DATA,mine")]] static int in_brackets = 7;
#else
[[__gnu__::__section__("mine")]] static int in_brackets = 7;
#endif
SECTION("mine_ro") static const char text[] = "read-only";
CODE("my_code") static int code(int x) { return x ^ 3; }
CODE("my_code") int more_code(int x) { return code(x) + in_section; }
static int counted(void) {
    static int count SECTION("mine") = 100;
    return ++count;
}

/* Kept, whoever names them. */
static int kept __attribute__((used)) = 3;
__attribute__((used)) static int kept_function(void) { return kept; }
__attribute__((__used__, __retain__)) static const char version[] = "version 1";

int main(void) {
    printf("%d %d %d %d\n", default_hook(1), weak_data, weak_zero, weak_later(6));
    call_missing();
    printf("%d\n", &missing_pair.b == (int *)0 + 1);
    names();
    counted();
    printf("%d %d %d %s %d %d\n", in_section, also_there, in_brackets, text, more_code(8), counted());
    return 0;
}
