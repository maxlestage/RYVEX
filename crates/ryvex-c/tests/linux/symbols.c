/* What a program says of its symbols to the linker, in two files (FIRST has
   main, SECOND the rest): weak definitions another file replaces, symbols
   that may be absent, other names of a function or a variable, and
   definitions placed in sections, which the program reads between
   __start_NAME and __stop_NAME or which the startup code calls. Compiled by
   two compilers and linked in both orders: of two weak definitions the
   linker takes the first. The program needs no C library. */
#ifdef __RYVEX__
#define sys_write(p, n) __ryvex_write(1, p, n)
#else
long write(int, const void *, unsigned long);
#define sys_write(p, n) write(1, p, n)
#endif

static void say(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    sys_write(s, n);
}

static void show(const char *what, int v) {
    char digits[16];
    int n = sizeof digits;
    unsigned u = v < 0 ? -(unsigned)v : (unsigned)v;
    digits[--n] = '\n';
    do digits[--n] = (char)('0' + u % 10); while (u /= 10);
    if (v < 0) digits[--n] = '-';
    say(what);
    say(": ");
    sys_write(digits + n, sizeof digits - n);
}

/* A table each file adds its records to, with no other link between them:
   nothing names a record. */
struct record {
    const char *name;
    long value;
};
#define RECORD(name, value) \
    static const struct record record_##name __attribute__((section("records"), used)) = {#name, value}

#ifdef SECOND
#define SIDE(a, b) b
#else
#define SIDE(a, b) a
#endif

/* Both files define these. */
__attribute__((weak)) int first_wins(void) { return SIDE(1, 2); }
int first_data __attribute__((__weak__)) = SIDE(3, 4);
[[gnu::weak]] int first_zeros[SIDE(4, 2)];

typedef void hook(void);

/* Variable arguments, for definitions here that are weak or have another
   name: the sum of `n` numbers, each an int and a double in turn, and of
   structures. */
struct pair {
    int a;
    double b;
};
#define SUM(name, start)                                                             \
    int name(int n, ...) {                                                           \
        __builtin_va_list ap;                                                        \
        __builtin_va_start(ap, n);                                                   \
        double sum = start;                                                          \
        for (int i = 0; i < n; i++)                                                  \
            sum += i % 3 == 0 ? __builtin_va_arg(ap, int)                            \
                 : i % 3 == 1 ? __builtin_va_arg(ap, double)                         \
                              : __builtin_va_arg(ap, struct pair).b;                 \
        __builtin_va_end(ap);                                                        \
        return (int)sum;                                                             \
    }

#ifndef SECOND
RECORD(one, 1);
RECORD(two, 20);

/* The defaults: the other file has definitions that are not weak. Their
   values here are never those the program sees. */
__attribute__((weak)) int replaced(void) { return -1; }
__attribute__((weak)) int replaced_data = -2;
__attribute__((weak)) const int replaced_constant = -3;
extern __typeof(replaced_data) *const at_replaced;
int *const at_replaced = &replaced_data;
/* One the other file only declares, and two that are weak by a pragma,
   before their first declaration and after it. */
int __attribute__((weak)) kept_default(int x) { return x + 5; }
#pragma weak pragma_default
int pragma_default(void) { return 7; }
int pragma_after(void);
#pragma weak pragma_after
int pragma_after(void) { return -4; }

/* Three functions of the same code, of which the other file replaces one
   and calls one: a linker that folds them does not fold the first. */
__attribute__((weak, noinline)) int replaced_twin(int x) { return x * 17 + 3; }
__attribute__((weak, noinline)) int weak_twin(int x) { return x * 17 + 3; }
__attribute__((noinline)) int twin(int x) { return x * 17 + 3; }

/* Absent, or not. */
extern int absent(void) __attribute__((weak));
extern int absent_data __attribute__((weak));
extern int present(void) __attribute__((weak));
extern int present_data __attribute__((weak));
int pragma_absent(void);
_Pragma("weak pragma_absent")
int (*const table[])(void) = {absent, present, pragma_absent};
int *const data_table[] = {&absent_data, &present_data};
static int maybe(void) __attribute__((weakref("absent_too")));
static int maybe_not(void) __attribute__((weakref, alias("present")));
static int maybe_data __attribute__((weakref("present_data")));

/* Other names, given before and after the definition. */
static int real(int x) { return x * 3; }
int other(int) __attribute__((alias("real")));
int late(int) __attribute__((alias("defined_late")));
int again(int) __attribute__((alias("late")));
int defined_late(int x) { return x * 5; }
static int numbers[3] = {1, 2, 3};
extern int other_numbers[3] __attribute__((alias("numbers")));
static int inner(int) __attribute__((alias("defined_late")));
int weak_other(int) __attribute__((weak, alias("real")));
#pragma weak pragma_other = defined_late
int pragma_other(int);

__attribute__((weak)) SUM(default_sum, 0)
__attribute__((weak)) SUM(replaced_sum, -5)
static SUM(real_sum, 1)
int other_sum(int, ...) __attribute__((alias("real_sum")));
int weak_sum(int, ...) __attribute__((weak, alias("real_sum")));

/* In the arrays of the startup code by their section. */
static int steps;
static void step_one(void) { steps = steps * 10 + 1; }
static void step_two(void) { steps = steps * 10 + 2; }
static hook *start_one __attribute__((section(".init_array"), used)) = step_one;
__attribute__((used, section(".init_array.00200"))) static hook *start_two = step_two;
static void at_end(void) { show("at the end, steps", steps); }
static hook *end_one __attribute__((section(".fini_array"), used)) = at_end;
/* A weak constructor: that of the other file runs, twice as it is in the
   arrays of both. The variable is volatile for clang, which otherwise runs
   the weak one while it compiles. */
volatile int constructed;
__attribute__((weak, constructor)) void constructor(void) { constructed += 100; }

/* The code and the data of a section, whatever they are. */
__attribute__((section("code_here"), noinline)) int placed(int x) { return x - 1; }
extern const char __start_code_here[], __stop_code_here[];
int zeros[5] __attribute__((section(".bss.zeros")));
int counter(void) {
    static int count __attribute__((section("counters"))) = 40;
    return ++count;
}
extern int __start_counters[], __stop_counters[];

extern const struct record __start_records[], __stop_records[];
/* A section nothing has: its two symbols are absent. */
extern const char __start_nothing[] __attribute__((weak)), __stop_nothing[] __attribute__((weak));

int second(void);

int main(void) {
    show("weak function", first_wins());
    show("weak variable", first_data);
    show("weak zeros", first_zeros[0] + first_zeros[1]);
    show("replaced function", replaced());
    show("replaced variable", replaced_data);
    /* GCC takes the value of a weak constant as its own. */
#if defined __GNUC__ && !defined __clang__ && !defined __RYVEX__
    show("replaced constant", *(const volatile int *)&replaced_constant);
#else
    show("replaced constant", replaced_constant);
#endif
    show("address of the replaced variable", at_replaced == &replaced_data && *at_replaced == replaced_data);
    show("default", kept_default(1));
    show("default by a pragma", pragma_default());
    show("replaced by a pragma", pragma_after());

    show("twins", replaced_twin(2) * 10000 + weak_twin(3) * 100 + twin(4));
    show("addresses of the twins", (weak_twin != twin) + (replaced_twin != weak_twin) * 2);

    show("absent function", absent ? absent() : -10);
    show("absent function, not", !absent);
    show("absent variable", &absent_data ? absent_data : -11);
    show("absent variable, null", &absent_data == 0);
    show("absent by a pragma", pragma_absent != 0);
    show("present function", present ? present() : -12);
    show("present variable", &present_data && present_data > 0 ? present_data : -13);
    show("weakref, absent", maybe ? maybe() : -14);
    show("weakref, present", maybe_not ? maybe_not() : -15);
    show("weakref, a variable", &maybe_data ? maybe_data : -16);
    for (int i = 0; i < 3; i++) show("in a table", table[i] ? table[i]() : -17);
    for (int i = 0; i < 2; i++) show("in a table of variables", data_table[i] ? *data_table[i] : -18);

    show("other name", other(2));
    show("other name, before", late(2) + again(3));
    other_numbers[1] = 50;
    show("other name of a variable", numbers[1] + (&other_numbers[0] == &numbers[0]));
    show("other name, static", inner(4));
    show("other name, replaced", weak_other(2));
    show("other name by a pragma", pragma_other(6));

    struct pair p = {100, 0.5};
#define TEN 10, 1, 2.0, p, 4, 5.0, p, 7, 8.0, p, 10
    show("variable arguments, default", default_sum(TEN) + default_sum(1, 3));
    show("variable arguments, replaced", replaced_sum(TEN) + replaced_sum(0));
    show("variable arguments, other name", other_sum(TEN) + weak_sum(TEN));

    show("steps", steps);
    show("constructed", constructed);
    const char *code = (const char *)(unsigned long)__start_code_here;
    show("placed", placed(9) + (__stop_code_here > code));
    zeros[4] = 6;
    show("zeros", zeros[0] + zeros[4]);
    show("counter", counter() + counter());
    show("counters", (int)(__stop_counters - __start_counters) * 100 + __start_counters[0]);
    int count = 0, sum = 0;
    for (const struct record *r = __start_records; r < __stop_records; r++) {
        count++;
        sum += (int)r->value + r->name[0];
    }
    show("records", count);
    show("sum of the records", sum);
    show("section of nothing", __stop_nothing - __start_nothing || __start_nothing);
    return second();
}

#else
RECORD(three, 300);
RECORD(four, 4000);

int replaced(void) { return 11; }
int replaced_data = 12;
extern const int replaced_constant;
const int replaced_constant = 13;
int kept_default(int);
int pragma_after(void) { return 14; }
extern int absent_data __attribute__((weak));

__attribute__((noinline)) int replaced_twin(int x) { return x * 2; }
int weak_twin(int);

int present(void) { return 15 + (&absent_data != 0); }
int present_data = 16;
int weak_other(int x) { return x + 1000; }
SUM(replaced_sum, 5000)

extern volatile int constructed;
__attribute__((constructor)) void constructor(void) { constructed += 7; }

int other(int);
extern int other_numbers[3];
int second(void) {
    show("the second file, weak function", first_wins());
    show("the second file, weak variable", first_data);
    show("the second file, default", kept_default(2));
    show("the second file, twins", weak_twin(1) + replaced_twin(1));
    show("the second file, other names", other(1) + other_numbers[1]);
    return 9;
}
#endif
