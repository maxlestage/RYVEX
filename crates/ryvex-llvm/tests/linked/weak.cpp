/* The two sides of a program whose symbols the linker chooses: the inline
   functions and variables of C++, the statics of inline functions, explicit
   instantiations, vtables, weak definitions and references, other names of
   functions and of data, tables the linker makes of the sections of the two
   sides, volatile and atomic accesses. `-DSIDE_A` compiles the first one.
   What the program prints is what the side of clang linked with the other
   side of clang prints, in the same order of link. */

extern "C" void check(unsigned long long value);

/* Definitions of the two sides, the same in both. */

inline int shared_variable = 5;
inline const int shared_table[4] = {2, 3, 5, 7};
inline int *shared_pointer = &shared_variable;

inline int counter() {
    static int calls = 100;
    return ++calls;
}

/* A static that a call initializes: the guard is shared too. */
extern "C" int first_value(void);
inline int once() {
    static int value = first_value();
    return value++;
}

inline int plain(int x) { return x * 3 + shared_table[x & 3]; }

template <class T> struct Box {
    T value;
    static int made;
    __attribute__((noinline)) T twice() { return ++made, value + value; }
};
template <class T> int Box<T>::made = 40;
template struct Box<short>;

struct Shape {
    int side;
    virtual int area() { return side * side; }
    virtual int corners() { return 4; }
};
struct Triangle : Shape {
    int area() override { return side * side / 2; }
    int corners() override { return 3; }
};

/* The entries of the tables of the program. */
typedef void (*Start)(void);
extern "C" {
extern const Start __init_array_start[] __attribute__((visibility("hidden")));
extern const Start __init_array_end[] __attribute__((visibility("hidden")));
extern const int __start_records[] __attribute__((weak, visibility("hidden")));
extern const int __stop_records[] __attribute__((weak, visibility("hidden")));
extern const int __start_nothing[] __attribute__((weak, visibility("hidden")));

int strong_in_b(int);
int weak_in_both(int);
extern const int table_strong_in_b[2];
extern int weak_data_in_both;
int given_by_b(int) __attribute__((weak));
int never_given(int) __attribute__((weak));
extern int data_given_by_b __attribute__((weak));
extern int data_never_given __attribute__((weak));

int real_of_b(int);
int other_of_b(int);
int weak_other_of_b(int);
int replaced_other_of_b(int);
extern int numbers_of_b[4];
extern int other_numbers_of_b[4];
extern int weak_other_numbers_of_b[4];

void a_run(long long);
void b_run(long long);
extern int started;
}

typedef int (*Function)(int);
int *address_in_b(int which);
Function function_in_b(int which);
Shape *shape_of_b(int which);
int box_in_b(short);
int accesses_in_b(int);

/* Volatile and atomic accesses, the same in both sides. */
static int accesses(int x) {
    static volatile int device;
    static volatile long long wide;
    static volatile double real;
    static volatile unsigned char bytes[4];
    static int word;
    static unsigned short half;
    static signed char byte;
    static float number;
    int sum = 0;
    device = x;
    device += 3;
    wide = device;
    wide = wide * 5;
    real = 1.5 * x;
    bytes[1] = (unsigned char)x;
    bytes[2] = bytes[1];
    sum += device + (int)wide + (int)real + bytes[2];
    __atomic_store_n(&word, x, __ATOMIC_RELEASE);
    sum += __atomic_fetch_add(&word, 7, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_sub(&word, 2, __ATOMIC_RELAXED);
    sum += __atomic_fetch_and(&word, 0xfd, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_or(&word, 0x100, __ATOMIC_ACQ_REL);
    sum += __atomic_fetch_xor(&word, 0x33, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_nand(&word, 0xf0, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_max(&word, 12, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_min(&word, 9, __ATOMIC_SEQ_CST);
    sum += __atomic_exchange_n(&word, x + 1, __ATOMIC_SEQ_CST);
    int seen = 5;
    sum += __atomic_compare_exchange_n(&word, &seen, 77, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
    sum += seen;
    sum += 2 * __atomic_compare_exchange_n(&word, &seen, 78, 1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    sum += __atomic_load_n(&word, __ATOMIC_ACQUIRE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    sum += __atomic_fetch_sub(&half, 1, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_max(&half, (unsigned short)x, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_add(&byte, 100, __ATOMIC_SEQ_CST);
    sum += __atomic_fetch_min(&byte, (signed char)x, __ATOMIC_SEQ_CST);
    sum += __atomic_load_n(&byte, __ATOMIC_RELAXED);
    float f = 2.5f * x;
    __atomic_store(&number, &f, __ATOMIC_SEQ_CST);
    float g;
    __atomic_load(&number, &g, __ATOMIC_SEQ_CST);
    return sum + (int)(g * 2);
}

#ifdef SIDE_A

int started = 1;
static void start_a(void) { started = started * 10 + 2; }
__attribute__((section(".init_array"), used)) static const Start start_of_a = start_a;
__attribute__((section("records"), used)) static const int records_of_a[2] = {11, 12};

int first_value(void) { return 1000; }

/* Never concluded from: the other side has the strong ones. */
__attribute__((weak)) int strong_in_b(int x) { return x; }
extern const int table_strong_in_b[2] __attribute__((weak)) = {1, 2};
__attribute__((weak)) int weak_in_both(int x) { return x + 1; }
__attribute__((weak)) int weak_data_in_both = 61;
__attribute__((section("code_of_a"))) int in_a_section(int x) { return x ^ 21; }

static int absent(int x) {
    int r = 0;
    if (given_by_b) r += given_by_b(x);
    if (never_given) r += never_given(x) + 1000000;
    if (&data_given_by_b) r += data_given_by_b;
    if (&data_never_given) r += data_never_given + 2000000;
    return r;
}

void a_run(long long seed) {
    static int runs;
    int x = (int)seed + 4;
    if (!runs++) {
        for (const Start *s = __init_array_start; s != __init_array_end; s++) (*s)();
    }
    check(started);
    check(shared_variable += x);
    check(*shared_pointer);
    check(counter());
    check(once());
    check(plain(x));
    check(box_in_b((short)x));
    Box<short> box{(short)(x + 1)};
    check(box.twice());
    check(Box<short>::made);

    /* An address is one in the program. */
    check(address_in_b(0) == &shared_variable);
    check(address_in_b(1) == shared_table);
    check(address_in_b(2) == &Box<short>::made);
    check(address_in_b(3) == &weak_data_in_both);
    check(function_in_b(0) == plain);
    check(function_in_b(1) == weak_in_both);
    check(function_in_b(2) == strong_in_b);
    check(function_in_b(3) == never_given);

    Triangle mine;
    mine.side = 8;
    Shape *shapes[3] = {&mine, shape_of_b(0), shape_of_b(1)};
    for (Shape *s : shapes) check(s->area() * 10 + s->corners());

    check(strong_in_b(x));
    check(table_strong_in_b[0] * 100 + table_strong_in_b[1]);
    check(weak_in_both(x));
    check(weak_data_in_both++);
    check(absent(x));
    check(in_a_section(x));

    check(real_of_b(x));
    check(other_of_b(x));
    check(weak_other_of_b(x));
    check(replaced_other_of_b(x));
    /* Read again: two names are two addresses for the optimizer of clang. */
    static const volatile Function names[3] = {real_of_b, other_of_b, weak_other_of_b};
    check(names[0] == names[1]);
    check(names[0] == names[2]);
    other_numbers_of_b[1] += x;
    weak_other_numbers_of_b[2] -= x;
    for (int n : numbers_of_b) check(n);

    int records = 0;
    for (const int *r = __start_records; r != __stop_records; r++) records = records * 100 + *r;
    check(records);
    check(__start_nothing == 0);
    check(accesses(x));
    check(accesses_in_b(x));
}

/* Another name of the other side that is weak there. */
int replaced_other_of_b(int x) { return x - 1000; }

#else

static void start_b(void) { started = started * 10 + 3; }
__attribute__((section(".init_array"), used)) static const Start start_of_b = start_b;
__attribute__((section("records"), used)) static const int records_of_b[2] = {21, 22};
extern "C" int first_value(void);
static int at_start = first_value() + 1;

int strong_in_b(int x) { return x * 100; }
extern const int table_strong_in_b[2] = {31, 32};
__attribute__((weak)) int weak_in_both(int x) { return x + 2; }
__attribute__((weak)) int weak_data_in_both = 62;
int given_by_b(int x) { return x * 7; }
int data_given_by_b = 70;

int real_of_b(int x) { return x * x + 1; }
extern "C" int other_of_b(int) __attribute__((alias("real_of_b")));
extern "C" int weak_other_of_b(int) __attribute__((weak, alias("real_of_b")));
extern "C" int replaced_other_of_b(int) __attribute__((weak, alias("real_of_b")));
int numbers_of_b[4] = {10, 20, 30, 40};
extern int other_numbers_of_b[4] __attribute__((alias("numbers_of_b")));
extern int weak_other_numbers_of_b[4] __attribute__((weak, alias("numbers_of_b")));

int *address_in_b(int which) {
    switch (which) {
    case 0: return &shared_variable;
    case 1: return const_cast<int *>(shared_table);
    case 2: return &Box<short>::made;
    default: return &weak_data_in_both;
    }
}

Function function_in_b(int which) {
    switch (which) {
    case 0: return plain;
    case 1: return weak_in_both;
    case 2: return strong_in_b;
    default: return never_given;
    }
}

Shape *shape_of_b(int which) {
    static Shape square;
    static Triangle triangle;
    square.side = 6;
    triangle.side = 10;
    return which ? &triangle : &square;
}

int box_in_b(short v) {
    Box<short> box{v};
    return box.twice();
}

int accesses_in_b(int x) { return accesses(x + 1); }

void b_run(long long seed) {
    int x = (int)seed + 9;
    check(at_start);
    check(shared_variable -= 2);
    check(counter());
    check(once());
    check(plain(x));
    check(weak_in_both(x));
    check(weak_data_in_both++);
    check(replaced_other_of_b(x));
    check(other_of_b(x) + weak_other_of_b(x));
    other_numbers_of_b[0]++;
    check(numbers_of_b[0] + weak_other_numbers_of_b[0]);
    check((never_given ? never_given(x) : -1) == -1);
}

#endif
