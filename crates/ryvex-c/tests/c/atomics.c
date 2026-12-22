/* Atomic types and operations on one thread: `_Atomic` as a qualifier and
   as `_Atomic(T)`, in pointers, typedefs, members and arrays; reads and
   assignments of every scalar type, compound assignments, ++ and -- (those
   of floats are in tests/c23, where the reference is clang: GCC calls its
   libatomic for them);
   <stdatomic.h>; the builtins __atomic_... and __sync_... . The processors
   of ARM before ARMv7 have no such operation, and RISC-V 32 none of 8
   bytes. */
#include "free.h"

#if defined(__ARM_ARCH) && __ARM_ARCH < 7
int main(void) {
    put_str("no atomic operations\n");
    flush();
    return 0;
}
#else
#include <stdatomic.h>
#include <stddef.h>

/* The header of FreeBSD does not have it. */
#ifndef kill_dependency
#define kill_dependency(x) (x)
#endif

#ifdef __GCC_HAVE_SYNC_COMPARE_AND_SWAP_8
#define WIDE 1
#else
#define WIDE 0
#endif

static void show(const char *what, long v) {
    put_str(what);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

/* Of 64 bits, by halves: `long` has 32 on some targets. */
static void show64(const char *what, unsigned long long v) {
    put_str(what);
    put_char(' ');
    put_hex((unsigned long)(v >> 32));
    put_char(' ');
    put_hex((unsigned long)(v & 0xffffffffu));
    put_char('\n');
}

enum color { RED, GREEN = 5, BLUE };
typedef _Atomic int counter;
typedef _Atomic(unsigned char) byte;

struct shared {
    char before;
    _Atomic int count;
    char between;
    _Atomic short narrow[3];
    byte last;
    int plain;
};

static _Atomic int global = 40;
static counter table[4] = {1, 2, 3};
static _Atomic(int *) cursor;
static int cells[8] = {10, 11, 12, 13, 14, 15, 16, 17};
static struct shared all = {'a', 7, 'b', {-1, 2, 32767}, 255, 9};

#define KIND(x) _Generic((x), int: 1, short: 2, unsigned char: 3, _Atomic int *: 4, int *: 5, double: 6, default: 0)

static void types(void) {
    _Atomic int local = 3;
    _Atomic int *p = &local;
    _Atomic(double) d = 1.5;
    __typeof__(local) same = 4;
    show("sizes", (long)(sizeof(counter) * 1000 + sizeof(byte) * 100 + sizeof d * 10 + sizeof same));
    show("aligned", (long)(_Alignof(counter) * 10 + _Alignof(_Atomic double)));
    show("offsets", (long)(offsetof(struct shared, count) * 100 + offsetof(struct shared, narrow)));
    show("structure", (long)sizeof(struct shared));
    show("values", KIND(local) * 100000 + KIND(all.narrow[1]) * 10000 + KIND(all.last) * 1000 + KIND(p) * 100
                       + KIND(cursor) * 10 + KIND(d));
    show("same", KIND(&same));
    show("initialized", table[0] + table[1] * 10 + table[2] * 100 + table[3] * 1000);
}

static void integers(void) {
    int old;
    global = global + 1;
    show("plain", global);
    old = global++;
    show("after", old * 100 + global);
    old = --global;
    show("before", old * 100 + global);
    show("add", global += 7);
    show("sub", global -= 100);
    show("mul", global *= -3);
    show("div", global /= 7);
    show("rem", global %= 10);
    show("shl", global <<= 9);
    show("shr", global >>= 2);
    show("or", global |= 0x55);
    show("and", global &= 0xf0);
    show("xor", global ^= -1);
    show("chain", (table[1] = table[2] = 50) + table[1]);
    global = 0x7fffffff;
    global++;
    show("wrapped", global == -0x7fffffff - 1);
    {
        _Atomic unsigned u = 5;
        u -= 6;
        show("unsigned", u == 0xffffffffu);
        u /= 16;
        show("unsigned div", u == 0x0fffffff);
        u >>= 4;
        show("unsigned shr", (long)u);
    }
}

static void narrow(void) {
    all.last++;
    show("byte", all.last);
    all.last--;
    show("byte", all.last);
    all.last += 10;
    show("byte", all.last);
    all.last *= 100;
    show("byte", all.last);
    all.narrow[2]++;
    show("short", all.narrow[2]);
    all.narrow[2] -= 1;
    show("short", all.narrow[2]);
    /* clang 21 shifts zeros in. */
#ifndef __clang__
    all.narrow[0] >>= 1;
#endif
    show("short", all.narrow[0]);
    all.narrow[1] = 70000;
    show("short", all.narrow[1]);
    show("around", all.before * 1000 + all.between);
    show("count", ++all.count + all.plain);
}

static void wide(void) {
#if WIDE
    static _Atomic long long w = 0x100000000ll;
    static _Atomic unsigned long long u;
    long long was;
    w--;
    show64("wide", (unsigned long long)w);
    was = w++;
    show64("wide", (unsigned long long)was);
    w += 0x123456789all;
    show64("wide", (unsigned long long)w);
    w *= -3;
    show64("wide", (unsigned long long)w);
    w >>= 5;
    show64("wide", (unsigned long long)w);
    u = w;
    u /= 1000;
    show64("wide", u);
    show64("swap", atomic_exchange(&u, 0xfedcba9876543210ull));
    show64("add", atomic_fetch_add(&u, 0xffffffffull));
    show64("now", u);
    was = 0;
    show("fails", atomic_compare_exchange_strong(&w, &was, 7));
    show64("seen", (unsigned long long)was);
    show("writes", atomic_compare_exchange_strong(&w, &was, 0x700000007ll));
    show64("written", (unsigned long long)w);
#endif
}

static void floats(void) {
    _Atomic float f = 1.25f;
    f = f * 2 + 1;
    show("float", (long)(f * 100));
#if WIDE
    {
        _Atomic double d = 0.5, e;
        e = d = d - 4;
        show("double", (long)(e * 1000 + d));
    }
#endif
}

static void others(void) {
    _Atomic _Bool b = 0;
    _Atomic enum color c = GREEN;
    _Atomic int *q = table;
    int *was;
    b = 5;
    show("bool", b);
    b++;
    show("bool", b);
    b--;
    show("bool", b);
    /* clang 21 writes the 4, which it then reads as 0. */
#ifdef __clang__
    b = 1;
#else
    b |= 4;
#endif
    show("bool", b);
    b ^= 1;
    show("bool", b);
    c++;
    show("enum", c == BLUE);
    c = RED;
    show("enum", c);
    cursor = cells;
    was = cursor++;
    show("pointer", *was * 100 + *cursor);
    /* clang has no `+=` on an atomic pointer. */
#ifdef __clang__
    cursor = cursor + 3;
#else
    cursor += 3;
#endif
    show("pointer", cursor[1] * 100 + *cursor);
    --cursor;
#ifdef __clang__
    cursor = cursor - 2;
#else
    cursor -= 2;
#endif
    show("pointer", cursor - cells);
    show("null", cursor ? 1 : 0);
    if (cursor && !(cursor = 0)) show("null", cursor == 0);
    q[2] += 5;
    show("through", *(q + 2));
    show("choice", (b ? global : table[2]));
    switch (all.count) {
    case 8: show("switch", 8); break;
    default: show("switch", -1);
    }
    (void)global;
    global, (void)table[1];
}

/* Evaluated once each. */
static int calls;
static _Atomic int *place(void) {
    calls++;
    return &table[3];
}
static int operand(void) {
    calls += 10;
    return 6;
}

static void once(void) {
    *place() *= operand();
    *place() += operand();
    (*place())++;
    show("once", calls);
    show("result", table[3]);
}

static int half(_Atomic int n) {
    n /= 2;
    return n;
}

static void library(void) {
    atomic_int i = ATOMIC_VAR_INIT(12);
    atomic_uint_least8_t small;
    atomic_flag flag = ATOMIC_FLAG_INIT;
    int expected = 1;
    memory_order order = memory_order_relaxed;
    atomic_init(&small, 250);
    show("load", atomic_load(&i) + atomic_load_explicit(&small, memory_order_acquire));
    atomic_store(&i, 20);
    atomic_store_explicit(&small, 251, memory_order_release);
    show("exchange", atomic_exchange(&i, 21) * 1000 + atomic_exchange_explicit(&small, 252, order));
    show("strong", atomic_compare_exchange_strong(&i, &expected, 99));
    show("expected", expected);
    show("strong", atomic_compare_exchange_strong(&i, &expected, 99));
    show("now", i);
    show("fetch_add", atomic_fetch_add(&small, 10));
    show("wrapped", small);
    show("fetch_sub", atomic_fetch_sub_explicit(&small, 7, memory_order_seq_cst));
    show("wrapped", small);
    show("fetch_or", atomic_fetch_or(&i, 0x100));
    show("fetch_and", atomic_fetch_and(&i, 0x1f0));
    show("fetch_xor", atomic_fetch_xor(&i, 0xff));
    show("now", i);
    show("flag", atomic_flag_test_and_set(&flag) * 10 + atomic_flag_test_and_set_explicit(&flag, order));
    atomic_flag_clear(&flag);
    show("flag", atomic_flag_test_and_set(&flag));
    atomic_thread_fence(memory_order_seq_cst);
    atomic_signal_fence(memory_order_acquire);
    show("lock free", atomic_is_lock_free(&i) + ATOMIC_INT_LOCK_FREE * 10 + ATOMIC_CHAR_LOCK_FREE * 100);
    show("dependency", kill_dependency(i) - i);
    show("parameter", half(9));
}

struct pair {
    short a, b;
} __attribute__((aligned(4)));

static void builtins(void) {
    int x = 5, y = 6, r;
    unsigned short s = 65535;
    signed char c = 3;
    char *text = "abcdef";
    struct pair p = {1, 2}, q = {3, 4}, was;
    unsigned char set = 0;
    show("load_n", __atomic_load_n(&x, __ATOMIC_SEQ_CST));
    __atomic_load(&x, &r, __ATOMIC_RELAXED);
    __atomic_store_n(&x, r + 1, __ATOMIC_RELEASE);
    __atomic_store(&y, &x, __ATOMIC_RELEASE);
    show("store", x * 10 + y);
    show("exchange_n", __atomic_exchange_n(&x, 70, __ATOMIC_ACQ_REL));
    y = 80;
    __atomic_exchange(&x, &y, &r, __ATOMIC_ACQ_REL);
    show("exchange", x * 100 + r);
    r = 81;
    show("cas", __atomic_compare_exchange_n(&x, &r, 5, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED) * 1000 + r);
    show("cas", __atomic_compare_exchange_n(&x, &r, 5, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED) * 1000 + x);
    y = 55;
    r = 5;
    show("cas", __atomic_compare_exchange(&x, &r, &y, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED) * 1000 + x);
    show("fetch_add", __atomic_fetch_add(&s, 3, 5) + s);
    show("add_fetch", __atomic_add_fetch(&s, 65534, 5));
    show("sub_fetch", __atomic_sub_fetch(&c, 5, 5));
    show("fetch_nand", __atomic_fetch_nand(&x, 0x33, 5));
    show("nand", x);
    show("or_fetch", __atomic_or_fetch(&x, 0x31, 5));
    show("and_fetch", __atomic_and_fetch(&x, 0xff, 5));
    show("xor_fetch", __atomic_xor_fetch(&x, 0x0f, 5));
    show("bytes", *__atomic_fetch_add(&text, 2, 5) * 1000 + *text);
    __atomic_load(&p, &was, __ATOMIC_SEQ_CST);
    show("structure", was.a * 10 + was.b);
    __atomic_exchange(&p, &q, &was, __ATOMIC_SEQ_CST);
    show("structure", p.a * 1000 + p.b * 100 + was.a * 10 + was.b);
    show("structure", __atomic_compare_exchange(&p, &was, &q, 0, 5, 5) * 100 + was.a * 10 + was.b);
    show("test_and_set", __atomic_test_and_set(&set, 5) * 10 + __atomic_test_and_set(&set, 5));
    __atomic_clear(&set, 5);
    show("clear", set);
    __atomic_thread_fence(5);
    __atomic_signal_fence(5);
    show("free", __atomic_always_lock_free(4, 0) * 100 + __atomic_always_lock_free(3, 0) * 10
                     + __atomic_is_lock_free(2, 0));

    show("sync add", __sync_fetch_and_add(&x, 4) * 1000 + x);
    show("sync sub", __sync_sub_and_fetch(&x, 5));
    show("sync or", __sync_or_and_fetch(&x, 0x100));
    show("sync nand", __sync_nand_and_fetch(&x, 0x10f));
    show("sync xor", __sync_fetch_and_xor(&x, -1) + x);
    show("sync bool", __sync_bool_compare_and_swap(&x, 1, 2) * 10 + __sync_bool_compare_and_swap(&x, x, 2));
    show("sync val", __sync_val_compare_and_swap_4(&x, 1, 3) * 10 + x);
    show("sync val", __sync_val_compare_and_swap(&x, 2, 3) * 10 + x);
    show("sync lock", __sync_lock_test_and_set(&x, 1));
    __sync_lock_release(&x);
    __sync_synchronize();
    show("released", x);
}

int main(void) {
    types();
    integers();
    narrow();
    wide();
    floats();
    others();
    once();
    library();
    builtins();
    flush();
    return 0;
}
#endif
