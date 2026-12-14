/* Locals aligned beyond the stack: `_Alignas` of 16 to 4096 bytes and a
   structure aligned to 64 by its member, each address checked with
   `% align`, in frames that also call, recurse, take memory from the stack
   when the program runs (alloca, arrays of variable length) and receive
   variable arguments, at depths that move the stack by 8 and 16 bytes.
   Their contents survive the calls. Needs no C library. */
#include <stdarg.h>
#include <stdint.h>
#include "free.h"

struct line {
    _Alignas(64) unsigned char bytes[40];
    long tag;
};

static long bad;

#define CHECK(p, a) (bad += ((uintptr_t)(p) % (a)) != 0)

__attribute__((noinline)) static void touch(void *p, int n, int v) {
    unsigned char *c = p;
    for (int i = 0; i < n; i++)
        c[i] = (unsigned char)(v + i);
}

__attribute__((noinline)) static void bump(int *p, int v) {
    *p = *p * 3 + v;
}

__attribute__((noinline)) static long sum(const void *p, int n) {
    const unsigned char *c = p;
    long s = 0;
    for (int i = 0; i < n; i++)
        s += c[i];
    return s;
}

/* Every alignment, and an over-aligned structure, around calls. */
__attribute__((noinline)) static long plain(int seed) {
    _Alignas(16) char a16[3];
    _Alignas(32) short a32[5];
    _Alignas(64) int x = seed;
    _Alignas(128) char a128[100];
    _Alignas(4096) char page[10];
    struct line l;
    CHECK(a16, 16), CHECK(a32, 32), CHECK(&x, 64), CHECK(a128, 128), CHECK(page, 4096);
    CHECK(&l, 64), CHECK(l.bytes, 64);
    touch(a16, sizeof a16, seed);
    touch(a32, sizeof a32, seed + 1);
    touch(a128, sizeof a128, seed + 2);
    touch(page, sizeof page, seed + 3);
    touch(l.bytes, sizeof l.bytes, seed + 4);
    l.tag = seed * 3;
    bump(&x, seed);
    return x % 1000 + sum(a16, sizeof a16) + sum(a32, sizeof a32) + sum(a128, sizeof a128) + sum(page, sizeof page) +
           sum(l.bytes, sizeof l.bytes) + l.tag;
}

/* Down a recursion that shifts the stack each level by a frame that is
   not a multiple of 64: the slot is aligned at every depth, and keeps its
   value while the deeper levels run. */
__attribute__((noinline)) static long down(int depth, long carry) {
    _Alignas(64) long x[3] = {depth, carry, depth * 7};
    CHECK(x, 64);
    char pad[depth % 5 * 8 + 1];
    pad[0] = (char)depth;
    long below = depth > 0 ? down(depth - 1, carry + x[2]) : 0;
    CHECK(x, 64);
    return below + x[0] + x[1] + x[2] + pad[0];
}

/* With memory taken from the stack before and after the aligned slots are
   used: the slots stay where they are, the allocations aligned as asked. */
__attribute__((noinline)) static long dynamic(int n) {
    _Alignas(64) int x = n;
    _Alignas(256) char buf[17];
    CHECK(&x, 64), CHECK(buf, 256);
    char *p = __builtin_alloca(n * 3 + 1);
    touch(p, n * 3 + 1, 5);
    int v[n];
    for (int i = 0; i < n; i++)
        v[i] = i * x;
    char *q = __builtin_alloca_with_align(n + 2, 128 * 8);
    CHECK(q, 128);
    touch(q, n + 2, 9);
    touch(buf, sizeof buf, n);
    CHECK(&x, 64), CHECK(buf, 256);
    long s = 0;
    for (int i = 0; i < n; i++)
        s += v[i];
    for (int turn = 0; turn < 3; turn++) {
        _Alignas(64) char inner[n + 1];
        CHECK(inner, 64);
        touch(inner, n + 1, turn);
        s += sum(inner, n + 1);
    }
    return s + sum(p, n * 3 + 1) + sum(q, n + 2) + sum(buf, sizeof buf) + x;
}

/* Variable arguments, many of them on the stack, read after the aligned
   slots are written. */
__attribute__((noinline)) static long variadic(int n, ...) {
    _Alignas(64) long x = n;
    _Alignas(128) double d[2] = {0.5, 0.25};
    struct line l;
    CHECK(&x, 64), CHECK(d, 128), CHECK(&l, 64);
    touch(l.bytes, sizeof l.bytes, n);
    va_list ap;
    va_start(ap, n);
    long s = 0;
    for (int i = 0; i < n; i++) {
        if (i % 3 == 2)
            s += (long)(va_arg(ap, double) * 4);
        else
            s += va_arg(ap, long);
        CHECK(&x, 64);
    }
    va_end(ap);
    return s + x + (long)(d[0] * 8 + d[1] * 8) + sum(l.bytes, sizeof l.bytes);
}

/* The address of an aligned slot given to a deeper frame, which writes
   through it. */
__attribute__((noinline)) static void fill(long *p, int depth) {
    _Alignas(64) long mine = depth;
    CHECK(&mine, 64);
    if (depth > 0)
        fill(p, depth - 1);
    *p += mine;
}

int main(void) {
    long t = 0;
    for (int i = 0; i < 4; i++)
        t += plain(i * 11);
    put_long(t), put_char('\n');
    put_long(down(9, 1)), put_char(' '), put_long(down(4, 2)), put_char('\n');
    put_long(dynamic(1)), put_char(' '), put_long(dynamic(40)), put_char('\n');
    put_long(variadic(3, 1L, 2L, 1.5)), put_char(' ');
    put_long(variadic(14, 1L, 2L, 0.5, 4L, 5L, 2.5, 7L, 8L, 4.5, 10L, 11L, 6.5, 13L, 14L)), put_char('\n');
    _Alignas(64) long acc = 0;
    CHECK(&acc, 64);
    fill(&acc, 6);
    put_long(acc), put_char('\n');
    put_str("misaligned "), put_long(bad), put_char('\n');
    flush();
    return (int)bad;
}
