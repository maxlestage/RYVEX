/* What a program says it never reaches: the default of a switch, small or
   with a table of jumps, and a side of a branch. */
#include <stdio.h>
#include <stdlib.h>

static int __attribute__((noinline)) few(unsigned k) {
    switch (k) {
    case 0: return 3;
    case 1: return 1;
    case 2: return 4;
    default: __builtin_unreachable();
    }
}

static int __attribute__((noinline)) many(int op, int a, int b) {
    switch (op) {
    case 10: return a + b;
    case 11: return a - b;
    case 12: return a * b;
    case 13: return a & b;
    case 14: return a | b;
    case 15: return a ^ b;
    case 17: return b - a;
    case 18: return a << (b & 7);
    default: __builtin_unreachable();
    }
}

/* From 0, in the bytes of a program. */
static long __attribute__((noinline)) run(const unsigned char *code, long x) {
    for (;;) {
        switch (*code++) {
        case 0: return x;
        case 1: x += *code++; break;
        case 2: x *= *code++; break;
        case 3: x = -x; break;
        case 4: x ^= 0x55; break;
        case 5: if (x < 0) code += *code; else code++; break;
        case 6: x >>= 1; break;
        default: __builtin_unreachable();
        }
    }
}

static unsigned __attribute__((noinline)) at_most_100(unsigned x) {
    if (x > 100) __builtin_unreachable();
    return x / 3 + (x > 200);
}

static _Noreturn void __attribute__((noinline)) finish(const char *what, int n) {
    printf("%s %d\n", what, n);
    exit(n != 0);
}

static int __attribute__((noinline)) checked(int x) {
    if (x < 0) finish("negative", x);
    return x * 2;
}

int main(void) {
    static const unsigned char code[] = {1, 7, 2, 3, 3, 5, 2, 9, 4, 6, 1, 200, 0};
    int bad = 0;
    bad |= few(0) * 100 + few(1) * 10 + few(2) != 314;
    bad |= many(10, 9, 5) != 14 || many(11, 9, 5) != 4 || many(12, 9, 5) != 45 || many(13, 9, 5) != 1;
    bad |= many(14, 9, 5) != 13 || many(15, 9, 5) != 12 || many(17, 9, 5) != -4 || many(18, 9, 5) != 288;
    long want = 5;
    want = -((want + 7) * 3);
    want = ((want ^ 0x55) >> 1) + 200;
    bad |= run(code, 5) != want;
    bad |= at_most_100(0) != 0 || at_most_100(100) != 33 || at_most_100(99) != 33;
    bad |= checked(21) != 42;
    finish("unreachable:", bad);
}
