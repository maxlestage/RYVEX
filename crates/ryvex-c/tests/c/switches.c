/* Switches of every shape: dense ones, with holes, far from 0, spread out,
   on 64 bits, at both ends of their type, with ranges, and one in a loop
   that each case comes back to. Each is asked every value around its cases.
   Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

/* A sum in which the order counts. */
static unsigned sum;
static void add(int v) { sum = sum * 31 + (unsigned)v; }
static void show(const char *name) {
    put_str(name);
    put_str(": ");
    put_long((long)(sum & 0x7fffffff));
    put_char('\n');
    sum = 0;
}

NOINLINE static int dense(int x) {
    switch (x) {
    case 0: return 5;
    case 1: return 11;
    case 2: return 3;
    case 3: return 8;
    case 4: return 21;
    case 5: return 13;
    case 6: return 1;
    case 7: return 34;
    }
    return -1;
}

NOINLINE static int holes(int x) {
    switch (x) {
    case -9: return 5;
    case -7: case -6: return 11;
    case -2: return 3;
    case 0: return 8;
    case 1: return 21;
    case 6: return 13;
    case 7: case 12: return 1;
    default: return -1;
    }
}

/* Dense cases far from 0, and a few alone on both sides. */
NOINLINE static int mixed(unsigned x) {
    switch (x) {
    case 3: return 100;
    case 70000: return 1;
    case 70001: return 2;
    case 70002: return 3;
    case 70003: return 4;
    case 70004: return 5;
    case 70005: return 6;
    case 70006: return 7;
    case 0x80000000u: return 200;
    case 0xffffffffu: return 300;
    case 0xfffffffeu: return 301;
    }
    return 0;
}

NOINLINE static int spread(int x) {
    switch (x) {
    case 10: return 1;
    case 1000: return 2;
    case 3333: return 3;
    case 20000: return 4;
    case 50021: return 5;
    case 90007: return 6;
    case 1000003: return 7;
    case -5: return 8;
    case -40000: return 9;
    }
    return 0;
}

/* Values that differ in their high half only, or in their low half only. */
NOINLINE static int wide(long long x) {
    switch (x) {
    case 1: return 1;
    case 1 + (1ll << 32): return 2;
    case 1 + (2ll << 32): return 3;
    case 1 + (3ll << 32): return 4;
    case 2: return 5;
    case 3: return 6;
    case -1: return 7;
    case -1 - (1ll << 32): return 8;
    case (-1ll << 62) * 2: return 9;
    case 0x7fffffffffffffffll: return 10;
    }
    return 0;
}

NOINLINE static int wide_dense(unsigned long long x) {
    switch (x) {
    case 0xfffffffffffffff8ull: return 1;
    case 0xfffffffffffffff9ull: return 2;
    case 0xfffffffffffffffaull: return 3;
    case 0xfffffffffffffffbull: return 4;
    case 0xfffffffffffffffcull: return 5;
    case 0xfffffffffffffffdull: return 6;
    case 0xfffffffffffffffeull: return 7;
    case 0xffffffffffffffffull: return 8;
    }
    return 0;
}

/* Every value of the type has a case or is in a hole. */
NOINLINE static int bytes(unsigned char c) {
    switch (c) {
    case 0: return 1;
    case 'a' ... 'f': return c - 'a' + 10;
    case 'A' ... 'F': return c - 'A' + 10;
    case '0' ... '9': return c - '0';
    case 253: return 40;
    case 254: return 41;
    case 255: return 42;
    }
    return -1;
}

NOINLINE static int narrow(signed char c) {
    switch (c) {
    case -128: return 1;
    case -127: return 2;
    case -126: return 3;
    case -125: return 4;
    case -124: return 5;
    case 127: return 6;
    case 126: return 7;
    }
    return 0;
}

/* A machine of states: each case goes back to the switch, some change what
   it reads, one leaves the loop. */
NOINLINE static long machine(const unsigned char *code) {
    long a = 0, b = 1, turns = 0;
    for (;;) {
        turns++;
        switch (*code++) {
        case 0: a += b; continue;
        case 1: b += a; continue;
        case 2: a ^= turns; continue;
        case 3: b = b * 3 & 0xffff; continue;
        case 4: a -= 7; break;
        case 5: if (a > b) code++; continue;
        case 6: { long t = a; a = b; b = t; } break;
        case 7: return a * 1000 + b;
        default: a = a & 0xffff; continue;
        }
        b ^= 1;
    }
}

/* A `switch` in the `switch` of a loop, whose cases go back to the head of
   the loop by conditional jumps: the head stays, copied or not. */
static const unsigned char *next;
static int acc, side;
static int nested(const unsigned char *p) {
    next = p;
    acc = side = 0;
    for (;;) switch (*next++) {
        case 0: return acc * 31 + side;
        case 1: acc += 3; continue;
        case 2:
            switch (acc % 5) {
            case 1: continue;
            case 2: acc += 5; continue;
            case 3: continue;
            default: continue;
            }
        case 3: acc = acc % 1000 * 3 + 1; break;
        case 4: side ^= acc; continue;
        case 5: side += 9; continue;
        case 6: acc -= 500; break;
        case 7: side += 2; break;
        case 8: acc += side & 15; break;
        default: acc -= next[-1];
        }
}

int main(void) {
    for (int i = -20; i < 20; i++) add(dense(i));
    add(dense(1 << 30));
    add(dense(-2147483647 - 1));
    show("dense");
    for (int i = -20; i < 20; i++) add(holes(i));
    add(holes(2147483647));
    show("holes");
    for (unsigned i = 0; i < 10; i++) add(mixed(i)), add(mixed(i + 69998)), add(mixed(i + 0x7ffffffc)), add(mixed(i - 5));
    show("mixed");
    static const int at[] = {10, 1000, 3333, 20000, 50021, 90007, 1000003, -5, -40000, 2147483646, -2147483647};
    for (unsigned i = 0; i < sizeof at / sizeof *at; i++)
        for (int d = -1; d <= 1; d++) add(spread(at[i] + d));
    show("spread");
    for (int high = -3; high < 5; high++)
        for (int low = -2; low < 5; low++) add(wide((long long)high * (1ll << 32) + low));
    for (int d = 0; d < 3; d++) add(wide(0x7fffffffffffffffll - d)), add(wide(-0x7fffffffffffffffll - 1 + d));
    show("wide");
    for (int i = -12; i < 12; i++) add(wide_dense((unsigned long long)(long long)i)), add(wide_dense((unsigned)i));
    show("wide_dense");
    for (int i = 0; i < 256; i++) add(bytes((unsigned char)i));
    show("bytes");
    for (int i = -128; i < 128; i++) add(narrow((signed char)i));
    show("narrow");
    static const unsigned char code[] = {0, 1, 0, 1, 2, 3, 5, 4, 6, 9, 0, 3, 5, 5, 1, 200, 2, 6, 5, 0, 1, 4, 7, 7, 7};
    put_str("machine: ");
    put_long(machine(code));
    put_char('\n');
    unsigned char program[64];
    unsigned seed = 12345;
    for (int k = 0; k < 600; k++) {
        for (int i = 0; i < k % 60; i++) {
            seed = seed * 1103515245 + 12345;
            program[i] = 1 + (seed >> 16) % 9;
        }
        program[k % 60] = 0;
        add(nested(program));
    }
    show("nested");
    flush();
    return 0;
}
