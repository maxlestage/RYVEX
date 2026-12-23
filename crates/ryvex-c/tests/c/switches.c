/* Switches of every shape: dense ones, with holes, far from 0, spread out,
   on 64 bits, at both ends of their type, with ranges, several in one
   function, very large ones, and some in a loop that each case comes back
   to. Each is asked every value around its cases.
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

/* Cases of 64 bits: over 2^32, below 0, and to the last of the values. */
NOINLINE static int wide_far(unsigned long long x) {
    switch (x) {
    case 0xfffffffdull: return 1;
    case 0xfffffffeull: return 2;
    case 0xffffffffull: return 3;
    case 0x100000000ull: return 4;
    case 0x100000001ull: return 5;
    case 0x100000003ull: return 6;
    case 0x100000005ull: return 7;
    }
    return 0;
}

NOINLINE static int wide_ends(long long x) {
    switch (x) {
    case -6: return 1;
    case -5: return 2;
    case -4: return 3;
    case -3: return 4;
    case -2: return 5;
    case -1: return 6;
    case 0x7ffffffffffffffall: return 7;
    case 0x7ffffffffffffffbll: return 8;
    case 0x7ffffffffffffffcll: return 9;
    case 0x7ffffffffffffffdll: return 10;
    case 0x7ffffffffffffffell: return 11;
    case 0x7fffffffffffffffll: return 12;
    }
    return 0;
}

/* Over the greatest of the signed integers of 32 bits. */
NOINLINE static int over_the_top(unsigned x) {
    switch (x) {
    case 0x7ffffffcu: return 1;
    case 0x7ffffffdu: return 2;
    case 0x7ffffffeu: return 3;
    case 0x7fffffffu: return 4;
    case 0x80000000u: return 5;
    case 0x80000001u: return 6;
    case 0x80000003u: return 7;
    }
    return 0;
}

NOINLINE static int halves(short x) {
    switch (x) {
    case -32768: return 1;
    case -32767: return 2;
    case -32766: return 3;
    case -32765: return 4;
    case -32764: return 5;
    case 32763: return 6;
    case 32764: return 7;
    case 32765: return 8;
    case 32766: return 9;
    case 32767: return 10;
    }
    return 0;
}

/* Several in one function, one in another. */
NOINLINE static int several(int x, int y) {
    int r = 1;
    switch (x) {
    case 1: r = 7; break;
    case 2: r = 9; break;
    case 3: r = 2; break;
    case 4:
        switch (y) {
        case 10: r = 3; break;
        case 11: r = 5; break;
        case 12: r = 8; break;
        case 13: r = 1; break;
        case 15: r = 6; break;
        case 16: return 77;
        }
        break;
    case 5: r = 4; break;
    case 6: r = 0; break;
    }
    switch (y + r) {
    case 12: return r * 3;
    case 13: return r - 100;
    case 14: return r ^ 55;
    case 15: r += 1000; /* fall through */
    case 16: return r + 1;
    case 17: return r << 4;
    default: return r + 5000;
    }
}

/* A table of a thousand entries, and more, with holes. */
#define EACH4(m, n) m(n) m(n + 1) m(n + 2) m(n + 3)
#define EACH16(m, n) EACH4(m, n) EACH4(m, n + 4) EACH4(m, n + 8) EACH4(m, n + 12)
#define EACH64(m, n) EACH16(m, n) EACH16(m, n + 16) EACH16(m, n + 32) EACH16(m, n + 48)
#define EACH256(m, n) EACH64(m, n) EACH64(m, n + 64) EACH64(m, n + 128) EACH64(m, n + 192)
#define SMALL(n) case 3 * (n) - 500: return (n) * 7 ^ x;
NOINLINE static int large(int x) {
    switch (x) { EACH256(SMALL, 0) EACH256(SMALL, 256) }
    return x ^ 1;
}

/* A function longer than the branches of many processors reach, in a loop
   that comes back from each case. */
#define MIX(k) h = (h ^ (h >> 13)) * 0x5bd1e995u + (k) * 77u;
#define LONG(n) case (n): MIX(n) MIX(n + 1) MIX(n + 2) MIX(n + 3) MIX(n + 4) MIX(n + 5) MIX(n + 6) MIX(n + 7) break;
NOINLINE static unsigned far_apart(unsigned h, int turns) {
    while (turns-- > 0) {
        switch (h % 263) {
            EACH256(LONG, 0)
        case 257: h += 5; continue;
        case 260: return h;
        default: h ^= 0x9e3779b9u;
        }
        h += h << 3;
    }
    return h;
}

#ifndef _WIN32 /* No array of a variable length there. */
/* Three values that the loops of a case read at each turn, in a function
   that moves its stack pointer: on i686, with the stack realigned, in
   position-independent code, they take every register, and the number of the
   case and the address its table is counted from are both in memory. */
static unsigned stored[8], hidden;
#define STORE(k) stored[k] = x; stored[k + 1] = y; stored[k + 2] = z;
#define STORES STORE(0) STORE(1) STORE(2) STORE(3) STORE(4) STORE(5) STORE(0) STORE(1)
NOINLINE static unsigned crowded(unsigned a, unsigned b, unsigned c, const unsigned char *p, int n) {
    volatile unsigned moved[n];
    moved[n - 1] = a;
    unsigned h = moved[n - 1];
    for (;;) {
        unsigned op = *p++;
        unsigned x = hidden + a, y = hidden + b, z = hidden + c;
        switch (op) {
        case 0:
            for (;;) {
                for (;;) {
                    for (;;) {
                        STORES
                        if (x != y) break;
                    }
                    if (y != z) break;
                }
                if (x != z) break;
            }
            break;
        case 1: h += 3; break;
        case 2: h += 5; break;
        case 3: h ^= 9; break;
        case 4: h *= 9; break;
        case 5: h -= hidden; break;
        case 6: h += 91; break;
        case 7: h |= 9; break;
        case 8: h &= ~9u; break;
        case 9: h += stored[1]; break;
        case 10: return h;
        }
    }
}
#endif

/* A switch in a loop whose cases read more values than there are registers,
   in loops of their own: the number of the case is in memory where the table
   is read, on the machines of 16 registers and of 32. */
#define TURN(a, b, c) a += b ^ c;
NOINLINE static unsigned spun(const unsigned char *p, unsigned *m, unsigned s) {
    unsigned v0 = s + 1, v1 = s + 2, v2 = s + 3, v3 = s + 4, v4 = s + 5, v5 = s + 6,
        v6 = s + 7, v7 = s + 8, v8 = s + 9, v9 = s + 10, v10 = s + 11, v11 = s + 12,
        v12 = s + 13, v13 = s + 14, v14 = s + 15, v15 = s + 16, v16 = s + 17, v17 = s + 18,
        v18 = s + 19, v19 = s + 20, v20 = s + 21, v21 = s + 22, v22 = s + 23, v23 = s + 24,
        v24 = s + 25, v25 = s + 26, v26 = s + 27, v27 = s + 28, v28 = s + 29, v29 = s + 30;
    for (;;) {
        unsigned op = *p++;
        switch (op) {
        case 0: m[0] ^= v0; break;
        case 1: m[1] ^= v1; continue;
        case 2: m[2] ^= v2; break;
        case 3: m[3] ^= v3; continue;
        case 4: m[4] ^= v4; break;
        case 5: m[5] ^= v5; continue;
        case 6: m[6] ^= v6; break;
        case 7: m[7] ^= v7; continue;
        case 8: m[8] ^= v8; break;
        case 9:
            return v0 ^ v1 ^ v2 ^ v3 ^ v4 ^ v5 ^ v6 ^ v7 ^ v8 ^ v9 ^
                v10 ^ v11 ^ v12 ^ v13 ^ v14 ^ v15 ^ v16 ^ v17 ^ v18 ^ v19 ^
                v20 ^ v21 ^ v22 ^ v23 ^ v24 ^ v25 ^ v26 ^ v27 ^ v28 ^ v29;
        default:
            for (int i = 0; i < 3; i++) {
                for (int j = 0; j < 3; j++) {
                    for (int k = 0; k < 3; k++) {
                        TURN(v0, v1, v7) TURN(v1, v2, v8) TURN(v2, v3, v9) TURN(v3, v4, v10)
                        TURN(v4, v5, v11) TURN(v5, v6, v12) TURN(v6, v7, v13) TURN(v7, v8, v14)
                        TURN(v8, v9, v15) TURN(v9, v10, v16) TURN(v10, v11, v17) TURN(v11, v12, v18)
                        TURN(v12, v13, v19) TURN(v13, v14, v20) TURN(v14, v15, v21) TURN(v15, v16, v22)
                        TURN(v16, v17, v23) TURN(v17, v18, v24) TURN(v18, v19, v25) TURN(v19, v20, v26)
                        TURN(v20, v21, v27) TURN(v21, v22, v28) TURN(v22, v23, v29) TURN(v23, v24, v0)
                        TURN(v24, v25, v1) TURN(v25, v26, v2) TURN(v26, v27, v3) TURN(v27, v28, v4)
                        TURN(v28, v29, v5) TURN(v29, v0, v6)
                    }
                }
            }
            break;
        }
        m[9] += op;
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
    for (int d = -5; d < 12; d++) add(wide_far(0xfffffffdull + d)), add(wide_far(d)), add(wide_far((3ull << 32) + d));
    show("wide_far");
    for (int d = -12; d < 12; d++) add(wide_ends(d)), add(wide_ends(0x7fffffffffffffffll ^ (d & 15))), add(wide_ends((1ll << 32) + d));
    show("wide_ends");
    for (int d = -9; d < 9; d++) add(over_the_top(0x80000000u + d)), add(over_the_top(d));
    show("over_the_top");
    for (int i = -32768; i < 32768; i++) if (i < -32700 || (i > -40 && i < 40) || i > 32700) add(halves((short)i));
    show("halves");
    for (int i = -2; i < 9; i++) for (int j = 0; j < 24; j++) add(several(i, j));
    show("several");
    for (int i = -520; i < 1060; i++) add(large(i));
    add(large(2147483647)), add(large(-2147483647 - 1));
    show("large");
    for (unsigned i = 0; i < 40; i++) add((int)far_apart(i * 2654435761u, 300));
    show("far_apart");
#ifndef _WIN32
    for (unsigned i = 0; i < 20; i++) {
        static const unsigned char program[] = {0, 1, 2, 3, 9, 4, 5, 6, 0, 7, 8, 9, 0, 11, 0, 9, 200, 0, 2, 10};
        add((int)crowded(i * 77 + 1000, i + 5, i ^ 65545, program, (int)i % 7 + 1));
        for (int k = 0; k < 8; k++) add((int)stored[k]);
        hidden = stored[5] ^ (stored[7] + stored[0]);
    }
    show("crowded");
#endif
    for (unsigned i = 0; i < 5; i++) {
        static const unsigned char program[] = {1, 77, 0, 2, 3, 10, 4, 5, 6, 200, 7, 8, 1, 0, 9};
        unsigned m[10] = {0};
        add((int)spun(program, m, i * 1000003u));
        for (int k = 0; k < 10; k++) add((int)m[k]);
    }
    show("spun");
    flush();
    return 0;
}
