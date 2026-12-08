/* Switches: dense (tables at -O2), sparse, with fallthrough. */
#include "common.h"

__attribute__((noinline)) static int dense(int x) {
    switch (x) {
    case 0: return 10;
    case 1: return 21;
    case 2: return 32;
    case 3: return 43;
    case 4: return 54;
    case 5: return 65;
    case 6: return 76;
    case 7: return 87;
    default: return -1;
    }
}

__attribute__((noinline)) static const char *name(int x) {
    switch (x) {
    case 0: return "zero";
    case 1: return "one";
    case 2: return "two";
    case 3: return "three";
    case 4: return "four";
    default: return "many";
    }
}

__attribute__((noinline)) static long sparse(long x) {
    switch (x) {
    case -1000000: return 1;
    case 7: return 2;
    case 1000: return 3;
    case 123456789012LL: return 4;
    case 42: return 5;
    default: return 0;
    }
}

__attribute__((noinline)) static int fall(int x) {
    int r = 0;
    switch (x) {
    case 1: r += 1; /* fallthrough */
    case 2: r += 2; /* fallthrough */
    case 3: r += 3; break;
    case 4: r = 40; break;
    default: r = -5;
    }
    return r;
}

__attribute__((noinline)) static int chars(char c) {
    switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': return 1;
    case ' ': return 2;
    case '\n': return 3;
    default: return 0;
    }
}

int main(void) {
    long t = 0;
    for (int i = -2; i < 10; i++) {
        t = t * 3 + dense(i) + fall(i);
        print_str(name(i));
        putchar(' ');
    }
    putchar('\n');
    long keys[] = {-1000000, 7, 1000, 123456789012LL, 42, 5};
    for (int i = 0; i < 6; i++)
        t += sparse(keys[i]) * (i + 1);
    const char *s = "the quick brown fox\njumps over\n";
    int counts[4] = {0, 0, 0, 0};
    for (; *s; s++)
        counts[chars(*s)]++;
    for (int i = 0; i < 4; i++)
        show("count", counts[i]);
    show("t", t);
    return (int)(t & 0xff);
}
