/* Computed gotos (`goto *e`) in and out of the scope of arrays of variable
   length. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

/* A label in the scope of an array of variable length, one out of it, and
   a loop that would take far more than a stack without its memory given
   back at each turn: RYVEX gives it back, GCC and clang do not after a
   computed goto. */
#ifdef __RYVEX__
#define TURNS 200000
#else
#define TURNS 100
#endif
static void *volatile seen;

NOINLINE static long arrays(int turns, int len) {
    long sum = 0;
    int n = 0;
    void *to[] = {&&again, &&inside, &&out};
again: {
    char x[len + n % 5];
    int left = 3;
    x[len - 1] = 1;
    seen = x;
inside:
    sum += x[len - 1];
    if (--left) goto *to[1];
    n++;
    goto *to[n < turns ? 0 : 2];
}
out:
    return sum;
}

/* The label of a loop out of the scope of two arrays, reached from each of
   them and from none. */
NOINLINE static long nested(int turns, int len) {
    void *next = &&loop;
    long sum = 0;
    int n = 0;
loop:
    if (++n > turns) goto *&&done;
    if (n % 3 == 0) goto *next;
    {
        int x[len + n % 7];
        x[len - 1] = n % 3;
        seen = x;
        if (n % 3 == 1) goto *next;
        {
            long y[len];
            y[0] = x[len - 1];
            seen = y;
            sum += y[0];
            goto *next;
        }
    }
done:
    return sum;
}

int main(void) {
    show("arrays", arrays(TURNS, 1000) / TURNS);
    show("nested", nested(3 * TURNS, 1000) / TURNS);
    flush();
    return 0;
}
