/* Arrays of variable length left by a jump: a `goto` back before their
   declaration or out of their block, `break` and `continue` in a loop that
   has a label, a statement expression. Their memory is given back each
   time (C17 6.2.4p7): each loop here would take far more than a stack
   otherwise. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))
#define TURNS 200000

static void *volatile seen;

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

NOINLINE static long back(int turns) {
    long sum = 0;
    int n = 0;
again:;
    int x[n % 1000 + 1];
    x[0] = 1;
    x[n % 1000] = n;
    seen = x;
    sum += x[n % 1000] & 255;
    if (++n < turns) goto again;
    return sum;
}

/* The label is in the scope of `kept`, not of `x`. */
NOINLINE static long inside(int turns, int len) {
    int kept[len];
    int n = 0;
    kept[len - 1] = 7;
again: {
    char x[1000 + n % 7];
    x[n % 1000] = 1;
    seen = x;
    if (++n < turns) goto again;
}
    return kept[len - 1] * 1000000L + n;
}

NOINLINE static long out(int turns, int len) {
    long sum = 0;
    for (int n = 0; n < turns; n++) {
        char x[len + n % 5];
        x[len - 1] = 1;
        seen = x;
        if (n % 3 == 0) goto next;
        if (n % 3 == 1) continue;
        {
            char y[len];
            y[0] = 2;
            seen = y;
            if (n % 2) goto next;
            sum += y[0];
        }
    next:
        sum += x[len - 1];
    }
    return sum;
}

NOINLINE static long leave(int turns, int len) {
    long sum = 0;
    int n = 0;
    while (1) {
        for (int k = 0;; k++) {
            char x[len];
        here:
            x[k] = 3;
            seen = x;
            if (k == 1) {
                k = 5;
                goto here;
            }
            if (k > 3) break;
        }
        switch (n & 3) {
        case 0: {
            char z[len];
            z[1] = 1;
            seen = z;
            if (n & 4) break;
            sum += z[1];
            break;
        }
        default: sum += 2;
        }
        sum += ({
            char w[len + 1];
            w[len] = 1;
            seen = w;
            w[len];
        });
        if (++n == turns) break;
    }
    return sum;
}

int main(void) {
    show("back", back(TURNS));
    show("inside", inside(TURNS, 9));
    show("out", out(TURNS, 1000));
    show("leave", leave(TURNS, 1000));
    flush();
    return 0;
}
