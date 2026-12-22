/* Memory that takes the type of what is stored in it, as that of `malloc`
   does (C17 6.5p6): a store of another type may follow a load or a store at
   the same bytes, and what is read as characters or copied after it is what
   it wrote. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

static _Alignas(16) unsigned char memory[64];

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

/* Characters read after two stores of two types. */
NOINLINE static int bytes(int *a, float *b) {
    const unsigned char *c = (const unsigned char *)a;
    int sum = 0;
    *a = 1;
    *b = 2.0f;
    for (int i = 0; i < 4; i++) sum += c[i];
    return sum;
}

NOINLINE static int first_and_last(int *a, float *b) {
    *a = 0x01010101;
    *b = 2.0f;
    return ((unsigned char *)a)[0] + ((unsigned char *)a)[3];
}

/* A copy of the bytes, after a store of the same size. */
NOINLINE static int copied(int *a, float *b) {
    int x;
    *a = 7;
    *b = 0.5f;
    __builtin_memcpy(&x, a, sizeof x);
    return x >> 20;
}

/* The same through a branch and a loop. */
NOINLINE static int joined(int *a, float *b, int way) {
    int x;
    if (way) *a = 3;
    else *a = 4;
    *b = 1.0f;
    __builtin_memcpy(&x, a, sizeof x);
    return x >> 20;
}

/* A value read before a store of another type at its bytes: the operations
   after the store have what was read, not what is there then. */
NOINLINE static double kept(double *p, long long *q, int n) {
    double s = 0, v = *p;
    for (int i = 0; i < n; i++) {
        *q = i;
        s = s * 0.5 - v;
        p[1] = s;
    }
    return s;
}

NOINLINE static float kept_once(float *p, int *q, int c, float w) {
    float v = p[0], u = p[1];
    if (c) {
        q[0] = 7;
        q[1] = 9;
        p[2] = w;
        w = v - w;
        p[3] = w;
        return w * u;
    }
    return 0;
}

int main(void) {
    void *p = memory;
    show("bytes", bytes(p, p));
    show("first and last", first_and_last(p, p));
    show("copied", copied(p, p));
    show("joined", joined(p, p, 1) + joined(p, p, 0));
    *(double *)p = 3;
    show("kept", (long)(kept(p, p, 3) * 100));
    ((float *)p)[0] = 6;
    ((float *)p)[1] = 5;
    show("kept once", (long)kept_once(p, p, 1, 2));
    flush();
    return 0;
}
