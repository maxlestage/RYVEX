/* Loops that look at a value and then step it, as while (n--) does, with
   the value read after the loop or not, of every width; pointers that go on
   before what they pointed to is used. Needs no C library. */
#include "free.h"
#include <stdint.h>

static void show(const char *label, unsigned long v) {
    put_str(label);
    put_char(' ');
    put_hex(v);
    put_char('\n');
}

#define F __attribute__((noinline)) static

F unsigned adler(const unsigned char *p, unsigned long n) {
    unsigned a = 1, b = 0;
    while (n--) {
        a += *p++;
        b += a;
    }
    return b << 16 | a;
}
F void copy(char *d, const char *s, int n) {
    while (n--) *d++ = *s++;
}
/* What the count became is read after. */
F int left(const unsigned char *p, int n) {
    while (n--)
        if (*p++ == 9) break;
    return n;
}
F uint64_t wide(uint64_t n, uint64_t x) {
    uint64_t r = 0;
    while (n-- != 0) r = r * 3 + (x >>= 1) + n;
    return r + n;
}
F unsigned narrow(unsigned char n, unsigned short m) {
    unsigned r = 0;
    while (n--) r += n;
    do r = r * 5 + m; while (m-- != 3);
    return r + m + n;
}
/* Another bound than 0, another step than 1, upwards. */
F unsigned steps(unsigned from, unsigned to) {
    unsigned r = 0;
    for (;;) {
        unsigned now = from;
        from += 6;
        r = r * 31 + now;
        if (now == to) break;
    }
    return r;
}
F unsigned far(unsigned from) {
    unsigned r = 0;
    while (from != 100000) {
        r ^= from * 7;
        from += 1000;
    }
    return r;
}
/* The end of the 32 bits: the step wraps. */
F unsigned wraps(unsigned n) {
    unsigned turns = 0, now;
    do {
        now = n;
        n += 0x40000000u;
        turns++;
    } while (now != 0x80000000u);
    return turns * 1000 + (n >> 28);
}
/* A loop in a loop, with values that trade places. */
F uint32_t both(const uint32_t *w, unsigned n, unsigned m) {
    uint32_t a = 1, b = 2;
    while (n--) {
        const uint32_t *p = w;
        unsigned k = m;
        while (k--) {
            uint32_t t = a + *p++;
            a = b;
            b = t ^ k;
        }
        a += n;
    }
    return a * 17 + b;
}
F long find(const char *s, int c) {
    const char *p = s;
    while (*p && *p != c) p++;
    return p - s;
}
F int count(const int *a, unsigned n) {
    int r = 0;
    do {
        if (*a++ == 7) r++;
    } while (--n);
    return r;
}
F double sum(const float *f, int n) {
    double r = 0;
    while (n-- > 0) r = r * 0.5 + *f++;
    return r;
}
struct node { struct node *next; int v; };
F int list(struct node *l, int most) {
    int r = 0;
    while (l && most--) {
        r = r * 10 + l->v;
        l = l->next;
    }
    return r + most;
}

int main(void) {
    unsigned char bytes[64];
    char to[64] = {0};
    int ints[16];
    float floats[8];
    uint32_t words[8];
    struct node nodes[5];
    for (int i = 0; i < 64; i++) bytes[i] = (unsigned char)(i * 29 + 3);
    for (int i = 0; i < 16; i++) ints[i] = i % 3 ? 7 : i;
    for (int i = 0; i < 8; i++) floats[i] = (float)i * 1.25f, words[i] = (uint32_t)i * 0x01010107u;
    for (int i = 0; i < 5; i++) nodes[i] = (struct node){i < 4 ? &nodes[i + 1] : 0, i + 1};
    bytes[40] = 9;
    show("adler", adler(bytes, 64));
    show("adler 0", adler(bytes, 0));
    copy(to, "counted down", 13);
    put_str(to);
    put_char('\n');
    show("left", (unsigned)left(bytes, 64) * 1000u + (unsigned)left(bytes, 20));
    show("wide", wide(77, 0x123456789abcdefull));
    show("wide 0", wide(0, 5));
    show("narrow", narrow(200, 40));
    show("steps", steps(1, 61));
    show("far", far(1000));
    show("wraps", wraps(0));
    show("both", both(words, 9, 8));
    show("both 0", both(words, 3, 0));
    show("find", (unsigned long)find("compressor", 's') * 100 + (unsigned long)find("abc", 'z'));
    show("count", (unsigned)count(ints, 16));
    show("sum", (unsigned long)(sum(floats, 8) * 4096));
    show("list", (unsigned)list(nodes, 9) * 100000u + (unsigned)list(nodes, 3));
    flush();
    return 0;
}
