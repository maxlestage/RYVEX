/* memcpy, memmove and memset of members of packed structures: copies that a
   compiler makes itself are of bytes that may be anywhere, whatever the type
   of the member (a processor that refuses a word at an odd address stops).
   Needs no C library but these functions, which are inlined. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

struct __attribute__((packed)) P {
    char c;
    int x;
    short tail[3];
    long y;
};

static struct P cells[2] = {{1, 42, {5, 6, 7}, 1000}, {2, 43, {8, 9, 10}, 2000}};

void *memcpy(void *, const void *, __SIZE_TYPE__);
void *memset(void *, int, __SIZE_TYPE__);

NOINLINE static int word(const struct P *p) {
    int v;
    memcpy(&v, &p->x, sizeof v);
    return v;
}

NOINLINE static long wide(const struct P *p) {
    long v;
    memcpy(&v, &p->y, sizeof v);
    return v;
}

NOINLINE static int half(const struct P *p, int i) {
    short v;
    memcpy(&v, &p->tail[i], sizeof v);
    return v;
}

NOINLINE static void give(struct P *p, int v) {
    memcpy(&p->x, &v, sizeof v);
    memset(&p->y, 0, sizeof p->y);
}

int main(void) {
    put_long(word(&cells[0]));
    put_char(' ');
    put_long(word(&cells[1]));
    put_char(' ');
    put_long(wide(&cells[0]) + wide(&cells[1]));
    put_char(' ');
    put_long(half(&cells[1], 2));
    give(&cells[1], 77);
    put_char(' ');
    put_long(cells[1].x + cells[1].y);
    put_char('\n');
    flush();
    return 0;
}
