/* The integer promotions of bit-fields: a bit-field of `unsigned int`
   narrower than `int` is promoted to `int` (int holds all its values), one
   of 32 bits stays `unsigned int`. Comparisons with negative numbers,
   division, the conditional operator and compound assignments see the
   difference. Found by `ryvex fuzz --against llvm` (seed 227): ryvex-c
   promoted them to `unsigned int`. */
#include "free.h"

struct bits {
    unsigned narrow : 18;
    unsigned wide : 31;
    unsigned full : 32;
    int sign : 5;
    unsigned char small : 3;
};

static struct bits b = {0, 0, 0, 3, 1};
static volatile struct bits vb = {5, 0, 0, -2, 0};

static void line(const char *what, long v) {
    put_str(what);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

int main(void) {
    line("-2 <= narrow", (short)-2 <= b.narrow);
    line("-2 <= wide", -2 <= b.wide);
    line("-2 <= full", -2 <= b.full);
    line("narrow - 1 < 0", b.narrow - 1 < 0);
    line("volatile narrow - 6 < 0", vb.narrow - 6 < 0);
    b.narrow = 7;
    line("narrow / -2", b.narrow / -2);
    line("narrow % -4", b.narrow % -4);
    line("narrow >> 1 with -narrow", -b.narrow >> 1);
    line("~narrow", ~b.narrow);
    line("1 ? narrow : -1", 1 ? b.narrow : -1);
    line("(long)(narrow - 8)", (long)(b.narrow - 8));
    line("full - 8 (unsigned)", (long)(b.full - 8));
    b.narrow /= -3;
    line("narrow /= -3", b.narrow);
    b.narrow = 10;
    b.narrow -= 11;
    line("narrow -= 11", b.narrow);
    b.wide = 5;
    b.wide *= -1;
    line("wide *= -1", b.wide);
    line("small - 2 < 0", b.small - 2 < 0);
    line("sign < 0", vb.sign < 0);
    line("(0, narrow) - 5000000 < 0", (0, b.narrow) - 5000000 < 0);
    flush();
    return (b.narrow - 300000 < 0) + 2 * (b.full - 1 < 0);
}
