/* Bit-fields of types wider than `int`: as GCC and clang have them, one of
   fewer than 32 bits is promoted to `int`, one of 32 bits to `int` or
   `unsigned int`, a wider one keeps the type of its member. So is the value
   of an assignment to one. Needs no C library. */
#include "free.h"

struct bits {
    unsigned long long u5 : 5;
    unsigned long long u31 : 31;
    unsigned long long u32 : 32;
    unsigned long long u35 : 35;
    long long s24 : 24;
    long long s32 : 32;
};

static struct bits b = {1, 1, 1, 1, 1, 1};

static void line(const char *what, long v) {
    put_str(what);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

int main(void) {
    line("u5 - 2 < 0", b.u5 - 2 < 0);
    line("u31 - 2 < 0", b.u31 - 2 < 0);
    line("u32 - 2 < 0", b.u32 - 2 < 0);
    line("u35 - 2 < 0", b.u35 - 2 < 0);
    line("s32 - 2 < 0", b.s32 - 2 < 0);
    line("sizeof +u5", sizeof(+b.u5));
    line("sizeof +u32", sizeof(+b.u32));
    line("sizeof +u35", sizeof(+b.u35));
    line("1 ? u5 : u31", (1 ? b.u5 : b.u31) - 2 < 0);
    line("(u5 = 1) - 2 < 0", (b.u5 = 1) - 2 < 0);
    line("(u35 = 1) - 2 < 0", (b.u35 = 1) - 2 < 0);
    b.s24 = 0xfefefe;
    line("s24 == 0xfffefefe", b.s24 == 0xfffefefe);
    b.u31 = 5;
    b.u31 /= -2;
    line("u31 /= -2", (long)(b.u31 >> 1));
    b.u5 = 7;
    b.u5 -= 9;
    line("u5 -= 9", (long)b.u5);
    line("~u5 < 0", ~b.u5 < 0);
    flush();
    return 0;
}
