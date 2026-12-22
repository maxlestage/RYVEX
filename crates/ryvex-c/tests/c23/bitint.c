/* _BitInt(N) of C23, up to 64 bits: the arithmetic in N bits, wrapped
   for the unsigned types, the conversions, the constants of wb and uwb,
   the usual arithmetic conversions (no promotion to int), bit-fields,
   arguments, results and layout. */
#include "../c/free.h"

typedef _BitInt(17) i17;
typedef unsigned _BitInt(7) u7;

struct Holder {
    char c;
    _BitInt(5) small : 4;
    unsigned _BitInt(12) field : 12;
    _BitInt(40) wide;
    u7 tiny;
};

static i17 add17(i17 a, i17 b) { return a + b; }
static u7 mul7(u7 a, u7 b) { return a * b; }
static _BitInt(33) neg33(_BitInt(33) x) { return -x; }
static unsigned _BitInt(64) times3(unsigned _BitInt(64) x) { return x * 3; }
static unsigned _BitInt(24) not24(unsigned _BitInt(24) x) { return ~x; }
static _BitInt(12) div12(_BitInt(12) a, _BitInt(12) b) { return a / b + a % b; }

static void line(const char *name, long v) {
    put_str(name);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

int main(void) {
    i17 x = 65535wb;
    u7 u = 127uwb;
    u++;
    line("wb", (long)x + 1);
    line("uwb wraps", u);
    line("sizes", sizeof(x) * 100 + sizeof(u) * 10 + sizeof(_BitInt(33)));
    line("constant widths", sizeof(1wb) + 10 * sizeof(0xffffwb) + 100 * sizeof(0xffffffffffffffffuwb));
    line("add17", add17(30000, 30000));
    line("mul7", mul7(100, 3));
    line("cast7", (u7)300);
    line("neg33", (long)neg33(-4294967296wb));
    line("cast33", (long)(_BitInt(33))4294967296LL);
    line("times3", (long)(times3(0xffffffffffffffffuwb) & 0xffff));
    line("not24", not24(1));
    line("div12", div12(-2000, 7));

    /* The usual arithmetic conversions: int wins over _BitInt(17), a wider
       _BitInt over int, an unsigned _BitInt of the width of int over int. */
    line("conv int", _Generic(x + 1, int: 1, default: 0));
    line("conv wide", _Generic((_BitInt(40))1 + 1, _BitInt(40): 1, default: 0));
    line("conv unsigned", _Generic((unsigned _BitInt(32))1 + 1, unsigned _BitInt(32): 1, unsigned: 2, default: 0));
    line("conv small", _Generic(u + u, u7: 1, int: 2, default: 0));
    line("compare", (u7)200 > (u7)100);

    _BitInt(3) small = -4;
    small = small >> 1;
    line("shift", small);
    unsigned _BitInt(40) w = 1;
    w <<= 39;
    line("shl39", (long)(w >> 30));
    w <<= 1;
    line("shl40", (long)w);
    line("cast9", (_BitInt(9))-257);

    struct Holder h = { 'a', -3, 4095, -1, 127 };
    h.field++;
    h.tiny += 2;
    h.small = 9;
    line("fields", h.small * 10000 + h.field * 1000 + h.tiny);
    line("wide", (long)h.wide);
    line("struct size", sizeof(struct Holder));

    int laps = 0;
    for (u7 i = 120; i != 2; i++)
        laps++;
    line("laps", laps);
    switch ((_BitInt(9))300) {
    case 300:
        line("switch", 300);
        break;
    case 44:
        line("switch", 44);
        break;
    }
    unsigned _BitInt(1) bit = 1;
    bit++;
    line("one bit", bit);
    flush();
    return 0;
}
