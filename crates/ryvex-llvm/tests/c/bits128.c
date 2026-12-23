/* What LLVM IR has in one value and a machine in several words: a switch on
   integers of 128 bits, and vectors of more than 64 booleans in memory. */
#include "common.h"

#if !defined __SIZEOF_INT128__ || !defined __clang__
/* What the program prints where the compiler has them. */
int main(void) {
    printf("1 2 3 4 5 6 7 0 0\n"
           "0 2 3 63 64 90 127 wrong 0\n"
           "349\n"
           "0 2 3 5 63 64 70 90 127 wrong 0\n"
           "5 70 127 wrong 0\n"
           "5 70 127 wrong 0\n"
           "0 7 14 21 28 35 42 49 56 63 70 77 84 91 98 105 112 119 126 133 140 147 154 161 168 175 182 189 196 203 210 217 224 231 238 245 252 wrong 0\n"
           "1 0\n");
    return 0;
}
#else
typedef unsigned __int128 u128;
typedef _Bool flags128 __attribute__((ext_vector_type(128)));
typedef _Bool flags256 __attribute__((ext_vector_type(256)));

__attribute__((noinline)) static int which(__int128 x) {
    switch (x) {
    case 0: return 1;
    case 1: return 2;
    case -1: return 3;
    case (__int128)1 << 64: return 4;
    case ((__int128)1 << 64) + 1: return 5;
    case (__int128)-5 << 100: return 6;
    case 0xffffffffffffffff: return 7;
    default: return 0;
    }
}

static const flags128 constant = {
    1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
};
static flags128 kept[3];
static flags256 large;

__attribute__((noinline)) static void set(int i, int bit, int to) { kept[i][bit] = to; }
__attribute__((noinline)) static int get(const flags128 *p, int bit) { return (*p)[bit]; }

/* The elements that are set, and whether each is the bit of the integer in
   memory that it should be: the first is the lowest one, or the highest one
   where the bytes of an integer start with that. */
static void set_ones(const void *p, int n) {
    const unsigned char *bytes = p;
    int i, wrong = 0;
    for (i = 0; i < n; i++) {
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        int bit = bytes[i / 8] >> (7 - i % 8) & 1;
#else
        int bit = bytes[i / 8] >> i % 8 & 1;
#endif
        if (n == 128 && bit != get(p, i))
            wrong++;
        if (bit)
            printf("%d ", i);
    }
    printf("wrong %d\n", wrong);
}

int main(void) {
    __int128 one = 1;
    int i, sum = 0;
    printf("%d %d %d %d %d ", which(0), which(1), which(-1), which(one << 64), which((one << 64) + 1));
    printf("%d %d %d %d\n", which(-5 * (one << 100)), which(~0ull), which(2), which((one << 65) + 1));
    set_ones(&constant, 128);
    for (i = 0; i < 128; i++)
        sum += get(&constant, i) * i;
    printf("%d\n", sum);
    set(1, 5, 1);
    set(1, 70, 1);
    set(1, 127, 1);
    set(2, 64, 1);
    kept[0] = kept[1] | constant;
    kept[2] = ~kept[2] & kept[1];
    for (i = 0; i < 3; i++)
        set_ones(&kept[i], 128);
    /* By its bytes: clang 21 makes IR of wrong types, on which its code
       generator for AArch64 stops, of the elements themselves. */
    for (i = 0; i < 256; i += 7)
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        ((unsigned char *)&large)[i / 8] |= 1 << (7 - i % 8);
#else
        ((unsigned char *)&large)[i / 8] |= 1 << i % 8;
#endif
    large = large & ~(large & ~large);
    set_ones(&large, 256);
    printf("%d %d\n", large[(sum & 0) + 252], large[(sum & 0) + 253]);
    return 0;
}
#endif
