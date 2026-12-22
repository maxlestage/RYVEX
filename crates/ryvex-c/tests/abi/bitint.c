/* _BitInt(WIDTH) of more than 64 bits across calls, on the targets of 64
   bits: the two sides of int128.c, with structures of one passed by value.
   The bits above WIDTH in the registers are not those of the value: each
   side reads its own only. */
#ifndef WIDTH
#define WIDTH 100
#endif
#include "int128.c"
