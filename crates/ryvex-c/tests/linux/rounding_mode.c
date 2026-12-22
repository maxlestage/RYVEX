/* Whether the C library finds the rounding mode it has set: not under QEMU
 * 8 on MIPS64, compiled by anyone. */
#include <fenv.h>

int main(void) {
    return fesetround(FE_UPWARD) != 0 || fegetround() != FE_UPWARD;
}
