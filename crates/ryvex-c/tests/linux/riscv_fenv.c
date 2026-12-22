/* The rounding mode and the exceptions of the floats of RISC-V, for
   `fenv_integers.c` where there is no C library. */
void set_mode(int mode) {
    /* To nearest, down, up, towards zero: rne, rdn, rup, rtz. */
    int rm = mode == 3 ? 1 : mode ? mode + 1 : 0;
    __asm__ volatile("fsrm %0" : : "r"(rm));
}
void clear_exceptions(void) { __asm__ volatile("fsflags zero"); }
int read_exceptions(void) {
    int flags;
    __asm__ volatile("frflags %0" : "=r"(flags));
    return (flags & 1) | (flags & 16 ? 2 : 0);
}
