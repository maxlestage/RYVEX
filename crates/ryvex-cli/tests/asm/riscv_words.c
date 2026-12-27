/* What is above the 32 bits of an integer in a register of RISC-V 64, where
   the convention of C says nothing of it: four units. */
struct mixed { float f; int i; };
long piece(struct mixed s);
long bits(_BitInt(30) x);
long result(void);
_BitInt(30) made(void);
#ifdef PIECE
long piece(struct mixed s) { return s.i; }
#elif defined(BITS)
long bits(_BitInt(30) x) { return x; }
#elif defined(RESULT)
long result(void) { return made(); }
#else
/* The callers, with bits above. */
asm(".text\n.globl made\n.type made, @function\nmade:\n\tli a0, -1\n\tslli a0, a0, 40\n\tori a0, a0, 6\n\tret\n");
static long call(long (*f)(void), long x) {
    register long a0 asm("a0") = x;
    asm volatile("jalr %1" : "+r"(a0) : "r"(f) : "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a1", "a2", "a3", "a4",
                 "a5", "a6", "a7", "fa0", "memory");
    return a0;
}
int main(void) {
    int bad = 0;
    bad |= call((long (*)(void))piece, 0x7700000005) != 5;
    bad |= (call((long (*)(void))piece, 0x80000005) != (int)0x80000005) << 1;
    bad |= (call((long (*)(void))bits, 0x7700000005) != 5) << 2;
    bad |= (result() != 6) << 3;
    return bad;
}
#endif
