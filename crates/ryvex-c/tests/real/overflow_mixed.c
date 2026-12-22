/* `__builtin_add_overflow` and the others on operands of 64 bits of one sign
   and a result of the other, or of fewer bits (gnulib's `ckd_add` of a
   `size_t` and an `int` to a `ptrdiff_t`): the exact result, or that it does
   not fit. Needs no C library. (Not with the programs of `tests/c`: clang
   writes these builtins with integers of 65 bits, which the importer of LLVM
   IR does not read.) */
#include "../c/free.h"

typedef long long s64;
typedef unsigned long long u64;

static const u64 values[] = {
    0, 1, 2, 7, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x7fffffffffffffff,
    0x8000000000000000, 0x8000000000000001, 0xffffffff80000000, 0xffffffff7fffffff, 0xfffffffffffffffe, 0xffffffffffffffff,
};
#define COUNT (int)(sizeof values / sizeof *values)

static unsigned hash = 1;
static int overflows;

static void add(u64 r, int o) {
    hash = hash * 1000003u ^ (unsigned)r ^ (unsigned)(r >> 32) * 31u ^ (unsigned)o;
    overflows += o;
}

#define ONE(op, A, B, R) do { \
        R r; \
        int o = __builtin_##op##_overflow((A)values[i], (B)values[j], &r); \
        add((u64)r, o); \
    } while (0)
#define OPS(A, B, R) do { ONE(add, A, B, R); ONE(sub, A, B, R); ONE(mul, A, B, R); } while (0)
#define ALL(name, A, B, R) do { \
        hash = 1; \
        overflows = 0; \
        for (int i = 0; i < COUNT; i++) \
            for (int j = 0; j < COUNT; j++) OPS(A, B, R); \
        put_str(name); \
        put_char(' '); \
        put_hex(hash); \
        put_char(' '); \
        put_long(overflows); \
        put_char('\n'); \
    } while (0)

int main(void) {
    ALL("u64 int s64", u64, int, s64);
    ALL("int u64 s64", int, u64, s64);
    ALL("u64 u64 s64", u64, u64, s64);
    ALL("s64 s64 u64", s64, s64, u64);
    ALL("s64 u64 u64", s64, u64, u64);
    ALL("s64 u64 s64", s64, u64, s64);
    ALL("int s64 u64", int, s64, u64);
    ALL("s64 s64 int", s64, s64, int);
    ALL("u64 s64 int", u64, s64, int);
    ALL("u64 u64 unsigned", u64, u64, unsigned);
    ALL("s64 int short", s64, int, short);
    ALL("u64 u64 signed char", u64, u64, signed char);
    ALL("s64 s64 s64", s64, s64, s64);
    ALL("u64 u64 u64", u64, u64, u64);
    ALL("int unsigned s64", int, unsigned, s64);
    flush();
    return 0;
}
