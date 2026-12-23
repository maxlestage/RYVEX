/* Functions aligned beyond what the target gives them, by a declaration or
   by the definition, the larger of two, exported or not, called and named;
   `__alignof__` of a function says it, without the attribute 4 as clang has
   it (GCC says 1). Each address is checked, that of Thumb code without its low bit. */
#include <stdint.h>
#include "free.h"

static int first(void) { return 1; }
int by_declaration(void) __attribute__((aligned(64)));
int by_declaration(void) { return first() + 1; }
__attribute__((aligned(256))) int by_definition(int x) { return x * 3; }
static int inside(int x) __attribute__((aligned(1024), noinline));
static int inside(int x) { return x - by_declaration(); }
int twice(void) __attribute__((aligned(32)));
int twice(void) __attribute__((aligned(128)));
int twice(void) { return inside(by_definition(5)); }
int small(void) __attribute__((aligned(1)));
int small(void) { return 9; }
int none(void) { return 7; }
int elsewhere(void) __attribute__((aligned(512)));
struct largest { char c; } __attribute__((aligned));

typedef int function(int);
#if defined __RYVEX__ || defined __clang__
_Static_assert(__alignof__(none) == 4 && __alignof__(*(function *)0) == 4 && __alignof__(int(int)) == 4, "clang");
#endif

/* The bytes of an address above a multiple of `align`. */
static unsigned above(function *f, unsigned align) {
    return (unsigned)(((uintptr_t)f & ~(uintptr_t)1) % align);
}

static void put_int(long v) {
    put_char(' ');
    put_long(v);
}

int main(void) {
    function *volatile f = by_definition;
    put_str("addresses");
    put_int(above((function *)by_declaration, 64));
    put_int(above(f, 256));
    put_int(above(inside, 1024));
    put_int(above((function *)twice, 128));
    put_str("\nvalues");
    put_int(f(4));
    put_int(twice());
    put_int(small() + none());
    put_str("\nalignments");
    put_int(__alignof__(by_declaration));
    put_int(__alignof__(by_definition));
    put_int(__alignof__(inside));
    put_int(__alignof__(twice));
    put_int(__alignof__(small));
    put_int(__alignof__(elsewhere));
    put_int(__alignof__(struct largest) / sizeof(struct largest));
    {
        extern int elsewhere(void) __attribute__((aligned(2048)));
        put_int(__alignof__(elsewhere));
    }
    put_char('\n');
    flush();
    return 0;
}
