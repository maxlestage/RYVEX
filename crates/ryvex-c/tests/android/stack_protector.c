/* The functions the stack protector protects at each level, as clang
   decides it: `-fstack-protector` those with an array of char of 8 bytes
   or more (in a structure too) or memory taken from the stack when they
   run; `-fstack-protector-strong` also those with any other array or a
   local whose address is taken; `-fstack-protector-all` every function.
   As clang decides it once the code is optimized, a function that gets a
   buffer by inlining is protected too. Each function gives the address of its locals to `keep`, which keeps it
   in a volatile variable, or uses none. With OVERFLOW, `smash` writes past
   the end of its array: the check before it returns stops the program
   (`__stack_chk_fail`, which aborts) before it returns. */
#include <alloca.h>
#include <stdio.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

#ifdef OVERFLOW
#define AMOUNT 64
#else
#define AMOUNT 16
#endif

void *volatile kept;
volatile int amount = AMOUNT;

NOINLINE void keep(void *p) {
    kept = p;
}

/* Nothing in the frame. */
NOINLINE int scalars(int a, int b) {
    int x = a * 3 + b;
    return x - 1;
}

/* A buffer of char of 8 bytes or more: every level. */
NOINLINE int char_buffer(int n) {
    char buf[16];
    memset(buf, 'a' + n, sizeof buf);
    keep(buf);
    return buf[3];
}

/* An array of char of fewer than 8 bytes: -strong. */
NOINLINE int small_chars(int n) {
    char buf[4];
    memset(buf, n, sizeof buf);
    keep(buf);
    return buf[1];
}

/* An array of int: -strong. */
NOINLINE int int_array(int n) {
    int a[6];
    for (int i = 0; i < 6; i++)
        a[i] = i * n;
    keep(a);
    return a[5];
}

struct named {
    int id;
    char name[12];
};

/* A structure with a buffer of char: every level. */
NOINLINE int struct_buffer(int n) {
    struct named s;
    s.id = n;
    strcpy(s.name, "record");
    keep(&s);
    return s.id + s.name[0];
}

/* A local whose address is taken: -strong. */
NOINLINE int address_taken(int n) {
    int x = n;
    keep(&x);
    return x + 1;
}

/* Memory taken from the stack when it runs: every level. */
NOINLINE int from_alloca(int n) {
    char *p = alloca(n);
    memset(p, 'z', n);
    keep(p);
    return p[n - 1];
}

/* An array of variable length: every level. */
NOINLINE int variable_length(int n) {
    char v[n];
    memset(v, 'q', n);
    keep(v);
    return v[0];
}

/* A buffer of char only by inlining: clang protects `fill` where it is a
   function of its own (-O0), and the function it is inlined in, which has
   no array in its source, where it is inlined (-O2). */
static int fill(int n) {
    char buf[16];
    memset(buf, 'a' + n, sizeof buf);
    keep(buf);
    return buf[5];
}

NOINLINE int inlines_a_buffer(int n) {
    return fill(n) + 1;
}

/* Writes `amount` bytes into an array of 16. */
NOINLINE int smash(void) {
    char buf[16];
    memset(buf, 'X', amount);
    keep(buf);
    return buf[0];
}

int main(void) {
    printf("%d %d %d\n", scalars(2, 5), char_buffer(1), small_chars(7));
    printf("%d %d %d\n", int_array(3), struct_buffer(4), address_taken(9));
    printf("%d %d %d\n", from_alloca(24), variable_length(12), inlines_a_buffer(3));
    fflush(stdout);
    printf("%d\n", smash());
    return 0;
}
