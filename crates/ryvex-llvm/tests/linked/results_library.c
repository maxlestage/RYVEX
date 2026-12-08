/* The library of results.c, compiled by clang for AArch64 alone: functions
   returning structures larger than 16 bytes, which AArch64 returns through
   memory whose address the caller passes in x8, and calls of such functions
   of results.c. No C library: the program runs as a static executable. */

struct big {
    long a, b, c;
};

struct quad {
    long w, x, y, z;
};

struct big make_big(long a, long b) {
    struct big r = {a, b, a * b};
    return r;
}

/* Eight integer arguments: x0 to x7 all hold arguments, the address of the
   result is in x8. */
struct quad make_quad(long a, long b, long c, long d, long e, long f, long g, long h) {
    struct quad q = {a + b, c + d, e + f, g * h};
    return q;
}

/* By value, a structure larger than 16 bytes is passed by the address of a
   copy. */
struct big twice(struct big v) {
    struct big r = {2 * v.a, 2 * v.b, 2 * v.c};
    return r;
}

typedef struct big (*maker)(long, long);

maker pick_maker(void) {
    return make_big;
}

/* Defined in results.c. */
struct big made_by_program(long a, long b);

long call_program(maker m) {
    struct big x = made_by_program(3, 4);
    struct big y = m(5, 6);
    return x.a + 10 * x.b + 100 * x.c + 1000 * y.a + 10000 * y.b + 100000 * y.c;
}
