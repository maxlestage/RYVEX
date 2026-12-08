/* Linked with results_library.c, compiled by clang for AArch64: structures
   larger than 16 bytes returned by functions of the other module (through x8
   on AArch64), directly and through pointers, and functions of this file
   returning them, called by the other module. Returns 0 when every check
   passes, else the number of the first that fails. */

struct big {
    long a, b, c;
};

struct quad {
    long w, x, y, z;
};

struct big make_big(long a, long b);
struct quad make_quad(long a, long b, long c, long d, long e, long f, long g, long h);
struct big twice(struct big v);
typedef struct big (*maker)(long, long);
maker pick_maker(void);
long call_program(maker m);

struct big made_by_program(long a, long b) {
    struct big r = {a + b, a - b, 7};
    return r;
}

static struct big made_locally(long a, long b) {
    struct big r = {b, a, a + b};
    return r;
}

int main(void) {
    struct big x = make_big(6, 7);
    if (x.a != 6 || x.b != 7 || x.c != 42) return 1;
    struct quad q = make_quad(1, 2, 3, 4, 5, 6, 7, 8);
    if (q.w != 3 || q.x != 7 || q.y != 11 || q.z != 56) return 2;
    struct big y = twice(x);
    if (y.a != 12 || y.b != 14 || y.c != 84) return 3;
    maker m = pick_maker();
    struct big z = m(2, 9);
    if (z.a != 2 || z.b != 9 || z.c != 18) return 4;
    /* made_by_program(3, 4) = {7, -1, 7}; m(5, 6) = {5, 6, 30}. */
    if (call_program(make_big) != 7 - 10 + 700 + 5000 + 60000 + 3000000) return 5;
    /* m(5, 6) = made_locally(5, 6) = {6, 5, 11}. */
    if (call_program(made_locally) != 7 - 10 + 700 + 6000 + 50000 + 1100000) return 6;
    maker mine = made_by_program;
    struct big w = mine(1, 1);
    if (w.a != 2 || w.b != 0 || w.c != 7) return 7;
    return 0;
}
