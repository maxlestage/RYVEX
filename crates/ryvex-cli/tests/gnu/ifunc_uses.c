/* The functions of ifunc.c from another object; with an argument,
   whether the addresses of a function are one. */
int printf(const char *, ...);
typedef int fn(int);
int f(int);
extern fn *table[];
extern long (*const gs)(long, double);
fn *address(void);
long (*address_g(void))(long, double);
int call(int), tail(int), callh(void), same(fn *), counted(void);
long callg(long);
fn *mine = f;
int main(int argc, char **argv) {
    printf("%d %d %d\n", f(3), call(5), tail(9));
    printf("%ld %ld %ld %d\n", callg(4), gs(1, 2.0), address_g()(5, 6.5), callh());
    printf("%d %d %d\n", table[0](10), table[1](10), mine(11));
    printf("%d\n", counted() > 0);
    if (argc < 2) return 0;
    printf("%d %d %d %d\n", address() == f, same(f), same(mine), table[0] == f);
    printf("%d\n", address_g() == gs);
    return 0;
}
