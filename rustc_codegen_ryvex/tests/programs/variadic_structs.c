/* The C side of variadic_structs.rs, compiled by clang for the target and
   linked with both builds of the program: a function with variable
   arguments that reads structures of floats, of doubles, of integers and
   of both with `va_arg`, as each is announced by the integer before it. */

#include <stdarg.h>

typedef unsigned long long u64;

struct f2 { float a, b; };
struct f3 { float a, b, c; };
struct f5 { float a, b, c, d, e; };
struct d2 { double a, b; };
struct mixed { int i; float f; };
struct l3 { long long a, b, c; };

static u64 h(u64 x, double f) { return x * 31 + (u64)(long long)(f * 8); }

u64 variadic_sum(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 x = 7;
    for (int i = 0; i < n; i++) {
        switch (va_arg(ap, int)) {
        case 0: x = x * 31 + (u64)va_arg(ap, int); break;
        case 1: x = h(x, va_arg(ap, double)); break;
        case 2: { struct f2 s = va_arg(ap, struct f2); x = h(h(x, s.a), s.b); break; }
        case 3: { struct f3 s = va_arg(ap, struct f3); x = h(h(h(x, s.a), s.b), s.c); break; }
        case 4: { struct d2 s = va_arg(ap, struct d2); x = h(h(x, s.a), s.b); break; }
        case 5: {
            struct f5 s = va_arg(ap, struct f5);
            x = h(h(h(h(h(x, s.a), s.b), s.c), s.d), s.e);
            break;
        }
        case 6: { struct mixed s = va_arg(ap, struct mixed); x = h(x * 31 + (u64)s.i, s.f); break; }
        case 7: { struct l3 s = va_arg(ap, struct l3); x = ((x * 31 + (u64)s.a) * 31 + (u64)s.b) * 31 + (u64)s.c; break; }
        default: x = 0;
        }
    }
    va_end(ap);
    return x;
}

/* The same after a named structure of floats. */
u64 variadic_after(struct f3 named, int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 x = h(h(h(11, named.a), named.b), named.c);
    for (int i = 0; i < n; i++) {
        struct f3 s = va_arg(ap, struct f3);
        x = h(h(h(x, s.a), s.b), s.c);
        x = x * 31 + (u64)va_arg(ap, int);
    }
    va_end(ap);
    return x;
}
