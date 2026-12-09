/* Functions with variable arguments on Windows: every argument has its 8
   bytes, a float also travels as an integer, and a structure that is not
   of 1, 2, 4 or 8 bytes is given by its address. */
#include <stdarg.h>
#include <stdio.h>

struct one { char c; };
struct four { short a, b; };
struct eight { int a; float b; };
struct three { char c[3]; };
struct twelve { int a, b, c; };
struct pair { double x, y; };
struct big { long long a[4]; double d; };

static double sum(const char *kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    double total = 0;
    for (; *kinds; kinds++) {
        switch (*kinds) {
        case 'i': total += va_arg(ap, int); break;
        case 'l': total += (double)va_arg(ap, long long); break;
        case 'd': total += va_arg(ap, double); break;
        case 'p': total += *va_arg(ap, int *); break;
        case '1': total += va_arg(ap, struct one).c; break;
        case '4': { struct four v = va_arg(ap, struct four); total += v.a + v.b; break; }
        case '8': { struct eight v = va_arg(ap, struct eight); total += v.a + v.b; break; }
        case '3': { struct three v = va_arg(ap, struct three); total += v.c[0] + v.c[1] + v.c[2]; break; }
        case 't': { struct twelve v = va_arg(ap, struct twelve); total += v.a + v.b + v.c; break; }
        case 'P': { struct pair v = va_arg(ap, struct pair); total += v.x + v.y; break; }
        case 'B': { struct big v = va_arg(ap, struct big); total += (double)(v.a[0] + v.a[3]) + v.d; break; }
        }
    }
    va_end(ap);
    return total;
}

/* More named parameters than registers, of both kinds. */
static double after(int a, double b, long long c, float d, int e, double f, const char *kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    double total = a + b + (double)c + d + e + f;
    for (; *kinds; kinds++) total += *kinds == 'd' ? va_arg(ap, double) : va_arg(ap, int);
    va_end(ap);
    return total;
}

/* None but the first. */
static int count(int n, ...) {
    va_list ap;
    va_start(ap, n);
    int seen = 0;
    while (n-- > 0) seen += va_arg(ap, int) != 0;
    va_end(ap);
    return seen;
}

static double total_of(int n, va_list ap) {
    double total = 0;
    while (n-- > 0) total += va_arg(ap, double);
    return total;
}

static double through(int n, ...) {
    va_list ap, again;
    va_start(ap, n);
    va_copy(again, ap);
    double total = total_of(n, ap) * 2 + total_of(n, again);
    va_end(again);
    va_end(ap);
    return total;
}

typedef double (*summer)(const char *, ...);

int main(void) {
    int pointed = 1000;
    struct one o = {7};
    struct four f = {30, -3};
    struct eight e = {100, 0.5f};
    struct three t = {{1, 2, 3}};
    struct twelve w = {1000, 2000, 3000};
    struct pair p = {0.25, 0.125};
    struct big b = {{1, 2, 3, 4}, 0.5};
    printf("%.3f\n", sum(""));
    printf("%.3f\n", sum("i", 5));
    printf("%.3f\n", sum("idld", 1, 2.5, 3000000000LL, 4.25));
    printf("%.3f\n", sum("ddddddd", 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.5));
    printf("%.3f\n", sum("iiiiiii", 1, 2, 3, 4, 5, 6, 7));
    printf("%.3f\n", sum("pdi", &pointed, 0.5, 2));
    printf("%.3f\n", sum("1483", o, f, e, t));
    printf("%.3f\n", sum("tPB", w, p, b));
    printf("%.3f\n", sum("d1t4P8B3i", 0.5, o, w, f, p, e, b, t, 9));
    printf("%.3f\n", after(1, 2.5, 3, 4.5f, 5, 6.5, ""));
    printf("%.3f\n", after(1, 2.5, 3, 4.5f, 5, 6.5, "did", 0.25, 7, 0.125));
    printf("%d %d\n", count(0), count(5, 1, 0, 2, 0, 3));
    printf("%.3f\n", through(5, 1.5, 2.5, 3.5, 4.5, 5.5));
    summer s = sum;
    printf("%.3f\n", s("dit", 1.5, 2, w));
    float single = 0.75f;
    printf("%.3f %.3f\n", sum("d", single), s("dd", single, single * 2));
    return 0;
}
