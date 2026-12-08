/* Functions with variable arguments: va_list walking ints, doubles and
   pointers, va_copy, passing a va_list on to vprintf and vsnprintf. */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

static long sum_ints(int n, ...) {
    va_list ap;
    va_start(ap, n);
    long s = 0;
    for (int i = 0; i < n; i++) s += va_arg(ap, int);
    va_end(ap);
    return s;
}

static double mix(const char *fmt, ...) {
    va_list ap, again;
    va_start(ap, fmt);
    va_copy(again, ap);
    double total = 0;
    for (const char *p = fmt; *p; p++) {
        switch (*p) {
        case 'i': total += va_arg(ap, int); break;
        case 'l': total += (double)va_arg(ap, long); break;
        case 'd': total += va_arg(ap, double); break;
        case 's': total += (double)strlen(va_arg(ap, const char *)); break;
        }
    }
    va_end(ap);
    /* Read the first argument again from the copy. */
    if (*fmt == 'd') total += va_arg(again, double) * 1000;
    va_end(again);
    return total;
}

static void say(const char *prefix, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("%s: ", prefix);
    vprintf(fmt, ap);
    va_end(ap);
}

static int format(char *buf, size_t n, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, n, fmt, ap);
    va_end(ap);
    return r;
}

static long many(int n, ...) {
    va_list ap;
    va_start(ap, n);
    long s = 0;
    for (int i = 0; i < n; i++) s = s * 3 + va_arg(ap, long);
    va_end(ap);
    return s;
}

int main(void) {
    printf("sum %ld %ld\n", sum_ints(3, 1, 2, 3), sum_ints(0));
    printf("mix %.3f\n", mix("idlsd", 1, 2.5, 3L, "four", 0.25));
    printf("mix %.3f\n", mix("dddddddddd", 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0));
    say("info", "%d items at %.2f each, %s\n", 3, 9.99, "ok");
    char buf[32];
    int r = format(buf, sizeof buf, "%s-%05.1f-%c", "x", 2.25, 'z');
    printf("format %s %d\n", buf, r);
    printf("many %ld\n", many(12, 1L, 2L, 3L, 4L, 5L, 6L, 7L, 8L, 9L, 10L, 11L, 12L));
    printf("floats %f %e %g %.0f\n", 1.5, 2.5e-10, 3.25, 0.5);
    printf("mixed %d %.1f %d %.1f %s\n", 1, 2.0, 3, 4.0, "end");
    int (*print)(const char *, ...) = printf;
    print("through a pointer %d %s %ld\n", 7, "eight", 9L);
    long (*ints)(int, ...) = sum_ints;
    printf("pointer to ours %ld\n", ints(5, 1, 2, 3, 4, 5));
    return (int)sum_ints(4, 10, 20, 30, 40) % 256;
}
