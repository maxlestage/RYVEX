/* Variadic functions: defined here (va_start, va_arg, va_copy) and called. */
#include "common.h"

static long sum_ints(int n, ...) {
    va_list ap;
    va_start(ap, n);
    long s = 0;
    for (int i = 0; i < n; i++)
        s += va_arg(ap, int);
    va_end(ap);
    return s;
}

static double sum_mixed(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    double s = 0;
    for (const char *p = fmt; *p; p++) {
        if (*p == 'i')
            s += va_arg(ap, int);
        else if (*p == 'l')
            s += (double)va_arg(ap, long);
        else if (*p == 'd')
            s += va_arg(ap, double);
        else if (*p == 's')
            s += (double)strlen(va_arg(ap, const char *));
    }
    va_end(ap);
    return s;
}

static int format(char *out, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, size, fmt, ap);
    va_end(ap);
    return n;
}

static long twice(int n, ...) {
    va_list ap, again;
    va_start(ap, n);
    va_copy(again, ap);
    long a = 0, b = 0;
    for (int i = 0; i < n; i++)
        a += va_arg(ap, long);
    for (int i = 0; i < n; i++)
        b += va_arg(again, long) * 2;
    va_end(again);
    va_end(ap);
    return a + b;
}

int main(void) {
    printf("ints %ld %ld %ld\n", sum_ints(3, 1, 2, 3), sum_ints(0), sum_ints(10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10));
    printf("mixed %.3f\n", sum_mixed("idlsdi", 1, 2.5, 3L, "four", 0.125, 6));
    printf("many doubles %.2f\n", sum_mixed("dddddddddddd", 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0));
    char buf[100];
    /* A `long long`: the number does not fit the `long` of 32 bits. */
    int n = format(buf, sizeof buf, "%d|%s|%.2f|%c|%lld", 42, "text", 3.14159, 'q', 1234567890123LL);
    printf("format %s %d\n", buf, n);
    printf("twice %ld\n", twice(4, 10L, 20L, 30L, 40L));
    printf("%d %d %d %d %d %d %d %d %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f\n", 1, 2, 3, 4, 5, 6, 7, 8, 1.0,
           2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0);
    return (int)sum_ints(4, 10, 20, 30, 40);
}
