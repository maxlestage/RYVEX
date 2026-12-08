/* The library of main.c, always compiled by cc: functions with variable
   arguments, and a function that calls back one of main.c. */
#include <stdarg.h>
#include <stdio.h>

double sum_doubles(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0;
    for (int i = 0; i < n; i++) s += va_arg(ap, double);
    va_end(ap);
    return s;
}

/* 'i' int, 'l' long, 'd' double, 's' string. */
double mixed(const char *kinds, ...) {
    va_list ap;
    va_start(ap, kinds);
    double s = 0;
    for (const char *k = kinds; *k; k++) {
        switch (*k) {
        case 'i': s += va_arg(ap, int); break;
        case 'l': s += (double)va_arg(ap, long); break;
        case 'd': s += va_arg(ap, double); break;
        case 's': s += (double)va_arg(ap, const char *)[0]; break;
        }
    }
    va_end(ap);
    return s;
}

int report(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = printf("report: ");
    n += vprintf(fmt, ap);
    va_end(ap);
    return n;
}

typedef double (*summer)(int, ...);

summer library_summer(void) {
    return sum_doubles;
}

void call_back(const char *what, summer f) {
    printf("%s: %.3f %.3f\n", what, f(3, 1.5, 2.25, -0.5), f(10, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.5));
}
