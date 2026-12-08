/* Linked with library.c, compiled by cc: float variable arguments to the C
   library and to the functions of library.c, directly and through
   pointers; a function with variable arguments of this file called by
   library.c; variables of the C library (stdout, stderr). */
#include <stdarg.h>
#include <stdio.h>

double sum_doubles(int n, ...);
double mixed(const char *kinds, ...);
int report(const char *fmt, ...);
typedef double (*summer)(int, ...);
summer library_summer(void);
void call_back(const char *what, summer f);

static double own_sum(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0;
    for (int i = 0; i < n; i++) s += 2 * va_arg(ap, double);
    va_end(ap);
    return s;
}

int main(void) {
    printf("%f %.3e %g\n", 1.5, 2.25e-3, 1e10);
    printf("%d %.2f %ld %.2f %s %.1f\n", 1, 2.5, 3L, -4.25, "five", 6.0);
    printf("%.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %d\n", 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0,
           10.0, 11);
    float f = 1.25f;
    printf("float %f\n", f);
    fprintf(stdout, "fprintf %.4f\n", 3.14159265);
    fprintf(stderr, "to stderr %f\n", 0.5);
    char buf[64];
    int n = snprintf(buf, sizeof buf, "%.3f|%5.1f", 2.0 / 3, 9.95);
    printf("snprintf %s %d\n", buf, n);
    double d = 0;
    int i = 0;
    n = sscanf("2.5 7", "%lf %d", &d, &i);
    printf("sscanf %d %.2f %d\n", n, d, i);
    printf("sum %.2f\n", sum_doubles(4, 1.0, 2.0, 3.0, 4.5));
    printf("sum %.2f\n", sum_doubles(10, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.25));
    printf("sum %.2f\n", sum_doubles(0));
    printf("mixed %.2f\n", mixed("idlsd", 1, 2.5, 3L, "A", 0.25));
    printf("report %d\n", report("%d %.2f %s\n", 7, 0.125, "x"));
    summer s = library_summer();
    printf("through a pointer %.2f\n", s(2, 0.5, 0.25));
    int (*p)(const char *, ...) = printf;
    p("printf through a pointer %.3f %d\n", 9.75, 3);
    call_back("own", own_sum);
    call_back("library", sum_doubles);
    fflush(stdout);
    return 0;
}
