/* The C library of Windows through its convention: functions it calls
   back, structures it returns, variable arguments of every kind, lists of
   arguments, what a program leaves to its exit. */
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct point {
    double x, y;
};

static int calls;

static int by_distance(const void *a, const void *b) {
    const struct point *p = a, *q = b;
    double d = (p->x * p->x + p->y * p->y) - (q->x * q->x + q->y * q->y);
    calls++;
    return (d > 0) - (d < 0);
}

static int by_text(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int format(char *to, size_t size, const char *text, ...) {
    va_list ap;
    va_start(ap, text);
    int n = vsnprintf(to, size, text, ap);
    va_end(ap);
    return n;
}

static void twice(const char *text, ...) {
    va_list ap, again;
    va_start(ap, text);
    va_copy(again, ap);
    vprintf(text, ap);
    vfprintf(stdout, text, again);
    va_end(again);
    va_end(ap);
}

static void last(void) { puts("last"); }
static void before_last(void) { printf("before last, %d comparisons\n", calls > 0); }

/* A frame of many pages, which the system only gives one page at a time. */
static unsigned deep(int n) {
    volatile unsigned char page[20000];
    for (int i = 0; i < 20000; i += 997) page[i] = (unsigned char)(n + i);
    unsigned sum = 0;
    for (int i = 0; i < 20000; i += 997) sum += page[i];
    return n ? sum + deep(n - 1) : sum;
}

int main(int argc, char **argv) {
    atexit(last);
    atexit(before_last);

    struct point points[] = {{3, 4}, {1, 1}, {-2, 0.5}, {0, 0}, {6, -1}};
    qsort(points, 5, sizeof points[0], by_distance);
    for (int i = 0; i < 5; i++) printf("(%g, %g) ", points[i].x, points[i].y);
    putchar('\n');
    struct point key = {1, -1};
    struct point *found = bsearch(&key, points, 5, sizeof points[0], by_distance);
    printf("found %d\n", found ? (int)(found - points) : -1);
    const char *names[] = {"pear", "apple", "fig", "cherry"};
    qsort(names, 4, sizeof names[0], by_text);
    printf("%s %s %s %s\n", names[0], names[1], names[2], names[3]);

    /* Structures of 8 bytes come back in rax. */
    div_t q = div(-17, 5);
    ldiv_t lq = ldiv(1000000007L, 13L);
    printf("div %d %d ldiv %ld %ld\n", q.quot, q.rem, lq.quot, lq.rem);

    /* Floats among the variable arguments, in registers and on the stack. */
    char text[128];
    int n = sprintf(text, "%d %.2f %s %.3f %c %I64d %.1f %g %x %.4f", 1, 2.5, "three", 4.125, '5', 6000000000LL, 7.5, 8e10,
                    9, 10.0625);
    printf("%d [%s]\n", n, text);
    float f = 1.5f;
    printf("%.2f %.2f %.2f %.2f %.2f %.2f\n", f, f * 2, (double)f * 3, 0.25, -f, 1e3);
    n = format(text, sizeof text, "%s-%d-%.1f-%I64u", "list", -7, 0.5, 18446744073709551615ULL);
    printf("%d [%s]\n", n, text);
    n = format(text, 8, "%s", "too long for eight");
    printf("%d [%s]\n", n, text);
    twice("twice %d %s %.3f %c\n", 42, "times", 2.125, '!');

    int a = 0, b = 0;
    double x = 0;
    char word[16];
    n = sscanf("12 -7 2.75 text", "%d %d %lf %15s", &a, &b, &x, word);
    printf("sscanf %d: %d %d %.2f %s\n", n, a, b, x, word);

    errno = 0;
    long over = strtol("99999999999999999999", NULL, 10);
    printf("errno %d %ld\n", errno == ERANGE, over);
    char *end;
    double pi = strtod("3.1415rest", &end);
    printf("strtod %.4f [%s] %I64d\n", pi, end, strtoll("-9000000000", NULL, 10));
    printf("math %.4f %.4f %.4f %.1f\n", sqrt(2.0), pow(2.0, 10.5), fmod(7.5, 2.0), floor(-0.5));

    char *copy = malloc(64);
    strcpy(copy, "grown");
    copy = realloc(copy, 4096);
    strcat(copy, " and kept");
    printf("%s %d\n", copy, (int)strlen(copy));
    free(copy);

    FILE *out = fopen("library.tmp", "wb");
    if (out) {
        fwrite("0123456789", 1, 10, out);
        fclose(out);
        FILE *in = fopen("library.tmp", "rb");
        char read[16] = {0};
        size_t got = fread(read, 1, sizeof read - 1, in);
        fclose(in);
        printf("file %d %s %d\n", (int)got, read, remove("library.tmp"));
    }
    fprintf(stderr, "to stderr\n");
    printf("deep %u\n", deep(40));
    printf("arguments %d", argc);
    for (int i = 1; i < argc; i++) printf(" [%s]", argv[i]);
    putchar('\n');
    /* Not flushed here: exit does it, after the functions of atexit. */
    printf("getenv %d", getenv("RYVEX_SURELY_UNSET_VARIABLE") == NULL);
    return argc + 20;
}
