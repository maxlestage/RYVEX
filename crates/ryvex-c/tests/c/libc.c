/* The C library: memory, formatted output, conversions, structures returned
   by value from it, errno. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <inttypes.h>
#include <assert.h>
#include <limits.h>

struct record { char name[12]; int score; double weight; };

int main(void) {
    int *v = malloc(100 * sizeof *v);
    for (int i = 0; i < 100; i++) v[i] = i * i;
    v = realloc(v, 200 * sizeof *v);
    for (int i = 100; i < 200; i++) v[i] = -i;
    long sum = 0;
    for (int i = 0; i < 200; i++) sum += v[i];
    printf("sum %ld\n", sum);
    free(v);
    int *z = calloc(10, sizeof(int));
    printf("calloc %d %d\n", z[0], z[9]);
    free(z);
    struct record *r = malloc(3 * sizeof *r);
    struct record proto = { "proto", 7, 1.5 };
    for (int i = 0; i < 3; i++) {
        memcpy(&r[i], &proto, sizeof proto);
        r[i].score += i;
        r[i].name[0] = (char)('a' + i);
    }
    printf("%s %d %.2f | %s %d\n", r[0].name, r[0].score, r[0].weight, r[2].name, r[2].score);
    printf("memcmp %d\n", memcmp(&r[0], &r[0], sizeof *r));
    free(r);
    printf("[%5d] [%-5d] [%05d] [%+d] [%x] [%X] [%o] [%#x]\n", 42, 42, 42, 42, 255, 255, 8, 255);
    printf("[%10.3f] [%-10.2e] [%g] [%g]\n", 3.14159, 12345.678, 0.0001, 1e20);
    printf("[%s] [%10s] [%-10s] [%.3s] [%c]\n", "str", "right", "left", "truncate", 'c');
    printf("[%ld] [%lu] [%lld] [%llu] [%zu] [%p]\n", LONG_MIN, ULONG_MAX, -1LL, 1ULL << 63, sizeof(long), (void *)0);
    printf("[%hhd] [%hd] [%%] [%" PRId64 "] [%" PRIx32 "]\n", (char)300, (short)70000, INT64_C(-5), UINT32_C(0xbeef));
    char buf[64];
    int n = sprintf(buf, "%d/%d/%d", 2024, 1, 31);
    printf("sprintf %s %d\n", buf, n);
    int a, b, c;
    if (sscanf(buf, "%d/%d/%d", &a, &b, &c) == 3) printf("sscanf %d %d %d\n", a, b, c);
    double d = strtod("2.5e3xyz", NULL);
    char *end;
    long l = strtol("  -0x1fz", &end, 16);
    printf("strtod %.1f strtol %ld rest %s\n", d, l, end);
    unsigned long long big = strtoull("18446744073709551615", NULL, 10);
    printf("strtoull %llu\n", big);
    errno = 0;
    long over = strtol("99999999999999999999", NULL, 10);
    printf("errno %d %d\n", errno == ERANGE, over == LONG_MAX);
    div_t q = div(17, 5);
    ldiv_t lq = ldiv(-17L, 5L);
    printf("div %d %d ldiv %ld %ld\n", q.quot, q.rem, lq.quot, lq.rem);
    printf("abs %d %ld %lld\n", abs(-3), labs(-4L), llabs(-5LL));
    assert(sum != 0);
    char text[] = "a,b,,c";
    int fields = 0;
    for (char *t = strtok(text, ","); t; t = strtok(NULL, ",")) fields++;
    printf("fields %d\n", fields);
    fputs("to stdout via fputs\n", stdout);
    fprintf(stdout, "fprintf %d %s\n", 1, "two");
    fflush(stdout);
    char *e = getenv("RYVEX_SURELY_UNSET_VARIABLE");
    printf("getenv %s\n", e ? e : "(null)");
    return (int)(sum % 100);
}
