/* <stdlib.h>: numbers from texts, memory, sorting, searching, integer
   arithmetic, multibyte characters, the environment, the end of a
   program. */
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int by_value(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static int by_text(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void last(void) {
    printf("at exit: last registered, first called\n");
}

static void first(void) {
    printf("at exit: first registered\n");
}

static void numbers(void) {
    char *end;
    int ok;
    printf("%d %d %d\n", atoi("  -42abc"), atoi("+7"), atoi("none"));
    printf("%ld %" PRId64 " %g\n", atol("123456789"), (int64_t)atoll("-1234567890123456789"), atof("2.5e3x"));
    printf("%ld", strtol("  0x1fz", &end, 16));
    printf(" [%s]\n", end);
    printf("%ld %ld %ld %ld\n", strtol("0x1f", NULL, 0), strtol("017", NULL, 0), strtol("-zz", NULL, 36),
           strtol("101", NULL, 2));
    printf("%lu %lu\n", strtoul("4000000000", NULL, 10), strtoul("ffffffff", NULL, 16));
    printf("%" PRId64 " %" PRId64, (int64_t)strtoll("-9223372036854775808", NULL, 10),
           (int64_t)strtoll("7fffffffffffffff!", &end, 16));
    printf(" [%s]\n", end);
    printf("%" PRIu64 " %" PRIu64 "\n", (uint64_t)strtoull("18446744073709551615", NULL, 10),
           (uint64_t)strtoull("0xffffffffffffffff", NULL, 0));
    errno = 0;
    ok = strtoll("99999999999999999999", NULL, 10) == LLONG_MAX;
    printf("%d %d", ok, errno == ERANGE);
    errno = 0;
    ok = strtoull("99999999999999999999", NULL, 10) == ULLONG_MAX;
    printf(" %d %d", ok, errno == ERANGE);
    errno = 0;
    ok = strtol("-99999999999999999999", NULL, 10) == LONG_MIN;
    printf(" %d %d\n", ok, errno == ERANGE);
    printf("%g", strtod("  -1.25e2 rest", &end));
    printf(" [%s]\n", end);
    printf("%g %g %g %g\n", strtod("1e-3", NULL), strtod(".5", NULL), strtod("12.", NULL), strtod("x", &end));
    printf("%g %g %d\n", (double)strtof("0.1", NULL), (double)strtof("16777217", NULL),
           strtof("0.1", NULL) == 0.1f);
    errno = 0;
    ok = strtof("1e39", NULL) == HUGE_VALF;
    printf("%d %d", ok, errno == ERANGE);
    errno = 0;
    ok = strtod("1e309", NULL) == HUGE_VAL;
    printf(" %d %d\n", ok, errno == ERANGE);
}

static void memory(void) {
    int *p = malloc(4 * sizeof *p), *z = calloc(8, sizeof *z), i, zeros = 0;
    for (i = 0; i < 4; i++) p[i] = i * i;
    for (i = 0; i < 8; i++) zeros += z[i] == 0;
    p = realloc(p, 1000 * sizeof *p);
    for (i = 4; i < 1000; i++) p[i] = i;
    printf("%d %d %d %d, %d zeros\n", p[2], p[3], p[999], p != NULL, zeros);
    free(p);
    free(z);
    free(NULL);
    p = realloc(NULL, 16);
    printf("%d\n", p != NULL);
    free(p);
}

static void sorting(void) {
    int values[10] = {5, -3, 9, 0, 9, 2, -8, 7, 1, 4}, key, *found, i;
    const char *words[5] = {"pear", "apple", "fig", "cherry", "banana"}, *want = "fig", **w;
    qsort(values, 10, sizeof values[0], by_value);
    for (i = 0; i < 10; i++) printf("%d ", values[i]);
    key = 7;
    found = bsearch(&key, values, 10, sizeof values[0], by_value);
    printf("| %d at %d", *found, (int)(found - values));
    key = 6;
    printf(", %d\n", bsearch(&key, values, 10, sizeof values[0], by_value) == NULL);
    qsort(words, 5, sizeof words[0], by_text);
    for (i = 0; i < 5; i++) printf("%s ", words[i]);
    w = bsearch(&want, words, 5, sizeof words[0], by_text);
    printf("| %s at %d\n", *w, (int)(w - words));
}

static void integers(void) {
    div_t d = div(-17, 5);
    ldiv_t l = ldiv(1000000007L, -1000L);
    lldiv_t ll = lldiv(-1234567890123456789LL, 1000000007LL);
    int i, ok = 1, same = 1, first[8];
    printf("%d %ld %" PRId64 "\n", abs(-5), labs(-2000000000L), (int64_t)llabs(-5000000000LL));
    printf("%d %d, %ld %ld, %" PRId64 " %" PRId64 "\n", d.quot, d.rem, l.quot, l.rem, (int64_t)ll.quot,
           (int64_t)ll.rem);
    srand(42);
    for (i = 0; i < 8; i++) {
        first[i] = rand();
        ok &= first[i] >= 0 && first[i] <= RAND_MAX;
    }
    srand(42);
    for (i = 0; i < 8; i++) same &= rand() == first[i];
    printf("rand: in range %d, the same again %d, %d\n", ok, same, RAND_MAX >= 32767);
}

static void characters(void) {
    wchar_t wide[8], one = 0;
    char narrow[8];
    int n;
    printf("%d %d %d\n", (int)MB_CUR_MAX, mblen("a", 1), mblen("", 1));
    n = mbtowc(&one, "x", 1);
    printf("%d %d\n", n, one == L'x');
    n = wctomb(narrow, L'y');
    printf("%d %c\n", n, narrow[0]);
    n = (int)mbstowcs(wide, "wide", 8);
    printf("%d %d %d\n", n, wide[0] == L'w' && wide[3] == L'e', wide[4] == 0);
    n = (int)wcstombs(narrow, L"back", 8);
    printf("%d %s\n", n, narrow);
}

int main(void) {
    numbers();
    memory();
    sorting();
    integers();
    characters();
    printf("%d %d %d\n", getenv("RYVEX_NO_SUCH_VARIABLE") == NULL, EXIT_SUCCESS, EXIT_FAILURE != EXIT_SUCCESS);
    printf("%d", atexit(first));
    printf(" %d\n", atexit(last));
    exit(EXIT_SUCCESS);
}
