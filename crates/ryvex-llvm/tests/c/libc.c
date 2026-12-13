/* The C library: printf, puts, strings, malloc and free. */
#include "common.h"

int main(void) {
    puts("hello from puts");
    /* A `long` that fits its 32 bits on every target, and a `long long`. */
    printf("%d %u %ld %lld %x %o %c %s %5d|%-5d|%05d %%\n", -42, 42u, -1234567890L, -1234567890123LL, 255, 8, 'z', "str",
           7, 7, 7);
    char buf[64];
    int n = sprintf(buf, "%s-%d-%s", "a", 12, "b");
    printf("sprintf %s %d\n", buf, n);
    n = snprintf(buf, 8, "%s", "truncated text");
    printf("snprintf %s %d\n", buf, n);
    char *s = malloc(32);
    strcpy(s, "dynamic");
    printf("%s %zu %d\n", s, strlen(s), strcmp(s, "dynamo") < 0);
    s = realloc(s, 64);
    strcpy(s + 7, " memory");
    puts(s);
    free(s);
    int *v = calloc(10, sizeof(int));
    for (int i = 0; i < 10; i++)
        v[i] += i * 3;
    int sum = 0;
    for (int i = 0; i < 10; i++)
        sum += v[i];
    free(v);
    printf("sum %d atoi %d\n", sum, atoi("  -321"));
    char *blocks[50];
    for (int i = 0; i < 50; i++) {
        blocks[i] = malloc(16 + i);
        memset(blocks[i], 'a' + i % 26, 15 + i);
        blocks[i][15 + i] = 0;
    }
    size_t total = 0;
    for (int i = 0; i < 50; i++) {
        total += strlen(blocks[i]);
        free(blocks[i]);
    }
    printf("total %zu\n", total);
    return sum;
}
