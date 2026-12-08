/* Strings: literals, escapes, and the string functions of the C library. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

static void reverse(char *s) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n / 2; i++) {
        char t = s[i];
        s[i] = s[n - 1 - i];
        s[n - 1 - i] = t;
    }
}

static int count_words(const char *s) {
    int n = 0, in = 0;
    for (; *s; s++) {
        if (isspace((unsigned char)*s)) {
            in = 0;
        } else if (!in) {
            in = 1;
            n++;
        }
    }
    return n;
}

int main(void) {
    char buf[64];
    strcpy(buf, "Hello");
    strcat(buf, ", world");
    printf("%s %zu\n", buf, strlen(buf));
    reverse(buf);
    printf("%s\n", buf);
    printf("cmp %d %d %d\n", strcmp("abc", "abd") < 0, strcmp("b", "a") > 0, strcmp("same", "same"));
    printf("ncmp %d\n", strncmp("prefix-one", "prefix-two", 7));
    printf("chr %s\n", strchr("find:me", ':'));
    printf("rchr %s\n", strrchr("a/b/c", '/'));
    printf("str %s\n", strstr("needle in haystack", "in h"));
    char copy[9];
    memset(copy, 'x', sizeof copy - 1);
    copy[8] = 0;
    memcpy(copy, "abc", 4);
    printf("copy %s %d\n", copy, copy[7]);
    memmove(copy + 1, copy, 3);
    printf("move %s\n", copy);
    printf("words %d\n", count_words("  the quick  brown\tfox \n jumps "));
    printf("esc [\t] [\\] [\"] [\x41] [\101] [%c]\n", '\'');
    const char *multi = "con" "cat" "enated";
    printf("%s %zu\n", multi, sizeof("con" "cat"));
    char up[32];
    const char *src = "MiXeD 123";
    int i;
    for (i = 0; src[i]; i++) up[i] = (char)toupper((unsigned char)src[i]);
    up[i] = 0;
    printf("%s\n", up);
    printf("atoi %d %ld\n", atoi("-1234"), strtol("ff", NULL, 16));
    char *dup = malloc(strlen(src) + 1);
    strcpy(dup, src);
    dup[0] = 'm';
    printf("dup %s\n", dup);
    free(dup);
    char num[32];
    snprintf(num, sizeof num, "%d-%s-%c", 42, "x", 'y');
    printf("snprintf %s\n", num);
    printf("puts next\n");
    puts("from puts");
    putchar('!');
    putchar('\n');
    return (int)strlen(multi);
}
