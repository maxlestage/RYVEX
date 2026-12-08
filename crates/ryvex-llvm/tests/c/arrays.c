/* Arrays, strings and pointer arithmetic. */
#include "common.h"

int grid[8][12];
char text[] = "Hello, RYVEX and LLVM!";

__attribute__((noinline)) static void fill(int (*g)[12], int rows) {
    for (int i = 0; i < rows; i++)
        for (int j = 0; j < 12; j++)
            g[i][j] = i * 100 + j;
}

__attribute__((noinline)) static long diag(int (*g)[12], int rows) {
    long s = 0;
    for (int i = 0; i < rows; i++)
        s += g[i][i] + g[i][11 - i];
    return s;
}

__attribute__((noinline)) static void reverse(char *s) {
    char *e = s;
    while (*e)
        e++;
    e--;
    while (s < e) {
        char c = *s;
        *s++ = *e;
        *e-- = c;
    }
}

__attribute__((noinline)) static long span(const int *a, const int *b) { return b - a; }

__attribute__((noinline)) static int my_strlen(const char *s) {
    const char *p = s;
    while (*p)
        p++;
    return (int)(p - s);
}

__attribute__((noinline)) static void upper(char *s) {
    for (; *s; s++)
        if (*s >= 'a' && *s <= 'z')
            *s = (char)(*s - 'a' + 'A');
}

int main(void) {
    int local[20];
    for (int i = 0; i < 20; i++)
        local[i] = i * i;
    int *p = local + 5;
    p += 3;
    show("p", *p);
    show("p[-2]", p[-2]);
    show("span", span(local, p));
    fill(grid, 8);
    show("diag", diag(grid, 8));
    int *flat = &grid[0][0];
    show("flat", flat[5 * 12 + 7]);
    reverse(text);
    print_str(text);
    putchar('\n');
    upper(text);
    print_str(text);
    putchar('\n');
    show("len", my_strlen(text));
    char buf[32];
    for (int i = 0; i < 26; i++)
        buf[i] = (char)('a' + (i * 7) % 26);
    buf[26] = 0;
    print_str(buf);
    putchar('\n');
    return (int)((diag(grid, 8) + local[19]) % 256);
}
