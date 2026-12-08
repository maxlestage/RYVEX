/* Arrays, multi-dimensional arrays and their initializers. */
#include <stdio.h>

int grid[3][4] = { { 1, 2, 3, 4 }, { 5, 6, 7, 8 }, { 9, 10, 11, 12 } };
static const char *names[] = { "zero", "one", "two", "three" };
int flat[] = { 1, 2, 3, [9] = 10 };
char text[16] = "abc";

int sum2(int a[][4], int rows) {
    int s = 0;
    for (int i = 0; i < rows; i++)
        for (int j = 0; j < 4; j++) s += a[i][j];
    return s;
}

void transpose(int n, int m, int in[3][4], int out[4][3]) {
    for (int i = 0; i < n; i++)
        for (int j = 0; j < m; j++) out[j][i] = in[i][j];
}

int main(void) {
    int local[5] = { 5, 4 };
    int cube[2][3][4];
    for (int i = 0; i < 2; i++)
        for (int j = 0; j < 3; j++)
            for (int k = 0; k < 4; k++) cube[i][j][k] = i * 100 + j * 10 + k;
    printf("cube %d %d %zu %zu\n", cube[1][2][3], cube[0][1][2], sizeof cube, sizeof cube[0]);
    printf("local %d %d %d\n", local[0], local[1], local[4]);
    printf("sum %d\n", sum2(grid, 3));
    int t[4][3];
    transpose(3, 4, grid, t);
    printf("t %d %d %d\n", t[0][2], t[3][0], t[2][1]);
    printf("names %s %s %zu\n", names[1], names[3], sizeof names / sizeof names[0]);
    printf("flat %zu %d %d\n", sizeof flat / sizeof *flat, flat[2], flat[9]);
    printf("text %s %zu\n", text, sizeof text);
    char word[] = "hello";
    word[0] = 'j';
    printf("word %s %zu\n", word, sizeof word);
    int *row = grid[1];
    printf("row %d %d\n", row[0], *(row + 3));
    int (*pr)[4] = grid;
    pr++;
    printf("pr %d\n", (*pr)[2]);
    int fib[20];
    fib[0] = 0;
    fib[1] = 1;
    for (int i = 2; i < 20; i++) fib[i] = fib[i - 1] + fib[i - 2];
    printf("fib %d\n", fib[19]);
    char buf[3][8] = { "ab", "cde", "f" };
    printf("buf %s %s %s\n", buf[0], buf[1], buf[2]);
    double dd[2][2] = { { 1.5, 2.5 }, { 3.5 } };
    printf("dd %.1f %.1f %.1f\n", dd[0][1], dd[1][0], dd[1][1]);
    int idx = 2;
    printf("idx %d\n", idx[local] + 2[local]);
    return fib[10];
}
