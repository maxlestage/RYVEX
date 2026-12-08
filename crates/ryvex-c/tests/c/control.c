/* Control flow: switch with fallthrough and ranges, goto, break and
   continue, do-while, comma, conditional chains. */
#include <stdio.h>

static const char *classify(int c) {
    switch (c) {
    case 0:
        return "zero";
    case 1:
    case 2:
    case 3:
        return "small";
    case 10:
        c++;
        /* fallthrough */
    case 11:
        return c == 11 ? "ten-ish" : "eleven";
    case -5:
        return "minus five";
    default:
        return "other";
    }
}

static int days(int month) {
    int d = 0;
    switch (month) {
    case 2: d = 28; break;
    case 4: case 6: case 9: case 11: d = 30; break;
    default: d = 31;
    }
    return d;
}

static int duff(int count) {
    int n = (count + 3) / 4, total = 0;
    switch (count % 4) {
    case 0: do { total += 1;
    case 3:      total += 1;
    case 2:      total += 1;
    case 1:      total += 1;
            } while (--n > 0);
    }
    return total;
}

static int find_first(int m[3][3], int v, int *row, int *col) {
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++)
            if (m[i][j] == v) {
                *row = i;
                *col = j;
                goto found;
            }
    return 0;
found:
    return 1;
}

static int collatz(long n) {
    int steps = 0;
loop:
    if (n == 1) return steps;
    n = n % 2 ? 3 * n + 1 : n / 2;
    steps++;
    goto loop;
}

int main(void) {
    int vals[] = { 0, 2, 10, 11, -5, 99 };
    for (int i = 0; i < 6; i++) printf("%d %s\n", vals[i], classify(vals[i]));
    int total = 0;
    for (int m = 1; m <= 12; m++) total += days(m);
    printf("year %d\n", total);
    printf("duff %d %d %d\n", duff(1), duff(7), duff(16));
    int m[3][3] = { { 1, 2, 3 }, { 4, 5, 6 }, { 7, 8, 9 } };
    int r = -1, c = -1;
    int ok = find_first(m, 6, &r, &c);
    printf("find %d %d %d\n", ok, r, c);
    printf("collatz %d\n", collatz(27));
    int s = 0;
    for (int i = 0; i < 20; i++) {
        if (i % 3 == 0) continue;
        if (i > 15) break;
        s += i;
    }
    printf("loop %d\n", s);
    int k = 0;
    do k += 2; while (k < 9);
    printf("do %d\n", k);
    int a = (k++, k++, k);
    printf("comma %d %d\n", a, k);
    int x = 7;
    const char *size = x < 3 ? "small" : x < 6 ? "medium" : x < 9 ? "large" : "huge";
    printf("size %s\n", size);
    unsigned long big = 5000000000UL;
    switch (big) {
    case 5000000000UL: printf("big case\n"); break;
    default: printf("no\n");
    }
    char ch = 'q';
    switch (ch) {
    case 'a' ... 'm': printf("first half\n"); break;
    case 'n' ... 'z': printf("second half\n"); break;
    }
    while (1) {
        if (++x > 12) break;
    }
    printf("x %d\n", x);
    return s;
}
