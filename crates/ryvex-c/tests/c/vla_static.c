/* A pointer to an array of variable length may be static: it keeps its
   value from one call to the next, and its type has the length of each. */
int printf(const char *, ...);

static int numbers[24];

static int walk(int m, int row) {
    static int (*rows)[m] = (int (*)[])&numbers;
    static int (*two[2])[m];
    static int calls;
    two[calls++ & 1] = rows + row;
    int sum = 0;
    for (int i = 0; i < m; i++)
        sum = sum * 10 + rows[row][i];
    rows++;
    int filled = (two[0] != 0) + (two[1] != 0);
    return sum * 10 + filled + 1000000 * (int)(sizeof(*rows) + sizeof(two));
}

int main(void) {
    for (int i = 0; i < 24; i++)
        numbers[i] = i % 10;
    printf("%d\n", walk(4, 0));
    printf("%d\n", walk(3, 1));
    printf("%d\n", walk(5, 0));
    return 0;
}
