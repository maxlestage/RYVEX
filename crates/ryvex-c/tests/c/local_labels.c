/* `__label__`: labels of a block of their own, so that a macro with a
   `goto` serves several times in a function. */
int printf(const char *, ...);

/* The index of a value in an array, or -1. */
#define FIND(array, n, value)                                                                                          \
    ({                                                                                                                 \
        __label__ found, done;                                                                                         \
        int index;                                                                                                     \
        for (index = 0; index < (n); index++)                                                                          \
            if ((array)[index] == (value))                                                                             \
                goto found;                                                                                            \
        index = -1;                                                                                                    \
        goto done;                                                                                                     \
    found:                                                                                                             \
        printf("found ");                                                                                              \
    done:                                                                                                              \
        index;                                                                                                         \
    })

/* A label of a block hides that of the function, and that of the block
   around it. */
int hidden(int n) {
    int steps = 0;
again: {
    __label__ again;
    __label__ out;
    int inner = 0;
again:
    steps += 10;
    if (++inner < n) {
        __label__ again;
        int k = 0;
    again:
        steps++;
        if (++k < 2)
            goto again;
        goto out;
    }
    goto again_twice;
out:;
}
again_twice:
    if (++n < 5)
        goto again;
    return steps;
}

int main(void) {
    int a[] = {4, 8, 15, 16};
    int first = FIND(a, 4, 15);
    int second = FIND(a, 4, 5);
    int third = FIND(a, 4, 4);
    printf("%d %d %d\n", first, second, third);
    printf("%d %d\n", FIND(a, 4, 8), FIND(a, 4, 16));
    printf("%d\n", hidden(2));
    return 0;
}
