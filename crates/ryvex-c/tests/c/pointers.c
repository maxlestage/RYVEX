/* Pointers, pointer arithmetic, pointers to pointers and to functions. */
#include <stdio.h>
#include <stddef.h>

void swap(int *a, int *b) {
    int t = *a;
    *a = *b;
    *b = t;
}

int *find(int *begin, int *end, int v) {
    for (int *p = begin; p != end; p++)
        if (*p == v) return p;
    return NULL;
}

void set(char **out, char *s) { *out = s; }

int main(void) {
    int a = 1, b = 2;
    swap(&a, &b);
    printf("swap %d %d\n", a, b);
    int arr[10];
    for (int i = 0; i < 10; i++) arr[i] = i * i;
    int *p = find(arr, arr + 10, 49);
    printf("found %td %d\n", p - arr, *p);
    printf("null %d\n", find(arr, arr + 10, 50) == NULL);
    int *q = &arr[9];
    printf("diff %td %d %d\n", q - p, q > p, p >= q);
    q -= 3;
    printf("q %d\n", *q);
    q += 1;
    printf("q %d\n", q[-1]);
    printf("q %d\n", *--q);
    char *s;
    set(&s, "pointer");
    printf("s %s %c\n", s, *(s + 3));
    int **pp = &q;
    **pp = 1000;
    printf("arr6 %d\n", arr[6]);
    void *v = arr;
    int *back = v;
    printf("void %d\n", back[2]);
    char *bytes = (char *)arr;
    printf("bytes %d\n", *(int *)(bytes + 4 * 3));
    long addr = (long)&arr[1] - (long)&arr[0];
    printf("addr %ld\n", addr);
    const char *msg = "abcdef";
    int n = 0;
    while (*msg++) n++;
    printf("len %d\n", n);
    int m[2][3] = { { 1, 2, 3 }, { 4, 5, 6 } };
    int *flat = &m[0][0];
    printf("flat %d\n", flat[4]);
    size_t off = offsetof(struct { char c; int i; double d; }, d);
    printf("offsetof %zu\n", off);
    int x = 5;
    int *px = &x;
    (*px)++;
    *px *= 3;
    printf("x %d\n", x);
    return *px;
}
