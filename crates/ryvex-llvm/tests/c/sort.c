/* Sorting: quicksort, merge sort, insertion sort; binary search. */
#include "common.h"

static unsigned seed = 12345;
static int rnd(void) {
    seed = seed * 1103515245u + 12345u;
    return (int)((seed >> 8) % 10000);
}

static void quicksort(int *a, int lo, int hi) {
    while (lo < hi) {
        int p = a[(lo + hi) / 2], i = lo, j = hi;
        while (i <= j) {
            while (a[i] < p)
                i++;
            while (a[j] > p)
                j--;
            if (i <= j) {
                int t = a[i];
                a[i++] = a[j];
                a[j--] = t;
            }
        }
        if (j - lo < hi - i) {
            quicksort(a, lo, j);
            lo = i;
        } else {
            quicksort(a, i, hi);
            hi = j;
        }
    }
}

static void merge_sort(long *a, long *tmp, int n) {
    if (n < 2)
        return;
    int h = n / 2;
    merge_sort(a, tmp, h);
    merge_sort(a + h, tmp, n - h);
    int i = 0, j = h, k = 0;
    while (i < h && j < n)
        tmp[k++] = a[i] <= a[j] ? a[i++] : a[j++];
    while (i < h)
        tmp[k++] = a[i++];
    while (j < n)
        tmp[k++] = a[j++];
    memcpy(a, tmp, (size_t)n * sizeof *a);
}

static void insertion(short *a, int n) {
    for (int i = 1; i < n; i++) {
        short x = a[i];
        int j = i - 1;
        while (j >= 0 && a[j] > x) {
            a[j + 1] = a[j];
            j--;
        }
        a[j + 1] = x;
    }
}

static int bsearch_int(const int *a, int n, int key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (a[mid] == key)
            return mid;
        if (a[mid] < key)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return -1;
}

int main(void) {
    enum { N = 500 };
    int *a = malloc(N * sizeof(int));
    long *b = malloc(N * sizeof(long));
    long *tmp = malloc(N * sizeof(long));
    short c[100];
    for (int i = 0; i < N; i++) {
        a[i] = rnd();
        b[i] = (long)rnd() * 1000003 - 5000000000L;
    }
    for (int i = 0; i < 100; i++)
        c[i] = (short)(rnd() - 5000);
    int probe = a[123];
    quicksort(a, 0, N - 1);
    merge_sort(b, tmp, N);
    insertion(c, 100);
    int ok = 1;
    for (int i = 1; i < N; i++)
        ok &= a[i - 1] <= a[i] && b[i - 1] <= b[i];
    for (int i = 1; i < 100; i++)
        ok &= c[i - 1] <= c[i];
    show("sorted", ok);
    show("min", a[0]);
    show("max", a[N - 1]);
    show("median", b[N / 2]);
    show("c0", c[0]);
    show("found", a[bsearch_int(a, N, probe)] == probe);
    long check = 0;
    for (int i = 0; i < N; i++)
        check = check * 31 + a[i] + b[i] % 1000;
    show("check", check);
    free(a);
    free(b);
    free(tmp);
    return ok ? 0 : 1;
}
