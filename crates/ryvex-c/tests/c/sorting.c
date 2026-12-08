/* Sorting algorithms on arrays of integers and of structures, checked
   against each other. Needs no C library. */
#include "free.h"

#define N 500

struct item { int key; short tag; char name[6]; };

static unsigned seed = 12345;
static int rnd(void) {
    seed = seed * 1103515245u + 12345u;
    return (int)((seed >> 8) % 100000) - 50000;
}

static void insertion(int *a, int n) {
    for (int i = 1; i < n; i++) {
        int v = a[i], j = i - 1;
        while (j >= 0 && a[j] > v) {
            a[j + 1] = a[j];
            j--;
        }
        a[j + 1] = v;
    }
}

static void swap(int *a, int *b) { int t = *a; *a = *b; *b = t; }

static void quick(int *a, int lo, int hi) {
    while (lo < hi) {
        int p = a[(lo + hi) / 2], i = lo, j = hi;
        while (i <= j) {
            while (a[i] < p) i++;
            while (a[j] > p) j--;
            if (i <= j) swap(&a[i++], &a[j--]);
        }
        if (j - lo < hi - i) {
            quick(a, lo, j);
            lo = i;
        } else {
            quick(a, i, hi);
            hi = j;
        }
    }
}

static int tmp[N];
static void merge_sort(int *a, int n) {
    if (n < 2) return;
    int h = n / 2;
    merge_sort(a, h);
    merge_sort(a + h, n - h);
    int i = 0, j = h, k = 0;
    while (i < h && j < n) tmp[k++] = a[i] <= a[j] ? a[i++] : a[j++];
    while (i < h) tmp[k++] = a[i++];
    while (j < n) tmp[k++] = a[j++];
    for (i = 0; i < n; i++) a[i] = tmp[i];
}

static void sift(int *a, int start, int n) {
    int root = start;
    for (;;) {
        int child = 2 * root + 1;
        if (child >= n) return;
        if (child + 1 < n && a[child] < a[child + 1]) child++;
        if (a[root] >= a[child]) return;
        swap(&a[root], &a[child]);
        root = child;
    }
}

static void heap_sort(int *a, int n) {
    for (int i = n / 2 - 1; i >= 0; i--) sift(a, i, n);
    for (int i = n - 1; i > 0; i--) {
        swap(&a[0], &a[i]);
        sift(a, 0, i);
    }
}

static void item_sort(struct item *v, int n) {
    for (int i = 1; i < n; i++) {
        struct item x = v[i];
        int j = i - 1;
        while (j >= 0 && (v[j].key > x.key || (v[j].key == x.key && v[j].tag > x.tag))) {
            v[j + 1] = v[j];
            j--;
        }
        v[j + 1] = x;
    }
}

static int same(const int *a, const int *b, int n) {
    for (int i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

int main(void) {
    static int a[N], b[N], c[N], d[N];
    for (int i = 0; i < N; i++) a[i] = b[i] = c[i] = d[i] = rnd();
    insertion(a, N);
    quick(b, 0, N - 1);
    merge_sort(c, N);
    heap_sort(d, N);
    put_str("agree ");
    put_long(same(a, b, N) && same(a, c, N) && same(a, d, N));
    put_str("\nmin ");
    put_long(a[0]);
    put_str(" max ");
    put_long(a[N - 1]);
    put_str(" median ");
    put_long(a[N / 2]);
    put_char('\n');
    struct item items[8];
    const char *names = "kiwi\0plum\0fig\0date\0lime\0pear\0yam\0nut";
    const char *p = names;
    for (int i = 0; i < 8; i++) {
        items[i].key = (i * 5) % 4;
        items[i].tag = (short)(10 - i);
        int k = 0;
        while ((items[i].name[k] = p[k])) k++;
        p += k + 1;
    }
    item_sort(items, 8);
    for (int i = 0; i < 8; i++) {
        put_long(items[i].key);
        put_char(':');
        put_str(items[i].name);
        put_char(' ');
    }
    put_char('\n');
    flush();
    return a[0] & 0x7f;
}
