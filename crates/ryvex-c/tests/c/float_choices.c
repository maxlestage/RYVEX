/* The smaller and the greater of floats, one of which is itself such a
   choice made before, in the same block or after calls: x86-64 computes them
   without a jump (`minsd`, `maxsd`). Found by the tests of pixman. Needs no C
   library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#define MAX(a, b) (((a) > (b)) ? (a) : (b))

static void show(const char *name, double v) {
    put_str(name);
    put_str(": ");
    put_long((long)(v * 100));
    put_char('\n');
}

NOINLINE static void add(double *to, double x) {
    *to += x;
}

NOINLINE static double chain(const double *a, const double *b, double *out) {
    double low = MIN(a[1], b[1]);
    add(out, low);
    double high = MAX(a[2], low);
    add(out, high);
    double last = MIN(high, b[0]);
    add(out, last);
    return high - low + last * 8;
}

NOINLINE static float clamp(const float *x, float low, float high) {
    float y, z;
    if (*x > low) y = *x;
    else y = low;
    if (y < high) z = y;
    else z = high;
    return z;
}

/* Bands of two lists of rectangles, as pixman walks them. */
NOINLINE static double bands(const double (*a)[2], const double (*b)[2], int n, double *out) {
    double bottom = MIN(a[0][0], b[0][0]);
    int i = 0, j = 0;
    while (i < n && j < n) {
        double top;
        if (a[i][0] < b[j][0]) {
            double from = MAX(a[i][0], bottom), to = MIN(a[i][1], b[j][0]);
            if (from != to) add(out, to - from);
            top = b[j][0];
        } else {
            double from = MAX(b[j][0], bottom), to = MIN(b[j][1], a[i][0]);
            if (from != to) add(out, (to - from) * 2);
            top = a[i][0];
        }
        bottom = MIN(a[i][1], b[j][1]);
        if (bottom > top) add(out, (bottom - top) * 4);
        if (a[i][1] == bottom) i++;
        if (b[j][1] == bottom) j++;
    }
    if (i < n) add(out, a[i][1] - MAX(a[i][0], bottom));
    else if (j < n) add(out, b[j][1] - MAX(b[j][0], bottom));
    return bottom;
}

int main(void) {
    static const double a[] = {0, 3, 1}, b[] = {2.5, 2, 0};
    static const double r[][2] = {{0, 2}, {3, 5}, {5, 9}}, s[][2] = {{1, 4}, {4.5, 6}, {8, 12}};
    static const float values[] = {-1, 2, 7};
    double sum = 0;
    show("chain", chain(a, b, &sum));
    show("its sum", sum);
    for (int i = 0; i < 3; i++) show("clamp", clamp(&values[i], 1, 3));
    sum = 0;
    show("bands", bands(r, s, 3, &sum));
    show("their sum", sum);
    flush();
    return 0;
}
