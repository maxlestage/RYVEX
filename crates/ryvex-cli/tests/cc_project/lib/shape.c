#include <math.h>
#include <stdlib.h>
#include "shapes.h"
#include "private.h"

int shapes_measured;

double shape_area(const struct shape *s) {
    shapes_measured++;
    switch (s->kind) {
    case CIRCLE:
        return 3.14159265358979323846 * s->a * s->a;
    case RECTANGLE:
        return s->a * s->b;
    case TRIANGLE: {
        double p = (s->a + s->b + s->c) / 2;
        return sqrt(p * (p - s->a) * (p - s->b) * (p - s->c));
    }
    }
    return 0;
}

double shape_perimeter(const struct shape *s) {
    switch (s->kind) {
    case CIRCLE:
        return 2 * 3.14159265358979323846 * s->a;
    case RECTANGLE:
        return 2 * (s->a + s->b);
    default:
        return s->a + s->b + s->c;
    }
}

const char *shape_name(enum kind k) {
    static const char *names[] = { "circle", "rectangle", "triangle" };
    return names[k];
}

static int by_area(const void *x, const void *y) {
    double a = round(shape_area(x) * PRIVATE_SCALE), b = round(shape_area(y) * PRIVATE_SCALE);
    return (a < b) - (a > b);
}

void shapes_sort(struct shape *list, int n) {
    qsort(list, (size_t)n, sizeof *list, by_area);
}
