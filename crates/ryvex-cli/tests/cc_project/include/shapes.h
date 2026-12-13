#ifndef SHAPES_H
#define SHAPES_H

enum kind { CIRCLE, RECTANGLE, TRIANGLE };

struct shape {
    enum kind kind;
    double a, b, c;
};

double shape_area(const struct shape *s);
double shape_perimeter(const struct shape *s);
const char *shape_name(enum kind k);
/* Sorts by area, the largest first. */
void shapes_sort(struct shape *list, int n);

extern int shapes_measured;

#endif
