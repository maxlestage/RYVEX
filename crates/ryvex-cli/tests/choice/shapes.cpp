#include "shapes.h"

const Shape &largest(const std::vector<const Shape *> &shapes) {
  if (shapes.empty()) throw Refused("no shape", 7);
  const Shape *best = shapes[0];
  for (const Shape *s : shapes)
    if (s->area() > best->area()) best = s;
  return *best;
}

int checked(int n) {
  if (n < 0) throw std::out_of_range("negative");
  return n * FACTOR;
}
