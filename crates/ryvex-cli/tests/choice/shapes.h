#pragma once
#include <stdexcept>
#include <string>
#include <vector>

struct Refused : std::runtime_error {
  int code;
  Refused(const std::string &what, int code) : std::runtime_error(what), code(code) {}
};

struct Shape {
  virtual ~Shape() = default;
  virtual double area() const = 0;
};

const Shape &largest(const std::vector<const Shape *> &shapes);
int checked(int n);
