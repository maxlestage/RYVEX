#include "shapes.h"
#include <cstdio>
#include <map>
#include <memory>

struct Square : Shape {
  double side;
  explicit Square(double side) : side(side) {}
  double area() const override { return side * side; }
};

struct Guard {
  ~Guard() { std::puts("unwound"); }
};

static int guarded(int n) {
  Guard guard;
  return checked(n);
}

int main(int argc, char **) {
  auto a = std::make_unique<Square>(2), b = std::make_unique<Square>(3.5);
  std::printf("%.2f\n", largest({a.get(), b.get()}).area());
  try {
    largest({});
  } catch (const Refused &e) {
    std::printf("%s %d\n", e.what(), e.code);
  }
  std::map<std::string, int> counts;
  for (const char *w : {"one", "two", "one", "three"}) counts[w]++;
  for (auto &[word, count] : counts) std::printf("%s=%d\n", word.c_str(), count);
  for (int n : {5, -1}) {
    try {
      std::printf("%d\n", guarded(n));
    } catch (const std::exception &e) {
      std::printf("caught %s\n", e.what());
    }
  }
  return argc + 3;
}
