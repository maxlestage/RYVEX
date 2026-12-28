#include "program.h"

static Log second("second");
std::string A::name() const { return "A" + std::to_string(a); }
std::unique_ptr<Base> make(int i) {
  if (i == 0) return std::make_unique<A>();
  if (i == 1) return std::make_unique<B>();
  return std::make_unique<C>();
}
int other() {
  Counter<int> c;
  all.push_back(4);
  return calls() * 10 + Counter<int>::n;
}
