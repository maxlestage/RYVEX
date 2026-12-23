// What uses `<iostream>` of libstdc++: its header asks the linker for the
// initialization of the streams with an assembly directive of the module.
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

struct Early {
  Early() { std::cout << "before main" << std::endl; }
} early;

template <class T> std::string join(const std::vector<T> &v) {
  std::ostringstream out;
  for (const T &x : v) out << std::setw(5) << x << ';';
  return out.str();
}

int main() {
  std::map<std::string, std::vector<double>> m{{"a", {1.5, 2.25}}, {"b", {}}, {"c", {1e100, -0.0}}};
  for (const auto &[name, values] : m) std::cout << name << " [" << join(values) << "]\n";
  std::istringstream in("12 0x1f word 3.5");
  int i, h;
  std::string w;
  double d;
  in >> i >> std::hex >> h >> w >> d;
  std::cout << i << ' ' << h << ' ' << w << ' ' << d << '\n';
  try {
    std::cout << m.at("nowhere").size();
  } catch (const std::out_of_range &e) {
    std::cout << "out of range\n";
  }
}
