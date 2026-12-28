#include "program.h"

static Log first("first");
__attribute__((init_priority(200))) Log early("early");
__attribute__((constructor)) static void starts() { std::puts("starts"); }
__attribute__((destructor)) static void ends() { std::puts("ends"); }
__attribute__((constructor(150))) static void starts_first() { std::puts("starts first"); }
__attribute__((destructor(150))) static void ends_last() { std::puts("ends last"); }

struct Large {
  long long v[5];
  int sum() const { return v[0] + v[4]; }
};
static Large large(int i) { return {{i, 2, 3, 4, i * 2LL}}; }
template <class... X>
static auto sum(X... x) {
  return (x + ... + 0);
}

int main(int argc, char **argv) {
  Counter<int> c, d;
  std::cout << Counter<int>::n << ' ' << calls() << ' ' << other() << ' ' << calls() << '\n';
  for (int i = 0; i < 3; i++) {
    auto p = make(i);
    std::cout << p->name() << p->size() << (dynamic_cast<B *>(p.get()) ? "b" : "-") << '\n';
  }
  std::map<std::string, std::vector<int>> m;
  for (int i = 0; i < 20; i++) m[std::to_string(i % 7)].push_back(i * i);
  for (auto &[k, v] : m) {
    std::cout << k << ':';
    for (int x : v) std::cout << x << ',';
  }
  std::cout << '\n';
  std::vector<double> v;
  for (int i = 0; i < 1000; i++) v.push_back((i * 7919 % 1009) / 8.0);
  std::sort(v.begin(), v.end(), std::greater<>());
  std::printf("%g %g %zu\n", v[0], v[999], v.size());
  std::function<int(int)> f = [&](int x) { return x + (int)v.size(); };
  std::cout << f(5) << ' ' << large(4).sum() << ' ' << sum(1, 2.5, 'a') << '\n';
  std::ostringstream o;
  o.precision(12);
  o << 3.14159265358979 << ' ' << std::hex << 255 << ' ' << true << ' ' << 1e-10;
  std::cout << o.str() << '\n';
  std::unordered_map<std::string, int> u;
  for (auto s : {"x", "yy", "x", "zzz"}) u[s]++;
  std::cout << u["x"] << u.size() << '\n';
  std::variant<int, std::string> w = "text";
  std::optional<int> e;
  std::cout << std::get<1>(w) << e.value_or(9) << ' ' << all.size() << '\n';
  int (Base::*size)() const = &Base::size;
  C both;
  std::cout << (both.*size)() << std::endl;
  std::istringstream in("12 3.5 word");
  int i;
  double g;
  std::string t;
  in >> i >> g >> t;
  std::cout << i + g << t << '\n';
  for (int a = 1; a < argc; a++) std::cout << argv[a] << '\n';
  return 7;
}
