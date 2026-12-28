#include <cstdlib>
namespace deep {
namespace er {
int far = 11;
struct Box { int n; };
int twice(int x) { return 2 * x; }
}
}
namespace local { int close = 5; }
namespace other = deep::er;
using namespace local;
using deep::er::far;
static inline int most(int a, int b) {
  using deep::er::twice;
  return twice(a) > b ? a : b;
}
int inner(int k) {
  using namespace deep::er;
  Box b{k};
  { using local::close; b.n += close; }
  return twice(b.n) + far;
}
int main() { return inner(3) + most(1, 2) == 29 ? 0 : 1; }
