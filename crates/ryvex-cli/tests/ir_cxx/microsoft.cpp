// The two modules of a C++ program of the ABI of Microsoft, `-DOTHER` and
// not, that share classes with RTTI, templates and inline variables. No
// header: there is none of Microsoft here. The functions of the runtime come
// from `msvcrt.dll`, the rest from `runtime.c`.
extern "C" int printf(const char *, ...);
typedef decltype(sizeof 0) size_t;
class type_info {
public:
  virtual ~type_info();
  const char *raw() const { return name; }

private:
  void *data;
  char name[1];
};
namespace std { using ::type_info; }
void *operator new(size_t);
void operator delete(void *, size_t) noexcept;

struct A { virtual ~A() {} virtual int f() { return 1; } int a = 5; };
struct B { virtual int g() { return 2; } int b = 6; };
struct C : A, B { int f() override { return 3; } int g() override { return 4 + a; } };
struct V : virtual A { int f() override { return 9 + a; } };
template <class T> struct W : A { T t{}; int f() override { return sizeof(T); } };

struct Counted { static int made; int n; explicit Counted(int by) : n(by) { made += by; } ~Counted() { made -= n; } };
inline int Counted::made = 40;
// Its initializer runs once, though both modules have it.
inline Counted once(100);
// Nothing tells the order of this one and of the others.
int twenty();
template <class T> inline T holder = T(sizeof(T) + twenty());

A *other(int which);
const char *name_there(A *a);
bool same_there(const std::type_info &t);
int made_there();

#ifdef OTHER
int twenty() { return 20; }
static Counted mine(1);
A *other(int which) {
  switch (which) {
  case 0: return new C;
  case 1: return new V;
  case 2: return new W<long long>;
  default: return new A;
  }
}
const char *name_there(A *a) { return typeid(*a).raw(); }
bool same_there(const std::type_info &t) { return &t == &typeid(C); }
int made_there() { return Counted::made + holder<short>; }
#else
static Counted mine(2);
static int use(A *a) {
  B *b = dynamic_cast<B *>(a);
  return a->f() * 100 + (b ? b->g() : 0);
}
int main() {
  C c;
  V v;
  W<char> w;
  A *all[] = {&c, &v, &w, other(0), other(1), other(2), other(3)};
  for (A *x : all) printf("%d %s %s\n", use(x), typeid(*x).raw(), name_there(x));
  for (int i = 3; i < 7; i++) delete all[i];
  printf("%d %d %d\n", Counted::made, made_there(), holder<short>);
  printf("%d %d\n", same_there(typeid(c)), same_there(typeid(v)));
  return 7;
}
#endif
