// A shared library (-DLIBRARY) and the program that uses it, one by RYVEX
// from the LLVM IR of clang++ and the other by clang++ alone, both ways:
// what the two must have only one of (the inline variables, the static
// variables of inline functions and of templates, the types of the
// exceptions, the addresses of the functions), what each has of its own
// (the hidden symbols), and exceptions thrown on one side and caught on the
// other.
#include <cstdio>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <typeinfo>
#include <vector>

#define HIDDEN __attribute__((visibility("hidden")))
#define PROTECTED __attribute__((visibility("protected")))

inline int shared_total = 10;
inline const char *const words[] = {"zero", "one", "two"};
inline std::string shared_name = "start";

template <class T> struct Registry {
    static int count;
    static std::vector<T> &all() {
        static std::vector<T> v;
        return v;
    }
    static void add(T x) {
        all().push_back(x);
        count++;
    }
};
template <class T> int Registry<T>::count = 100;

struct Shape {
    virtual ~Shape();
    virtual int area() const = 0;
    virtual const char *name() const { return "shape"; }
};
struct Named : virtual Shape {
    int n;
    explicit Named(int n) : n(n) {}
    const char *name() const override { return "named"; }
};
struct Square final : Named {
    explicit Square(int n) : Named(n) {}
    int area() const override;
};

struct Failure : std::runtime_error {
    int code;
    Failure(int code, const char *what) : std::runtime_error(what), code(code) {}
    ~Failure() override;
};

template <class T> T twice(T x) { return x + x; }
extern template long twice<long>(long);

inline int next_ticket() {
    static int ticket = 7;
    return ticket++;
}
typedef int (*Ticket)();
typedef int (*Callback)(int);
typedef int (Shape::*Area)() const;

extern int plain_variable;
extern const char *const table_of_names[3];
#ifdef THREADS
extern thread_local int per_thread;
inline thread_local int inline_per_thread = 30;
int bump_threads();
#endif

int hidden_answer_of_library();
int guarded_answer();
int call(Callback f, int x);
int chain(Callback f, int x);
std::unique_ptr<Shape> make_square(int n);
const std::type_info &type_of_square();
Ticket ticket_of_library();
Area area_of_library();
void fill(std::map<std::string, int> &m);
void fail(int code);
int library_side();

// Each side has its own, of the same name.
HIDDEN int answer();
extern HIDDEN int secret;
#ifdef LIBRARY
int answer() { return 42; }
int secret = 1;
PROTECTED int guarded() { return 5; }
#else
int answer() { return 24; }
int secret = 2;
PROTECTED int guarded() { return 6; }
#endif

#ifdef LIBRARY
int plain_variable = 3;
const char *const table_of_names[3] = {"red", "green", "blue"};
#ifdef THREADS
thread_local int per_thread = 20;
static thread_local int own_per_thread = 1;
int bump_threads() { return ++per_thread + ++inline_per_thread + ++own_per_thread; }
#endif
Shape::~Shape() { shared_total++; }
Failure::~Failure() {}
int Square::area() const { return n * n; }
template long twice<long>(long);

struct Counter {
    int n;
    Counter() : n(plain_variable) { Registry<int>::add(n); }
} counter;

int hidden_answer_of_library() { return answer() + secret; }
int guarded_answer() { return guarded(); }
int call(Callback f, int x) { return f(x) + 1; }

struct Cleanup {
    int &at;
    ~Cleanup() { at += 1000; }
};
// Frames of both sides on the way of an exception.
int chain(Callback f, int x) {
    int at = x;
    try {
        Cleanup c{at};
        at += f(x);
    } catch (const Failure &e) {
        printf("library: Failure %d %s %d\n", e.code, e.what(), at);
        fail(e.code + 1);
    } catch (const std::exception &e) {
        printf("library: %s %d\n", e.what(), at);
        throw;
    }
    return at;
}
std::unique_ptr<Shape> make_square(int n) { return std::make_unique<Square>(n); }
const std::type_info &type_of_square() { return typeid(Square); }
Ticket ticket_of_library() { return next_ticket; }
Area area_of_library() { return &Shape::area; }
void fill(std::map<std::string, int> &m) {
    for (int i = 0; i < 3; i++) m[table_of_names[i]] = i;
    m[words[2]] = next_ticket();
}
void fail(int code) { throw Failure(code, "from the library"); }
int library_side() {
    Registry<int>::add(5);
    shared_name += "+library";
    return Registry<int>::count + shared_total + (int)Registry<int>::all().size();
}
#else
static int throws(int x) {
    if (x == 1) throw Failure(x, "from the program");
    if (x == 2) throw std::out_of_range("too far");
    if (x == 3) throw 3;
    return x;
}

int main() {
    printf("%d %d %d\n", hidden_answer_of_library(), answer() + secret, guarded_answer() + guarded());
    plain_variable += 4;
    printf("%d %s %s %d\n", plain_variable, table_of_names[1], words[1], call(throws, 9));
    int first = next_ticket(), second = ticket_of_library()();
    printf("%d %d %d\n", first, second, ticket_of_library() == next_ticket);
    Registry<int>::add(8);
    printf("%d %d\n", library_side(), Registry<int>::count);
    shared_name += "+program";
    printf("%s %d\n", shared_name.c_str(), shared_total);
    {
        std::unique_ptr<Shape> s = make_square(6);
        auto *n = dynamic_cast<Named *>(s.get());
        auto *q = dynamic_cast<Square *>(s.get());
        printf("%d %s %d %d %d\n", s->area(), s->name(), n ? n->n : -1, q != nullptr,
               typeid(*s) == type_of_square() && typeid(Square) == type_of_square());
        printf("%d\n", ((*s).*area_of_library())());
    }
    std::map<std::string, int> m;
    fill(m);
    for (auto &[k, v] : m) printf("%s=%d ", k.c_str(), v);
    printf("%ld %d %d\n", twice<long>(21), twice(4), shared_total);
    for (int x = 0; x < 4; x++) {
        try {
            printf("chain %d\n", chain(throws, x));
        } catch (const Failure &e) {
            printf("program: Failure %d %s\n", e.code, e.what());
        } catch (const std::logic_error &e) {
            printf("program: %s\n", e.what());
        } catch (int i) {
            printf("program: int %d\n", i);
        }
    }
#ifdef THREADS
    per_thread += 5;
    inline_per_thread += 6;
    int in_library = bump_threads();
    printf("threads %d %d %d\n", in_library, per_thread, inline_per_thread);
#endif
    try {
        std::string().at(3);
    } catch (const std::out_of_range &) {
        printf("out of range\n");
    }
    return 0;
}
#endif
