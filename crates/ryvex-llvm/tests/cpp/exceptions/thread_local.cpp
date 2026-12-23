// Thread-local variables of C++: objects made the first time a thread uses
// them and destroyed at its end, one in a function, one shared by the modules
// that name it (`inline`), and exceptions thrown in several threads, each
// with its own.
#include <cstdio>
#include <stdexcept>
#include <string>
#ifdef _WIN32
extern "C" __SIZE_TYPE__ _beginthreadex(void *, unsigned, unsigned(__stdcall *)(void *), void *, unsigned, unsigned *);
extern "C" int __stdcall WaitForSingleObject(void *, unsigned);
#else
#include <pthread.h>
#endif

static int log_[4][8];
thread_local int who = 0;

struct Counted {
    int made;
    std::string name;
    explicit Counted(const char *n) : made(100), name(n) { log_[who][0]++; }
    ~Counted() { log_[who][1] += made; }
    int next() {
        if (++made % 5 == 0)
            throw std::runtime_error(name + " " + std::to_string(made));
        return made;
    }
};

thread_local Counted outside("outside");
inline thread_local int shared_by_modules = 7 * log_[3][7] + 30;
static thread_local const int *kept = &shared_by_modules;

static int inside(int x) {
    thread_local Counted here("inside");
    here.made += x;
    return here.next();
}

static void work(int n) {
    who = n;
    int *log = log_[n];
    for (int i = 0; i < 12 + n; i++) {
        try {
            log[2] += outside.next();
            log[3] += inside(i);
        } catch (const std::exception &e) {
            log[4] += e.what()[0] + (int)std::string(e.what()).size();
            log[5]++;
        }
        shared_by_modules += n;
    }
    log[6] = shared_by_modules + *kept;
}

#ifdef _WIN32
static unsigned __stdcall start(void *n) {
    work((int)(__SIZE_TYPE__)n);
    return 0;
}
#else
static void *start(void *n) {
    work((int)(__SIZE_TYPE__)n);
    return nullptr;
}
#endif

int main() {
    work(0);
#ifdef _WIN32
    void *t[3];
    for (__SIZE_TYPE__ i = 1; i < 4; i++)
        t[i - 1] = (void *)_beginthreadex(nullptr, 0, start, (void *)i, 0, nullptr);
    for (void *x : t)
        WaitForSingleObject(x, ~0u);
#else
    pthread_t t[3];
    for (__SIZE_TYPE__ i = 1; i < 4; i++)
        pthread_create(&t[i - 1], nullptr, start, (void *)i);
    for (pthread_t x : t)
        pthread_join(x, nullptr);
#endif
    for (auto &log : log_)
        std::printf("%d %d %d %d %d %d %d\n", log[0], log[1], log[2], log[3], log[4], log[5], log[6]);
    std::printf("%d %d\n", who, shared_by_modules);
    return who;
}
