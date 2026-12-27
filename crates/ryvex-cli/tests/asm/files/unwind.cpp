// Exceptions and a trace that go through a function written in assembly.
#include <cstdio>
#include <unwind.h>

extern "C" int asm_through(int (*f)(int), int x);
extern "C" char asm_through_end[];
// What the other functions of the file use.
extern "C" int c_value;
int c_value;
extern "C" int c_square(int x) { return x * x; }

struct Guard {
    int *n;
    ~Guard() { ++*n; }
};

static int cleaned;

static int thrower(int x) {
    if (x > 2) throw x * 2;
    return x;
}

static int middle(int x) {
    Guard g{&cleaned};
    return asm_through(thrower, x) + 1;
}

static _Unwind_Reason_Code see(_Unwind_Context *c, void *found) {
    auto at = _Unwind_GetIP(c);
    if (at > (unsigned long)&asm_through && at <= (unsigned long)asm_through_end) ++*(int *)found;
    return _URC_NO_REASON;
}

static int trace(int) {
    int found = 0;
    _Unwind_Backtrace(see, &found);
    return found;
}

int main() {
    int bad = 0;
    try {
        if (middle(2) != 3) bad++;
        middle(21);
        bad++;
    } catch (int n) {
        if (n != 42) bad++;
    }
    if (cleaned != 2) bad++;
    if (asm_through(trace, 0) != 1) bad++;
    std::printf("%d bad\n", bad);
    return bad;
}
