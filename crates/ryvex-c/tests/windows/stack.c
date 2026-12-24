/* Memory of the stack taken when the program runs, on Windows: the system
   gives a stack its memory one page at a time, as the page below the last
   one used is touched. Ends with a stack that is full. */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

/* The lowest byte is the first one written. */
NOINLINE static int lowest_first(int n) {
    char *p = __builtin_alloca(n);
    p[0] = 1;
    p[n / 2] = 2;
    p[n - 1] = 3;
    return p[0] * 100 + p[n / 2] * 10 + p[n - 1] * 20;
}

/* Several of almost a page, none touched before the last one. */
NOINLINE static int small_steps(int n) {
    char *last = 0;
    for (int i = 0; i < 60; i++)
        last = __builtin_alloca(n);
    last[0] = 60;
    return last[0] * 3;
}

/* A thread has touched nothing of its stack yet: here, below what the
   functions above touched. A frame of almost a page, not touched either. */
NOINLINE static int after_a_frame(int n) {
    volatile char frame[3900];
    char v[n];
    v[0] = 7;
    frame[0] = 0;
    return v[0] + frame[0];
}

NOINLINE static int deeper(int n, int size) {
    volatile char here[4000];
    here[size] = (char)n;
    return n == 0 ? after_a_frame(4000 + size) : deeper(n - 1, size) + here[size] - n;
}

static jmp_buf place;

NOINLINE static int leaves(int n, int depth) {
    int v[n + depth];
    for (int i = 0; i < n + depth; i++)
        v[i] = i;
    if (depth == 0)
        longjmp(place, v[n - 1]);
    return leaves(n, depth - 1) + v[n];
}

NOINLINE static int jumps(int turns, int n) {
    volatile int sum = 0;
    for (volatile int i = 0; i < turns; i++) {
        int got = setjmp(place);
        if (got == 0)
            leaves(n, 20);
        sum += got;
    }
    return sum;
}

/* `longjmp` comes back to a function whose stack moved. */
NOINLINE static void back(int n) {
    volatile int turns = 0;
    int v[n];
    v[0] = 12, v[n / 2] = 34, v[n - 1] = 56;
    int got = setjmp(place);
    turns++;
    if (got < 5)
        leaves(got + 2, 3);
    printf("back %d with %d %d %d\n", turns, v[0], v[n / 2], v[n - 1]);
}

struct record {
    unsigned code, flags;
};
struct pointers {
    struct record *record;
    void *context;
};
__declspec(dllimport) void *AddVectoredExceptionHandler(unsigned long, long (*)(struct pointers *));
__declspec(dllimport) void ExitProcess(unsigned);
__declspec(dllimport) void *GetStdHandle(unsigned);
__declspec(dllimport) int WriteFile(void *, const void *, unsigned, unsigned *, void *);

/* What little stack is left is enough for this. */
static long full(struct pointers *p) {
    static char text[] = "overflow 00000000\n";
    unsigned code = p->record->code, written;
    for (int i = 0; i < 8; i++)
        text[16 - i] = "0123456789abcdef"[code >> 4 * i & 15];
    WriteFile(GetStdHandle(-11u), text, sizeof text - 1, &written, 0);
    ExitProcess(9);
    return 0;
}

int main(void) {
    printf("pages %d %d %d\n", lowest_first(200000), small_steps(4000), lowest_first(700000));
    printf("after a large frame %d\n", deeper(60, 90));
    int a = jumps(10, 20);
    printf("jumps %d %d\n", a, jumps(5, 10));
    back(5000);
    fflush(stdout);
    AddVectoredExceptionHandler(1, full);
    return lowest_first(1 << 30);
}
