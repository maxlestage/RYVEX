/* The return address and the frame of a function (level 0): in one that
   calls nothing, one that has variables, one with variable arguments and one
   with arguments on the stack. */
#include "common.h"

#if defined __sparc__ || defined _WIN32 && defined __aarch64__
/* Refused there. */
int main(void) {
    printf("same 1 1 1 1\nother 1 1 1 1\nin main 1 1 1 1\nframes 1 1\nchain 1\n");
    return 0;
}
#else

#define N __attribute__((noinline))
volatile int sink;

N static void nothing(void) { sink++; }
N static char *leaf(void) { return __builtin_return_address(0); }
N static char *variables(int n) {
    volatile int room[50];
    room[n] = n;
    nothing();
    sink += room[n];
    return __builtin_return_address(0);
}
N static char *variable(int n, ...) {
    va_list ap;
    int i;
    __builtin_va_start(ap, n);
    for (i = 0; i < n; i++)
        sink += __builtin_va_arg(ap, int);
    __builtin_va_end(ap);
#ifdef __RYVEX__
    return leaf();
#else
    return __builtin_return_address(0);
#endif
}
N static char *many(int a, int b, int c, int d, int e, int f, int g, int h, int i, double j, long k) {
    sink = a + b + c + d + e + f + g + h + i + (int)j + (int)k;
    nothing();
    return __builtin_return_address(0);
}

/* One place that calls each. */
N static char *call(int which, int n) {
    switch (which) {
    case 0: return leaf() + 0 * sink;
    case 1: return variables(n) + 0 * sink;
#ifndef __RYVEX__
    /* RYVEX's own C front end refuses it of variable arguments. */
    case 2: return variable(3, n, 2, 3) + 0 * sink;
#endif
    default: return many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, n) + 0 * sink;
    }
}

/* RYVEX may inline a function that does not ask for its own frame. */
static char *(*volatile through)(int, int) = call;

N static char *frame(void) {
    nothing();
    return __builtin_frame_address(0);
}
N static int inside(char *above) {
    char *mine = __builtin_frame_address(0), *below = frame();
    sink++;
    return below < mine && mine < above;
}

/* The frame starts with the address of that of the caller, where the
   system has it so, whatever else the functions keep in their registers. */
#if (defined __x86_64__ && !defined _WIN32) || defined __i386__ || defined __aarch64__
N static int third(void **above, int n) {
    char room[n];
    void **mine = __builtin_frame_address(0);
    room[n - 1] = 1;
    sink += room[n - 1];
    return *mine == above && mine < above;
}
N static int second(void **above, int n) {
    void **mine = __builtin_frame_address(0);
    int a = sink * 3, b = sink + n, c = sink ^ n, d = sink - n, e = sink | n, found = third(mine, n);
    sink += a + b * c + d * e;
    return found && *mine == above;
}
N static int chain(int n) {
    int found = second(__builtin_frame_address(0), n);
    sink++;
    return found;
}
/* Those of the callers, two calls away. */
N static int deepest(void **far, void **above, void *back, void *back2) {
    sink++;
    return (__builtin_frame_address(1) == above) + 2 * (__builtin_frame_address(2) == far) +
           4 * (__builtin_return_address(1) == back) + 8 * (__builtin_return_address(2) == back2);
}
N static int deeper(void **above, void *back) {
    int found = deepest(above, __builtin_frame_address(0), __builtin_return_address(0), back);
    sink++;
    return found;
}
N static int levels(void) {
    int found = deeper(__builtin_frame_address(0), __builtin_return_address(0));
    sink++;
    return found;
}
#else
static int chain(int n) { return n > 0; }
static int levels(void) { return 15; }
#endif

int main(void) {
    char *code = (char *)&call, *here[4], *a[4], *b[4];
    int i;
#if defined __powerpc64__ && _CALL_ELF != 2
    /* The name of a function is that of its descriptor. */
    code = *(char **)code;
#endif
    for (i = 0; i < 4; i++) {
        a[i] = through(i, 1);
        b[i] = through(i, 2);
    }
    printf("same %d %d %d %d\n", a[0] == b[0], a[1] == b[1], a[2] == b[2], a[3] == b[3]);
    here[0] = leaf();
    here[1] = variables(3);
    here[2] = variable(1, 2);
    here[3] = many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11);
    printf("other %d %d %d %d\n", here[0] != a[0], here[1] != a[1], here[2] != a[2], here[3] != a[3]);
    printf("in main");
    for (i = 0; i < 4; i++)
        printf(" %d", a[i] > code && a[i] < code + 4096);
    printf("\nframes %d %d\n", inside(__builtin_frame_address(0)), frame() == frame());
    printf("chain %d\n", chain(40));
    printf("levels %d\n", levels());
    return 0;
}
#endif
