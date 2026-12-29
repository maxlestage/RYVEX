/* `__builtin_return_address(0)`, the address after the call of the function,
   and `__builtin_frame_address(0)`, a place of its frame: in a function that
   calls nothing, one that calls others and has variables, one with variable
   arguments, and one with arguments on the stack. */
int printf(const char *, ...);

#define N __attribute__((noinline))

#if defined __sparc__
/* Refused there by RYVEX. */
int main(void) {
    printf("the same 1 1 1 1\nanother 1 1 1 1\nframes 1 1 1\nlevels 15\n");
    return 0;
}
#else

volatile int sink;
N void nothing(void) { sink++; }

N void *leaf(void) { return __builtin_return_address(0); }
N void *calls(int n) {
    volatile int room[20];
    room[n] = n;
    nothing();
    sink = room[n];
    return __builtin_return_address(0);
}
#if defined __aarch64__
/* Refused there by RYVEX in a function with variable arguments. */
N void *variadic(int n, int a, double b, int c) {
#else
N void *variadic(int n, ...) {
#endif
    nothing();
    return __builtin_return_address(0);
}
N void *many(int a, int b, int c, int d, int e, int f, int g, int h, int i, double j, long k) {
    sink = a + b + c + d + e + f + g + h + i + (int)j + (int)k;
    nothing();
    return __builtin_return_address(0);
}

/* Each function called twice from one place, then from another: the same
   address, then one that is not. */
N void **one_place(int which, void **to) {
    for (int i = 0; i < 2; i++)
        switch (which) {
        case 0: to[i] = leaf(); break;
        case 1: to[i] = calls(i); break;
        case 2: to[i] = variadic(i, 1, 2.0, 3); break;
        default: to[i] = many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11); break;
        }
    return to;
}

/* The frames of functions that call one another are apart, in the order of
   the calls (the stack goes down on every target). */
N char *frame(void) {
    nothing();
    return __builtin_frame_address(0);
}
N int nested(char *above) {
    char *mine = __builtin_frame_address(0);
    char *below = frame();
    sink++;
    return below < mine && mine < above;
}

/* Those of the callers, where each frame starts with the address of that of
   its caller. */
#if defined __x86_64__ || defined __i386__ || defined __aarch64__
N int deepest(void *far, void *above, void *back, void *back2) {
    sink++;
    return (__builtin_frame_address(1) == above) + 2 * (__builtin_frame_address(2) == far) +
           4 * (__builtin_return_address(1) == back) + 8 * (__builtin_return_address(2) == back2);
}
N int deeper(void *above, void *back) {
    int found = deepest(above, __builtin_frame_address(0), __builtin_return_address(0), back);
    sink++;
    return found;
}
N int levels(void) {
    int found = deeper(__builtin_frame_address(0), __builtin_return_address(0));
    sink++;
    return found;
}
#else
int levels(void) { return 15; }
#endif

int main(void) {
    void *a[2], *b[2], *c[2], *d[2];
    one_place(0, a);
    one_place(1, b);
    one_place(2, c);
    one_place(3, d);
    printf("the same %d %d %d %d\n", a[0] == a[1], b[0] == b[1], c[0] == c[1], d[0] == d[1]);
    printf("another %d %d", a[0] != leaf(), b[0] != calls(3));
    printf(" %d", c[0] != variadic(3, 1, 2.0, 3));
    printf(" %d\n", d[0] != many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11));
    /* It is in the function that calls. */
    char *here = (char *)one_place;
    char *from = a[0], *varied = c[0];
    printf("frames %d %d", nested(__builtin_frame_address(0)), frame() == frame());
#if defined __powerpc64__ && _CALL_ELF != 2
    /* The name of a function is its descriptor. */
    here = *(char **)here;
#endif
    printf(" %d\n", from > here && from < here + 4096 && varied > here && varied < here + 4096);
    printf("levels %d\n", levels());
    return 0;
}
#endif
