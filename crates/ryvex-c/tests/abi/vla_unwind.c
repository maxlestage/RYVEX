/* The unwinder of libgcc walks through frames that took memory from the
   stack when the program ran (arrays of variable length, alloca, with
   alignments above that of the stack): _Unwind_Backtrace, called from the
   deepest of them, finds one frame more for each level, and reaches the
   end of the stack. The arrays keep their contents across the calls, and
   the C library reads them. The same text whatever compiler built it. */
#include <alloca.h>
#include <stdio.h>
#include <string.h>

typedef int (*trace_fn)(void *, void *);
extern int _Unwind_Backtrace(trace_fn, void *);

static int count_frame(void *context, void *arg) {
    (void)context;
    /* _URC_NORMAL_STOP past 1000 frames: a table that loops. */
    return ++*(int *)arg > 1000 ? 4 : 0;
}

/* The frames above this one, and how the walk ended. */
__attribute__((noinline)) static int frames(int *code) {
    int n = 0;
    *code = _Unwind_Backtrace(count_frame, &n);
    return n;
}

__attribute__((noinline)) static int down(int depth, int len, int *code, long *sum) {
    char buf[len + depth];
    memset(buf, 'a' + depth % 26, sizeof buf);
    char *extra = alloca(len * 3 + 1);
    memset(extra, depth, len * 3 + 1);
    char *aligned = __builtin_alloca_with_align(len + 5, 256 * 8);
    aligned[0] = (char)((unsigned long)aligned % 256 == 0);
    double d[depth + 1];
    for (int i = 0; i <= depth; i++)
        d[i] = depth * 0.5 + i;
    int n = depth == 0 ? frames(code) : down(depth - 1, len * 7 % 300 + 1, code, sum);
    /* What the deeper frames left. */
    *sum += buf[len + depth - 1] + extra[len * 3] + aligned[0] + (long)(d[depth] * 4);
    return n;
}

__attribute__((noinline)) static void print_rows(int rows, int cols) {
    double m[rows][cols];
    for (int r = 0; r < rows; r++)
        for (int c = 0; c < cols; c++)
            m[r][c] = r + c / 8.0;
    char line[cols * 16 + 1];
    for (int r = 0; r < rows; r++) {
        int at = 0;
        for (int c = 0; c < cols; c++)
            at += snprintf(line + at, sizeof line - at, " %.3f", m[r][c]);
        printf("row %d:%s\n", r, line);
    }
}

int main(void) {
    int code0, code;
    long sum = 0;
    int shallow = down(0, 10, &code0, &sum);
    for (int depth = 1; depth <= 40; depth += 13) {
        int deep = down(depth, 10 + depth, &code, &sum);
        printf("depth %d: %d frames more, walks ended with %d and %d\n", depth, deep - shallow, code0, code);
    }
    printf("sum %ld\n", sum);
    print_rows(3, 5);
    return 0;
}
