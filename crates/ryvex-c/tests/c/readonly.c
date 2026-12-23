/* Objects defined `const` are in read-only memory: a write through a cast
   pointer stops the program with SIGSEGV, as with cc. Each write is tried
   in a child process; the parent prints how the child ended. Objects that
   are not `const` themselves stay writable; `const volatile` ones are
   read-only too, as with GCC and clang. */
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

const int answer = 42;
const double ratios[3] = { 0.5, 1.5, 2.5 };
const char text[] = "read only";
const struct pair { int a; long b; } pair = { 1, 2 };
static const int hidden[4] = { 1, 2, 3, 4 };
typedef const unsigned short cushort;
cushort through_typedef = 7;
const int zeros[16];

/* Constant objects that hold addresses. */
static int twice(int x) { return 2 * x; }
static int thrice(int x) { return 3 * x; }
int (*const chosen)(int) = twice;
const char *const names[] = { "zero", "one", "two" };
const struct op { const char *name; int (*fn)(int); } ops[] = { { "twice", twice }, { "thrice", thrice } };

/* Writable: not const themselves; then const volatile, read-only. */
const char *pointer_to_const = "abc";
int plain = 5;
const volatile int both = 9;

/* The object of a compound literal at file scope is read-only too when its
   type is const, and only then. */
const int *const_literal = (const int[]){ 1, 2 };
const int *plain_literal = (int[]){ 3, 4 };

static int write_const_local(void) {
    static const long table[2] = { 10, 20 };
    *(volatile long *)&table[1] = 0;
    return (int)table[1];
}

static int run(int which) {
    switch (which) {
    case 0: *(volatile int *)&answer = 1; return answer;
    case 1: *(volatile double *)&ratios[2] = 0; return (int)ratios[2];
    case 2: *(volatile char *)&text[0] = 'R'; return text[0];
    case 3: *(volatile long *)&pair.b = 0; return (int)pair.b;
    case 4: *(volatile int *)&hidden[3] = 0; return hidden[3];
    case 5: *(volatile unsigned short *)&through_typedef = 0; return through_typedef;
    case 6: *(volatile int *)&zeros[5] = 1; return zeros[5];
    case 7: *(int (*volatile *)(int))&chosen = thrice; return chosen(1);
    case 8: *(const char *volatile *)&names[1] = "uno"; return names[1][0];
    case 9: *(volatile long *)&ops[1].fn = 0; return ops[1].fn(1);
    case 10: return write_const_local();
    case 11: pointer_to_const = "xyz"; return pointer_to_const[0];
    case 12: plain = 6; return plain;
    case 13: *(volatile int *)&both = 10; return both;
    case 14: *(volatile int *)&const_literal[1] = 5; return const_literal[1];
    case 15: *(volatile int *)&plain_literal[1] = 6; return plain_literal[1];
    }
    return -1;
}

int main(void) {
    fflush(stdout);
    for (int i = 0; i <= 15; i++) {
        pid_t child = fork();
        if (child == 0) _exit(run(i) & 0x7f);
        int status = 0;
        waitpid(child, &status, 0);
        if (WIFSIGNALED(status))
            printf("%d: %s\n", i, WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS ? "fault" : "signal");
        else
            printf("%d: exit %d\n", i, WEXITSTATUS(status));
    }
    /* The objects keep their values, and the tables of addresses work. */
    printf("%d %g %s %d %ld %d %d %d\n", answer, ratios[1], text, pair.a, pair.b, hidden[2], through_typedef, zeros[3]);
    printf("%d %s %s %d\n", chosen(5), names[2], ops[1].name, ops[1].fn(7));
    return 0;
}
