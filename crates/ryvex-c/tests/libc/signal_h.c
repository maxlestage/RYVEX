/* <signal.h>: functions for signals, which raise calls at once. */
#include <signal.h>
#include <stdio.h>

static volatile sig_atomic_t seen, calls;

static void note(int number) {
    seen = number;
    calls++;
}

static void other(int number) {
    seen = -number;
    calls++;
}

int main(void) {
    void (*before)(int);
    printf("first: %d\n", signal(SIGINT, note) == SIG_DFL);
    printf("raise: %d", raise(SIGINT));
    printf(", seen %d, calls %d\n", seen == SIGINT, (int)calls);
    /* Whether the function is still there after a signal is the choice of
       each system: it is given again. */
    before = signal(SIGTERM, note);
    printf("default before: %d\n", before == SIG_DFL);
    before = signal(SIGTERM, other);
    printf("then the first: %d\n", before == note);
    raise(SIGTERM);
    printf("seen %d, calls %d\n", seen == -SIGTERM, (int)calls);
    signal(SIGINT, SIG_IGN);
    printf("ignored: %d", raise(SIGINT));
    printf(", calls %d\n", (int)calls);
    signal(SIGFPE, note);
    signal(SIGILL, note);
    signal(SIGSEGV, note);
    signal(SIGABRT, note);
    raise(SIGFPE);
    printf("SIGFPE %d", seen == SIGFPE);
    raise(SIGABRT);
    printf(", SIGABRT %d, calls %d\n", seen == SIGABRT, (int)calls);
    printf("no such signal: %d\n", signal(-1, note) == SIG_ERR);
    printf("apart: %d\n", SIGABRT != SIGFPE && SIGFPE != SIGILL && SIGILL != SIGINT && SIGINT != SIGSEGV &&
                              SIGSEGV != SIGTERM && SIG_DFL != SIG_IGN && SIG_IGN != SIG_ERR);
    return 0;
}
