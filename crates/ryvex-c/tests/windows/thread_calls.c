/* Functions the loader of Windows calls when the program and each of its
   threads start and end: their addresses in the sections .CRT$XLB to
   .CRT$XLY, which the directory of the thread-local variables names. They
   print by the system alone: the C library has ended before the last calls,
   and need not be there yet at the first ones. */

#ifdef NO_VARIABLE
/* No thread-local variable at all: the directory is there for the
   functions. */
static int mine;
#define SET(n) ((void)(n))
#else
static _Thread_local int mine;
#define SET(n) (mine = (n))
#endif

__declspec(dllimport) void *GetStdHandle(unsigned);
__declspec(dllimport) int WriteFile(void *, const void *, unsigned, unsigned *, void *);
__declspec(dllimport) void *CreateThread(void *, unsigned long long, unsigned (*)(void *), void *, unsigned, unsigned *);
__declspec(dllimport) unsigned WaitForSingleObject(void *, unsigned);
__declspec(dllimport) int CloseHandle(void *);

static void say(const char *text) {
    unsigned n = 0, written;
    while (text[n])
        n++;
    WriteFile(GetStdHandle(-11), text, n, &written, 0);
}

/* A letter, the reason of the call, and a number if it is not negative. */
static void called(char letter, unsigned reason, int number) {
    char text[16], *p = text + 15;
    *p = 0;
    *--p = ' ';
    if (number >= 0) {
        do
            *--p = (char)('0' + number % 10);
        while (number /= 10);
        *--p = ':';
    }
    *--p = (char)('0' + reason);
    *--p = letter;
    say(p);
}

typedef void (*call)(void *image, unsigned reason, void *reserved);

static void b(void *image, unsigned reason, void *reserved) {
    (void)image, (void)reserved;
    called('b', reason, reason == 0 || reason == 3 ? mine : -1);
}
static void c(void *image, unsigned reason, void *reserved) {
    (void)image, (void)reserved;
    called('c', reason, -1);
}
static void d(void *image, unsigned reason, void *reserved) {
    (void)image, (void)reserved;
    called('d', reason, -1);
    if (reason == 0)
        say("\n");
}

/* Not in their order, writable or not, one piece aligned beyond 8. */
__attribute__((section(".CRT$XLD"), used)) call last = d;
__attribute__((section(".CRT$XLC"), used, aligned(16))) const call second = c;
__attribute__((section(".CRT$XLB"), used)) static call first = b;

static unsigned work(void *n) {
    say(*(int *)n == 5 ? "thread 5\n" : "thread 6\n");
    SET(*(int *)n + 100);
    return 0;
}

int main(void) {
    say("main 1\n");
    for (int i = 5; i < 7; i++) {
        void *thread = CreateThread(0, 0, work, &i, 0, 0);
        WaitForSingleObject(thread, -1u);
        CloseHandle(thread);
    }
    say("ends\n");
    return 0;
}
