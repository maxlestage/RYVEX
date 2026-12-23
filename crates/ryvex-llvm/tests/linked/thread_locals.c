/* Thread-local variables of Windows and macOS in two files that reach those
   of each other (with SIDE_A, or without), or in one (with WHOLE): with a
   value and without, aligned, large, `static`, one that holds an address, and
   the address of one kept by a thread. Each thread starts from the values
   written here, whatever the others have done.

   On Windows the program starts its threads with `_beginthreadex`; the main
   thread waits on a counter. With BARE there is no C library nor thread:
   `probe` does the work of one, for a program that makes the threads. */
#ifndef BARE
#include <stdio.h>
#endif

typedef __SIZE_TYPE__ word;
#define THREADS 4

extern _Thread_local int a_int;
extern _Thread_local long long a_zeros[9];
extern _Thread_local const char *a_name;
extern _Thread_local struct pair { short x; int y; } a_pair;
extern _Thread_local int b_int;
extern _Thread_local char b_large[70001];
int side_a(int turn);
int *address_in_a(void);
int side_b(int turn);

#if defined(SIDE_A) || defined(WHOLE)
_Thread_local int a_int = 1000;
_Thread_local long long a_zeros[9];
_Thread_local const char *a_name = &"first"[1];
_Thread_local struct pair a_pair = {-3, 77};
_Thread_local _Alignas(64) char a_aligned[5] = "wxyz";
static _Thread_local int own = 5;
static _Thread_local char own_large[5000];

int *address_in_a(void) { return &a_int; }

int side_a(int turn) {
    static _Thread_local int calls = 40;
    a_int += turn + b_int;
    a_zeros[turn % 9] += a_int;
    a_aligned[1]++;
    own += 2;
    own_large[4999]++;
    b_large[70000] += 3;
    a_pair.y++;
    if (turn == 2)
        a_name = "second";
    return ++calls + own * 1000 + own_large[4999] * 100000 + a_aligned[1];
}
#endif

#ifndef SIDE_A
_Thread_local int b_int = 7;
_Thread_local char b_large[70001];
static _Thread_local int own_b = 900;

int side_b(int turn) {
    b_int++;
    own_b += turn;
    long long sum = own_b + b_large[70000];
    for (int i = 0; i < 9; i++)
        sum += a_zeros[i];
    return (int)sum;
}

static long results[THREADS + 1][6];
static int *addresses[THREADS + 1];

static void work(int n) {
    long *r = results[n];
    if (&a_int != address_in_a())
        r[5] = -1;
    addresses[n] = &a_int;
    r[0] = a_int + b_int + a_pair.x + a_pair.y + a_name[0];
    for (int turn = 0; turn < 20 + n; turn++) {
        r[1] += side_a(turn);
        r[2] += side_b(turn);
    }
    r[3] = a_int * 3 + b_int;
    r[4] = a_name[0] * 1000 + a_pair.y;
    if (((word)&a_zeros & 7) != 0 || *addresses[n] != a_int)
        r[5] = -2;
}

#ifdef BARE
long long probe(int n) {
    work(n);
    long long sum = 0;
    for (int i = 0; i < 6; i++)
        sum = sum * 1000003 + results[n][i];
    return sum;
}
int main(void) { return 0; }
#else
#ifdef _WIN32
word _beginthreadex(void *, unsigned, unsigned(__stdcall *)(void *), void *, unsigned, unsigned *);
void _sleep(unsigned long);
static int ended;

static unsigned __stdcall start(void *n) {
    work((int)(word)n);
    __atomic_fetch_add(&ended, 1, __ATOMIC_SEQ_CST);
    /* The thread stays, so that the addresses of all are of living ones. */
    while (__atomic_load_n(&ended, __ATOMIC_SEQ_CST) < THREADS + 1)
        _sleep(1);
    return 0;
}

static void threads(void) {
    for (int i = 1; i <= THREADS; i++)
        if (!_beginthreadex(0, 0, start, (void *)(word)i, 0, 0))
            printf("no thread %d\n", i);
    while (__atomic_load_n(&ended, __ATOMIC_SEQ_CST) < THREADS)
        _sleep(1);
}
#else
#include <pthread.h>
static pthread_barrier_t all;

static void *start(void *n) {
    work((int)(word)n);
    pthread_barrier_wait(&all);
    return 0;
}

static void threads(void) {
    pthread_t t[THREADS + 1];
    pthread_barrier_init(&all, 0, THREADS + 1);
    for (int i = 1; i <= THREADS; i++)
        pthread_create(&t[i], 0, start, (void *)(word)i);
    pthread_barrier_wait(&all);
    for (int i = 1; i <= THREADS; i++)
        pthread_join(t[i], 0);
}
#endif

int main(void) {
    work(0);
    threads();
    int same = 0;
    for (int i = 0; i <= THREADS; i++) {
        long *r = results[i];
        printf("%d: %ld %ld %ld %ld %ld %ld\n", i, r[0], r[1], r[2], r[3], r[4], r[5]);
        for (int j = 0; j < i; j++)
            same += addresses[i] == addresses[j];
    }
    printf("%d shared, the first has %d %d\n", same, a_int, b_int);
    return 3;
}
#endif
#endif
