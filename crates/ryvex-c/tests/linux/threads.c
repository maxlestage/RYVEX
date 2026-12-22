/* Atomic operations between POSIX threads: with plain accesses in their
   place, updates would be lost, the counters come out short, and what one
   thread publishes would be read before it is written. Prints the same on
   every run. */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>

#ifndef TURNS
#define TURNS 40000
#endif
#define THREADS 4

#ifdef __GCC_HAVE_SYNC_COMPARE_AND_SWAP_8
typedef double real;
typedef long long wide;
#else
typedef float real;
typedef int wide;
#endif

struct counters {
    _Atomic unsigned char byte, next_byte;
    _Atomic short narrow;
    _Atomic int count;
    _Atomic wide total;
    _Atomic real sum;
    _Atomic(char *) cursor;
};

static struct counters shared;
static char room[THREADS * TURNS + 1];
static _Atomic unsigned product = 1;
static int old_style, plain;
static atomic_flag lock = ATOMIC_FLAG_INIT;
static pthread_barrier_t start;

static void *count(void *arg) {
    int id = (int)(long)arg;
    struct counters *s = &shared;
    pthread_barrier_wait(&start);
    for (int i = 0; i < TURNS; i++) {
        s->byte++;
        s->next_byte += 3;
        s->narrow -= 1;
        s->count++;
        s->total += i;
        s->sum += 0.5f;
        *s->cursor++ = 1;
        product *= 3;
        __sync_fetch_and_add(&old_style, 2);
        while (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) {}
        plain += id;
        atomic_flag_clear_explicit(&lock, memory_order_release);
    }
    return 0;
}

/* Each thread writes its flag and reads the other's: in one order of all
   the operations, one of the two at least reads a 1. */
static _Atomic int x, y, turn;
static int read_x, read_y, both_zero;

static void *cross(void *arg) {
    int first = arg == 0;
    for (int i = 1; i <= TURNS / 4; i++) {
        while (turn < 2 * i - 2 || turn >= 2 * i) {}
        if (first) {
            x = 1;
            read_y = y;
        } else {
            y = 1;
            read_x = x;
        }
        atomic_fetch_add(&turn, 1);
        while (turn < 2 * i) {}
        if (first) {
            both_zero += read_x + read_y == 0;
            x = y = 0;
            turn = 4 * TURNS + 2 * i;
        } else {
            while (turn != 4 * TURNS + 2 * i) {}
            turn = 2 * i;
        }
        while (turn >= 4 * TURNS) {}
    }
    return 0;
}

/* A plain object given from one thread to another by an atomic flag. */
static int message;
static _Atomic _Bool full;
static wide received;

static void *send(void *arg) {
    for (int i = 0; i < TURNS / 4; i++) {
        while (atomic_load_explicit(&full, memory_order_acquire)) {}
        message = i;
        atomic_store_explicit(&full, 1, memory_order_release);
    }
    return arg;
}

static void *receive(void *arg) {
    for (int i = 0; i < TURNS / 4; i++) {
        while (!full) {}
        received += message == i;
        full = 0;
    }
    return arg;
}

static void run(void *(*work)(void *), void *(*other)(void *), int n) {
    pthread_t t[THREADS];
    for (int i = 0; i < n; i++) pthread_create(&t[i], 0, i % 2 ? other : work, (void *)(long)i);
    for (int i = 0; i < n; i++) pthread_join(t[i], 0);
}

int main(void) {
    int written = 0;
    unsigned want = 1;
    shared.cursor = room;
    pthread_barrier_init(&start, 0, THREADS);
    run(count, count, THREADS);
    for (int i = 0; i < THREADS * TURNS; i++) {
        written += room[i];
        want *= 3;
    }
    printf("byte %d %d\n", shared.byte == (unsigned char)(THREADS * TURNS),
           shared.next_byte == (unsigned char)(3 * THREADS * TURNS));
    printf("short %d\n", shared.narrow == (short)(-THREADS * TURNS));
    printf("int %d\n", shared.count == THREADS * TURNS);
    printf("wide %d\n", shared.total == (wide)THREADS * ((wide)TURNS * (TURNS - 1) / 2));
    printf("float %d\n", shared.sum == THREADS * TURNS / 2);
    printf("pointer %d %d\n", shared.cursor == room + THREADS * TURNS, written == THREADS * TURNS);
    printf("product %d\n", product == want);
    printf("sync %d\n", old_style == 2 * THREADS * TURNS);
    printf("locked %d\n", plain == 6 * TURNS);
    run(cross, cross, 2);
    printf("order %d\n", both_zero);
    run(send, receive, 2);
    printf("messages %d\n", received == TURNS / 4);
    return 0;
}
