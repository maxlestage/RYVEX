/* Thread-local variables between two files, each compiled by either
   compiler: side A defines some and reads those of side B, side B (with
   `main`) the other way round. Four threads and the main one change their
   own copies; each prints what it sees. On Android below API level 29 the
   variables are emulated (`__emutls_get_address`), as clang does there. */
#include <pthread.h>
#include <stdio.h>
#include <string.h>

struct record {
    long a;
    char name[12];
    double d;
};

#ifdef SIDE_A
_Thread_local int counter = 7;
_Thread_local struct record record = {100, "start", 0.5};
_Thread_local long zero;
static _Thread_local short hidden = -3;
extern _Thread_local int b_value;
extern _Thread_local char b_text[16];

void a_bump(int by) {
    counter += by;
    record.a += by * 10;
    record.d *= 2;
    zero -= by;
    hidden = (short)(hidden * 2 + by);
    b_value += 1000;
    strcat(b_text, "a");
}

long a_sum(void) {
    static _Thread_local int calls;
    calls++;
    return counter + record.a + zero + hidden + b_value + calls;
}

int *a_counter(void) {
    return &counter;
}
#else
extern _Thread_local int counter;
extern _Thread_local struct record record;
extern _Thread_local long zero;
_Thread_local int b_value = 42;
_Thread_local char b_text[16] = "b:";

void a_bump(int by);
long a_sum(void);
int *a_counter(void);

static char lines[5][200];

static void report(int who) {
    snprintf(lines[who], sizeof lines[who], "%d: counter %d record %ld %s %.3f zero %ld b %d %s sum %ld same %d", who,
             counter, record.a, record.name, record.d, zero, b_value, b_text, a_sum(), a_counter() == &counter);
}

static void *work(void *arg) {
    int who = (int)(long)arg;
    for (int i = 0; i < who; i++) a_bump(who);
    report(who);
    return 0;
}

int main(void) {
    pthread_t threads[4];
    a_bump(1);
    for (long i = 0; i < 4; i++) pthread_create(&threads[i], 0, work, (void *)(i + 1));
    for (int i = 0; i < 4; i++) pthread_join(threads[i], 0);
    report(0);
    for (int i = 0; i < 5; i++) printf("%s\n", lines[i]);
    return 0;
}
#endif
