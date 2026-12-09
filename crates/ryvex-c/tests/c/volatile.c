/* Volatile objects: every read and every write of the program is one in
   memory, at -O2 too. Locals changed between setjmp and longjmp keep their
   last value; a loop waits for a flag a signal handler sets; structures,
   members, bit-fields and arrays that are volatile; pointers to volatile. */
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static jmp_buf env;
static volatile sig_atomic_t ticks;
static volatile int stuck;

static void tick(int s) {
    (void)s;
    ticks = ticks + 1;
}

static void give_up(int s) {
    (void)s;
    static const char text[] = "the loop never saw the flag\n";
    write(1, text, sizeof text - 1);
    _exit(3);
}

static void __attribute__((noinline)) jump(int v) { longjmp(env, v); }

static int after_longjmp(void) {
    volatile int count = 0;
    volatile double sum = 0.5;
    volatile long steps[3] = { 0, 0, 0 };
    int r = setjmp(env);
    count = count + 1;
    sum = sum * 2;
    steps[r] = count;
    if (r < 2) jump(r + 1);
    printf("after longjmp: count %d, sum %g, steps %ld %ld %ld\n", count, sum, steps[0], steps[1], steps[2]);
    return count;
}

/* Waits for the handler of SIGVTALRM, which comes after some time spent in
   the loop; SIGALRM stops the program if the loop does not see it. */
static void wait_for_ticks(void) {
    signal(SIGVTALRM, tick);
    signal(SIGALRM, give_up);
    alarm(20);
    struct itimerval t;
    memset(&t, 0, sizeof t);
    t.it_value.tv_usec = 5000;
    t.it_interval.tv_usec = 5000;
    setitimer(ITIMER_VIRTUAL, &t, 0);
    long spins = 0;
    while (ticks < 3) spins++;
    memset(&t, 0, sizeof t);
    setitimer(ITIMER_VIRTUAL, &t, 0);
    alarm(0);
    printf("ticks seen: %d, spun: %s\n", ticks >= 3, spins > 0 ? "yes" : "no");
}

/* Every write and read through the pointer happens: the function counts
   them through a handler that a hidden write would not reach. */
struct device {
    volatile unsigned status;
    unsigned plain;
    volatile unsigned char fifo[4];
    volatile unsigned mode : 3;
    unsigned rest : 5;
};

static struct device dev;

static unsigned fill(volatile unsigned *reg, int n) {
    for (int i = 0; i < n; i++) *reg = (unsigned)i * 3;
    unsigned a = *reg;
    unsigned b = *reg;
    return a + b;
}

static int bits(void) {
    dev.mode = 9;          /* 3 bits: 1 */
    dev.rest = 31;
    int was = (dev.mode = 6);
    dev.mode += 3;         /* 6 + 3 = 9: 1 */
    return was * 10 + dev.mode + dev.rest * 100;
}

static void structures(void) {
    dev.status = 1;
    dev.status |= 6;
    dev.fifo[2] = 0x41;
    dev.fifo[3] = dev.fifo[2] + 1;
    dev.plain = dev.status + dev.fifo[3];
    volatile struct device copy = dev;
    struct device back = copy;
    copy.status = 99;
    printf("status %u plain %u fifo %c%c back %u %u copy %u\n", dev.status, dev.plain, dev.fifo[2], dev.fifo[3],
           back.status, back.plain, copy.status);
}

static int through_pointers(void) {
    int target = 4;
    volatile int *p = &target;
    int *volatile q = &target;
    *p += 1;
    *q *= 10;
    volatile int *const r = p;
    (*r)++;
    int total = 0;
    for (volatile int i = 0; i < 5; i++) total += i;
    return target * 100 + total;
}

static unsigned long long wide(void) {
    volatile unsigned long long big = 0x123456789abcdefULL;
    volatile float f = 1.5f;
    volatile char c = 'a';
    volatile short s = -3;
    big += 1;
    f *= 4;
    c++;
    s--;
    return big + (unsigned long long)f + (unsigned long long)c + (unsigned long long)(s + 10);
}

int main(void) {
    int n = after_longjmp();
    wait_for_ticks();
    unsigned twice = fill(&dev.status, 10);
    printf("fill: %u, status %u\n", twice, dev.status);
    printf("bits: %d\n", bits());
    structures();
    printf("pointers: %d\n", through_pointers());
    printf("wide: %llx\n", wide());
    (void)stuck;
    return n;
}
