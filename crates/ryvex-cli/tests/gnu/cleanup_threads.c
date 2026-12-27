/* The end of a thread, by pthread_exit or cancelled, cleans what its
   functions left: pthread_cleanup_push is `cleanup` with -fexceptions. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
static void done(int *p) { printf("done %d\n", *p); }
static void pushed(void *p) { printf("pushed %s\n", (char *)p); }
static __attribute__((noinline)) void leaves(int x) {
    __attribute__((cleanup(done))) int a = x;
    if (x > 2) leaves(x - 1);
    else pthread_exit("left");
    printf("not here\n");
}
static void *first(void *p) {
    __attribute__((cleanup(done))) int a = 1;
    pthread_cleanup_push(pushed, p);
    leaves(5);
    pthread_cleanup_pop(0);
    return 0;
}
static void *second(void *p) {
    __attribute__((cleanup(done))) int a = 50;
    pthread_cleanup_push(pushed, p);
    for (;;) pause();
    pthread_cleanup_pop(0);
    return 0;
}
int main(void) {
    pthread_t t; void *r;
    pthread_create(&t, 0, first, "one"); pthread_join(t, &r); printf("%s\n", (char *)r);
    pthread_create(&t, 0, second, "two"); pthread_cancel(t); pthread_join(t, &r); printf("%d\n", r == PTHREAD_CANCELED);
    return 0;
}
