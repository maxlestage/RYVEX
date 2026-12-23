/* Thread-local variables shared by a library (-DLIBRARY) and its program, in
   several threads: with a value and without, aligned, larger than what one
   instruction reaches, `static`, hidden, weak, those of the other side, and an
   address kept in one. With -DHOST the program opens the library while its
   threads run. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#ifdef HOST
#include <dlfcn.h>
#endif

#define THREADS 5
struct Pair { char tag; long value; };

#ifdef LIBRARY
_Thread_local int lib_int = 11;
_Thread_local long lib_zeros[9];
_Thread_local struct Pair lib_pair = { 'p', -5 };
_Thread_local _Alignas(128) char lib_aligned[3] = { 1, 2, 3 };
_Thread_local const char *lib_name = "library";
__attribute__((weak)) _Thread_local short lib_weak = 77;
__attribute__((visibility("hidden"))) _Thread_local int lib_hidden = 1000;
static _Thread_local unsigned char own_large[70001];
static _Thread_local int own = 100;
static _Thread_local double own_zero;
extern _Thread_local int prog_int;
extern _Thread_local long prog_zero;

int *lib_hidden_address(void) { return &lib_hidden; }

/* What a thread finds and leaves in the variables of the library. */
long library_side(int id) {
    static _Thread_local int calls;
    long r = lib_int + lib_zeros[8] + lib_pair.value + lib_aligned[2] + lib_weak + lib_hidden + own;
    r += own_large[0] + own_large[70000] + (long)own_zero + calls++;
    r = r * 100 + prog_int + prog_zero;
    lib_int += id;
    lib_zeros[8] = id;
    lib_pair.value += id;
    lib_aligned[2]++;
    lib_weak -= id;
    lib_hidden += 2 * id;
    own += 3;
    own_large[70000] = id;
    own_large[0]++;
    own_zero += 0.5 * id;
    prog_int++;
    prog_zero += 2;
    return r + ((uintptr_t)&lib_aligned % 128) * 1000000;
}
#else
_Thread_local int prog_int = 7;
_Thread_local long prog_zero;
static _Thread_local char before[5] = "four";
static _Thread_local _Alignas(64) long aligned_zero[2];
static _Thread_local char large[40000];
static _Thread_local int after = 9;
#ifdef HOST
static long (*library_side)(int);
static int *(*lib_hidden_address)(void);
#else
extern _Thread_local int lib_int;
extern _Thread_local long lib_zeros[9];
extern _Thread_local struct Pair lib_pair;
extern _Thread_local _Alignas(128) char lib_aligned[3];
extern _Thread_local const char *lib_name;
extern _Thread_local short lib_weak;
long library_side(int id);
int *lib_hidden_address(void);
#endif

static pthread_barrier_t barrier;
static long results[THREADS][4];
static void *addresses[THREADS][3];

static void *run(void *arg) {
    int id = (int)(intptr_t)arg;
    long *r = results[id];
    addresses[id][0] = &prog_int;
    addresses[id][1] = &after;
    pthread_barrier_wait(&barrier); /* the library is opened now */
    pthread_barrier_wait(&barrier);
    r[0] = library_side(id);
    pthread_barrier_wait(&barrier);
    r[1] = library_side(id);
    addresses[id][2] = lib_hidden_address();
    pthread_barrier_wait(&barrier);
    before[1] += id;
    after -= id;
    large[39999] = id;
    aligned_zero[1] += id;
    r[2] = before[1] * 10000 + after * 100 + large[39999] + aligned_zero[1] + large[0];
    r[2] += ((uintptr_t)aligned_zero % 64) * 1000000;
#ifndef HOST
    lib_pair.value *= 2;
    r[3] = lib_int * 1000000 + lib_zeros[8] * 100000 + lib_pair.value * 1000 + lib_aligned[2] * 100 + lib_weak;
    r[3] += ((uintptr_t)&lib_aligned % 128) + lib_name[2] + lib_pair.tag;
#endif
    return 0;
}

int main(void) {
    pthread_t threads[THREADS];
    int distinct = 0;
    pthread_barrier_init(&barrier, 0, THREADS);
    for (int i = 1; i < THREADS; i++) pthread_create(&threads[i], 0, run, (void *)(intptr_t)i);
#ifdef HOST
    pthread_barrier_wait(&barrier);
    void *library = dlopen(HOST, RTLD_NOW);
    if (!library) { puts(dlerror()); return 1; }
    library_side = (long (*)(int))dlsym(library, "library_side");
    lib_hidden_address = (int *(*)(void))dlsym(library, "lib_hidden_address");
    pthread_barrier_wait(&barrier);
    addresses[0][0] = &prog_int;
    addresses[0][1] = &after;
    results[0][0] = library_side(0);
    pthread_barrier_wait(&barrier);
    results[0][1] = library_side(0);
    addresses[0][2] = lib_hidden_address();
    pthread_barrier_wait(&barrier);
#else
    run(0);
#endif
    for (int i = 1; i < THREADS; i++) pthread_join(threads[i], 0);
    for (int i = 0; i < THREADS; i++) {
        printf("%d: %ld %ld %ld %ld\n", i, results[i][0], results[i][1], results[i][2], results[i][3]);
        for (int j = 0; j < i; j++)
            for (int k = 0; k < 3; k++) distinct += addresses[i][k] != addresses[j][k];
    }
    printf("%d %d\n", distinct, prog_int);
    return 0;
}
#endif
