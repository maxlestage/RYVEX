/* _Atomic _Complex numbers of every size: 2 to 32 bytes, by the operations
   of the processor or by libatomic. The program prints the same compiled by
   ryvex-c and by clang. With -DPEER, only what other threads do to the
   objects of this file, for the other compiler: a sum, which no thread may
   lose, and pairs of equal parts, which no thread may see halved. With
   -DALONE, neither threads nor `long double`, which Windows has no libatomic
   for. */
#include <complex.h>
#ifndef ALONE
#include <pthread.h>
#endif
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>

#define TURNS 1000

#if defined(__mips64) && !defined(__RYVEX__)
/* clang gives __atomic_store_16 its 16 bytes in $5 and $6 there, where the
   function of libatomic, compiled by GCC, reads $6 and $7. */
#define STORE(object, value, order) ((void)atomic_exchange_explicit(object, value, order))
#define GENERIC_STORE(object, value) do { __typeof__(*(value)) old_; __atomic_exchange(object, value, &old_, 5); } while (0)
#else
#define STORE(object, value, order) atomic_store_explicit(object, value, order)
#define GENERIC_STORE(object, value) __atomic_store(object, value, 5)
#endif

typedef _Complex int cint;
typedef _Complex short cshort;
typedef _Complex signed char cchar;
typedef _Complex long long clong;
typedef float _Complex cfloat;
typedef double _Complex cdouble;
/* The `long double` of ryvex-c is `double` on PowerPC64. */
#ifdef __powerpc64__
#define longest double
#else
#define longest long double
#endif
typedef longest _Complex clongdouble;

#define TYPES(F) F(cint, int) F(cshort, short) F(cchar, signed char) F(clong, long long) \
    F(cfloat, float) F(cdouble, double) LONG(F)
#ifdef ALONE
#define LONG(F)
#else
#define LONG(F) F(clongdouble, longest)
#endif

/* The objects both compilers reach: their place in the structure too. */
#define SHARED(type, part) struct shared_##type { char before; _Atomic type sum; char after; _Atomic type pair; }; \
    extern struct shared_##type shared_##type; \
    void *peer_##type(void *);
TYPES(SHARED)

#ifdef PEER

#define THREAD(type, part) \
void *peer_##type(void *arg) { \
    long torn = 0; \
    for (int i = 0; i < TURNS; i++) { \
        type seen = atomic_load(&shared_##type.sum), next; \
        do { next = seen; __real__ next = (part)(__real__ next + 1); __imag__ next = (part)(__imag__ next - 1); } \
        while (!atomic_compare_exchange_weak(&shared_##type.sum, &seen, next)); \
        type pair; __real__ pair = (part)(i % 100); __imag__ pair = (part)(i % 100); \
        type old = atomic_exchange(&shared_##type.pair, pair); \
        torn += __real__ old != __imag__ old; \
        old = atomic_load(&shared_##type.pair); \
        torn += __real__ old != __imag__ old; \
        STORE(&shared_##type.pair, old, memory_order_seq_cst); \
    } \
    return (void *)torn; \
}
TYPES(THREAD)

#else

#define DEFINE(type, part) struct shared_##type shared_##type; \
static _Atomic type first_##type = 3 + 4i; \
static _Atomic type row_##type[3] = {1, 2i, 5 - 1i}; \
static type by_value_##type(_Atomic type z) { z += 1; return z; } \
/* One update of a thread: the sum of both parts. */ \
static void *mine_##type(void *arg) { \
    long torn = 0; \
    type step; __real__ step = 1; __imag__ step = (part)-1; \
    for (int i = 0; i < TURNS; i++) { \
        UPDATE(shared_##type.sum, step, type); \
        type pair; __real__ pair = (part)(-i % 100); __imag__ pair = (part)(-i % 100); \
        type old = atomic_exchange(&shared_##type.pair, pair); \
        torn += __real__ old != __imag__ old; \
        old = shared_##type.pair; \
        torn += __real__ old != __imag__ old; \
        STORE(&shared_##type.pair, old, memory_order_seq_cst); \
    } \
    return (void *)torn; \
}
/* `+=` of clang reads and writes in two operations. */
#ifdef __RYVEX__
#define UPDATE(object, step, type) ((object) += (step))
#else
#define UPDATE(object, step, type) do { type seen_ = (object); \
    while (!atomic_compare_exchange_weak(&(object), &seen_, seen_ + (step))) ; } while (0)
#endif
TYPES(DEFINE)

static void show(const char *what, cdouble z) {
    printf("  %s %g %g\n", what, creal(z), cimag(z));
}

static int calls;
static int once(void) { return ++calls; }

/* An object that is not _Atomic, by the generic builtins: by libatomic when
   it is aligned to less than its size. */
#ifdef ALONE
#define PLAIN(type)
#else
#define PLAIN(type) \
    type other = 4 + 4i, value = 5, result; \
    __atomic_load(&other, &result, 5); show("load", result); \
    __atomic_exchange(&other, &value, &result, 5); show("exchange", result); show("now", other); \
    value = 1 - 1i; \
    printf("  cas %d", __atomic_compare_exchange(&other, &result, &value, 0, 5, 5)); show("seen", result); \
    printf("  cas %d", __atomic_compare_exchange(&other, &result, &value, 0, 5, 5)); show("now", other); \
    GENERIC_STORE(&other, &result); show("store", other);
#endif

#define CHECK(type, part) \
static void check_##type(void) { \
    printf(#type " %d %d %d %d\n", (int)sizeof(_Atomic type), (int)_Alignof(_Atomic type), \
        (int)offsetof(struct shared_##type, sum), (int)sizeof(struct shared_##type)); \
    show("static", first_##type); \
    for (int i = 0; i < 3; i++) show("row", row_##type[i]); \
    _Atomic type here = 7 - 2i; \
    type plain = 2 + 1i, seen; \
    show("local", here); \
    show("assigned", here = plain); \
    show("chain", first_##type = here = 6 + 3i); \
    show("+=", here += plain); \
    show("-=", here -= 1); \
    show("*=", here *= plain); \
    show("/=", here /= 5 + 0i); \
    show("/= real", here /= 2); \
    show("mixed", here += 1.5 + 2.5i); \
    show("after", here); \
    show("++", ++here); show("now", here); \
    show("--", --here); show("now", here); \
    show("post ++", here++); show("now", here); \
    show("post --", here--); show("now", here); \
    row_##type[once() % 3] += plain; \
    printf("  calls %d\n", calls); \
    show("row", row_##type[calls % 3]); \
    show("exchange", atomic_exchange(&here, plain)); \
    show("now", here); \
    printf("  equal %d %d %d %d\n", here == plain, here != plain, here == 2, here == first_##type); \
    seen = 9; \
    printf("  cas %d", atomic_compare_exchange_strong(&here, &seen, 1i)); \
    show("seen", seen); \
    printf("  cas %d", atomic_compare_exchange_strong(&here, &seen, 1i)); \
    show("now", here); \
    atomic_init(&here, 8 - 8i); \
    show("init", atomic_load_explicit(&here, memory_order_acquire)); \
    STORE(&here, 1 - 8i, memory_order_release); \
    show("store", here); \
    show("by value", by_value_##type(here)); \
    seen = here; \
    show("parts", __real__ seen - __imag__ seen); \
    show("computed", here * 2 + ~plain - here); \
    _Atomic type *p = &row_##type[1]; \
    *p++ = 3; \
    show("pointer", *p); show("pointer", p[-1]); \
    PLAIN(type) \
}
TYPES(CHECK)

#define THREADS(type, part) do { \
    pthread_t t[4]; \
    long torn = 0; \
    void *r; \
    for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, i % 2 ? peer_##type : mine_##type, 0); \
    for (int i = 0; i < 4; i++) pthread_join(t[i], &r), torn += (long)r; \
    type sum = shared_##type.sum; \
    int right = __real__ sum == (part)(4 * TURNS) && __imag__ sum == (part)(-4 * TURNS); \
    printf(#type ": sum %d, halved %ld\n", right, torn); \
} while (0);

/* Read by an instruction that writes, on AArch64 and on Windows. (The program
   of clang stops there on AArch64: it has the number in read-only memory.) */
#if defined(__aarch64__) && !defined(__RYVEX__)
#define FIXED
#else
#define FIXED const
#endif
static FIXED _Atomic cdouble fixed = 1 + 2i;
FIXED struct { char before; _Atomic cdouble z[2]; } fixed_in = {1, {3, 4 - 5i}};

int main(void) {
    show("const", fixed);
    show("const", fixed_in.z[calls]);
    show("const", fixed_in.z[calls + 1]);
#define RUN(type, part) check_##type();
    TYPES(RUN)
    /* A real object and a _Complex operand: the real part is kept. */
    _Atomic double x = 2;
    _Atomic int n = 7;
    _Atomic _Bool b = 1;
    x += 1.5 + 9i;
    x *= 2 + 1i;
    n -= 2 + 3i;
    b *= 0 + 3i;
    printf("%g %d %d\n", (double)x, (int)n, (int)b);
    _Bool plain = 1;
    plain *= 0 + 3i;
    printf("%d", plain);
    plain -= 1i;
    printf(" %d", plain);
    plain -= 1;
    plain += 0i;
    printf(" %d\n", plain);
#ifndef ALONE
    TYPES(THREADS)
#endif
    return 0;
}
#endif
