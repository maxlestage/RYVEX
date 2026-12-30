/* The atomic operations in place: each size, the bits above the result, the
   weaker orders, and what lives across them in registers. */
#include <stdio.h>

/* Before ARMv7, clang calls functions that bionic does not have. */
#if defined __STDC_NO_ATOMICS__ || defined __ARM_ARCH && __ARM_ARCH < 7
int main(void) { return puts("atomic orders: right") < 0; }
#else
#include <stdatomic.h>

#define CHECK(x) do { if (!(x)) { printf("line %d\n", __LINE__); bad = 1; } } while (0)

static int bad;

#define SIZES(T, NAME, WIDE)                                                                       \
    static WIDE __attribute__((noinline)) add_##NAME(_Atomic T *p, WIDE x) {                       \
        return atomic_fetch_add(p, (T)x);                                                          \
    }                                                                                              \
    static WIDE __attribute__((noinline)) swap_##NAME(_Atomic T *p, WIDE x) {                      \
        return atomic_exchange_explicit(p, (T)x, memory_order_acq_rel);                            \
    }                                                                                              \
    static void __attribute__((noinline)) put_##NAME(_Atomic T *p, WIDE x) {                       \
        atomic_store_explicit(p, (T)x, memory_order_release);                                      \
    }                                                                                              \
    static int __attribute__((noinline)) cas_##NAME(_Atomic T *p, T *e, WIDE x) {                  \
        return atomic_compare_exchange_strong(p, e, (T)x);                                         \
    }                                                                                              \
    static void __attribute__((noinline)) drop_##NAME(_Atomic T *p) { atomic_fetch_sub(p, 1); }    \
    static void __attribute__((noinline)) test_##NAME(void) {                                      \
        struct { T before; _Atomic T x; T after; } s = {(T)-1, 0, (T)-1};                          \
        T top = (T)1 << (8 * sizeof(T) - 1), e;                                                    \
        atomic_store(&s.x, (T)-2);                                                                 \
        CHECK(add_##NAME(&s.x, sizeof(T) == 8 ? 1 : 0x100000001) == (T)-2);                        \
        CHECK(add_##NAME(&s.x, 1) == (T)-1);                                                       \
        CHECK(atomic_load(&s.x) == 0);                                                             \
        CHECK(swap_##NAME(&s.x, top) == 0);                                                        \
        CHECK(swap_##NAME(&s.x, 5) == top);                                                        \
        put_##NAME(&s.x, 7);                                                                       \
        __atomic_thread_fence(__ATOMIC_RELEASE);                                                   \
        e = 6;                                                                                     \
        CHECK(!cas_##NAME(&s.x, &e, 9) && e == 7 && atomic_load(&s.x) == 7);                       \
        CHECK(cas_##NAME(&s.x, &e, 9) && e == 7);                                                  \
        drop_##NAME(&s.x);                                                                         \
        CHECK(atomic_load_explicit(&s.x, memory_order_relaxed) == 8);                              \
        CHECK(s.before == (T)-1 && s.after == (T)-1);                                              \
    }

SIZES(unsigned char, c, unsigned long long)
SIZES(unsigned short, s, unsigned long long)
SIZES(unsigned, i, unsigned long long)
#if __SIZEOF_POINTER__ == 8
SIZES(unsigned long long, l, unsigned long long)
#endif

/* Many values that live across the operations. */
static long __attribute__((noinline)) across(_Atomic int *p, long a, long b, long c, long d, long e) {
    long x = a * 3, y = b * 5, z = c * 7, w = d ^ e;
    int old = atomic_fetch_add(p, (int)a);
    int seen = old;
    while (!atomic_compare_exchange_weak(p, &seen, seen * 2)) {}
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    return x + 10 * y + 100 * z + 1000 * w + old + seen + a + b + c + d + e;
}

/* A counter of references: the last one out does something. */
struct counted { _Atomic int n; int freed; };
static void __attribute__((noinline)) release(struct counted *c) {
    if (atomic_fetch_sub_explicit(&c->n, 1, memory_order_release) == 1) {
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        c->freed++;
    }
}

int main(void) {
    test_c();
    test_s();
    test_i();
#if __SIZEOF_POINTER__ == 8
    test_l();
#endif
    _Atomic int n = 4;
    CHECK(across(&n, 1, 2, 3, 4, 9) == 3 + 100 + 2100 + 13000 + 4 + 5 + 19 && n == 10);
    struct counted c = {3, 0};
    release(&c);
    release(&c);
    CHECK(c.freed == 0);
    release(&c);
    CHECK(c.freed == 1);
    static int lock = 1;
    CHECK(__sync_lock_test_and_set(&lock, 1) == 1);
    __sync_lock_release(&lock);
    CHECK(lock == 0);
    puts(bad ? "atomic orders: wrong" : "atomic orders: right");
    return bad;
}
#endif
