/* Atomic operations of clang and of C23: compound assignments, ++ and --
   on floats, and of integers by floats; `typeof_unqual`, which takes
   `_Atomic` off a type; the functions of <stdatomic.h> on pointers, which
   GCC moves by bytes; the builtins __c11_atomic_..., the updates of
   floats, the minimum and the maximum. */
#if !defined(__GCC_HAVE_SYNC_COMPARE_AND_SWAP_8) || defined(__ARM_ARCH) && __ARM_ARCH < 7
/* No atomic `double`: RISC-V 32, ARM before ARMv7. */
int main(void) { return 0; }
#else
#include <stdatomic.h>
#include <stdio.h>

static _Atomic double total = 1.5;
static _Atomic float ratio = 0.25f;
static _Atomic int count = 9;

struct point {
    _Atomic(double) x;
    _Atomic float y;
};

static void floats(void) {
    double was = total++;
    printf("%g %g\n", was, total);
    printf("%g %g\n", --total, total--);
    total += 10;
    total -= 0.25;
    total *= 3;
    total /= 2;
    printf("%g\n", total);
    ratio += 1e-3;
    ratio *= 16;
    printf("%.9g %.9g\n", ratio++, ++ratio);
    count *= 1.5;
    printf("%d\n", count);
    count += 0.75;
    printf("%d\n", count);
    count -= 2;
    printf("%d\n", count);
    struct point p = {1, 2};
    struct point *q = &p;
    q->x += q->y;
    q->y -= 0.5f;
    printf("%g %g\n", q->x, (double)p.y);
}

static void types(void) {
    int value = count;
    typeof(count) same = 3;
    typeof_unqual(count) plain = 4;
    static_assert(_Generic(&same, _Atomic int *: 1, default: 0));
    static_assert(_Generic(&plain, int *: 1, default: 0));
    static_assert(_Generic(&count, int *: 0, _Atomic(int) *: 1));
    static_assert(ATOMIC_INT_LOCK_FREE == 2 && __atomic_always_lock_free(sizeof(int), nullptr));
    static_assert(ATOMIC_CHAR8_T_LOCK_FREE == ATOMIC_CHAR_LOCK_FREE);
    static_assert(_Generic((atomic_char8_t *)0, _Atomic unsigned char *: 1, default: 0));
    atomic_char8_t letter = u8'a';
    letter++;
    printf("%d %d\n", value + same + plain, letter);
}

static void builtins(void) {
    double d = 2;
    signed char c = -5;
    unsigned char u = 200;
    int cells[4] = {1, 2, 3, 4};
    _Atomic(int *) p = cells;
    int seen = 0;
    printf("%g %g\n", __atomic_fetch_add(&d, 0.5, __ATOMIC_SEQ_CST), __atomic_load_n((long *)&d, 0) ? d : 0);
    printf("%g\n", __c11_atomic_fetch_sub(&total, 1.0, __ATOMIC_RELAXED));
    printf("%d %d\n", __atomic_fetch_min(&c, -7, 5), __atomic_max_fetch(&c, 3, 5));
    printf("%d %d\n", __atomic_fetch_max(&u, 100, 5), __atomic_min_fetch(&u, 100, 5));
    __c11_atomic_init(&count, 50);
    printf("%d %d\n", __c11_atomic_fetch_min(&count, 60, 5), __c11_atomic_fetch_max(&count, 60, 5));
    printf("%d\n", __c11_atomic_fetch_nand(&count, 12, 5));
    printf("%d\n", __c11_atomic_load(&count, 5));
    printf("%d\n", *__c11_atomic_fetch_add(&p, 2, 5) * 10 + *p);
    printf("%d\n", (int)(atomic_fetch_sub(&p, 1) - cells) * 10 + (int)(p - cells));
    printf("%d\n", __c11_atomic_compare_exchange_strong(&count, &seen, 1, 5, 0));
    while (!__c11_atomic_compare_exchange_weak(&count, &seen, seen + 1, 5, 0)) {}
    printf("%d %d\n", seen, count);
    printf("%d\n", __c11_atomic_exchange(&count, 8, 5) - __c11_atomic_load(&count, 5));
    printf("%d\n", __c11_atomic_is_lock_free(sizeof(long)));
}

int main(void) {
    floats();
    types();
    builtins();
    return 0;
}
#endif
