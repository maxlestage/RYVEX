#ifndef __RYVEX_INTRIN_H
#define __RYVEX_INTRIN_H

/* The functions of the compiler of Windows that programs use: those of the
   vectors and of the bits are known to RYVEX, the atomic ones are written
   with its own. */

#include <immintrin.h>

typedef int __ryvex_windows_functions;

#define _ReturnAddress() __builtin_return_address(0)
#define _AddressOfReturnAddress() ((void *)((char *)__builtin_frame_address(0) + 8))
#define __assume(x) __builtin_assume(x)
#define __noop(...) ((void)0)

/* Those of 8 and 16 bits return `char` and `short`, those of 32 `long`. */
#define _InterlockedExchange8(p, v) __atomic_exchange_n((char volatile *)(p), (char)(v), 5)
#define _InterlockedExchange16(p, v) __atomic_exchange_n((short volatile *)(p), (short)(v), 5)
#define _InterlockedExchange(p, v) __atomic_exchange_n((long volatile *)(p), (long)(v), 5)
#define _InterlockedExchange64(p, v) __atomic_exchange_n((long long volatile *)(p), (long long)(v), 5)
#define _InterlockedExchangePointer(p, v) __atomic_exchange_n((void *volatile *)(p), (void *)(v), 5)

#define _InterlockedCompareExchange8(p, v, old) \
    __sync_val_compare_and_swap((char volatile *)(p), (char)(old), (char)(v))
#define _InterlockedCompareExchange16(p, v, old) \
    __sync_val_compare_and_swap((short volatile *)(p), (short)(old), (short)(v))
#define _InterlockedCompareExchange(p, v, old) \
    __sync_val_compare_and_swap((long volatile *)(p), (long)(old), (long)(v))
#define _InterlockedCompareExchange64(p, v, old) \
    __sync_val_compare_and_swap((long long volatile *)(p), (long long)(old), (long long)(v))
#define _InterlockedCompareExchangePointer(p, v, old) \
    __sync_val_compare_and_swap((void *volatile *)(p), (void *)(old), (void *)(v))

#define _InterlockedExchangeAdd8(p, v) __sync_fetch_and_add((char volatile *)(p), (char)(v))
#define _InterlockedExchangeAdd16(p, v) __sync_fetch_and_add((short volatile *)(p), (short)(v))
#define _InterlockedExchangeAdd(p, v) __sync_fetch_and_add((long volatile *)(p), (long)(v))
#define _InterlockedExchangeAdd64(p, v) __sync_fetch_and_add((long long volatile *)(p), (long long)(v))
#define _InterlockedExchangeSub8(p, v) __sync_fetch_and_sub((char volatile *)(p), (char)(v))
#define _InterlockedExchangeSub16(p, v) __sync_fetch_and_sub((short volatile *)(p), (short)(v))
#define _InterlockedExchangeSub(p, v) __sync_fetch_and_sub((long volatile *)(p), (long)(v))
#define _InterlockedExchangeSub64(p, v) __sync_fetch_and_sub((long long volatile *)(p), (long long)(v))
#define _InterlockedIncrement16(p) __sync_add_and_fetch((short volatile *)(p), 1)
#define _InterlockedIncrement(p) __sync_add_and_fetch((long volatile *)(p), 1)
#define _InterlockedIncrement64(p) __sync_add_and_fetch((long long volatile *)(p), 1)
#define _InterlockedDecrement16(p) __sync_sub_and_fetch((short volatile *)(p), 1)
#define _InterlockedDecrement(p) __sync_sub_and_fetch((long volatile *)(p), 1)
#define _InterlockedDecrement64(p) __sync_sub_and_fetch((long long volatile *)(p), 1)
#define _InterlockedAnd8(p, v) __sync_fetch_and_and((char volatile *)(p), (char)(v))
#define _InterlockedAnd16(p, v) __sync_fetch_and_and((short volatile *)(p), (short)(v))
#define _InterlockedAnd(p, v) __sync_fetch_and_and((long volatile *)(p), (long)(v))
#define _InterlockedAnd64(p, v) __sync_fetch_and_and((long long volatile *)(p), (long long)(v))
#define _InterlockedOr8(p, v) __sync_fetch_and_or((char volatile *)(p), (char)(v))
#define _InterlockedOr16(p, v) __sync_fetch_and_or((short volatile *)(p), (short)(v))
#define _InterlockedOr(p, v) __sync_fetch_and_or((long volatile *)(p), (long)(v))
#define _InterlockedOr64(p, v) __sync_fetch_and_or((long long volatile *)(p), (long long)(v))
#define _InterlockedXor8(p, v) __sync_fetch_and_xor((char volatile *)(p), (char)(v))
#define _InterlockedXor16(p, v) __sync_fetch_and_xor((short volatile *)(p), (short)(v))
#define _InterlockedXor(p, v) __sync_fetch_and_xor((long volatile *)(p), (long)(v))
#define _InterlockedXor64(p, v) __sync_fetch_and_xor((long long volatile *)(p), (long long)(v))

/* A bit of memory, which may be outside the integer the address is of, as
   it was; and set, cleared or turned over. */
static __inline unsigned char _bittest(long const *__p, long __n) {
    return (unsigned char)((__p[__n >> 5] >> (__n & 31)) & 1);
}
static __inline unsigned char _bittestandset(long *__p, long __n) {
    unsigned char __old = _bittest(__p, __n);
    __p[__n >> 5] = (long)((unsigned long)__p[__n >> 5] | 1ul << (__n & 31));
    return __old;
}
static __inline unsigned char _bittestandreset(long *__p, long __n) {
    unsigned char __old = _bittest(__p, __n);
    __p[__n >> 5] = (long)((unsigned long)__p[__n >> 5] & ~(1ul << (__n & 31)));
    return __old;
}
static __inline unsigned char _bittestandcomplement(long *__p, long __n) {
    unsigned char __old = _bittest(__p, __n);
    __p[__n >> 5] = (long)((unsigned long)__p[__n >> 5] ^ 1ul << (__n & 31));
    return __old;
}
static __inline unsigned char _bittest64(long long const *__p, long long __n) {
    return (unsigned char)((__p[__n >> 6] >> (__n & 63)) & 1);
}
static __inline unsigned char _bittestandset64(long long *__p, long long __n) {
    unsigned char __old = _bittest64(__p, __n);
    __p[__n >> 6] = (long long)((unsigned long long)__p[__n >> 6] | 1ull << (__n & 63));
    return __old;
}
static __inline unsigned char _bittestandreset64(long long *__p, long long __n) {
    unsigned char __old = _bittest64(__p, __n);
    __p[__n >> 6] = (long long)((unsigned long long)__p[__n >> 6] & ~(1ull << (__n & 63)));
    return __old;
}
static __inline unsigned char _bittestandcomplement64(long long *__p, long long __n) {
    unsigned char __old = _bittest64(__p, __n);
    __p[__n >> 6] = (long long)((unsigned long long)__p[__n >> 6] ^ 1ull << (__n & 63));
    return __old;
}
static __inline unsigned char _interlockedbittestandset(long volatile *__p, long __n) {
    long __bit = (long)(1ul << (__n & 31));
    return (unsigned char)((_InterlockedOr(__p + (__n >> 5), __bit) & __bit) != 0);
}
static __inline unsigned char _interlockedbittestandreset(long volatile *__p, long __n) {
    long __bit = (long)(1ul << (__n & 31));
    return (unsigned char)((_InterlockedAnd(__p + (__n >> 5), ~__bit) & __bit) != 0);
}

#endif
