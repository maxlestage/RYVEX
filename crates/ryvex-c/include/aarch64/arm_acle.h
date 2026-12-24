#ifndef __RYVEX_ARM_ACLE_H
#define __RYVEX_ARM_ACLE_H

/* The functions of the C extensions of Arm that are no vectors: barriers and
   hints, the bits of integers, prefetches, the registers of the system. The
   compiler knows those that need an extension of the processor (the CRC-32,
   __jcvt, the roundings of ARMv8.5), which the last type tells it. */

#include <stdint.h>

#define __RYVEX_ACLE static __inline__ __attribute__((__always_inline__, __unused__))

/* The kind of a barrier is a constant from 0 to 15. */
#define __dmb(kind) __asm__ __volatile__("dmb %0" : : "i"(kind) : "memory")
#define __dsb(kind) __asm__ __volatile__("dsb %0" : : "i"(kind) : "memory")
#define __isb(kind) __asm__ __volatile__("isb %0" : : "i"(kind) : "memory")

__RYVEX_ACLE void __nop(void) { __asm__ __volatile__("nop"); }
__RYVEX_ACLE void __yield(void) { __asm__ __volatile__("yield"); }
__RYVEX_ACLE void __wfe(void) { __asm__ __volatile__("wfe" : : : "memory"); }
__RYVEX_ACLE void __wfi(void) { __asm__ __volatile__("wfi" : : : "memory"); }
__RYVEX_ACLE void __sev(void) { __asm__ __volatile__("sev" : : : "memory"); }
__RYVEX_ACLE void __sevl(void) { __asm__ __volatile__("sevl" : : : "memory"); }

/* `level` and `keep` are constants: the cache from 0 to 2, 0 to keep the
   data there and 1 for data read once. */
#define __pldx(store, level, keep, address)                                                                  \
    __asm__ __volatile__("prfm %1, %0"                                                                       \
                         : : "Q"(*(const volatile char *)(address)), "i"((store) << 4 | (level) << 1 | (keep)))
#define __plix(level, keep, address)                                                                         \
    __asm__ __volatile__("prfm %1, %0" : : "Q"(*(const volatile char *)(address)), "i"(8 | (level) << 1 | (keep)))
#define __pld(address) __pldx(0, 0, 0, address)
#define __pli(address) __plix(0, 0, address)

/* The number of zeros at the top, of bits equal to the sign below it. */
__RYVEX_ACLE unsigned int __clz(uint32_t __x) { return __x ? (unsigned int)__builtin_clz(__x) : 32; }
__RYVEX_ACLE unsigned int __clzll(uint64_t __x) { return __x ? (unsigned int)__builtin_clzll(__x) : 64; }
__RYVEX_ACLE unsigned int __clzl(unsigned long __x) {
    return sizeof __x == 8 ? __clzll(__x) : __clz((uint32_t)__x);
}
__RYVEX_ACLE unsigned int __cls(uint32_t __x) { return __clz((__x ^ (__x << 1)) | 1); }
__RYVEX_ACLE unsigned int __clsll(uint64_t __x) { return __clzll((__x ^ (__x << 1)) | 1); }
__RYVEX_ACLE unsigned int __clsl(unsigned long __x) {
    return sizeof __x == 8 ? __clsll(__x) : __cls((uint32_t)__x);
}

/* The bits, the bytes, the bytes of each half in the other order. */
__RYVEX_ACLE uint32_t __rbit(uint32_t __x) {
    __asm__("rbit %w0, %w1" : "=r"(__x) : "r"(__x));
    return __x;
}
__RYVEX_ACLE uint64_t __rbitll(uint64_t __x) {
    __asm__("rbit %0, %1" : "=r"(__x) : "r"(__x));
    return __x;
}
__RYVEX_ACLE unsigned long __rbitl(unsigned long __x) {
    return (unsigned long)(sizeof __x == 8 ? __rbitll(__x) : __rbit((uint32_t)__x));
}
__RYVEX_ACLE uint32_t __rev(uint32_t __x) { return __builtin_bswap32(__x); }
__RYVEX_ACLE uint64_t __revll(uint64_t __x) { return __builtin_bswap64(__x); }
__RYVEX_ACLE unsigned long __revl(unsigned long __x) {
    return (unsigned long)(sizeof __x == 8 ? __revll(__x) : __rev((uint32_t)__x));
}
__RYVEX_ACLE uint32_t __rev16(uint32_t __x) { return (__x & 0x00ff00ff) << 8 | (__x >> 8 & 0x00ff00ff); }
__RYVEX_ACLE uint64_t __rev16ll(uint64_t __x) {
    return (__x & 0x00ff00ff00ff00ff) << 8 | (__x >> 8 & 0x00ff00ff00ff00ff);
}
__RYVEX_ACLE unsigned long __rev16l(unsigned long __x) {
    return (unsigned long)(sizeof __x == 8 ? __rev16ll(__x) : __rev16((uint32_t)__x));
}
__RYVEX_ACLE int16_t __revsh(int16_t __x) { return (int16_t)__builtin_bswap16((uint16_t)__x); }
__RYVEX_ACLE uint32_t __ror(uint32_t __x, uint32_t __n) { return __x >> (__n & 31) | __x << (-__n & 31); }
__RYVEX_ACLE uint64_t __rorll(uint64_t __x, uint32_t __n) { return __x >> (__n & 63) | __x << (-__n & 63); }
__RYVEX_ACLE unsigned long __rorl(unsigned long __x, uint32_t __n) {
    return (unsigned long)(sizeof __x == 8 ? __rorll(__x, __n) : __ror((uint32_t)__x, __n));
}

/* A register of the system, by its name in a string. */
#define __arm_rsr64(name)                                      \
    (__extension__({                                           \
        uint64_t __value;                                      \
        __asm__ __volatile__("mrs %0, " name : "=r"(__value)); \
        __value;                                               \
    }))
#define __arm_rsr(name) ((uint32_t)__arm_rsr64(name))
#define __arm_rsrp(name) ((void *)__arm_rsr64(name))
#define __arm_wsr64(name, value) __asm__ __volatile__("msr " name ", %0" : : "r"((uint64_t)(value)))
#define __arm_wsr(name, value) __arm_wsr64(name, (uint32_t)(value))
#define __arm_wsrp(name, value) __arm_wsr64(name, (uintptr_t)(value))

typedef void __ryvex_acle_functions;

#endif
