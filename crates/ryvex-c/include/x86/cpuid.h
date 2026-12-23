#ifndef __RYVEX_CPUID_H
#define __RYVEX_CPUID_H

/* What the processor says of itself: the instruction cpuid, and the bits of
   its answers that programs look at. */

/* Leaf 1, ecx. */
#define bit_SSE3 (1 << 0)
#define bit_PCLMUL (1 << 1)
#define bit_PCLMULQDQ bit_PCLMUL
#define bit_SSSE3 (1 << 9)
#define bit_FMA (1 << 12)
#define bit_CMPXCHG16B (1 << 13)
#define bit_SSE4_1 (1 << 19)
#define bit_SSE41 bit_SSE4_1
#define bit_SSE4_2 (1 << 20)
#define bit_SSE42 bit_SSE4_2
#define bit_MOVBE (1 << 22)
#define bit_POPCNT (1 << 23)
#define bit_AES (1 << 25)
#define bit_AESNI bit_AES
#define bit_XSAVE (1 << 26)
#define bit_OSXSAVE (1 << 27)
#define bit_AVX (1 << 28)
#define bit_F16C (1 << 29)
#define bit_RDRND (1 << 30)
#define bit_RDRAND bit_RDRND

/* Leaf 1, edx. */
#define bit_TSC (1 << 4)
#define bit_CMPXCHG8B (1 << 8)
#define bit_CX8 bit_CMPXCHG8B
#define bit_CMOV (1 << 15)
#define bit_MMX (1 << 23)
#define bit_FXSAVE (1 << 24)
#define bit_FXSR bit_FXSAVE
#define bit_SSE (1 << 25)
#define bit_SSE2 (1 << 26)

/* Leaf 7, ebx. */
#define bit_FSGSBASE (1 << 0)
#define bit_BMI (1 << 3)
#define bit_AVX2 (1 << 5)
#define bit_BMI2 (1 << 8)
#define bit_ENH_MOVSB (1 << 9)
#define bit_AVX512F (1 << 16)
#define bit_AVX512DQ (1 << 17)
#define bit_RDSEED (1 << 18)
#define bit_ADX (1 << 19)
#define bit_AVX512IFMA (1 << 21)
#define bit_CLFLUSHOPT (1 << 23)
#define bit_CLWB (1 << 24)
#define bit_AVX512CD (1 << 28)
#define bit_SHA (1 << 29)
#define bit_AVX512BW (1 << 30)
#define bit_AVX512VL (1u << 31)

/* Leaf 7, ecx. */
#define bit_AVX512VBMI (1 << 1)
#define bit_AVX512VBMI2 (1 << 6)
#define bit_GFNI (1 << 8)
#define bit_VAES (1 << 9)
#define bit_VPCLMULQDQ (1 << 10)
#define bit_AVX512VNNI (1 << 11)
#define bit_AVX512BITALG (1 << 12)
#define bit_AVX512VPOPCNTDQ (1 << 14)

/* Leaf 0x80000001, ecx and edx. */
#define bit_LAHF_LM (1 << 0)
#define bit_ABM (1 << 5)
#define bit_LZCNT bit_ABM
#define bit_SSE4a (1 << 6)
#define bit_PRFCHW (1 << 8)
#define bit_XOP (1 << 11)
#define bit_FMA4 (1 << 16)
#define bit_TBM (1 << 21)
#define bit_LM (1 << 29)

#define __cpuid(leaf, a, b, c, d) __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "0"(leaf))
#define __cpuid_count(leaf, count, a, b, c, d) \
    __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "0"(leaf), "2"(count))

/* The highest leaf of the range of `__leaf` (0 or 0x80000000), and in
   `*__signature` what the processor signs with. */
static __inline unsigned int __get_cpuid_max(unsigned int __leaf, unsigned int *__signature) {
    unsigned int __a, __b, __c, __d;
    __cpuid(__leaf, __a, __b, __c, __d);
    if (__signature) *__signature = __b;
    return __a;
}

/* What the processor answers for a leaf: 0 if it has none. */
static __inline int __get_cpuid(unsigned int __leaf, unsigned int *__a, unsigned int *__b, unsigned int *__c,
                                unsigned int *__d) {
    unsigned int __max = __get_cpuid_max(__leaf & 0x80000000u, 0);
    if (__max == 0 || __max < __leaf) return 0;
    __cpuid(__leaf, *__a, *__b, *__c, *__d);
    return 1;
}

static __inline int __get_cpuid_count(unsigned int __leaf, unsigned int __count, unsigned int *__a, unsigned int *__b,
                                      unsigned int *__c, unsigned int *__d) {
    unsigned int __max = __get_cpuid_max(__leaf & 0x80000000u, 0);
    if (__max == 0 || __max < __leaf) return 0;
    __cpuid_count(__leaf, __count, *__a, *__b, *__c, *__d);
    return 1;
}

#endif
