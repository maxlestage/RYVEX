/* The conversions of one float of 16 bits that clang 21 makes otherwise than
   the documents of Arm: it takes the low 16 bits of the integers of
   vcvth_n_f16_s32, gives 16 of those of vcvth_n_s32_f16, and those of
   vcvth_s16_f16 are cut rather than held in their range. Compared with plain
   C here, for every float of 16 bits. */
#include <arm_fp16.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef __ARM_FEATURE_FP16_SCALAR_ARITHMETIC
#error the macros
#endif

static double whole(double x) { return __builtin_trunc(x); }

/* A number held between two, 0 for a NaN. */
static int64_t within(double x, double low, double high) {
    return x != x ? 0 : (int64_t)(x < low ? low : x > high ? high : x);
}

static int64_t large(double x) {
    return x != x ? 0 : x >= 0x1p63 ? INT64_MAX : x <= -0x1p63 ? INT64_MIN : (int64_t)x;
}

static int same(float16_t a, double b) {
    float16_t c = (float16_t)b;
    return !memcmp(&a, &c, 2);
}

static int from(int i, int64_t l) {
    int good = 1;
    good &= same(vcvth_n_f16_s32(i, 1), (double)i / (1ll << 1)) && same(vcvth_n_f16_u32((uint32_t)i, 1), (double)(uint32_t)i / (1ll << 1));
    good &= same(vcvth_n_f16_s64(l, 1), (double)l / (1ll << 1)) && same(vcvth_n_f16_u64((uint64_t)l, 1), (double)(uint64_t)l / (1ll << 1));
    good &= same(vcvth_n_f16_s32(i, 7), (double)i / (1ll << 7)) && same(vcvth_n_f16_u32((uint32_t)i, 7), (double)(uint32_t)i / (1ll << 7));
    good &= same(vcvth_n_f16_s64(l, 7), (double)l / (1ll << 7)) && same(vcvth_n_f16_u64((uint64_t)l, 7), (double)(uint64_t)l / (1ll << 7));
    good &= same(vcvth_n_f16_s32(i, 16), (double)i / (1ll << 16)) && same(vcvth_n_f16_u32((uint32_t)i, 16), (double)(uint32_t)i / (1ll << 16));
    good &= same(vcvth_n_f16_s64(l, 16), (double)l / (1ll << 16)) && same(vcvth_n_f16_u64((uint64_t)l, 16), (double)(uint64_t)l / (1ll << 16));
    return good;
}

int main(void) {
    int good = 1;
    for (int i = 0; i < 0x10000; i++) {
        uint16_t bits = (uint16_t)i;
        float16_t x;
        memcpy(&x, &bits, 2);
        double d = x, even = __builtin_roundeven(d);
        good &= vcvth_s16_f16(x) == within(whole(d), -32768, 32767);
        good &= vcvtah_s16_f16(x) == within(__builtin_round(d), -32768, 32767);
        good &= vcvtmh_s16_f16(x) == within(__builtin_floor(d), -32768, 32767);
        good &= vcvtnh_s16_f16(x) == within(even, -32768, 32767);
        good &= vcvtph_s16_f16(x) == within(__builtin_ceil(d), -32768, 32767);
        good &= vcvth_n_s32_f16(x, 1) == within(whole(x * (1 << 1)), INT32_MIN, INT32_MAX);
        good &= vcvth_n_u32_f16(x, 1) == within(whole(x * (1 << 1)), 0, UINT32_MAX);
        good &= vcvth_n_s64_f16(x, 1) == large(whole(x * (double)(1 << 1)));
        good &= vcvth_n_u64_f16(x, 1) == (x > 0 ? (x > 65504 ? UINT64_MAX : (uint64_t)(x * (double)(1 << 1))) : 0);
        good &= vcvth_n_s32_f16(x, 9) == within(whole(x * (1 << 9)), INT32_MIN, INT32_MAX);
        good &= vcvth_n_u32_f16(x, 9) == within(whole(x * (1 << 9)), 0, UINT32_MAX);
        good &= vcvth_n_s64_f16(x, 9) == large(whole(x * (double)(1 << 9)));
        good &= vcvth_n_u64_f16(x, 9) == (x > 0 ? (x > 65504 ? UINT64_MAX : (uint64_t)(x * (double)(1 << 9))) : 0);
        good &= vcvth_n_s32_f16(x, 16) == within(whole(x * (1 << 16)), INT32_MIN, INT32_MAX);
        good &= vcvth_n_u32_f16(x, 16) == within(whole(x * (1 << 16)), 0, UINT32_MAX);
        good &= vcvth_n_s64_f16(x, 16) == large(whole(x * (double)(1 << 16)));
        good &= vcvth_n_u64_f16(x, 16) == (x > 0 ? (x > 65504 ? UINT64_MAX : (uint64_t)(x * (double)(1 << 16))) : 0);
        if (!good) return printf("%04x\n", i), 1;
    }
    uint64_t r = 88172645463325252ull;
    for (int i = 0; i < 20000; i++) {
        r ^= r << 13, r ^= r >> 7, r ^= r << 17;
        /* Of every size, and of few enough bits for a double. */
        int64_t l = (int64_t)(r & ~0ull << 12) >> (i % 48 + 11);
        if (!from((int)(r >> 32) >> i % 31, l)) return printf("%lld\n", (long long)l), 1;
    }
    puts("good");
    return 0;
}
