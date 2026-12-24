/* What programs for AArch64 do with <arm_neon.h> and <arm_acle.h>, each
   part compared with the same in plain C. It prints the number of the parts
   that differ. */
#include <arm_acle.h>
#include <arm_neon.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if !defined(__ARM_NEON) || !defined(__ARM_FEATURE_CRC32) || __ARM_ARCH != 8
#error the macros
#endif
#if defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_DOTPROD)
#error the macros of what is not enabled
#endif

static int bad;
static void check(int good, const char *what) {
    if (!good) bad++, printf("%s\n", what);
}

/* Initializers, of the file and of a function, and the lanes. */
static const uint8x16_t order = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
static const float32x4_t scale = {0.5f, 1, 2, 4};
static const int16x4x2_t table = {{{1, 2, 3, 4}, {5, 6, 7, 8}}};
static const poly64x2_t poly = {0x87, 1};

static void lanes(void) {
    int32x4_t a = {1, 2, 3, 4};
    a = vsetq_lane_s32(vgetq_lane_s32(a, 3) * 10, a, 0);
    a[1] += vget_lane_s16(table.val[1], 2);
    check(a[0] == 40 && a[1] == 9 && a[2] == 3 && a[3] == 4, "lanes");
    float32x2_t f = vget_high_f32(vmulq_n_f32(scale, 3));
    check(vget_lane_f32(f, 0) == 6 && vget_lane_f32(f, 1) == 12, "lanes of floats");
    check(vgetq_lane_p64(poly, 0) == 0x87 && vgetq_lane_p64(poly, 1) == 1, "lanes of polynomials");
    float64x1_t one = {2.5}, two = vdup_n_f64(4);
    check(vget_lane_f64(vmul_f64(one, two), 0) == 10, "one lane");
    int8x8_t bytes = vcreate_s8(0x0807060504030201);
    check(vget_lane_s8(vrev64_s8(bytes), 0) == 8 && vaddv_s8(bytes) == 36, "bytes");
}

/* Structures of vectors: members, copies, arguments and results. */
static __attribute__((noinline)) uint8x16x3_t turn(uint8x16x3_t v, uint8x16x2_t add) {
    uint8x16x3_t r = v;
    r.val[0] = vaddq_u8(v.val[2], add.val[0]);
    r.val[2] = vaddq_u8(v.val[0], add.val[1]);
    return r;
}

static __attribute__((noinline)) int32x2x4_t fold(int k, int32x2x4_t a, float64x2_t b, int32x2_t c) {
    for (int i = 0; i < 4; i++) a.val[i] = vmla_n_s32(c, a.val[i], k + i);
    a.val[3] = vadd_s32(a.val[3], vmovn_s64(vcvtq_s64_f64(b)));
    return a;
}

static void structures(void) {
    uint8_t in[48], out[48];
    int good = 1;
    for (int i = 0; i < 48; i++) in[i] = (uint8_t)(i * 7);
    uint8x16x2_t add = {{vdupq_n_u8(1), vdupq_n_u8(2)}};
    vst3q_u8(out, turn(vld3q_u8(in), add));
    for (int i = 0; i < 48; i += 3)
        good &= out[i] == (uint8_t)(in[i + 2] + 1) && out[i + 1] == in[i + 1] && out[i + 2] == (uint8_t)(in[i] + 2);
    check(good, "structures");
    int32x2x4_t four;
    for (int i = 0; i < 4; i++) four.val[i] = vset_lane_s32(i, vdup_n_s32(i + 10), 1);
    float64x2_t b = {100, 200};
    four = fold(3, four, b, vdup_n_s32(1));
    int32_t r[8];
    memcpy(r, &four, sizeof r);
    good = r[6] == 1 + 13 * 6 + 100 && r[7] == 1 + 3 * 6 + 200;
    for (int i = 0; i < 3; i++) good &= r[2 * i] == 1 + (10 + i) * (3 + i) && r[2 * i + 1] == 1 + i * (3 + i);
    check(good, "structures of four");
}

/* Loops of programs. */
static size_t length(const char *s) {
    const uint8_t *p = (const uint8_t *)((uintptr_t)s & ~(uintptr_t)15);
    uint64_t skip = ((uintptr_t)s & 15) * 4;
    for (size_t n = 0;; n += 16) {
        uint8x16_t zero = vceqq_u8(vld1q_u8(p + n), vdupq_n_u8(0));
        uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(zero), 4)), 0);
        if (n == 0) mask = mask >> skip << skip;
        if (mask) return (size_t)(p + n - (const uint8_t *)s) + (size_t)__builtin_ctzll(mask) / 4;
    }
}

static float product(const float *a, const float *b, int n) {
    float32x4_t sum = vdupq_n_f32(0);
    int i = 0;
    for (; i + 4 <= n; i += 4) sum = vfmaq_f32(sum, vld1q_f32(a + i), vld1q_f32(b + i));
    float r = vaddvq_f32(sum);
    for (; i < n; i++) r += a[i] * b[i];
    return r;
}

static void multiply(float *out, const float *a, const float *b) {
    float32x4x4_t m = {{vld1q_f32(a), vld1q_f32(a + 4), vld1q_f32(a + 8), vld1q_f32(a + 12)}};
    for (int i = 0; i < 4; i++) {
        float32x4_t row = vld1q_f32(b + 4 * i), r = vmulq_laneq_f32(m.val[0], row, 0);
        r = vfmaq_laneq_f32(r, m.val[1], row, 1);
        r = vfmaq_laneq_f32(r, m.val[2], row, 2);
        vst1q_f32(out + 4 * i, vfmaq_laneq_f32(r, m.val[3], row, 3));
    }
}

static uint32_t adler(const uint8_t *p, int n) {
    uint32_t a = 1, b = 0;
    static const uint16_t weights[16] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    for (; n >= 16; n -= 16, p += 16) {
        uint8x16_t v = vld1q_u8(p);
        uint32x4_t s = vmull_u16(vget_low_u16(vmovl_u8(vget_low_u8(v))), vld1_u16(weights));
        s = vmlal_high_u16(s, vmovl_u8(vget_low_u8(v)), vld1q_u16(weights));
        s = vmlal_u16(s, vget_low_u16(vmovl_high_u8(v)), vld1_u16(weights + 8));
        s = vmlal_high_u16(s, vmovl_high_u8(v), vld1q_u16(weights + 8));
        b = (b + 16 * a + vaddvq_u32(s)) % 65521;
        a = (a + vaddlvq_u8(v)) % 65521;
    }
    return b << 16 | a;
}

static void loops(void) {
    static _Alignas(16) char text[80] = "0123456789a word of a length that no one register holds, nor two";
    int good = 1;
    for (int i = 0; i < 60; i++) good &= length(text + i) == strlen(text + i);
    check(good, "length");
    float a[19], b[19], sum = 0;
    for (int i = 0; i < 19; i++) a[i] = (float)i, b[i] = (float)(2 * i - 9), sum += a[i] * b[i];
    check(product(a, b, 19) == sum, "product");
    float m[16], n[16], r[16];
    for (int i = 0; i < 16; i++) m[i] = (float)(i * i % 11), n[i] = (float)(i * 5 % 7);
    multiply(r, m, n);
    good = 1;
    for (int i = 0; i < 16; i++) {
        float s = 0;
        for (int k = 0; k < 4; k++) s += m[4 * k + i % 4] * n[i / 4 * 4 + k];
        good &= r[i] == s;
    }
    check(good, "matrices");
    uint8_t bytes[160], back[16];
    uint32_t x = 1, y = 0;
    for (int i = 0; i < 160; i++) bytes[i] = (uint8_t)(i * i + 200), x = (x + bytes[i]) % 65521, y = (y + x) % 65521;
    check(adler(bytes, 160) == (y << 16 | x), "adler");
    vst1q_u8(back, vqtbl1q_u8(vld1q_u8(bytes + 3), order));
    good = 1;
    for (int i = 0; i < 16; i++) good &= back[i] == bytes[3 + 15 - i];
    check(good, "table");
}

/* The operators of vectors with the functions. */
static void operators(void) {
    int16x8_t a = vdupq_n_s16(7), b = a + 1;
    uint16x8_t more = vcgtq_s16(b, a);
    b = vbslq_s16(more, b * a, a);
    check(vaddvq_s16(b) == 8 * 56 && vmaxvq_u16(more) == 0xffff, "operators");
    float64x2_t c = vdupq_n_f64(3);
    c = (c - 1) / vld1q_dup_f64(&(double){4});
    check(vaddvq_f64(c) == 1, "operators of double");
}

/* The vectors of floats of 16 bits: each operation of C on them gives what
   it gives on their elements. */
static const float16x4_t fixed = {0.5f, -1, 65504, 0x1p-24f};
static const float16x8x2_t pairs = {{{1, 2, 3}, {4, 5, 6, 7, 8, 9, 10, 11}}};

static int same(const void *a, float16_t b) {
    float16_t x;
    memcpy(&x, a, 2);
    return x != x && b != b || !memcmp(a, &b, 2);
}

static void halves(void) {
    uint16_t bits[16];
    uint32_t r = 12345;
    int good = 1;
    for (int n = 0; n < 4000; n++) {
        for (int i = 0; i < 16; i++) {
            r = r * 1103515245 + 12345;
            bits[i] = (uint16_t)(r >> 13);
            /* Often of one size, for the roundings. */
            if (n & 1) bits[i] = (uint16_t)((bits[i] & 0x87ff) | 0x3800);
        }
        float16x8_t a, b;
        memcpy(&a, bits, 16), memcpy(&b, bits + 8, 16);
        float16x4_t c = vget_low_f16(a), d = vget_high_f16(b);
        float16x8_t sum = a + b, less = a - b, times = a * b, over = a / b, minus = -a, by = a * 3 - 1;
        float16x4_t low = c + d, turned = -c;
        int16x8_t under = a < b, equal = a == b;
        int16x4_t above = c >= d;
        by += b;
        for (int i = 0; i < 8; i++) {
            float16_t x = a[i], y = b[i], z = x * 3;
            z = z - 1, z = z + y;
            good &= same((char *)&sum + 2 * i, x + y) && same((char *)&less + 2 * i, x - y);
            good &= same((char *)&times + 2 * i, x * y) && same((char *)&over + 2 * i, x / y);
            good &= same((char *)&by + 2 * i, z) && under[i] == -(x < y) && equal[i] == -(x == y);
            good &= vgetq_lane_u16(vreinterpretq_u16_f16(minus), 0) == (bits[0] ^ 0x8000);
        }
        for (int i = 0; i < 4; i++) {
            good &= same((char *)&low + 2 * i, c[i] + d[i]) && above[i] == -(c[i] >= d[i]);
            good &= same((char *)&turned + 2 * i, -c[i]);
        }
        float32x4_t wide = __builtin_convertvector(c, float32x4_t);
        float16x4_t back = __builtin_convertvector(wide * 1.0009765625f, float16x4_t);
        int16x4_t whole = __builtin_convertvector(vbsl_f16(vdup_n_u16(0x3fff), c, d), int16x4_t);
        for (int i = 0; i < 4; i++) {
            float16_t x = c[i];
            uint16_t of = (uint16_t)((bits[i] & 0x3fff) | (bits[12 + i] & 0xc000));
            memcpy(&x, &of, 2);
            good &= same((char *)&back + 2 * i, (float)c[i] * 1.0009765625f);
            if (x > -30000 && x < 30000) good &= whole[i] == (int16_t)x;
        }
    }
    check(good, "operators of floats of 16 bits");
    float16x4_t v = vset_lane_f16(2.5f, fixed, 3);
    v[1] *= 4;
    v[0]++;
    check(v[0] == 1.5f && v[1] == -4 && v[2] == 65504 && vget_lane_f16(v, 3) == 2.5f, "lanes of 16 bits");
    check(pairs.val[0][2] == 3 && pairs.val[0][3] == 0 && vduph_laneq_f16(pairs.val[1], 7) == 11, "structures of them");
    float32x4_t f = vcvt_f32_f16(fixed);
    check(f[3] == 0x1p-24f && vcvt_high_f16_f32(v, f)[4] == 0.5f && sizeof(float16x4x3_t) == 24, "conversions of them");
    const float16_t many[3] = {1, 2, 3};
    float16x8x3_t all = vld3q_dup_f16(many);
    check(all.val[2][5] == 3 && vcreate_f16(0x3c00c00000004000)[2] == -2, "loads of them");
    v = vdup_n_f16(65519), v = v + (float16_t)0;
    check(v[2] == 65504, "one rounded");
}

static uint32_t crc(uint32_t c, const unsigned char *p, int n, uint32_t poly) {
    for (; n--; p++)
        for (int k = 0; k < 8; k++) c = c >> 1 ^ (-((c ^ *p >> k) & 1) & poly);
    return c;
}

/* The integers of <arm_acle.h>. */
static void integers(void) {
    static const uint64_t values[] = {0, 1, ~0ull, 0x8000000000000000, 0x7fffffff, 0x80000000, 0xffffffff, 0x0123456789abcdef, 0xf0e1d2c3b4a59687, 0xffff8001};
    int good = 1;
    for (unsigned i = 0; i < sizeof values / sizeof *values; i++) {
        uint64_t x = values[i], turned = 0;
        uint32_t w = (uint32_t)x, half = 0;
        unsigned top = 0, same = 0;
        while (top < 64 && !(x >> (63 - top) & 1)) top++;
        while (same < 63 && (x >> 63) == (x >> (62 - same) & 1)) same++;
        for (int k = 0; k < 64; k++) turned |= (x >> k & 1) << (63 - k);
        for (int k = 0; k < 32; k++) half |= (w >> k & 1) << (31 - k);
        good &= __clzll(x) == top && __clz(w) == (w ? (unsigned)__builtin_clz(w) : 32) && __clsll(x) == same;
        good &= __cls(w) == (unsigned)__builtin_clrsb((int)w) && __rbitll(x) == turned && __rbit(w) == half;
        good &= __revll(x) == __builtin_bswap64(x) && __rev(w) == __builtin_bswap32(w);
        good &= __rev16(w) == ((w >> 8 & 0xff00ff) | (w & 0xff00ff) << 8) && __revsh((int16_t)w) == (int16_t)__builtin_bswap16((uint16_t)w);
        good &= __ror(w, 0) == w && __ror(w, 8) == (w >> 8 | w << 24) && __rorll(x, 60) == (x >> 60 | x << 4);
        good &= sizeof(long) == 8 ? __clzl((unsigned long)x) == top : __clzl((unsigned long)w) == __clz(w);
    }
    check(good, "integers");
    const char *text = "123456789";
    uint64_t eight;
    memcpy(&eight, text, 8);
    uint32_t c = ~__crc32b(__crc32d(~0u, eight), '9'), d = ~__crc32cb(__crc32cd(~0u, eight), '9');
    check(c == 0xcbf43926 && d == 0xe3069283, "crc of the documents");
    c = crc(5, (const unsigned char *)text, 6, 0xedb88320), d = crc(5, (const unsigned char *)text, 6, 0x82f63b78);
    check(__crc32h(__crc32w(5, (uint32_t)eight), (uint16_t)(eight >> 32)) == c, "crc32");
    check(__crc32ch(__crc32cw(5, (uint32_t)eight), (uint16_t)(eight >> 32)) == d, "crc32c");
}

/* What has no value: they are run. */
static void hints(void) {
    static int data[64];
    __dmb(11);
    __dsb(15);
    __isb(15);
    __nop();
    __yield();
    __sev();
    __sevl();
    __pld(data);
    __pldx(1, 2, 1, data + 3);
    __pli(data);
    data[5] = 1;
    __dmb(10);
    check(data[5] == 1, "barriers");
#ifndef _WIN32
    double x = 2;
    __arm_wsr64("fpcr", __arm_rsr64("fpcr") | 1u << 22);
    float64x2_t up = vdivq_f64(vdupq_n_f64(1), vdupq_n_f64(x + 1));
    __arm_wsr64("fpcr", __arm_rsr64("fpcr") & ~(1ull << 22));
    check(vgetq_lane_f64(up, 0) > 1.0 / 3, "the direction of roundings");
#endif
}

int main(void) {
    lanes();
    structures();
    loops();
    operators();
    halves();
    integers();
    hints();
    printf("%d bad\n", bad);
    return 0;
}
