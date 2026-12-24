/* How the vectors of NEON cross calls: the functions with -DCALLED, main
   with -DCALLS, each part by RYVEX or by clang. */
#include <arm_neon.h>
#include <stdarg.h>

typedef struct { int8x16_t a; int x; } mixed;
typedef struct { float32x4_t a; float32x4_t b[2]; } nested;
typedef union { int32x4_t i; float32x4_t f; } either;

int8x16_t whole(int8x16_t a, int i, int8x16_t b);
float32x4_t many(double x, float32x4_t a, float y, float32x4_t b, int32x2_t c, float64x2_t e, float32x4_t g, float32x4_t h,
                 float32x4_t i, int z, float32x4_t j, double k, float32x4_t l);
int8x16x2_t two(int8x16x2_t a, int8x16_t b);
float32x4x3_t three(float32x4x3_t a, float32x4_t b, float32x4x3_t c, float32x4_t d, double x);
float64x2x4_t four(int i, float64x2x4_t a, float64x2x4_t b, float64x2_t c);
float64x2x4_t past(float32x4_t a, float64x2x4_t b, int32x2x4_t c, float64x2_t d, long long l, int m, int n, int o, int p,
                   int q, int r, char s, char t, uint8x16_t u);
int32x2x2_t halves(int32x2x2_t a, int32x2x4_t b, int32x2x4_t c);
int32x2x4_t one(float64x1_t a, int32x2_t b, int32x2x4_t c, poly64x1_t d);
mixed mix(mixed a, int8x16_t b);
float16x8_t small(float16x4_t a, float16_t x, float16x8_t b, float16x8x2_t c, float16x4x3_t d, double e, float16x4_t f, float16_t y);
float16x4x3_t smaller(float16x8x2_t a, float16x4x3_t b);
nested nest(int k, nested a, either b);
float32x4_t rest(int n, ...);
float32x4x2_t structures(int n, ...);

#ifdef CALLED
int8x16_t whole(int8x16_t a, int i, int8x16_t b) { return vmlaq_s8(a, b, vdupq_n_s8((int8_t)i)); }
float32x4_t many(double x, float32x4_t a, float y, float32x4_t b, int32x2_t c, float64x2_t e, float32x4_t g, float32x4_t h,
                 float32x4_t i, int z, float32x4_t j, double k, float32x4_t l) {
    float32x4_t r = {(float)x, y, (float)k, (float)z};
    return r + a + b * 2 + g * 3 + h * 4 + i * 5 + j * 6 + l * 7 + vcvtq_n_f32_s32(vcombine_s32(c, c), 1) + vcvt_high_f32_f64(vcvt_f32_f64(e), e);
}
int8x16x2_t two(int8x16x2_t a, int8x16_t b) {
    int8x16x2_t r = {{vaddq_s8(a.val[1], b), vsubq_s8(a.val[0], b)}};
    return r;
}
float32x4x3_t three(float32x4x3_t a, float32x4_t b, float32x4x3_t c, float32x4_t d, double x) {
    a.val[0] += b * c.val[2], a.val[1] -= d * c.val[1], a.val[2] += c.val[0], a.val[1][2] += (float)x;
    return a;
}
float64x2x4_t four(int i, float64x2x4_t a, float64x2x4_t b, float64x2_t c) {
    for (int k = 0; k < 4; k++) a.val[k] = a.val[k] * i + b.val[3 - k] - c;
    return a;
}
float64x2x4_t past(float32x4_t a, float64x2x4_t b, int32x2x4_t c, float64x2_t d, long long l, int m, int n, int o, int p,
                   int q, int r, char s, char t, uint8x16_t u) {
    b.val[0][0] += a[1], b.val[1][1] += c.val[3][1] + c.val[0][0], b.val[2] += d;
    b.val[3][0] += l + m * 2 + n * 3 + o * 4 + p * 5 + q * 6 + r * 7 + s * 8 + t * 9, b.val[3][1] += u[3] * u[15];
    return b;
}
int32x2x2_t halves(int32x2x2_t a, int32x2x4_t b, int32x2x4_t c) {
    int32x2x2_t r = {{vmla_s32(a.val[0], b.val[1], c.val[2]), vmls_s32(a.val[1], b.val[3], c.val[0])}};
    return r;
}
int32x2x4_t one(float64x1_t a, int32x2_t b, int32x2x4_t c, poly64x1_t d) {
    c.val[3] += b, c.val[1][1] += (int)vget_lane_f64(a, 0), c.val[0][0] ^= (int)vget_lane_p64(d, 0);
    return c;
}
float16x8_t small(float16x4_t a, float16_t x, float16x8_t b, float16x8x2_t c, float16x4x3_t d, double e, float16x4_t f, float16_t y) {
    float16x8_t r = vcombine_f16(vext_f16(a, d.val[1], 3), vzip1_f16(f, d.val[2]));
    r[0] = x, r[5] = y, r[7] = (float16_t)e;
    return vbslq_f16(vdupq_n_u16(0x0ff0), r + b, vuzp2q_f16(c.val[0], c.val[1]));
}
float16x4x3_t smaller(float16x8x2_t a, float16x4x3_t b) {
    b.val[0] += vget_high_f16(a.val[1]), b.val[2] = vrev64_f16(b.val[1]), b.val[1][3] = a.val[0][6];
    return b;
}
mixed mix(mixed a, int8x16_t b) { a.a += b, a.x *= b[1]; return a; }
nested nest(int k, nested a, either b) { a.a += b.f, a.b[1] *= a.b[0] + (float)k; return a; }
float32x4_t rest(int n, ...) {
    float32x4_t r = {0};
    va_list ap;
    va_start(ap, n);
    for (int i = 0; i < n; i++) {
        r = r * 2 + va_arg(ap, float32x4_t);
        r[1] += va_arg(ap, int), r[2] += (float)va_arg(ap, double);
        r += vcvtq_f32_s32(vcombine_s32(va_arg(ap, int32x2_t), vdup_n_s32(i)));
    }
    va_end(ap);
    return r;
}
float32x4x2_t structures(int n, ...) {
    float32x4x2_t r = {{{0}}};
    va_list ap;
    va_start(ap, n);
    for (int i = 0; i < n; i++) {
        float32x4x2_t v = va_arg(ap, float32x4x2_t);
        r.val[0] += v.val[1], r.val[1] -= v.val[0];
    }
    va_end(ap);
    return r;
}
#endif

#ifdef CALLS
int printf(const char *, ...);
#define SHOW(x)                                                                \
    do {                                                                       \
        __typeof__(x) value = (x);                                             \
        unsigned h = 1;                                                        \
        for (unsigned i = 0; i < sizeof value; i++) h = h * 31 + ((unsigned char *)&value)[i]; \
        printf("%d %08x\n", __LINE__, h);                                      \
    } while (0)
int main(void) {
    int8x16_t a = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, b = a * 3 - 7;
    float32x4_t x = {1.5f, 2.5f, -3, 4}, y = x * 2 + 1;
    float64x2_t p = {3, 4}, q = p * 7;
    int32x2_t d = {5, 6}, e = {7, -8};
    float64x1_t z = {9};
    int8x16x2_t m = {{a, b}};
    float32x4x3_t n = {{x, y, x * y}}, o = {{y, x, x - y}};
    float64x2x4_t r = {{p, q, p + q, p - q}}, s = {{q, q, p, p}};
    int32x2x4_t t = {{d, e, d + e, d - e}}, u = {{e, e, d, d * 2}};
    int32x2x2_t v = {{d, e}};
    mixed w = {a, 5};
    nested k = {x, {y, x + y}};
    either f = {.f = y};
    float32x4x2_t g = {{x, y}};
    float16x4_t i = {1, 2.5f, -3, 0x1p-20f};
    float16x8_t j = {4, 5, 6, 7, -8, 9, 100, 65504};
    float16x8x2_t l = {{j, j + 1}};
    float16x4x3_t h3 = {{i, i + 1, i * 2}};
    SHOW(whole(a, 7, b));
    SHOW(many(1.5, x, 2.5f, y, d, p, x + 1, x + 2, x + 3, 9, x + 4, 11, x + 5));
    SHOW(two(m, a));
    SHOW(three(n, x, o, y, 8));
    SHOW(four(3, r, s, p));
    SHOW(past(x, r, t, q, 1, 2, 3, 4, 5, 6, 7, 8, 9, vreinterpretq_u8_s8(a)));
    SHOW(halves(v, t, u));
    SHOW(one(z, d, t, vcreate_p64(77)));
    SHOW(small(i, 7, j, l, h3, 1.0 / 3, i - 1, 9));
    SHOW(smaller(l, h3));
    w = mix(w, b);
    SHOW(w.a);
    SHOW(w.x);
    SHOW(nest(2, k, f));
    SHOW(rest(5, x, 1, 2.0, d, y, 3, 4.0, e, x + y, 5, 6.0, d, x, 1, 2.0, e, y, 3, 4.0, d));
    SHOW(structures(5, g, g, g, g, g));
    return 0;
}
#endif
