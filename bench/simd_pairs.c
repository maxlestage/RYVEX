/* Vectors of 8 bytes, as NEON computes them in its d registers: a saxpy
   and a dot product over v2sf, and an integer kernel over v4hi, through
   functions that take and return them. */
#include <stdio.h>

typedef float v2sf __attribute__((vector_size(8)));
typedef short v4hi __attribute__((vector_size(8)));

#define N 4096
#define ROUNDS 500

static float x[N] __attribute__((aligned(16)));
static float y[N] __attribute__((aligned(16)));
static short s[N] __attribute__((aligned(16)));

__attribute__((noinline)) v2sf axpy(v2sf a, v2sf vx, v2sf vy) { return a * vx + vy; }

__attribute__((noinline)) v4hi mix(v4hi a, v4hi b) { return (a * b + (a >> 2)) ^ (b << 1); }

static void saxpy(float a, const float *xs, float *ys, int n) {
    v2sf va = {a, a};
    for (int i = 0; i < n; i += 2)
        *(v2sf *)(ys + i) = axpy(va, *(const v2sf *)(xs + i), *(v2sf *)(ys + i));
}

static float dot(const float *xs, const float *ys, int n) {
    v2sf acc = {0, 0};
    for (int i = 0; i < n; i += 2)
        acc += *(const v2sf *)(xs + i) * *(const v2sf *)(ys + i);
    return acc[0] + acc[1];
}

static long ints(short *ss, int n) {
    v4hi acc = {1, 2, 3, 4};
    for (int i = 0; i < n; i += 4) {
        v4hi v = *(v4hi *)(ss + i);
        acc = mix(acc, v);
        *(v4hi *)(ss + i) = v + acc;
    }
    return acc[0] + acc[1] + acc[2] + acc[3];
}

int main(void) {
    for (int i = 0; i < N; i++) {
        x[i] = (float)(i % 17) * 0.25f;
        y[i] = (float)(i % 5) * 0.5f;
        s[i] = (short)(i * 7);
    }
    float f = 0;
    long t = 0;
    for (int r = 0; r < ROUNDS; r++) {
        saxpy(0.001f, x, y, N);
        f += dot(x, y, N) * 0.0001f;
        t += ints(s, N);
    }
    printf("%.3f %.3f %ld\n", f, y[N - 1], t);
    return 0;
}
