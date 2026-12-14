/* saxpy and a dot product over float arrays, four lanes at a time. */
#include <stdio.h>

typedef float v4sf __attribute__((vector_size(16)));

#define N 4096
#define ROUNDS 2000

static float x[N] __attribute__((aligned(16)));
static float y[N] __attribute__((aligned(16)));

static void saxpy(float a, const float *xs, float *ys, int n) {
    v4sf va = {a, a, a, a};
    for (int i = 0; i < n; i += 4) {
        v4sf vx = *(const v4sf *)(xs + i);
        v4sf vy = *(v4sf *)(ys + i);
        *(v4sf *)(ys + i) = va * vx + vy;
    }
}

static float dot(const float *xs, const float *ys, int n) {
    v4sf acc = {0, 0, 0, 0};
    for (int i = 0; i < n; i += 4) {
        v4sf vx = *(const v4sf *)(xs + i);
        v4sf vy = *(const v4sf *)(ys + i);
        acc += vx * vy;
    }
    return acc[0] + acc[1] + acc[2] + acc[3];
}

int main(void) {
    for (int i = 0; i < N; i++) {
        x[i] = (float)(i % 17) * 0.25f;
        y[i] = (float)(i % 5) * 0.5f;
    }
    float s = 0;
    for (int r = 0; r < ROUNDS; r++) {
        saxpy(0.001f, x, y, N);
        s += dot(x, y, N) * 0.0001f;
    }
    printf("%.3f %.3f\n", s, y[N - 1]);
    return 0;
}
