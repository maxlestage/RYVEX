/* An integer kernel: a mix of additions, multiplications, shifts and
   masks over arrays of int, four lanes at a time. */
#include <stdio.h>

typedef int v4si __attribute__((vector_size(16)));

#define N 4096
#define ROUNDS 2000

static int a[N] __attribute__((aligned(16)));
static int b[N] __attribute__((aligned(16)));

static unsigned mix(const int *as, int *bs, int n, int k) {
    v4si acc = {0, 0, 0, 0};
    v4si vk = {k, k, k, k};
    for (int i = 0; i < n; i += 4) {
        v4si va = *(const v4si *)(as + i);
        v4si vb = *(v4si *)(bs + i);
        v4si t = (va * vk + vb) ^ (vb >> 3);
        t = t & 0xffff;
        *(v4si *)(bs + i) = t;
        acc += t;
    }
    return (unsigned)(acc[0] + acc[1] + acc[2] + acc[3]);
}

int main(void) {
    for (int i = 0; i < N; i++) {
        a[i] = i * 7 + 3;
        b[i] = i ^ 0x55;
    }
    unsigned s = 0;
    for (int r = 0; r < ROUNDS; r++)
        s += mix(a, b, N, r & 15);
    printf("%u %d\n", s, b[N - 1]);
    return 0;
}
