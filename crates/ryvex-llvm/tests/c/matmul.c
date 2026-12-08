/* Matrix multiplication, in doubles and in integers. */
#include "common.h"

enum { N = 24 };
static double A[N][N], B[N][N], C[N][N];
static int IA[N][N], IB[N][N], IC[N][N];

__attribute__((noinline)) static void dmatmul(void) {
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++) {
            double s = 0;
            for (int k = 0; k < N; k++)
                s += A[i][k] * B[k][j];
            C[i][j] = s;
        }
}

__attribute__((noinline)) static void imatmul(void) {
    for (int i = 0; i < N; i++)
        for (int k = 0; k < N; k++) {
            int a = IA[i][k];
            for (int j = 0; j < N; j++)
                IC[i][j] += a * IB[k][j];
        }
}

__attribute__((noinline)) static void transpose(double (*m)[N]) {
    for (int i = 0; i < N; i++)
        for (int j = i + 1; j < N; j++) {
            double t = m[i][j];
            m[i][j] = m[j][i];
            m[j][i] = t;
        }
}

int main(void) {
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++) {
            A[i][j] = (i + 1) * 0.5 - j * 0.25;
            B[i][j] = (i == j) ? 2.0 : (i - j) * 0.125;
            IA[i][j] = i * 3 - j;
            IB[i][j] = (i ^ j) - 7;
        }
    dmatmul();
    imatmul();
    double trace = 0, total = 0;
    for (int i = 0; i < N; i++) {
        trace += C[i][i];
        for (int j = 0; j < N; j++)
            total += C[i][j] * (j + 1);
    }
    transpose(C);
    long itotal = 0;
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++)
            itotal += (long)IC[i][j] * (i + 2 * j);
    printf("trace %.6f total %.6f c[1][5] %.6f itotal %ld\n", trace, total, C[1][5], itotal);
    return (int)(itotal % 200);
}
