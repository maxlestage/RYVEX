/* Matrix multiply in integers and doubles, transpose, determinant by
   elimination. Needs no C library. */
#include "free.h"

#define N 12

static long A[N][N], B[N][N], C[N][N];

static void multiply(long (*a)[N], long (*b)[N], long (*c)[N]) {
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++) {
            long s = 0;
            for (int k = 0; k < N; k++) s += a[i][k] * b[k][j];
            c[i][j] = s;
        }
}

static double det(double m[4][4]) {
    double d = 1;
    for (int c = 0; c < 4; c++) {
        int p = c;
        for (int r = c + 1; r < 4; r++)
            if ((m[r][c] < 0 ? -m[r][c] : m[r][c]) > (m[p][c] < 0 ? -m[p][c] : m[p][c])) p = r;
        if (m[p][c] == 0) return 0;
        if (p != c) {
            for (int k = 0; k < 4; k++) {
                double t = m[c][k];
                m[c][k] = m[p][k];
                m[p][k] = t;
            }
            d = -d;
        }
        d *= m[c][c];
        for (int r = c + 1; r < 4; r++) {
            double f = m[r][c] / m[c][c];
            for (int k = c; k < 4; k++) m[r][k] -= f * m[c][k];
        }
    }
    return d;
}

int main(void) {
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++) {
            A[i][j] = (i * 7 + j * 3) % 11 - 5;
            B[i][j] = i == j ? 2 : (i + j) % 3;
        }
    multiply(A, B, C);
    long trace = 0, total = 0;
    for (int i = 0; i < N; i++) {
        trace += C[i][i];
        for (int j = 0; j < N; j++) total += C[i][j];
    }
    put_str("trace ");
    put_long(trace);
    put_str(" total ");
    put_long(total);
    put_char('\n');
    for (int j = 0; j < 6; j++) {
        put_long(C[3][j]);
        put_char(' ');
    }
    put_char('\n');
    double m[4][4] = { { 2, -1, 0, 3 }, { 1, 4, 2, -2 }, { 0, 3, 5, 1 }, { 6, 0, -1, 2 } };
    double d = det(m);
    put_str("det*1000 ");
    put_long((long)(d * 1000 + (d < 0 ? -0.5 : 0.5)));
    put_char('\n');
    float f[3][3] = { { 1.5f, 2, 3 }, { 4, 5.25f, 6 } };
    float s = 0;
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++) s += f[i][j] * (float)(i + 1);
    put_str("float sum*4 ");
    put_long((long)(s * 4));
    put_char('\n');
    flush();
    return (int)(trace & 0xff);
}
