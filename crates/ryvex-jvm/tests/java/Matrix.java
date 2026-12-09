public class Matrix {
    final int rows, cols;
    final double[][] cells;

    Matrix(int rows, int cols) {
        this.rows = rows;
        this.cols = cols;
        cells = new double[rows][cols];
    }

    static Matrix identity(int n) {
        Matrix m = new Matrix(n, n);
        for (int i = 0; i < n; i++) {
            m.cells[i][i] = 1;
        }
        return m;
    }

    Matrix times(Matrix other) {
        if (cols != other.rows) {
            throw new IllegalArgumentException("shapes " + rows + "x" + cols + " and " + other.rows + "x" + other.cols);
        }
        Matrix out = new Matrix(rows, other.cols);
        for (int i = 0; i < rows; i++) {
            for (int j = 0; j < other.cols; j++) {
                double sum = 0;
                for (int k = 0; k < cols; k++) {
                    sum += cells[i][k] * other.cells[k][j];
                }
                out.cells[i][j] = sum;
            }
        }
        return out;
    }

    Matrix transposed() {
        Matrix out = new Matrix(cols, rows);
        for (int i = 0; i < rows; i++) {
            for (int j = 0; j < cols; j++) {
                out.cells[j][i] = cells[i][j];
            }
        }
        return out;
    }

    Matrix power(int n) {
        Matrix result = identity(rows), base = this;
        while (n > 0) {
            if ((n & 1) != 0) {
                result = result.times(base);
            }
            base = base.times(base);
            n >>= 1;
        }
        return result;
    }

    double determinant() {
        double[][] a = new double[rows][];
        for (int i = 0; i < rows; i++) {
            a[i] = cells[i].clone();
        }
        double det = 1;
        for (int c = 0; c < rows; c++) {
            int pivot = c;
            for (int r = c + 1; r < rows; r++) {
                if (Math.abs(a[r][c]) > Math.abs(a[pivot][c])) {
                    pivot = r;
                }
            }
            if (a[pivot][c] == 0) {
                return 0;
            }
            if (pivot != c) {
                double[] t = a[pivot];
                a[pivot] = a[c];
                a[c] = t;
                det = -det;
            }
            det *= a[c][c];
            for (int r = c + 1; r < rows; r++) {
                double factor = a[r][c] / a[c][c];
                for (int k = c; k < rows; k++) {
                    a[r][k] -= factor * a[c][k];
                }
            }
        }
        return det;
    }

    public String toString() {
        StringBuilder sb = new StringBuilder();
        for (double[] row : cells) {
            for (int j = 0; j < row.length; j++) {
                sb.append(j == 0 ? "" : " ").append(row[j]);
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    static long[][] multiply(long[][] a, long[][] b, long mod) {
        int n = a.length;
        long[][] c = new long[n][n];
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                long s = 0;
                for (int k = 0; k < n; k++) {
                    s = (s + a[i][k] * b[k][j]) % mod;
                }
                c[i][j] = s;
            }
        }
        return c;
    }

    static long fibonacci(long n, long mod) {
        long[][] result = {{1, 0}, {0, 1}}, base = {{1, 1}, {1, 0}};
        while (n > 0) {
            if ((n & 1) != 0) {
                result = multiply(result, base, mod);
            }
            base = multiply(base, base, mod);
            n >>= 1;
        }
        return result[0][1];
    }

    public static void main(String[] args) {
        Matrix a = new Matrix(3, 3);
        Matrix b = new Matrix(3, 2);
        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 3; j++) {
                a.cells[i][j] = (i + 1) * 0.5 + j * j - (i == j ? 2.25 : 0);
            }
            for (int j = 0; j < 2; j++) {
                b.cells[i][j] = 1.0 / (i + j + 1);
            }
        }
        System.out.print(a);
        System.out.print(b);
        System.out.print(a.times(b));
        System.out.print(b.transposed().times(a));
        System.out.print(a.power(5));
        System.out.println(a.determinant() + " " + a.power(2).determinant() + " " + identity(4).determinant() + " "
                + a.transposed().determinant());
        try {
            b.times(a);
        } catch (IllegalArgumentException e) {
            System.out.println(e.getMessage());
        }
        Matrix hilbert = new Matrix(6, 6);
        for (int i = 0; i < 6; i++) {
            for (int j = 0; j < 6; j++) {
                hilbert.cells[i][j] = 1.0 / (i + j + 1);
            }
        }
        System.out.println(hilbert.determinant());
        System.out.print(hilbert.times(hilbert));
        for (long n : new long[] {1, 2, 10, 50, 90, 1000, 1000000000000L}) {
            System.out.println("fib(" + n + ") mod 1000000007 = " + fibonacci(n, 1000000007L));
        }
        float[][] single = new float[4][4];
        float trace = 0;
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                single[i][j] = (float) Math.sqrt(i * 4 + j) / 3;
            }
            trace += single[i][i];
        }
        System.out.println(trace + " " + single[3][3] + " " + single[1][2] * single[2][1]);
    }
}
