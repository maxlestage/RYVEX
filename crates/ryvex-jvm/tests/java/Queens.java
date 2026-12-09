public class Queens {
    private final int n;
    private final int[] column;
    private final boolean[] usedColumn, usedRising, usedFalling;
    private int solutions;
    private String first;

    Queens(int n) {
        this.n = n;
        column = new int[n];
        usedColumn = new boolean[n];
        usedRising = new boolean[2 * n];
        usedFalling = new boolean[2 * n];
    }

    private void place(int row) {
        if (row == n) {
            if (solutions++ == 0) {
                first = render();
            }
            return;
        }
        for (int c = 0; c < n; c++) {
            if (usedColumn[c] || usedRising[row + c] || usedFalling[row - c + n]) {
                continue;
            }
            usedColumn[c] = usedRising[row + c] = usedFalling[row - c + n] = true;
            column[row] = c;
            place(row + 1);
            usedColumn[c] = usedRising[row + c] = usedFalling[row - c + n] = false;
        }
    }

    private String render() {
        StringBuilder sb = new StringBuilder();
        for (int r = 0; r < n; r++) {
            for (int c = 0; c < n; c++) {
                sb.append(column[r] == c ? 'Q' : '.');
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    static int countBits(int n, int columns, int rising, int falling) {
        int all = (1 << n) - 1;
        if (columns == all) {
            return 1;
        }
        int count = 0;
        int free = all & ~(columns | rising | falling);
        while (free != 0) {
            int bit = free & -free;
            free -= bit;
            count += countBits(n, columns | bit, (rising | bit) << 1, (falling | bit) >> 1);
        }
        return count;
    }

    public static void main(String[] args) {
        for (int n = 1; n <= 8; n++) {
            Queens q = new Queens(n);
            q.place(0);
            System.out.println(n + " queens: " + q.solutions + " solutions, " + countBits(n, 0, 0, 0) + " by bits");
            if (n == 6 || n == 8) {
                System.out.print(q.first);
            }
        }
    }
}
