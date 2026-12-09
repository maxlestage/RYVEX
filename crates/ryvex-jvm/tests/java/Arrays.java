public class Arrays {
    static class Point {
        int x, y;

        Point(int x, int y) {
            this.x = x;
            this.y = y;
        }

        public String toString() {
            return "(" + x + "," + y + ")";
        }
    }

    static String show(int[] a) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < a.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(a[i]);
        }
        return sb.append("]").toString();
    }

    static int at(int[] a, int i) {
        try {
            return a[i];
        } catch (ArrayIndexOutOfBoundsException e) {
            System.out.println("caught: " + e.getMessage());
            return -1;
        }
    }

    static void attempt(int which) {
        int[] ints = new int[3];
        Object[] objects = new String[2];
        int[] none = null;
        Object[][] grid = new Object[2][];
        try {
            switch (which) {
                case 0: ints[3] = 1; break;
                case 1: ints[-1] = 1; break;
                case 2: System.out.println(new int[which - 5].length); break;
                case 3: System.out.println(none.length); break;
                case 4: none[0] = 1; break;
                case 5: System.out.println(none[0]); break;
                case 6: objects[0] = Integer.valueOf(1); break;
                case 7: System.out.println(new long[2][which - 10].length); break;
                case 8: System.out.println(grid[1].length); break;
                case 9: grid[0][0] = "x"; break;
                case 10: System.out.println(((Object[]) (Object) objects)[2]); break;
                case 11: System.out.println(new char[0][0].length + " " + new byte[1][0][2].length); break;
                case 12: System.out.println((String) objects[5]); break;
                case 13: objects[0] = "fine"; objects[1] = null; System.out.println(objects[0] + " " + objects[1]); break;
                case 14: System.out.println(((int[]) (Object) objects).length); break;
                case 15: System.out.println(new double[Integer.MIN_VALUE].length); break;
                default: System.out.println("no such case");
            }
            System.out.println(which + " passed");
        } catch (ArrayIndexOutOfBoundsException | NegativeArraySizeException | NullPointerException
                | ArrayStoreException | ClassCastException e) {
            System.out.println(which + " " + e);
        }
    }

    static void part0() {
        boolean[] zs = new boolean[3];
        byte[] bs = new byte[3];
        char[] cs = new char[3];
        short[] ss = new short[3];
        int[] is = new int[3];
        long[] ls = new long[3];
        float[] fs = new float[3];
        double[] ds = new double[3];
        String[] strs = new String[3];
        System.out.println(zs[0] + " " + bs[1] + " " + (int) cs[2] + " " + ss[0] + " " + is[1] + " " + ls[2] + " "
                + fs[0] + " " + ds[1] + " " + strs[2]);
        zs[1] = true;
        bs[0] = (byte) 200;
        bs[1] = -128;
        cs[0] = 'x';
        cs[1] = (char) 65535;
        ss[0] = (short) 40000;
        ss[1] = -1;
        is[2] = Integer.MIN_VALUE;
        ls[0] = Long.MAX_VALUE;
        fs[1] = 1.5f;
        ds[2] = -2.5e-10;
        strs[0] = "s";
        System.out.println(zs[1] + " " + bs[0] + " " + bs[1] + " " + cs[0] + " " + (int) cs[1] + " " + ss[0] + " "
                + ss[1] + " " + is[2] + " " + ls[0] + " " + fs[1] + " " + ds[2] + " " + strs[0]);
        bs[2] += 127;
        bs[2] += 2;
        cs[2]--;
        ss[2] -= 32769;
        is[0] += 5;
        is[0] <<= 3;
        ls[1] = is[0]++ + ++is[0];
        fs[2] += 0.1f;
        ds[0] /= 0.0;
        System.out.println(bs[2] + " " + (int) cs[2] + " " + ss[2] + " " + is[0] + " " + ls[1] + " " + fs[2] + " "
                + ds[0]);
        System.out.println(zs.length + bs.length + cs.length + ss.length + is.length + ls.length + fs.length
                + ds.length + strs.length);

    }

    static void sorting() {
        int[] init = {5, 3, 9, 1, 7};
        System.out.println(show(init));
        for (int i = 1; i < init.length; i++) {
            for (int j = i; j > 0 && init[j - 1] > init[j]; j--) {
                int t = init[j];
                init[j] = init[j - 1];
                init[j - 1] = t;
            }
        }
        System.out.println(show(init));
        System.out.println(at(init, 4) + " " + at(init, 5) + " " + at(init, -1) + " " + at(init, Integer.MIN_VALUE));
        for (int i = 0; i < 17; i++) {
            attempt(i);
        }

    }

    static void dimensions() {
        // Several dimensions.
        int[][] m = new int[3][4];
        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 4; j++) {
                m[i][j] = i * 10 + j;
            }
        }
        System.out.println(m.length + " " + m[0].length + " " + m[2][3] + " " + show(m[1]));
        long[][][] cube = new long[2][3][4];
        cube[1][2][3] = 123456789012L;
        System.out.println(cube.length + " " + cube[1].length + " " + cube[1][2].length + " " + cube[1][2][3] + " "
                + cube[0][0][0]);
        int[][] jagged = new int[4][];
        for (int i = 0; i < 4; i++) {
            jagged[i] = new int[i + 1];
            jagged[i][i] = i;
        }
        System.out.println(show(jagged[3]) + " " + jagged[0].length);
        String[][] names = {{"a", "b"}, {"c"}, {}};
        System.out.println(names[0][1] + names[1][0] + names[2].length + names.length);
        Point[][] points = new Point[2][2];
        points[1][0] = new Point(1, 2);
        System.out.println(points[1][0] + " " + points[0][1]);
        Object o = m;
        System.out.println((o instanceof int[][]) + " " + (o instanceof Object[]) + " " + (o instanceof int[]) + " "
                + (o instanceof long[][]) + " " + (m[0] instanceof int[]) + " " + (o instanceof Object) + " "
                + (o instanceof Cloneable) + " " + (names instanceof Object[][]) + " "
                + ((Object) names instanceof String[]) + " " + ((Object) points instanceof Object[][]) + " "
                + ((Object) points[0] instanceof Point[]) + " " + ((Object) points[0] instanceof String[]));

    }

    static void copies() {
        int[] init = {1, 3, 5, 7, 9};
        int[][] m = new int[3][4];
        m[0][0] = 5;
        // Copies.
        int[] copy = init.clone();
        copy[0] = 100;
        System.out.println(show(init) + " " + show(copy) + " " + (copy != init) + " " + copy.getClass().getName());
        int[][] shallow = m.clone();
        shallow[0][0] = 77;
        shallow[1] = new int[] {1};
        System.out.println(m[0][0] + " " + m[1].length + " " + shallow[1].length);
        int[] src = {1, 2, 3, 4, 5, 6, 7, 8};
        int[] dst = new int[8];
        System.arraycopy(src, 2, dst, 0, 4);
        System.out.println(show(dst));
        System.arraycopy(src, 0, src, 2, 5);
        System.out.println(show(src));
        System.arraycopy(src, 3, src, 1, 5);
        System.out.println(show(src));
    }

    static void arraycopies() {
        int[] src = {1, 2, 3, 4, 5, 6, 7, 8};
        int[] dst = new int[8];
        Object[] from = {"a", "b", Integer.valueOf(3)};
        String[] to = new String[3];
        String[] cases = {"ok", "src", "dst", "len", "last src", "last dst", "store", "types", "null", "not array"};
        for (int i = 0; i < cases.length; i++) {
            try {
                switch (i) {
                    case 0: System.arraycopy(from, 0, to, 1, 2); break;
                    case 1: System.arraycopy(src, -1, dst, 0, 1); break;
                    case 2: System.arraycopy(src, 0, dst, -1, 1); break;
                    case 3: System.arraycopy(src, 0, dst, 0, -1); break;
                    case 4: System.arraycopy(src, 5, dst, 0, 4); break;
                    case 5: System.arraycopy(src, 0, dst, 5, 4); break;
                    case 6: System.arraycopy(from, 0, to, 0, 3); break;
                    case 7: System.arraycopy(src, 0, new long[8], 0, 1); break;
                    case 8: System.arraycopy(null, 0, dst, 0, 1); break;
                    default: System.arraycopy("text", 0, dst, 0, 1);
                }
                System.out.println(cases[i] + ": " + to[0] + to[1] + to[2]);
            } catch (RuntimeException e) {
                System.out.println(cases[i] + ": " + e + " " + to[0] + to[1] + to[2]);
            }
        }
    }

    static void rest() {
        int[] is = new int[3];
        String[] strs = new String[3];
        int[][] m = new int[3][4];
        m[2][3] = 23;
        m[1][1] = 11;
        Point[][] points = new Point[2][2];
        char[] text = {'h', 'e', 'l', 'l', 'o'};
        System.out.println(text);
        System.out.println(new String(text, 1, 3) + String.valueOf(text) + text.length);
        long total = 0;
        for (int[] row : m) {
            for (int v : row) {
                total += v;
            }
        }
        System.out.println(total);
        System.out.println(new int[0].length + " " + new int[2][0].length + " " + is.getClass().getName() + " "
                + strs.getClass().getName() + " " + m.getClass().getName() + " " + points.getClass().getSimpleName());
    }

    public static void main(String[] args) {
        part0();
        sorting();
        dimensions();
        copies();
        arraycopies();
        rest();
    }
}
