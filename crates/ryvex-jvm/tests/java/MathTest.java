public class MathTest {
    static void part0() {
        double[] ds = {0.0, -0.0, 0.3, 0.5, 0.7, 1.0, 1.5, 2.5, 3.5, -0.3, -0.5, -0.7, -1.0, -1.5, -2.5, -3.5, 1e15 + 0.5,
            4503599627370495.5, 4503599627370496.0, 9007199254740992.0, 1e300, -1e300, 0.49999999999999994,
            -0.49999999999999994, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, 4.9e-324, -4.9e-324,
            2147483647.5, -2147483648.5, 1e19, -1e19, 123456.789, -123456.789};
        for (double d : ds) {
            System.out.println(d + ": " + Math.floor(d) + " " + Math.ceil(d) + " " + Math.rint(d) + " " + Math.round(d)
                    + " " + Math.round((float) d) + " " + Math.abs(d) + " " + Math.signum(d) + " " + Math.sqrt(d));
        }
    }

    static void roots() {
        // Square roots: exact ones, and the rounding of the others.
        for (int i = 0; i <= 40; i++) {
            System.out.println(i + " " + Math.sqrt(i) + " " + Math.sqrt(i * 1e-320) + " " + Math.sqrt(i * 1e300) + " "
                    + Math.sqrt(i / 7.0) + " " + (float) Math.sqrt(i * 0.1f));
        }
    }

    static void many() {
        long state = 88172645463325252L;
        long hash = 0;
        for (int i = 0; i < 800; i++) {
            state ^= state << 13;
            state ^= state >>> 7;
            state ^= state << 17;
            double d = Double.longBitsToDouble(state & 0x7fffffffffffffffL);
            double r = Math.sqrt(d);
            hash = hash * 31 + Double.doubleToLongBits(r);
            double e = Double.longBitsToDouble(state);
            hash = hash * 31 + Double.doubleToLongBits(Math.floor(e)) + Double.doubleToLongBits(Math.ceil(e))
                    + Double.doubleToLongBits(Math.rint(e)) + Math.round(e);
            double m = Double.longBitsToDouble((state & 0x800fffffffffffffL) | 0x3ff0000000000000L + ((long) (i % 60) << 52));
            hash = hash * 31 + Double.doubleToLongBits(Math.floor(m)) + Double.doubleToLongBits(Math.rint(m))
                    + Math.round(m) + Double.doubleToLongBits(m % 3.7) + Double.doubleToLongBits(e % m);
            if (i % 50 == 0) {
                System.out.println(d + " " + r + " " + m + " " + Math.rint(m) + " " + Math.round(m) + " " + m % 3.7
                        + " " + e % m);
            }
        }
        System.out.println(hash);
        System.out.println(Math.sqrt(2) + " " + Math.sqrt(1e-310) + " " + Math.sqrt(Double.MAX_VALUE) + " "
                + Math.sqrt(Double.MIN_VALUE) + " " + Math.sqrt(0.25) + " " + Math.sqrt(-4));
    }

    static void integers() {
        // Integers.
        System.out.println(Math.abs(-5) + " " + Math.abs(Integer.MIN_VALUE) + " " + Math.abs(-5L) + " "
                + Math.abs(Long.MIN_VALUE) + " " + Math.abs(-0.0f) + " " + Math.abs(-2.5f));
        System.out.println(Math.max(3, 7) + " " + Math.min(3, 7) + " " + Math.max(-3L, -7L) + " " + Math.min(-3L, -7L));
        System.out.println(Math.max(0.0, -0.0) + " " + Math.min(0.0, -0.0) + " " + Math.max(-0.0, 0.0) + " "
                + Math.min(-0.0, 0.0) + " " + Math.max(1.0, Double.NaN) + " " + Math.min(Double.NaN, 1.0) + " "
                + Math.max(1.5f, 2.5f) + " " + Math.min(1.5f, 2.5f) + " " + Math.max(-0.0f, 0.0f) + " "
                + Math.min(0.0f, -0.0f) + " " + Math.max(Float.NaN, 1f));
        int[] xs = {7, -7, 0, 1, -1, Integer.MIN_VALUE, Integer.MAX_VALUE};
        int[] ys = {3, -3, 1, -1, 2, Integer.MAX_VALUE};
        for (int x : xs) {
            String line = "";
            for (int y : ys) {
                line += Math.floorDiv(x, y) + "," + Math.floorMod(x, y) + "," + Math.floorDiv((long) x, (long) y) + ","
                        + Math.floorMod((long) x, (long) y) + " ";
            }
            System.out.println(line);
        }
        try {
            Math.floorDiv(1, 0);
        } catch (ArithmeticException e) {
            System.out.println(e.getMessage());
        }
        try {
            Math.floorMod(1L, 0L);
        } catch (ArithmeticException e) {
            System.out.println(e.getMessage());
        }
    }

    static void exact() {
        String[] names = {"add", "subtract", "multiply", "negate", "toInt", "increment", "decrement", "addL",
            "subtractL", "multiplyL", "multiplyL2", "negateL", "ok"};
        for (int i = 0; i < names.length; i++) {
            try {
                long r;
                switch (i) {
                    case 0: r = Math.addExact(Integer.MAX_VALUE, 1); break;
                    case 1: r = Math.subtractExact(Integer.MIN_VALUE, 1); break;
                    case 2: r = Math.multiplyExact(65536, 65536); break;
                    case 3: r = Math.negateExact(Integer.MIN_VALUE); break;
                    case 4: r = Math.toIntExact(1L << 40); break;
                    case 5: r = Math.incrementExact(Integer.MAX_VALUE); break;
                    case 6: r = Math.decrementExact(Long.MIN_VALUE); break;
                    case 7: r = Math.addExact(Long.MAX_VALUE, 1L); break;
                    case 8: r = Math.subtractExact(Long.MIN_VALUE, 1L); break;
                    case 9: r = Math.multiplyExact(1L << 40, 1L << 40); break;
                    case 10: r = Math.multiplyExact(Long.MIN_VALUE, -1L); break;
                    case 11: r = Math.negateExact(Long.MIN_VALUE); break;
                    default:
                        r = Math.addExact(1, 2) + Math.subtractExact(10L, 3L) + Math.multiplyExact(-4, 5)
                                + Math.multiplyExact(-3000000000L, 3000000000L) + Math.toIntExact(-5L)
                                + Math.negateExact(7) + Math.multiplyExact(Long.MIN_VALUE, 1L)
                                + Math.multiplyExact(-1L, Long.MAX_VALUE) + Math.multiplyExact(0L, Long.MIN_VALUE);
                }
                System.out.println(names[i] + " " + r);
            } catch (ArithmeticException e) {
                System.out.println(names[i] + ": " + e.getMessage());
            }
        }
    }

    // Math.fma and StrictMath.fma: the exact product plus the third, rounded
    // once; a product rounded then added gives otherwise for these.
    static void fma() {
        double e = 0x1p-30, t = 0x1p-27;
        double[][] ds = {{1 + e, 1 - e, -1}, {1 + t, 1 + t, -(1 + 2 * t)}, {0.1, 10, -1}, {1e308, 10, -1e308},
            {-1e308, 10, Double.POSITIVE_INFINITY}, {Double.MIN_VALUE, 0.5, 0}, {0x1p-1000, 0x1p-60, Double.MIN_VALUE},
            {3, 0x1.5555555555555p-2, -1}, {0.0, -1, -0.0}, {-0.0, 1, 0.0}, {Double.NaN, 0, 1}, {Double.POSITIVE_INFINITY, 0, 1},
            {Double.MAX_VALUE, 2, -Double.MAX_VALUE}, {0x1.fffffffffffffp-1, 0x1.0000000000001p0, -1}};
        for (double[] d : ds) {
            double f = Math.fma(d[0], d[1], d[2]);
            System.out.println(f + " " + Double.doubleToLongBits(f) + " " + (StrictMath.fma(d[0], d[1], d[2]) == f || f != f)
                + " " + (d[0] * d[1] + d[2]));
        }
        float fe = 0x1p-13f, ft = 0x1p-12f;
        float[][] fs = {{1 + fe, 1 - fe, -1}, {1 + ft, 1 + ft, -(1 + 2 * ft)}, {0.1f, 10, -1}, {3e38f, 10, -3e38f},
            {Float.MIN_VALUE, 0.5f, 0}, {0x1p-100f, 0x1p-40f, Float.MIN_VALUE}, {0x1.fffffep-1f, 0x1.000002p0f, -1},
            {1 + fe, 1 + fe, 0x1p-27f}, {0.0f, -1, -0.0f}, {Float.NaN, 1, 1}};
        for (float[] d : fs) {
            float f = Math.fma(d[0], d[1], d[2]);
            System.out.println(f + " " + Float.floatToIntBits(f) + " " + (StrictMath.fma(d[0], d[1], d[2]) == f || f != f)
                + " " + (d[0] * d[1] + d[2]));
        }
        // A sum of products, each rounded once.
        double s = 0;
        float sf = 0;
        for (int i = 1; i <= 1000; i++) {
            s = Math.fma(1.0 / i, 1.0 / (i + 1), s);
            sf = Math.fma(1.0f / i, 1.0f / (i + 3), sf);
        }
        System.out.println(Double.doubleToLongBits(s) + " " + Float.floatToIntBits(sf));
    }

    public static void main(String[] args) {
        fma();
        part0();
        roots();
        many();
        integers();
        exact();
    }
}
