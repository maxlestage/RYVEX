public class Arith {
    static int seed = 12345;
    static int max = Integer.MAX_VALUE, min = Integer.MIN_VALUE;

    static int next() {
        seed = seed * 1103515245 + 12345;
        return seed;
    }

    static long nextLong() {
        return ((long) next() << 32) ^ (next() & 0xffffffffL);
    }

    static int idiv(int a, int b) {
        try {
            return a / b;
        } catch (ArithmeticException e) {
            System.out.println("caught " + e.getMessage());
            return -1;
        }
    }

    static long lrem(long a, long b) {
        try {
            return a % b;
        } catch (ArithmeticException e) {
            System.out.println("caught " + e);
            return -1;
        }
    }

    static String cmp(double a, double b) {
        String s = "";
        s += a < b ? "<" : "-";
        s += a <= b ? "L" : "-";
        s += a > b ? ">" : "-";
        s += a >= b ? "G" : "-";
        s += a == b ? "=" : "-";
        s += a != b ? "!" : "-";
        if (!(a < b)) s += "n";
        if (!(a > b)) s += "N";
        return s;
    }

    static String cmpf(float a, float b) {
        String s = "";
        s += a < b ? "<" : "-";
        s += a <= b ? "L" : "-";
        s += a > b ? ">" : "-";
        s += a >= b ? "G" : "-";
        s += a == b ? "=" : "-";
        s += a != b ? "!" : "-";
        if (!(a <= b)) s += "n";
        if (!(a >= b)) s += "N";
        return s;
    }

    static int table(int x) {
        switch (x) {
            case 0: return 10;
            case 1: return 11;
            case 2: return 12;
            case 4: return 14;
            case 5: x += 100;
            case 6: return x + 1;
            default: return -1;
        }
    }

    static int lookup(int x) {
        switch (x) {
            case -1000000: return 1;
            case 7: return 2;
            case 100000: return 3;
            case Integer.MAX_VALUE: return 4;
            case Integer.MIN_VALUE: return 5;
            default: return 0;
        }
    }

    static long lswitch(long v) {
        return v > 10 ? v * 2 : v < -10 ? v / 2 : v == 0 ? 99 : -v;
    }

    static void part0() {
        // Wrapping.
        System.out.println(max + 1);
        System.out.println(min - 1);
        System.out.println(max * 2);
        System.out.println(min * -1);
        System.out.println(-min);
        System.out.println(Long.MAX_VALUE + 1);
        System.out.println(Long.MIN_VALUE - 1);
        System.out.println(Long.MAX_VALUE * 3);
        System.out.println(0x7fffffff * 0x7fffffff);
        System.out.println(123456789L * 987654321L * 1000003L);

    }

    static void division() {
        // Division.
        System.out.println(7 / 2 + " " + -7 / 2 + " " + 7 / -2 + " " + -7 / -2);
        System.out.println(7 % 2 + " " + -7 % 2 + " " + 7 % -2 + " " + -7 % -2);
        System.out.println(min / -1);
        System.out.println(min % -1);
        System.out.println(Long.MIN_VALUE / -1);
        System.out.println(Long.MIN_VALUE % -1);
        System.out.println(idiv(10, 0));
        System.out.println(idiv(min, -1));
        System.out.println(lrem(10, 0));
        System.out.println(lrem(-10, 3));
        long zero = 0;
        try {
            System.out.println(5L / zero);
        } catch (ArithmeticException e) {
            System.out.println("long " + e.getMessage());
        }
        try {
            System.out.println(5 % (int) zero);
        } catch (ArithmeticException e) {
            System.out.println("int " + e.getMessage());
        }

    }

    static void shifts() {
        // Shifts: the count is masked.
        for (int s : new int[] {0, 1, 31, 32, 33, 63, 64, 65, -1, -33}) {
            System.out.println(s + ": " + (1 << s) + " " + (-8 >> s) + " " + (-8 >>> s) + " " + (1L << s) + " "
                    + (-8L >> s) + " " + (-8L >>> s));
        }
        long big = 40;
        System.out.println((1 << big) + " " + (1L << big));

        // Bits.
        int a = 0x0f0f1234, b = 0x00ff00ff;
        System.out.println((a & b) + " " + (a | b) + " " + (a ^ b) + " " + ~a);
        long la = 0x0f0f12340f0f1234L, lb = 0x00ff00ff00ff00ffL;
        System.out.println((la & lb) + " " + (la | lb) + " " + (la ^ lb) + " " + ~la);

    }

    static void narrowing() {
        // Narrowing and widening.
        int v = 0x12345678;
        System.out.println((byte) v + " " + (short) v + " " + (char) v + " " + (int) (char) v);
        System.out.println((byte) 200 + " " + (short) 40000 + " " + (int) (char) -1 + " " + (byte) -129);
        long lv = 0x123456789abcdef0L;
        System.out.println((int) lv + " " + (short) lv + " " + (byte) lv + " " + (long) (int) lv);
        byte bb = (byte) 0x80;
        short ss = (short) 0x8000;
        char cc = (char) 0x8000;
        System.out.println(bb + " " + ss + " " + (int) cc + " " + (bb & 0xff) + " " + (ss & 0xffff));
        bb += 200;
        ss *= 3;
        cc += 1;
        System.out.println(bb + " " + ss + " " + (int) cc);
        bb++;
        ss--;
        cc--;
        System.out.println(bb + " " + ss + " " + (int) cc);

    }

    static void saturation() {
        // Floats to integers saturate; NaN gives 0.
        double[] ds = {0.0, -0.0, 1.5, -1.5, 2.5, 1e10, -1e10, 1e19, -1e19, 1e300, -1e300, Double.NaN,
            Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, 2147483647.5, -2147483648.5, 9.223372036854775807e18,
            0.9999999999999999, 4.9e-324};
        for (double d : ds) {
            System.out.println(d + " -> " + (int) d + " " + (long) d + " " + (float) d + " " + (short) d + " " + (char) d
                    + " " + (byte) d);
        }
        float[] fs = {0.0f, -0.0f, 1.5f, -2.5f, 1e10f, -1e10f, 1e19f, 1e38f, Float.NaN, Float.POSITIVE_INFINITY,
            Float.NEGATIVE_INFINITY, 16777216f, 16777217f, 3.4028235e38f, 1.4e-45f};
        for (float f : fs) {
            System.out.println(f + " -> " + (int) f + " " + (long) f + " " + (double) f);
        }
        // Integers to floats round to nearest.
        System.out.println((float) 16777217 + " " + (float) 16777219 + " " + (double) 9007199254740993L + " "
                + (float) 9007199254740993L + " " + (float) Long.MAX_VALUE + " " + (double) Long.MIN_VALUE + " "
                + (float) Integer.MIN_VALUE + " " + (double) Integer.MAX_VALUE);

    }

    static void comparisons() {
        // Comparisons, with NaN on each side.
        double nan = Double.NaN;
        double[] cs = {1.0, 2.0, nan, -0.0, 0.0, Double.POSITIVE_INFINITY};
        for (double x : cs) {
            String line = "";
            for (double y : cs) {
                line += cmp(x, y) + " " + cmpf((float) x, (float) y) + " ";
            }
            System.out.println(line);
        }

    }

    static void floatArithmetic() {
        // Float arithmetic.
        System.out.println(0.1 + 0.2);
        System.out.println(0.1f + 0.2f);
        System.out.println(1.0 / 3.0);
        System.out.println(1.0f / 3.0f);
        System.out.println(1.0 / 0.0 + " " + -1.0 / 0.0 + " " + 0.0 / 0.0);
        System.out.println(1e308 * 10 + " " + 1e-320 / 1e10 + " " + -(0.0) + " " + (0.0 - 0.0) + " " + -0.0f);
        System.out.println(5.5 % 2.0 + " " + -5.5 % 2.0 + " " + 5.5 % -2.0 + " " + 5.5 % 0.0 + " " + 5.5 % (1.0 / 0.0)
                + " " + (1.0 / 0.0) % 2.0 + " " + -0.0 % 3.0 + " " + 1e300 % 7.0 + " " + 4.9e-324 % 1e-320 + " "
                + 1e-310 % 3e-320 + " " + 6.0 % 3.0 + " " + -6.0 % 3.0);
        System.out.println(5.5f % 2.0f + " " + -5.5f % 2.0f + " " + 1e30f % 7.0f + " " + 5.5f % 0.0f + " "
                + 0.3f % 0.1f);
        float fa = 16777216f;
        fa += 1;
        double da = 1e16;
        da += 1;
        System.out.println(fa + " " + da + " " + (0.1f + 0.2) + " " + (float) 0.1 * 3);
        int ii = 7;
        ii *= 1.5;
        ii += 0.9;
        long ll = 10;
        ll /= 0.3;
        System.out.println(ii + " " + ll);

    }

    static void switches() {
        // Switches.
        String line = "";
        for (int i = -2; i < 9; i++) {
            line += table(i) + " ";
        }
        System.out.println(line);
        System.out.println(lookup(-1000000) + " " + lookup(7) + " " + lookup(100000) + " " + lookup(max) + " "
                + lookup(min) + " " + lookup(8));
        System.out.println(lswitch(20) + " " + lswitch(-20) + " " + lswitch(0) + " " + lswitch(5));

        // Long comparisons.
        long[] ls = {Long.MIN_VALUE, -1, 0, 1, Long.MAX_VALUE, 1L << 32, -(1L << 32)};
        for (long x : ls) {
            String row = "";
            for (long y : ls) {
                row += x < y ? "<" : x > y ? ">" : "=";
            }
            System.out.println(row);
        }

    }

    static void checksum() {
        // A checksum over many operations.
        long sum = 0;
        int isum = 0;
        for (int i = 0; i < 2000; i++) {
            int x = next(), y = next();
            long p = nextLong(), q = nextLong();
            isum += x * y + (x >> (y & 31)) - (x >>> (y & 7)) + (x << y) + (y == 0 ? 0 : x / y) + (y == 0 ? 0 : x % y);
            isum ^= (x & y) | (x ^ ~y);
            sum += p * q + (p >> (x & 63)) - (p >>> x) + (p << y) + (q == 0 ? 0 : p / q) + (q == 0 ? 0 : p % q);
            sum ^= (long) x * y + (p & q) - (int) (p ^ q) + (short) x + (byte) y + (char) x;
            sum += (long) ((double) p / 3.0) + (int) ((float) x * 0.5f) + (long) (x * 1e12);
        }
        System.out.println(isum + " " + sum);
        char c = 'a';
        c += 2;
        c++;
        System.out.println(c + " " + (c + 1) + " " + (char) (c + 1) + " " + (int) c + " " + c + c + " " + (c > 'b'));
        boolean t = true, f = false;
        System.out.println((t & f) + " " + (t | f) + " " + (t ^ f) + " " + !t + " " + (t && !f) + " " + (f || t));
        int wide = 0;
        wide += 100000;
        wide -= 300;
        System.out.println(wide);
    }

    public static void main(String[] args) {
        part0();
        division();
        shifts();
        narrowing();
        saturation();
        comparisons();
        floatArithmetic();
        switches();
        checksum();
    }
}
