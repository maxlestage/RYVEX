// Every arithmetic instruction on operands the compiler does not know:
// javac folds an expression of constants, and would leave nothing to run.
public class Operands {
    static int[] ints = {0, 1, -1, 2, -7, 31, 32, 33, 255, 65536, -129, 0x7fffffff, 0x80000000, 0x55555555, 123456789};
    static long[] longs = {0, 1, -1, 2, -7, 63, 64, 65, 0x7fffffffL, 0xffffffffL, -0x80000001L, Long.MAX_VALUE,
            Long.MIN_VALUE, 0x5555555555555555L, 1234567890123456789L};
    static float[] floats = {0f, -0f, 1f, -1f, 0.5f, 1.5f, 2.5f, 3f, 7.5f, 0.1f, 0.3f, 16777216f, 1.4e-45f,
            1.17549435e-38f, 3.4028235e38f, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY, Float.NaN, 2147483648f,
            -2147483904f, 9.223372e18f, 1e20f};
    static double[] doubles = {0, -0.0, 1, -1, 0.5, 1.5, 2.5, 3, 7.5, 0.1, 0.3, 4.9e-324, 2.2250738585072014e-308,
            1.7976931348623157e308, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, Double.NaN, 2147483647.0,
            2147483648.0, -2147483649.0, 9.223372036854775807e18, -9.3e18, 1e300, 1e-300, 4503599627370497.5,
            123456789.987654321};

    static String divide(int a, int b) {
        try {
            return a / b + " " + a % b;
        } catch (ArithmeticException e) {
            return e.getMessage();
        }
    }

    static String divide(long a, long b) {
        try {
            return a / b + " " + a % b;
        } catch (ArithmeticException e) {
            return e.getMessage();
        }
    }

    static String compare(int a, int b) {
        return (a < b ? "<" : "") + (a <= b ? "L" : "") + (a > b ? ">" : "") + (a >= b ? "G" : "") + (a == b ? "=" : "")
                + (a != b ? "!" : "");
    }

    static String compare(long a, long b) {
        return (a < b ? "<" : "") + (a <= b ? "L" : "") + (a > b ? ">" : "") + (a >= b ? "G" : "") + (a == b ? "=" : "")
                + (a != b ? "!" : "");
    }

    static String compare(float a, float b) {
        return (a < b ? "<" : "") + (a <= b ? "L" : "") + (a > b ? ">" : "") + (a >= b ? "G" : "") + (a == b ? "=" : "")
                + (a != b ? "!" : "") + (!(a < b) ? "a" : "") + (!(a <= b) ? "b" : "") + (!(a > b) ? "c" : "")
                + (!(a >= b) ? "d" : "");
    }

    static String compare(double a, double b) {
        return (a < b ? "<" : "") + (a <= b ? "L" : "") + (a > b ? ">" : "") + (a >= b ? "G" : "") + (a == b ? "=" : "")
                + (a != b ? "!" : "") + (!(a < b) ? "a" : "") + (!(a <= b) ? "b" : "") + (!(a > b) ? "c" : "")
                + (!(a >= b) ? "d" : "");
    }

    static void intPairs() {
        for (int a : ints) {
            for (int b : ints) {
                System.out.println(a + " " + b + ": " + (a + b) + " " + (a - b) + " " + a * b + " " + divide(a, b) + " "
                        + (a << b) + " " + (a >> b) + " " + (a >>> b) + " " + (a & b) + " " + (a | b) + " " + (a ^ b)
                        + " " + compare(a, b));
            }
        }
    }

    static void longPairs() {
        for (long a : longs) {
            for (long b : longs) {
                System.out.println(a + " " + b + ": " + (a + b) + " " + (a - b) + " " + a * b + " " + divide(a, b) + " "
                        + (a << b) + " " + (a >> b) + " " + (a >>> b) + " " + (a & b) + " " + (a | b) + " " + (a ^ b)
                        + " " + compare(a, b));
            }
        }
    }

    static void floatPairs() {
        for (float a : floats) {
            for (float b : floats) {
                System.out.println(a + " " + b + ": " + (a + b) + " " + (a - b) + " " + a * b + " " + a / b + " " + a % b
                        + " " + compare(a, b) + " " + Float.compare(a, b));
            }
        }
    }

    static void doublePairs() {
        for (double a : doubles) {
            for (double b : doubles) {
                System.out.println(a + " " + b + ": " + (a + b) + " " + (a - b) + " " + a * b + " " + a / b + " " + a % b
                        + " " + compare(a, b) + " " + Double.compare(a, b));
            }
        }
    }

    static void conversions() {
        for (int a : ints) {
            System.out.println(a + ": " + -a + " " + ~a + " " + (long) a + " " + (float) a + " " + (double) a + " "
                    + (byte) a + " " + (int) (char) a + " " + (short) a + " " + (a + 1L << 33) + " " + (a != 0));
        }
        for (long a : longs) {
            System.out.println(a + ": " + -a + " " + ~a + " " + (int) a + " " + (float) a + " " + (double) a + " "
                    + (byte) a + " " + (int) (char) a + " " + (short) a + " " + (a << 1 >>> 1));
        }
        for (float a : floats) {
            System.out.println(a + ": " + -a + " " + (int) a + " " + (long) a + " " + (double) a + " " + (byte) a + " "
                    + (int) (char) a + " " + (short) a + " " + Float.floatToRawIntBits(a));
        }
        for (double a : doubles) {
            System.out.println(a + ": " + -a + " " + (int) a + " " + (long) a + " " + (float) a + " " + (byte) a + " "
                    + (int) (char) a + " " + (short) a + " " + Double.doubleToRawLongBits(a));
        }
    }

    // Remainders that come out exact: the divisor times a whole number.
    static void remainders() {
        double[] divisors = {1.0, 0.5, 2.5, 3.0, 0.1, 1e-300, 4.9e-324, 7e22};
        for (double d : divisors) {
            String line = d + ":";
            for (int k = 1; k <= 9; k += 2) {
                double x = d * k;
                line += " " + x % d + " " + -x % d + " " + (x + d / 2) % d + " " + (float) x % (float) d;
            }
            System.out.println(line);
        }
    }

    public static void main(String[] args) {
        intPairs();
        longPairs();
        floatPairs();
        doublePairs();
        conversions();
        remainders();
    }
}
