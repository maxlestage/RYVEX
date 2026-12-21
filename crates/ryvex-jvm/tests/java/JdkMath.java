// The functions of StrictMath (pow, exp, log, the trigonometric and
// hyperbolic ones...), whose results Java defines bit for bit, and those
// of Math that java computes as StrictMath does: their code is that of
// the JDK the test finds. (Math.sin, cos, tan, exp, log, log10 and pow,
// and cbrt and tanh with JDK 25, are code of the machine in java.) Math.fma
// and StrictMath.fma are rounded once, as java computes them.
public class JdkMath {
    static final double[] VALUES = {0.0, -0.0, 1e-310, 1e-300, 1e-20, 1e-8, 0.001, 0.1, 0.25, 0.5, 0.7, 1.0, 1.5, 2.0,
        Math.E, 3.0, Math.PI, 5.5, 10.0, 22.0, 100.0, 709.0, 710.0, 1e10, 1e100, 1e300, -0.1, -0.5, -1.0, -2.5, -10.0,
        -745.0, -1e300, Double.MIN_VALUE, Double.MAX_VALUE, Double.NaN, Double.POSITIVE_INFINITY,
        Double.NEGATIVE_INFINITY};

    // The bits of the result: those of every NaN are the same, as the sign
    // of a NaN made by an operation is the one of the machine.
    static String bits(double d) {
        return d + " " + Long.toHexString(Double.doubleToLongBits(d));
    }

    static void unary() {
        for (double x : VALUES) {
            System.out.println("x=" + x);
            System.out.println("  exp " + bits(StrictMath.exp(x)) + " log " + bits(StrictMath.log(x)) + " log10 " + bits(StrictMath.log10(x)));
            System.out.println("  log1p " + bits(Math.log1p(x)) + " expm1 " + bits(Math.expm1(x)) + " cbrt " + bits(StrictMath.cbrt(x)));
            System.out.println("  sin " + bits(StrictMath.sin(x)) + " cos " + bits(StrictMath.cos(x)) + " tan " + bits(StrictMath.tan(x)));
            System.out.println("  asin " + Math.asin(x) + " acos " + Math.acos(x) + " atan " + Math.atan(x));
            System.out.println("  sinh " + Math.sinh(x) + " cosh " + Math.cosh(x) + " tanh " + StrictMath.tanh(x));
            System.out.println("  deg " + Math.toDegrees(x) + " rad " + Math.toRadians(x) + " ulp " + Math.ulp(x)
                + " exponent " + Math.getExponent(x));
            System.out.println("  up " + Math.nextUp(x) + " down " + Math.nextDown(x) + " scalb " + Math.scalb(x, 3)
                + " " + Math.scalb(x, -1080) + " " + Math.ulp((float) x) + " " + Math.getExponent((float) x));
            if (Double.doubleToLongBits(StrictMath.asin(x)) != Double.doubleToLongBits(Math.asin(x))
                    || Double.doubleToLongBits(StrictMath.sinh(x)) != Double.doubleToLongBits(Math.sinh(x))
                    || Double.doubleToLongBits(StrictMath.expm1(x)) != Double.doubleToLongBits(Math.expm1(x))) {
                System.out.println("  StrictMath differs");
            }
        }
    }

    static void binary() {
        double[] some = {0.0, -0.0, 0.5, 1.0, 2.0, 3.0, -2.0, -3.0, 0.1, 10.0, 1e10, -1e-10, Double.NaN,
            Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY};
        for (double x : some) {
            StringBuilder line = new StringBuilder();
            for (double y : some) {
                line.append(StrictMath.pow(x, y)).append(' ');
            }
            System.out.println("pow " + x + ": " + line);
            line.setLength(0);
            for (double y : some) {
                line.append(Math.atan2(x, y)).append(' ').append(Math.hypot(x, y)).append(' ')
                    .append(Math.IEEEremainder(x, y)).append(' ').append(Math.copySign(x, y)).append(' ')
                    .append(Math.nextAfter(x, y)).append(' ');
            }
            System.out.println("two " + x + ": " + line);
        }
        System.out.println(StrictMath.pow(2, 0.5) + " " + StrictMath.pow(10, -3) + " " + StrictMath.pow(1.0000001, 1e7) + " "
            + StrictMath.pow(-8, 1.0 / 3) + " " + StrictMath.pow(7, 23) + " " + StrictMath.pow(2, -1074) + " " + StrictMath.pow(2, 1024));
    }

    static void many() {
        long state = 88172645463325252L;
        long hash = 0;
        int count = 0;
        for (int i = 0; i < 3000; i++) {
            state ^= state << 13;
            state ^= state >>> 7;
            state ^= state << 17;
            double d = (state >>> 11) * 0x1.0p-53 * 40 - 20;
            double e = ((state * 31) >>> 11) * 0x1.0p-53 * 8;
            double[] r = {StrictMath.sin(d), StrictMath.cos(d), StrictMath.tan(d), StrictMath.exp(d), StrictMath.log(Math.abs(d)), StrictMath.pow(Math.abs(d), e),
                Math.atan(d), Math.sinh(d / 4), StrictMath.tanh(d), StrictMath.cbrt(d), StrictMath.log10(e), Math.hypot(d, e), Math.atan2(d, e)};
            for (double x : r) {
                hash = hash * 31 + Double.doubleToLongBits(x);
            }
            if (i % 500 == 0) {
                System.out.println(d + " " + e + " " + r[0] + " " + r[3] + " " + r[5]);
            }
            count++;
        }
        System.out.println(count + " values, hash " + hash);
    }

    static void floats() {
        float[] fs = {0f, -0f, 0.5f, 1f, 1.5f, -2.5f, 3.4e38f, 1e-45f, Float.NaN, Float.POSITIVE_INFINITY};
        for (float f : fs) {
            System.out.println(f + " " + Math.nextUp(f) + " " + Math.nextDown(f) + " " + Math.scalb(f, 4) + " "
                + Math.copySign(f, -1f) + " " + Math.signum(f) + " " + Math.nextAfter(f, 0.0) + " " + Math.abs(f));
        }
        System.out.println(Math.fma(0.1, 0.2, 0.3) + " " + Math.fma(1e308, 10, -1e308) + " " + Math.fma(2.0f, 3.0f, 1.0f) + " "
            + Math.fma(0.1f, 0.7f, -0.07f));
        // The error of a product rounded, which only a multiplication-addition
        // rounded once gives (a product rounded then added gives 0).
        for (double x : VALUES) {
            double y = x / 3 + 0.1;
            float fx = (float) x, fy = (float) y;
            System.out.println(bits(Math.fma(x, y, -(x * y))) + " " + bits(StrictMath.fma(x, 1 / 3.0, x))
                + " " + Float.toHexString(Math.fma(fx, fy, -(fx * fy))) + " " + Float.toHexString(StrictMath.fma(fx, fy, fx)));
        }
    }

    static void integers() {
        System.out.println(Math.floorDiv(-7, 2) + " " + Math.floorMod(-7, 2) + " " + Math.ceilDiv(7, 2) + " "
            + Math.ceilDiv(-7, 2) + " " + Math.ceilMod(7, 2) + " " + Math.absExact(-5) + " " + Math.multiplyHigh(1L << 62, 12)
            + " " + Math.unsignedMultiplyHigh(-1L, -1L) + " " + Math.multiplyFull(1 << 30, 1 << 30) + " "
            + Math.clamp(15L, 0, 10) + " " + Math.clamp(-2.5, -1.0, 1.0));
        try {
            Math.absExact(Integer.MIN_VALUE);
        } catch (ArithmeticException e) {
            System.out.println(e.getMessage());
        }
        try {
            Math.clamp(1, 5, 2);
        } catch (IllegalArgumentException e) {
            System.out.println(e.getMessage());
        }
    }

    // Large numbers, whose products BigInteger splits into tasks of
    // java.util.concurrent, run in the calling thread.
    static void big() {
        java.math.BigInteger three = java.math.BigInteger.valueOf(3).pow(20000);
        java.math.BigInteger product = three.multiply(three.add(java.math.BigInteger.TWO));
        String text = product.toString();
        System.out.println(product.bitLength() + " " + product.mod(java.math.BigInteger.valueOf(1000000007)) + " "
            + text.length() + " " + text.substring(0, 20) + " " + product.hashCode());
        System.out.println(new java.math.BigDecimal(Math.PI).multiply(new java.math.BigDecimal(1e-300)).toString().length());
    }

    public static void main(String[] args) {
        big();
        unary();
        binary();
        many();
        floats();
        integers();
    }
}
