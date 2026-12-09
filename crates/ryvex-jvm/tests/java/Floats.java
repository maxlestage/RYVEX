public class Floats {
    static long state = 0x243F6A8885A308D3L;

    static long next() {
        state ^= state << 13;
        state ^= state >>> 7;
        state ^= state << 17;
        return state;
    }

    static void part0() {
        double[] ds = {0.0, -0.0, 1.0, -1.0, 10.0, 100.0, 1000.0, 1e6, 9999999.0, 1e7, 1.0E7 + 1, 12345678.9, 1e-3,
            9.999e-4, 1e-4, 0.001234, 123.456, 0.1, 0.2, 0.3, 1.0 / 3, 2.0 / 3, 1e21, 1e22, 1e23, 2e22, 1e100, 1e-100,
            4.9e-324, 9.9e-324, 1.5e-323, 2e-323, 2.2250738585072014E-308, 2.225073858507201E-308,
            1.7976931348623157E308, 9007199254740992.0, 9007199254740993.0, 123456789012345680.0, 5e-324, 3.14159,
            2.718281828459045, 1.4142135623730951, 6.02214076e23, 6.62607015e-34, 299792458.0, 0.5, 0.25, 0.125,
            1.0E-5, 123456.7, 1234567.8, 0.00012345, 4.35, 0.07, 1.005, 2.675, 1e15, 1e16, 1e17, 123e-20,
            Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, Double.MIN_NORMAL, Double.MAX_VALUE,
            Double.MIN_VALUE, -Double.MIN_VALUE, 8.41E21, 2.0E-3, 5.0E-324, 1.0E-323, 4.0E-323};
        for (double d : ds) {
            System.out.println(d);
        }
    }

    static void floats() {
        float[] fs = {0.0f, -0.0f, 1.0f, -1.0f, 10.0f, 1e6f, 9999999.0f, 1e7f, 1e-3f, 9.999e-4f, 1e-4f, 123.456f,
            0.1f, 0.2f, 0.3f, 1.0f / 3, 1e10f, 1e20f, 1e30f, 1e38f, 1.4e-45f, 2.8e-45f, 4.2e-45f, 1e-44f, 1.1e-44f,
            3.3e-44f, 1.17549435E-38f, 3.4028235e38f, 16777216f, 16777217f, 3.14159f, 2.7182817f, 0.5f, 8.5e-39f,
            Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY, Float.MIN_NORMAL, Float.MAX_VALUE,
            Float.MIN_VALUE, 1.0E23f, 9.8e-45f, 33554432f, 0.001f, 0.00999f};
        for (float f : fs) {
            System.out.println(f);
        }
    }

    static void powers() {
        // Powers of two and of ten, where the neighbours are uneven.
        double p = 1.0;
        for (int i = 0; i < 1100; i += 37) {
            System.out.println(Double.longBitsToDouble((long) i << 52) + " " + Double.longBitsToDouble(((long) i << 52) + 1)
                    + " " + Double.longBitsToDouble(((long) i << 52) - 1));
        }
        for (int i = 0; i < 255; i += 9) {
            System.out.println(Float.intBitsToFloat(i << 23) + " " + Float.intBitsToFloat((i << 23) + 1) + " "
                    + Float.intBitsToFloat((i << 23) - 1));
        }
        double ten = 1.0;
        float tenf = 1.0f;
        for (int i = 0; i < 40; i++) {
            System.out.println(ten + " " + 1.0 / ten + " " + tenf + " " + 1.0f / tenf);
            ten *= 10;
            tenf *= 10;
        }
    }

    static void many() {
        // Many values of every size.
        int shown = 0;
        long hash = 0;
        for (int i = 0; i < 1200; i++) {
            long bits = next();
            double d = Double.longBitsToDouble(bits);
            float f = Float.intBitsToFloat((int) bits);
            String s = d + "/" + f;
            for (int k = 0; k < s.length(); k++) {
                hash = hash * 31 + s.charAt(k);
            }
            if (i % 10 == 0) {
                System.out.println(s);
                shown++;
            }
        }
        System.out.println(shown + " " + hash);
    }

    static void small() {
        // Small integers and fractions.
        for (int i = -5; i <= 25; i++) {
            System.out.println(i / 4.0 + " " + i / 8.0f + " " + i * 0.1 + " " + i * 0.1f + " " + (double) (i * 1000000)
                    + " " + (float) (i * 123456));
        }
    }

    static void texts() {
        // In texts.
        StringBuilder sb = new StringBuilder();
        sb.append(1.5).append(' ').append(2.5f).append(' ').append(1e-10).append(' ').append(Double.NaN);
        System.out.println(sb);
        System.out.println(String.valueOf(1e21) + Double.toString(-1e-7) + Float.toString(7e-7f));
        Double boxed = 0.1 + 0.7;
        Float boxedf = 0.1f + 0.7f;
        Object o = boxed;
        System.out.println(boxed + " " + boxedf + " " + o + " " + boxed.toString().length());
        System.out.println(Double.doubleToLongBits(1.0) + " " + Float.floatToIntBits(1.0f) + " "
                + Double.doubleToLongBits(Double.NaN) + " " + Float.floatToIntBits(Float.NaN) + " "
                + Double.doubleToRawLongBits(-0.0) + " " + Double.isNaN(0.0 / 0.0) + " " + Double.isInfinite(1 / 0.0)
                + " " + Float.isNaN(1f) + " " + Double.compare(0.0, -0.0) + " " + Double.compare(Double.NaN, 1.0)
                + " " + Float.compare(1f, 2f) + " " + boxed.equals(0.1 + 0.7) + " " + boxed.hashCode() + " "
                + boxedf.hashCode() + " " + Double.valueOf(Double.NaN).equals(Double.NaN) + " "
                + Double.valueOf(0.0).equals(-0.0) + " " + boxed.intValue() + " " + boxed.compareTo(0.5) + " "
                + Double.isFinite(1e308 * 10) + " " + Double.MAX_VALUE + " " + Float.MIN_VALUE);
    }

    public static void main(String[] args) {
        part0();
        floats();
        powers();
        many();
        small();
        texts();
    }
}
