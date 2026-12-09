import java.util.function.Function;

public class Boxing {
    static <T> T identity(T t) {
        return t;
    }

    static <T extends Comparable<T>> T max(T a, T b) {
        return a.compareTo(b) >= 0 ? a : b;
    }

    static long sum(Object... values) {
        long total = 0;
        for (Object v : values) {
            if (v instanceof Integer) {
                total += (Integer) v;
            } else if (v instanceof Long) {
                total += (Long) v;
            } else if (v instanceof Number) {
                total += ((Number) v).longValue() * 1000;
            } else if (v instanceof Character) {
                total += (Character) v;
            } else if (v instanceof Boolean) {
                total += (Boolean) v ? 1 : 0;
            }
        }
        return total;
    }

    static void parse(String s, int radix) {
        try {
            System.out.println("int " + Integer.parseInt(s, radix));
        } catch (NumberFormatException e) {
            System.out.println("int: " + e.getMessage());
        }
        try {
            System.out.println("long " + Long.parseLong(s, radix));
        } catch (NumberFormatException e) {
            System.out.println("long: " + e.getMessage());
        }
    }

    public static void main(String[] args) {
        identity();
        numbers();
        text();
        bad();
        compare();
        bits();
        hashes();
        describe();
    }

    static void identity() {
        Integer a = 127, b = 127, c = 128, d = 128, e = -128, f = -128, g = -129, h = -129;
        System.out.println((a == b) + " " + (c == d) + " " + (e == f) + " " + (g == h) + " " + c.equals(d) + " "
                + a.equals(127L) + " " + a.equals(null) + " " + (c.intValue() == d));
        Long la = 127L, lb = 127L, lc = 128L, ld = 128L;
        Short sa = 100, sb = 100;
        Byte ba = 5, bb = 5;
        Character ca = 'a', cb = 'a', cc = 'Ā', cd = 'Ā';
        Boolean za = true, zb = true;
        System.out.println((la == lb) + " " + (lc == ld) + " " + lc.equals(ld) + " " + (sa == sb) + " " + (ba == bb)
                + " " + (ca == cb) + " " + (cc == cd) + " " + cc.equals(cd) + " " + (za == zb) + " "
                + (za == Boolean.TRUE) + " " + (Boolean.valueOf(false) == Boolean.FALSE) + " "
                + (Integer.valueOf(5) == Integer.valueOf(5)) + " " + (new Integer(5) == new Integer(5)));
        int unboxed = a + c;
        Integer counter = 0;
        counter++;
        counter += 10;
        Double ratio = 1.5;
        ratio *= 2;
        Long big = 1L << 40;
        big = big + a;
        System.out.println(unboxed + " " + counter + " " + ratio + " " + big + " " + identity(42) + " "
                + identity('x') + " " + identity(2.5f) + " " + identity(true) + " " + max(3, 9) + " "
                + max("pear", "apple") + " " + max(2.5, -1.0) + " " + max('a', 'z') + " " + max(5L, 4L));
        System.out.println(sum(1, 2L, 3.9, 'A', true, (short) 2, (byte) 1, 1.5f, "ignored", null));
    }

    static void numbers() {
        Number[] numbers = {1, 2L, 3.7f, 4.9, (short) -5, (byte) 6, Integer.MAX_VALUE, Long.MIN_VALUE, 1e30, Double.NaN,
            -1e30f};
        for (Number n : numbers) {
            System.out.println(n + " " + n.intValue() + " " + n.longValue() + " " + n.floatValue() + " "
                    + n.doubleValue() + " " + n.byteValue() + " " + n.shortValue() + " " + n.hashCode() + " "
                    + n.getClass().getName());
        }
        Object o = 5;
        try {
            Long wrong = (Long) o;
            System.out.println(wrong);
        } catch (ClassCastException ex) {
            System.out.println(ex.getMessage());
        }
        try {
            Integer none = null;
            int x = none;
            System.out.println(x);
        } catch (NullPointerException ex) {
            System.out.println("unboxing null");
        }

    }

    static void text() {
        // Text and numbers.
        System.out.println(Integer.toString(255) + " " + Integer.toString(-255, 16) + " " + Integer.toString(255, 2)
                + " " + Integer.toString(35, 36) + " " + Integer.toString(5, 99) + " " + Integer.toHexString(-1) + " "
                + Integer.toHexString(255) + " " + Integer.toBinaryString(10) + " " + Integer.toOctalString(8) + " "
                + Integer.toHexString(0) + " " + Integer.toBinaryString(Integer.MIN_VALUE) + " "
                + Integer.toString(Integer.MIN_VALUE, 2));
        System.out.println(Long.toString(Long.MIN_VALUE) + " " + Long.toString(Long.MIN_VALUE, 36) + " "
                + Long.toHexString(-1L) + " " + Long.toBinaryString(5L) + " " + Long.toOctalString(-1L) + " "
                + Long.toString(1L << 62, 7) + " " + Long.toHexString(Long.MIN_VALUE));
        System.out.println(Integer.parseInt("123") + " " + Integer.parseInt("-123") + " " + Integer.parseInt("+7")
                + " " + Integer.parseInt("ff", 16) + " " + Integer.parseInt("-80000000", 16) + " "
                + Integer.parseInt("2147483647") + " " + Integer.parseInt("-2147483648") + " "
                + Integer.parseInt("zz", 36) + " " + Integer.valueOf("77") + " " + Integer.valueOf("-101", 2) + " "
                + Long.parseLong("9223372036854775807") + " " + Long.parseLong("-9223372036854775808") + " "
                + Long.valueOf("123456789012") + " " + Integer.parseInt("0000012") + " " + Long.parseLong("-0"));
    }

    static void bad() {
        String[] bad = {"", "abc", "12a", "2147483648", "-2147483649", "+", "-", "99999999999999999999", " 1", "1 ",
            "0x10", "1.0", "--1"};
        for (String s : bad) {
            parse(s, 10);
        }
        parse("zz", 16);
        parse("12", 2);
        parse("7fffffffffffffff", 16);
        parse("-8000000000000000", 16);
        parse("8000000000000000", 16);
        parse("10", 1);
        parse("10", 37);
        parse(null, 10);
    }

    static void compare() {
        Integer a = 127, c = 128;
        System.out.println(Integer.MAX_VALUE + " " + Integer.MIN_VALUE + " " + Long.MAX_VALUE + " " + Short.MAX_VALUE
                + " " + Byte.MIN_VALUE + " " + (int) Character.MAX_VALUE + " " + Integer.SIZE + " " + Long.BYTES);
        System.out.println(Integer.compare(3, 7) + " " + Integer.compare(7, 3) + " " + Integer.compare(5, 5) + " "
                + Long.compare(Long.MIN_VALUE, 0) + " " + a.compareTo(c) + " " + Integer.signum(-9) + " "
                + Long.signum(1L << 50) + " " + Integer.max(3, 4) + " " + Integer.min(3, 4) + " " + Integer.sum(3, 4)
                + " " + Long.max(3, 4) + " " + Short.compare((short) 1, (short) 5) + " "
                + Byte.compare((byte) -1, (byte) 1) + " " + Boolean.compare(true, false) + " "
                + Character.compare('b', 'a') + " " + Integer.compareUnsigned(-1, 1) + " "
                + Integer.divideUnsigned(-1, 2) + " " + Integer.remainderUnsigned(-1, 7) + " "
                + Long.divideUnsigned(-1L, 2) + " " + Long.remainderUnsigned(-1L, 7) + " "
                + Integer.toUnsignedLong(-1) + " " + Long.compareUnsigned(-1L, 1L));
    }

    static void bits() {
        int[] bits = {0, 1, -1, 0x80000000, 0x00f0f000, 12345678, Integer.MAX_VALUE};
        for (int x : bits) {
            System.out.println(Integer.bitCount(x) + " " + Integer.numberOfLeadingZeros(x) + " "
                    + Integer.numberOfTrailingZeros(x) + " " + Integer.highestOneBit(x) + " " + Integer.lowestOneBit(x)
                    + " " + Integer.reverse(x) + " " + Integer.reverseBytes(x) + " " + Integer.rotateLeft(x, 5) + " "
                    + Integer.rotateRight(x, 37) + " " + Long.bitCount(x) + " " + Long.numberOfLeadingZeros(x) + " "
                    + Long.numberOfTrailingZeros((long) x << 20) + " " + Long.highestOneBit(x) + " "
                    + Long.lowestOneBit((long) x << 33) + " " + Long.reverse(x) + " " + Long.reverseBytes(x) + " "
                    + Long.rotateLeft(x, 70) + " " + Long.rotateRight(x, -3));
        }
    }

    static void hashes() {
        Boolean za = true;
        System.out.println(Integer.hashCode(77) + " " + Long.hashCode(1L << 40) + " " + Long.valueOf(-1).hashCode()
                + " " + Boolean.hashCode(true) + " " + Boolean.FALSE.hashCode() + " " + Character.hashCode('a') + " "
                + Short.valueOf((short) -7).hashCode() + " " + Byte.valueOf((byte) -7).hashCode() + " "
                + Double.hashCode(1.5) + " " + Float.hashCode(1.5f) + " " + "s".hashCode());
        System.out.println(Boolean.parseBoolean("TRUE") + " " + Boolean.parseBoolean("yes") + " "
                + Boolean.parseBoolean(null) + " " + Boolean.valueOf("true") + " " + Boolean.toString(false) + " "
                + Boolean.TRUE + " " + za.booleanValue() + " " + za.equals(true) + " " + za.equals("true") + " "
                + za.compareTo(false) + " " + Boolean.logicalXor(true, false) + " " + Boolean.logicalAnd(true, false)
                + " " + Boolean.logicalOr(true, false));
    }

    static void describe() {
        Function<Object, String> describe = v -> v.getClass().getSimpleName() + ":" + v;
        System.out.println(describe.apply(1) + " " + describe.apply(1L) + " " + describe.apply(1.0) + " "
                + describe.apply(1f) + " " + describe.apply('1') + " " + describe.apply(true) + " "
                + describe.apply((short) 1) + " " + describe.apply((byte) 1) + " " + describe.apply("1"));
        Object[] mixed = {1, 1L, 1.0, 1f, '1', "1", true, (short) 1, (byte) 1};
        String line = "";
        for (Object x : mixed) {
            for (Object y : mixed) {
                line += x.equals(y) ? "1" : "0";
            }
            line += " ";
        }
        System.out.println(line);
        Comparable<Integer> comparable = 5;
        Comparable<Double> comparableDouble = 2.5;
        System.out.println(comparable.compareTo(3) + " " + comparable.compareTo(9) + " "
                + comparableDouble.compareTo(Double.NaN) + " " + Double.valueOf(0.0).compareTo(-0.0) + " "
                + Float.valueOf(1f).compareTo(1f) + " " + Long.valueOf(4).compareTo(5L) + " "
                + Short.valueOf((short) 3).compareTo((short) 1) + " " + Byte.valueOf((byte) 3).compareTo((byte) 10));
    }
}
