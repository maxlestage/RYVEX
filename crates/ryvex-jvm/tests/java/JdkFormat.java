import java.util.ArrayList;
import java.util.IllegalFormatException;
import java.util.List;

// Text made after a format: String.format, String.formatted and printf,
// whose code is that of java.util.Formatter of the JDK the test finds.
public class JdkFormat {
    record Point(int x, int y) {}

    static void integers() {
        int[] ints = {0, 1, -1, 42, -42, 255, 65535, 123456789, Integer.MAX_VALUE, Integer.MIN_VALUE};
        for (int i : ints) {
            System.out.println(String.format("[%d] [%5d] [%-6d|] [%05d] [%+d] [% d] [%,d] [%(d] [%x] [%X] [%08x] [%o] [%#x] [%#o]",
                i, i, i, i, i, i, i, i, i, i, i, i, i, i));
        }
        long[] longs = {0L, -1L, 1234567890123L, Long.MAX_VALUE, Long.MIN_VALUE};
        for (long l : longs) {
            System.out.println(String.format("%d %,d %x %o %20d|%-20d|", l, l, l, l, l, l));
        }
        System.out.println(String.format("%d %d %x %x", (byte) -1, (short) -1, (byte) -1, (short) -1));
        System.out.println(String.format("%d %x", new java.math.BigInteger("-123456789012345678901234567890"),
            new java.math.BigInteger("255")));
    }

    static void floats() {
        double[] ds = {0.0, -0.0, 1.0, -1.5, 0.1, 0.125, 0.15, 0.25, 2.5, 3.14159265358979, 100.0, 1234567.891, 1e-5,
            6.02214076e23, 1e300, 4.9e-324, Double.MAX_VALUE, Double.NaN, Double.POSITIVE_INFINITY,
            Double.NEGATIVE_INFINITY, 0.005, 0.015, 1.005, 2.675, 999.9999};
        for (double d : ds) {
            System.out.println(String.format("[%f] [%.2f] [%.0f] [%10.3f] [%-10.1f|] [%e] [%.3e] [%E] [%g] [%.3g] [%a]",
                d, d, d, d, d, d, d, d, d, d, d));
            System.out.println(String.format("[%+.4f] [%,.2f] [%(.1f] [%012.4f] [% .3f] [%.10f] [%.15e] [%#.0f]", d, d, d, d,
                d, d, d, d));
        }
        float[] fs = {0.1f, 1.0f / 3, 16777216f, 3.4e38f, 1.4e-45f};
        for (float f : fs) {
            System.out.println(String.format("%f %.3f %e %g %s", f, f, f, f, f));
        }
        System.out.println(String.format("%.3f %s", new java.math.BigDecimal("1.23456"), new java.math.BigDecimal("1.50")));
    }

    static void others() {
        System.out.println(String.format("%s|%10s|%-10s|%.3s|%S|%s|%s", "abc", "right", "left", "truncate", "upper", null, 42));
        System.out.println(String.format("%c%c%c %C %c", 'a', 'b', (int) 'c', 'd', 0x1F600));
        System.out.println(String.format("%b %b %b %B %b %5b|", true, false, null, true, "x", false));
        System.out.println(String.format("%h %h %h", "hello", 42, null));
        System.out.println(String.format("100%% done%n%s", "next line"));
        System.out.println(String.format("%2$s %1$s %2$s %<s %s %s", "a", "b"));
        System.out.println(String.format("%s %s", new Point(1, 2), List.of(1, 2, 3)));
        System.out.println(String.format("%-8s|%8s|", true, 'x'));
        System.out.println("%d apples and %s".formatted(3, "pears"));
        System.out.println(String.format("no arguments"));
        System.out.println(String.format("%s", (Object) new String[] {"x"}.length));
        StringBuilder table = new StringBuilder();
        String[] names = {"alpha", "beta", "gamma"};
        for (int i = 0; i < names.length; i++) {
            table.append(String.format("%-6s|%6.2f|%3d%%%n", names[i], i * 12.345, i * 33));
        }
        System.out.print(table);
        System.out.printf("printf %d %s %.2f%n", 7, "seven", 7.0);
        System.out.printf("%s%n", "only");
        System.out.format("format %x%n", 255);
        System.err.printf("err %d%n", 1);
    }

    static void errors() {
        String[] formats = {"%d", "%q", "%.2d", "%-d", "%5", "%s %s", "%c", "%,x", "%#s", "%0s"};
        Object[][] arguments = {{"text"}, {1}, {1}, {1}, {1}, {"one"}, {"text"}, {1}, {"s"}, {"s"}};
        for (int i = 0; i < formats.length; i++) {
            try {
                System.out.println(String.format(formats[i], arguments[i]));
            } catch (IllegalFormatException e) {
                System.out.println(e.getClass().getName() + ": " + e.getMessage());
            }
        }
        List<String> lines = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            lines.add(String.format("%03d:%5.1f:%s", i, i / 7.0, Integer.toBinaryString(i)));
        }
        System.out.println(lines.get(0) + " " + lines.get(150) + " " + lines.get(299) + " " + String.join(",", lines).hashCode());
    }

    public static void main(String[] args) {
        integers();
        floats();
        others();
        errors();
    }
}
