import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Text: numbers read from it, text as bytes in the charsets every JDK has, and the locales of formats. */
public class JdkText {
    static final Charset[] CHARSETS = {
        StandardCharsets.UTF_8, StandardCharsets.ISO_8859_1, StandardCharsets.US_ASCII,
        StandardCharsets.UTF_16, StandardCharsets.UTF_16BE, StandardCharsets.UTF_16LE
    };

    static String hex(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) b.append(String.format("%04x ", (int) c));
        return b.toString();
    }

    static String hex(byte[] bytes) {
        StringBuilder b = new StringBuilder();
        for (byte x : bytes) b.append(String.format("%02x", x & 0xff));
        return b.toString();
    }

    static byte[] bytes(int... values) {
        byte[] b = new byte[values.length];
        for (int i = 0; i < values.length; i++) b[i] = (byte) values[i];
        return b;
    }

    public static void main(String[] args) throws Exception {
        parse();
        chars();
        decode();
        encode();
        utf16();
        charsets();
        roundTrips();
        locales();
    }

    static void parse() {
        String[] good = {
            "0", "1", "-1.5", "3.141592653589793", "1e10", "1E-10", "  42.0  ", "Infinity", "-Infinity", "NaN", "+7",
            "0x1.8p1", "1.7976931348623157E308", "4.9E-324", "2.2250738585072014E-308", "1e400", "1e-400",
            "123456789012345678901234567890", "0.1", "0.30000000000000004", "9007199254740993", "1d", "2.5f", ".5", "5.",
            "-0", "-0.0"
        };
        for (String s : good) {
            double d = Double.parseDouble(s);
            float f = Float.parseFloat(s);
            System.out.println(s.trim() + " -> " + d + " " + f + " " + Double.valueOf(s) + " " + Float.valueOf(s) + " "
                + Double.doubleToRawLongBits(d));
        }
        String[] bad = {"", "abc", "1.2.3", "--1", "1e", "0x", " ", "1,5"};
        for (String s : bad) {
            try { Double.parseDouble(s); System.out.println("parsed " + s); }
            catch (NumberFormatException e) { System.out.println(e.getMessage()); }
            try { Float.parseFloat(s); System.out.println("parsed " + s); }
            catch (NumberFormatException e) { System.out.println(e.getMessage()); }
        }
        try { Double.parseDouble(null); } catch (NullPointerException e) { System.out.println("NPE"); }
        double sum = 0;
        for (int i = 0; i < 1000; i++) sum += Double.parseDouble(i + "." + (i * 7 % 1000));
        System.out.println(sum);
        System.out.println(Double.parseDouble(Double.toString(Math.PI)) == Math.PI);
    }

    static void chars() {
        try { "abc".getChars(0, 5, new char[5], 0); } catch (Exception e) { System.out.println(e); }
        try { "abc".getChars(2, 1, new char[5], 0); } catch (Exception e) { System.out.println(e); }
        try { "abc".getChars(0, 2, new char[1], 0); } catch (Exception e) { System.out.println(e); }
        try { "abc".getChars(0, 2, new char[5], -1); } catch (Exception e) { System.out.println(e); }
        try { "abc".getChars(0, 2, null, 0); } catch (Exception e) { System.out.println(e); }
        char[] c = new char[5];
        "abcd".getChars(1, 3, c, 2);
        System.out.println(new String(c).replace('\0', '.'));
    }

    /** UTF-8 that is not well formed, as each decoder replaces it. */
    static void decode() {
        int[][] cases = {
            {0xc3}, {0xc3, 0x41}, {0xc0, 0x80}, {0xc1, 0xbf}, {0xe0, 0x80, 0x80}, {0xe0, 0xa0}, {0xe0, 0xa0, 0x41},
            {0xe0, 0x41}, {0xed, 0xa0, 0x80}, {0xed, 0xbf, 0xbf, 0x41}, {0xef, 0xbf}, {0xf0, 0x80, 0x80, 0x80},
            {0xf0, 0x90, 0x80}, {0xf0, 0x90}, {0xf0}, {0xf4, 0x90, 0x80, 0x80}, {0xf5, 0x80}, {0xff}, {0x80},
            {0xbf, 0x41}, {0xf0, 0x9f, 0x98, 0x80}, {0xf0, 0x9f, 0x98, 0x41}, {0xf4, 0x8f, 0xbf, 0xbf},
            {0xe2, 0x82, 0xac}, {0xe2, 0x82}, {0xe2, 0x41, 0x42}, {0xf1, 0x80, 0x41}, {0xf1, 0x41}, {0xf4, 0x41},
            {0xf0, 0x80}, {0xf0, 0x8f, 0x41}, {0xf8, 0x88, 0x80, 0x80, 0x80}, {0xe0, 0x9f, 0x80}, {0xc2, 0xc2, 0xa9},
            {0xf0, 0x90, 0x80, 0xc2, 0xa9}, {0xed, 0x9f, 0xbf}, {0xee, 0x80, 0x80}, {0xf3, 0xbf, 0xbf, 0xbf},
            {0xe0, 0xa0, 0xc0}, {0xf4, 0x8f, 0x41}, {0xf4, 0x80, 0x80, 0x41}, {0xed, 0xa0}, {0xed, 0xa0, 0x41},
            {0xed, 0x41}, {0xed}, {0xed, 0xbf, 0xc0}, {0xe0, 0xa0, 0x80}, {0xef, 0xbf, 0xbf}, {0xe0, 0x80}, {0xe0, 0x9f},
            {0xf0, 0x8f, 0x80, 0x80}, {0xf4, 0x8f, 0xbf}, {0xf4, 0x90}, {0xf0, 0x90, 0x41, 0x41}, {0xf0, 0x90, 0x80, 0x41},
            {0xf1}, {0xf1, 0x80}, {0xf1, 0x80, 0x80}, {0xf5}, {0xf5, 0x41}, {0xf7, 0xbf, 0xbf, 0xbf}, {0xe1, 0x80, 0xc0},
            {0xc2}, {0xdf, 0xbf}, {0xe0, 0xa0, 0x80, 0x80}, {0xe1, 0x80, 0x80, 0xed, 0xa0, 0x80, 0x41}
        };
        for (int[] c : cases) {
            byte[] b = bytes(c);
            System.out.println(hex(new String(b, StandardCharsets.UTF_8)) + "| " + hex(new String(b))
                + "| " + hex(new String(b, StandardCharsets.US_ASCII))
                + "| " + hex(new String(b, 0, b.length, StandardCharsets.ISO_8859_1)));
        }
    }

    /** What a charset cannot write, as each encoder replaces it. */
    static void encode() {
        String[] texts = {"\ud800", "a\ud800b", "\udc00", "😀", "\ud83d", "é€ÿĀ", "", "x\udc00\ud800"};
        for (String s : texts) {
            StringBuilder line = new StringBuilder();
            for (Charset cs : CHARSETS) line.append(hex(s.getBytes(cs))).append(' ');
            System.out.println(line + hex(s.getBytes()));
        }
    }

    static void utf16() {
        byte[][] cases = {
            bytes(0xfe, 0xff, 0, 0x41), bytes(0xff, 0xfe, 0x41, 0), bytes(0, 0x41, 0), bytes(0xd8, 0, 0, 0x41),
            bytes(0xdc, 0, 0, 0x41), bytes(0xd8, 0x3d, 0xde, 0), bytes(0xd8, 0x3d), bytes(0xd8, 0x3d, 0),
            bytes(0xd8, 0x3d, 0xd8, 0x3d, 0xde, 0), bytes(0xfe, 0xff), bytes(0xfe), bytes(), bytes(0x41),
            bytes(0xff, 0xfe, 0x3d, 0xd8, 0x41, 0), bytes(0, 0x41, 0xfe, 0xff, 0, 0x42)
        };
        for (byte[] b : cases) {
            System.out.println(hex(new String(b, StandardCharsets.UTF_16)) + "| " + hex(new String(b, StandardCharsets.UTF_16BE))
                + "| " + hex(new String(b, StandardCharsets.UTF_16LE)));
        }
    }

    static void charsets() throws Exception {
        System.out.println("".getBytes(StandardCharsets.UTF_16).length + " " + "x".getBytes("utf-16").length + " "
            + Charset.defaultCharset() + " " + Charset.forName("latin1") + " " + StandardCharsets.UTF_8.name());
        String[] names = {"UTF8", "utf-8", "ISO8859_1", "Latin1", "ascii", "US-ASCII", "UnicodeBig", "utf-16le", "X-UTF-16BE"};
        for (String name : names) {
            System.out.println(name + " " + hex("Aé€".getBytes(name)) + " " + Charset.forName(name) + " "
                + new String(bytes(0x41, 0xc3, 0xa9), name).length());
        }
        try { "x".getBytes((String) null); } catch (NullPointerException e) { System.out.println(e); }
        try { "x".getBytes((Charset) null); } catch (NullPointerException e) { System.out.println(e); }
        try { new String((byte[]) null, StandardCharsets.UTF_8); } catch (NullPointerException e) { System.out.println(e); }
        try { new String(new byte[3], 2, 5, StandardCharsets.UTF_8); } catch (Exception e) { System.out.println(e); }
        try { new String(new byte[3], -1, 1); } catch (Exception e) { System.out.println(e); }
        try { new String(new byte[3], 1, -1, "UTF-8"); } catch (Exception e) { System.out.println(e); }
        System.out.println(new String(bytes(0x61, 0x62, 0x63, 0x64), 1, 2) + new String(bytes(0x61, 0xe9), "ISO-8859-1"));
    }

    /** Text of every kind of character, written and read back in each charset. */
    static void roundTrips() {
        StringBuilder text = new StringBuilder();
        Random random = new Random(11);
        for (int i = 0; i < 3000; i++) {
            int kind = random.nextInt(4);
            int point = kind == 0 ? random.nextInt(0x80) : kind == 1 ? 0x80 + random.nextInt(0x780)
                : kind == 2 ? 0x800 + random.nextInt(0xd000) : 0x10000 + random.nextInt(0x100000);
            text.appendCodePoint(point);
        }
        String s = text.toString();
        for (Charset cs : CHARSETS) {
            byte[] b = s.getBytes(cs);
            String back = new String(b, cs);
            int sum = 0;
            for (byte x : b) sum = sum * 31 + x;
            System.out.println(cs + " " + b.length + " " + sum + " " + back.length() + " " + back.equals(s) + " " + back.hashCode());
        }
    }

    static void locales() {
        Locale[] locales = {
            Locale.ROOT, Locale.ENGLISH, Locale.US, Locale.UK, Locale.CANADA, Locale.FRANCE, Locale.FRENCH, Locale.GERMANY,
            Locale.GERMAN, Locale.ITALY, Locale.ITALIAN, Locale.CANADA_FRENCH, Locale.JAPAN, Locale.JAPANESE, Locale.KOREA,
            Locale.KOREAN, Locale.CHINA, Locale.CHINESE, Locale.SIMPLIFIED_CHINESE, Locale.TRADITIONAL_CHINESE, Locale.TAIWAN,
            Locale.PRC
        };
        Map<Locale, Integer> count = new HashMap<>();
        for (Locale l : locales) {
            count.merge(l, 1, Integer::sum);
            System.out.println(l + " [" + l.getLanguage() + "|" + l.getCountry() + "|" + l.getVariant() + "|" + l.getScript() + "] "
                + l.hashCode() + " " + l.toLanguageTag() + " " + l.equals(Locale.US) + " "
                + String.format(l, "%.2f %e %08.3f %s %S %b %x %d %g %10.4f|%-9.1f|%+.3e", -1234.5, 12345.678, -3.25, "abc",
                    "abc", true, 255, -42, 0.0001234, Math.PI, 2.5, -0.000123));
            System.out.printf(l, "%.3f%n", 1.0 / 3);
        }
        System.out.println(count);
        System.out.println(Locale.CHINA == Locale.PRC);
        System.out.println(Locale.getDefault() + " " + String.format("%,d %,.2f", 1234567, 9876543.21) + " "
            + String.format(Locale.US, "%,d", -1234567));
        System.out.println("TITLE".toLowerCase(Locale.FRANCE) + "title".toUpperCase(Locale.GERMANY));
    }
}
