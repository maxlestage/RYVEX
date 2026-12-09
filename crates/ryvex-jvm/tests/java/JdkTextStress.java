import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Text written as bytes and read back, and numbers read from text, while the collector runs at every allocation. */
public class JdkTextStress {
    public static void main(String[] args) throws Exception {
        Charset[] charsets = {
            StandardCharsets.UTF_8, StandardCharsets.ISO_8859_1, StandardCharsets.US_ASCII,
            StandardCharsets.UTF_16, StandardCharsets.UTF_16BE, StandardCharsets.UTF_16LE
        };
        String[] texts = {"", "abc", "café €5", "😀!", "a\ud800b", "ÿĀ߿ࠀ"};
        List<String> back = new ArrayList<>();
        for (Charset cs : charsets) {
            for (String s : texts) {
                byte[] b = s.getBytes(cs);
                String t = new String(b, cs);
                back.add(t);
                System.out.println(cs + " " + b.length + " " + t.length() + " " + t.equals(s) + " " + new String(b, 0, b.length / 2, cs).length());
            }
        }
        System.out.println(back.size() + " " + String.join("|", back).hashCode());
        System.out.println(new String("xéy".getBytes("latin1"), "ISO-8859-1") + " " + Arrays.toString("é".getBytes()));
        double sum = 0;
        for (String s : List.of("1.5", "-2.25e3", "0x1p-2", "  7  ", "NaN")) sum += Double.parseDouble(s) + Float.parseFloat(s);
        System.out.println(sum);
        System.out.println(String.format(Locale.GERMANY, "%.3f", Math.E) + " " + Locale.FRANCE + " " + Locale.CANADA_FRENCH.hashCode());
    }
}
