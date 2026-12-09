import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

// Regular expressions: Pattern and Matcher, and the methods of String
// that use them, whose code is that of java.util.regex of the JDK the
// test finds.
public class JdkRegex {
    static void matching() {
        String[][] cases = {{"a*b", "aaab"}, {"a*b", "aaa"}, {"[0-9]+", "12345"}, {"\\d{3}-\\d{4}", "555-1234"},
            {"(foo|bar)+", "foobarfoo"}, {"[a-z&&[^aeiou]]+", "bcdfg"}, {"\\w+@\\w+\\.com", "me@example.com"},
            {"(?i)hello", "HeLLo"}, {".*", ""}, {"a.c", "a\nc"}, {"(?s)a.c", "a\nc"}, {"\\s*x\\s*", "  x "},
            {"(a)(b)?c", "ac"}, {"^$", ""}, {"[^abc]", "d"}, {"\\p{Upper}\\p{Lower}+", "Word"}, {"x{2,3}", "xxxx"},
            {"(\\d+)\\.(\\d+)", "3.14"}, {"a++a", "aaa"}, {"(?<year>\\d{4})-(?<month>\\d\\d)", "2024-05"}};
        for (String[] c : cases) {
            System.out.println(c[0] + " ~ " + c[1].replace("\n", "\\n") + ": " + Pattern.matches(c[0], c[1]) + " "
                + c[1].matches(c[0]));
        }
    }

    static void finding() {
        Pattern words = Pattern.compile("[A-Za-z]+");
        Matcher m = words.matcher("The quick brown fox, 42 times; jumps!");
        StringBuilder found = new StringBuilder();
        while (m.find()) {
            found.append(m.group()).append('@').append(m.start()).append('-').append(m.end()).append(' ');
        }
        System.out.println(found);
        Pattern date = Pattern.compile("(?<year>\\d{4})-(?<month>\\d{2})-(?<day>\\d{2})");
        Matcher d = date.matcher("from 2023-01-15 to 2024-12-31.");
        while (d.find()) {
            System.out.println(d.group(0) + " " + d.group(1) + "/" + d.group("month") + "/" + d.group("day") + " groups "
                + d.groupCount() + " at " + d.start(2));
        }
        Matcher p = Pattern.compile("(a)|(b)").matcher("b");
        System.out.println(p.matches() + " " + p.group(1) + " " + p.group(2) + " " + p.start(1));
        Matcher look = Pattern.compile("\\d+(?=px)").matcher("10px 20em 30px");
        while (look.find()) {
            System.out.print(look.group() + " ");
        }
        System.out.println();
        Matcher back = Pattern.compile("(\\w)\\1").matcher("hello bookkeeper");
        int count = 0;
        while (back.find()) {
            count++;
        }
        System.out.println("doubled letters " + count);
        Matcher region = Pattern.compile("o").matcher("foo boo");
        System.out.println(region.lookingAt() + " " + region.find(4) + " " + region.start() + " " + region.hitEnd());
        System.out.println(Pattern.compile("x*").matcher("aaa").replaceAll("-"));
        System.out.println(Pattern.compile("CASE", Pattern.CASE_INSENSITIVE).matcher("a case of Case").replaceAll("_"));
        System.out.println(Pattern.quote("1+1=2") + " " + "1+1=2".matches(Pattern.quote("1+1=2")));
    }

    static void replacing() {
        System.out.println("a1b22c333".replaceAll("\\d+", "#"));
        System.out.println("a1b22c333".replaceFirst("\\d+", "#"));
        System.out.println("John Smith".replaceAll("(\\w+) (\\w+)", "$2, $1"));
        System.out.println("x.y.z".replaceAll("\\.", "\\$"));
        System.out.println("tabs\tand  spaces".replaceAll("\\s+", " "));
        Matcher m = Pattern.compile("(\\d+)").matcher("1 + 22 = 23");
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, String.valueOf(Integer.parseInt(m.group(1)) * 2));
        }
        m.appendTail(sb);
        System.out.println(sb);
        System.out.println(Pattern.compile("[aeiou]").matcher("functional").replaceAll(r -> r.group().toUpperCase()));
        System.out.println(Matcher.quoteReplacement("$1\\x"));
    }

    static void splitting() {
        String[] inputs = {"a,b,c", "a,,b,", ",a", "", "one  two   three", "k1=v1;k2=v2", "a1b2c3"};
        String[] regexes = {",", ",", ",", ",", "\\s+", "[;=]", "\\d"};
        for (int i = 0; i < inputs.length; i++) {
            System.out.println(Arrays.toString(inputs[i].split(regexes[i])) + " " + inputs[i].split(regexes[i]).length + " "
                + Arrays.toString(inputs[i].split(regexes[i], -1)) + " " + Arrays.toString(inputs[i].split(regexes[i], 2)));
        }
        System.out.println(Arrays.toString(Pattern.compile("\\|").split("x|y|z")));
        System.out.println(Arrays.toString("a.b.c".split("\\.")) + " " + Arrays.toString("hello".split("")));
        List<String> parts = Pattern.compile(":").splitAsStream("p:q:r").toList();
        System.out.println(parts);
    }

    static void errors() {
        String[] bad = {"(", "[a-", "*a", "a{2,1}", "\\"};
        for (String b : bad) {
            try {
                Pattern.compile(b);
                System.out.println("compiled " + b);
            } catch (PatternSyntaxException e) {
                System.out.println(e.getDescription() + " at " + e.getIndex() + " in " + e.getPattern());
            }
        }
        try {
            Matcher m = Pattern.compile("a").matcher("b");
            m.group();
        } catch (IllegalStateException e) {
            System.out.println(e.getMessage());
        }
        Pattern big = Pattern.compile("([a-z]+)(\\d*)");
        long total = 0;
        for (int i = 0; i < 400; i++) {
            Matcher m = big.matcher("item" + i + " other" + (i * 7));
            while (m.find()) {
                total += m.group(1).length() * 31L + m.group(2).length();
            }
        }
        System.out.println("total " + total);
    }

    // Beyond ASCII: the classes and the case of characters are those of
    // the JDK, with its tables of Unicode.
    static void unicode() {
        String text = "Ça déjà vu, Straße ÉTÉ 2024 Ωμέγα";
        Matcher m = Pattern.compile("\\p{L}+").matcher(text);
        StringBuilder words = new StringBuilder();
        while (m.find()) {
            words.append('<').append(m.group()).append('>');
        }
        System.out.println(words);
        System.out.println(Pattern.compile("été", Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(text).find() + " "
            + Pattern.compile("été", Pattern.CASE_INSENSITIVE).matcher(text).find() + " "
            + text.replaceAll("(?U)\\w+", "w") + " " + text.replaceAll("\\w+", "w"));
        for (char c : new char[] {'a', 'Z', '5', ' ', 'é', 'É', 'ß', 'Ω', '٣', ' ', '_'}) {
            System.out.print(c + ":" + Character.isLetter(c) + Character.isDigit(c) + Character.isUpperCase(c)
                + Character.isLowerCase(c) + Character.isWhitespace(c) + Character.isLetterOrDigit(c) + Character.toUpperCase(c)
                + Character.toLowerCase(c) + Character.getNumericValue(c) + Character.digit(c, 10) + " ");
        }
        System.out.println();
        System.out.println(Arrays.toString("α,β;γ".split("[,;]")) + " " + "x y z".split("\\s").length + " "
            + "x y z".split("(?U)\\s").length);
    }

    public static void main(String[] args) {
        unicode();
        matching();
        finding();
        replacing();
        splitting();
        errors();
    }
}
