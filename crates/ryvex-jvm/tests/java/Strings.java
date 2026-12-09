public class Strings {
    static String kind(String s) {
        switch (s) {
            case "apple":
            case "pear":
                return "fruit";
            case "Aa":
                return "first of a pair";
            case "BB":
                return "second of a pair";
            case "":
                return "empty";
            default:
                return "unknown";
        }
    }

    static void attempt(int which) {
        String s = "hello";
        StringBuilder sb = new StringBuilder("builder");
        String none = null;
        try {
            switch (which) {
                case 0: System.out.println(s.charAt(5)); break;
                case 1: System.out.println(s.charAt(-1)); break;
                case 2: System.out.println(s.substring(3, 2)); break;
                case 3: System.out.println(s.substring(6)); break;
                case 4: System.out.println(s.substring(-1, 2)); break;
                case 5: System.out.println(s.substring(2, 9)); break;
                case 6: System.out.println(none.length()); break;
                case 7: System.out.println(s.concat(none)); break;
                case 8: System.out.println(sb.charAt(7)); break;
                case 9: sb.deleteCharAt(10); break;
                case 10: sb.insert(9, "x"); break;
                case 11: sb.setLength(-1); break;
                case 12: System.out.println(sb.substring(3, 1)); break;
                case 13: sb.delete(5, 2); break;
                case 14: System.out.println(new String(new char[3], 1, 5)); break;
                case 15: System.out.println("ab".repeat(-1)); break;
                case 16: System.out.println(s.compareTo(none)); break;
                case 17: sb.setCharAt(7, 'x'); break;
                case 18: System.out.println(s.equals(none) + " " + s.equalsIgnoreCase(none) + " " + s.subSequence(1, 3)); break;
                case 19: System.out.println(s.subSequence(4, 2)); break;
                case 20: System.out.println(s.contains(none)); break;
                case 21: System.out.println(s.indexOf(none)); break;
                default: System.out.println("no such case");
            }
            System.out.println(which + " passed");
        } catch (RuntimeException e) {
            System.out.println(which + " " + e);
        }
    }

    static void part0() {
        String s = "Hello, World";
        System.out.println(s.length() + " " + s.charAt(4) + " " + s.isEmpty() + " " + "".isEmpty() + " " + s.hashCode()
                + " " + "".hashCode() + " " + "polygenelubricants".hashCode());
        System.out.println(s.substring(7) + "|" + s.substring(0, 5) + "|" + s.substring(12) + "|" + s.substring(3, 3)
                + "|" + s.subSequence(1, 4));
        System.out.println(s.indexOf('o') + " " + s.indexOf('o', 5) + " " + s.indexOf('z') + " " + s.indexOf("World")
                + " " + s.indexOf("l", 4) + " " + s.indexOf("") + " " + s.lastIndexOf('o') + " " + s.indexOf("lo, ")
                + " " + s.indexOf('o', -5) + " " + s.indexOf('o', 50) + " " + s.indexOf("xyz") + " "
                + s.indexOf("", 50));
        System.out.println(s.contains("lo, W") + " " + s.contains("low") + " " + s.startsWith("Hell") + " "
                + s.startsWith("World", 7) + " " + s.endsWith("ld") + " " + s.endsWith("") + " " + s.startsWith("x")
                + " " + s.startsWith("Hello, World!") + " " + s.startsWith("", 12) + " " + s.startsWith("", 13));
        System.out.println(s.toUpperCase() + " " + s.toLowerCase() + " " + "  padded\t\n".trim() + "|" + " ".trim()
                + "|" + s.replace('l', 'L') + " " + s.replace("l", "[l]") + " " + s.replace("", "-") + " "
                + "aaa".replace("aa", "b") + " " + s.concat("!") + " " + "ab".repeat(3) + "ab".repeat(0) + " "
                + s.replace("World", "") + ".");
    }

    static void equality() {
        String s = "Hello, World";
        System.out.println(s.equals("Hello, World") + " " + s.equals("hello, world") + " "
                + s.equalsIgnoreCase("hello, world") + " " + s.equals(null) + " " + s.equals((Object) s.length()) + " "
                + (s == "Hello, World") + " " + (s.substring(0) == s) + " " + (new String(s) == s) + " "
                + new String(s).equals(s) + " " + ("Hel" + "lo" == "Hello"));
        System.out.println("a".compareTo("b") + " " + "b".compareTo("a") + " " + "abc".compareTo("abc") + " "
                + "abc".compareTo("ab") + " " + "ab".compareTo("abcd") + " " + "A".compareTo("a") + " "
                + "é".compareTo("z") + " " + "apple".compareTo("apricot") + " "
                + ((Comparable<String>) "x").compareTo("y"));
        char[] chars = s.toCharArray();
        chars[0] = 'J';
        System.out.println(new String(chars) + " " + s + " " + String.valueOf(chars, 0, 5).length() + " "
                + String.valueOf(chars) + " " + chars.length + " " + new String() + "|" + String.copyValueOf(chars));
        System.out.println(kind("apple") + " " + kind("pear") + " " + kind("Aa") + " " + kind("BB") + " " + kind("")
                + " " + kind("AaBB") + " " + "Aa".hashCode() + " " + "BB".hashCode());

    }

    static void concatenation() {
        // Concatenation of every type.
        byte b = -5;
        short sh = 300;
        char c = 'c';
        int i = Integer.MIN_VALUE;
        long l = Long.MAX_VALUE;
        float f = 1.5f;
        double d = -0.0;
        boolean z = true;
        Object o = null;
        String n = null;
        int[] arr = null;
        System.out.println("" + b + sh + c + i + l + f + d + z + o + n + arr + 'x' + 1 + 2L + 3.0f + 4.0 + false);
        System.out.println(1 + 2 + "3" + 4 + 5 + " " + (1 + 2) + ('a' + 'b') + " " + (char) ('a' + 1) + "" + 'a' + 'b');
        String acc = "";
        for (int k = 0; k < 5; k++) {
            acc += k;
            acc += ',';
        }
        acc += null;
        acc += 1.0;
        System.out.println(acc + " \\ \" \t| \u0001 %");
        final String constant = "con" + "stant" + 1 + 'c' + 2.5 + true;
        System.out.println(constant + constant.length());
        System.out.println(String.valueOf(1) + String.valueOf('c') + String.valueOf(2L) + String.valueOf(true)
                + String.valueOf(1.5f) + String.valueOf(2.5) + String.valueOf((Object) null) + String.valueOf(o)
                + String.valueOf((Object) "s"));

    }

    static void builders() {
        // StringBuilder.
        StringBuilder sb = new StringBuilder();
        sb.append("a").append('b').append(1).append(2L).append(1.5f).append(2.5).append(true).append((Object) null)
                .append((String) null).append(new char[] {'x', 'y'}).append(sb.length()).append((Object) "obj")
                .append(new StringBuilder("inner")).append("0123456789", 2, 5);
        System.out.println(sb + " " + sb.length() + " " + sb.charAt(2) + " " + sb.indexOf("true") + " "
                + sb.toString().length());
        sb.setLength(5);
        sb.insert(0, "start-").insert(3, 42).insert(sb.length(), '!').insert(1, true).insert(0, 1.5).insert(2, 7L);
        System.out.println(sb);
        sb.reverse();
        System.out.println(sb);
        sb.deleteCharAt(0).delete(2, 6).setCharAt(0, 'Z');
        System.out.println(sb + " " + sb.substring(3) + " " + sb.substring(1, 4) + " " + sb.isEmpty());
        sb.setLength(0);
        System.out.println("[" + sb + "] " + sb.isEmpty() + " " + sb.length());
        sb.setLength(3);
        System.out.println(sb.length() + " " + (int) sb.charAt(1));
    }

    static void moreBuilders() {
        StringBuilder big = new StringBuilder(4);
        for (int k = 0; k < 2000; k++) {
            big.append(k % 10);
        }
        System.out.println(big.length() + " " + big.charAt(1999) + " " + big.substring(1990));
        StringBuffer buffer = new StringBuffer("buf");
        buffer.append(1).append('c').append("s").insert(0, "<").append(">");
        System.out.println(buffer + " " + buffer.length() + " " + buffer.reverse());
        CharSequence seq = new StringBuilder("seq");
        System.out.println(seq.length() + " " + seq.charAt(1) + " " + seq + " " + seq.subSequence(1, 3) + " "
                + "seq".contentEquals(seq) + " " + "x".contains(seq) + " " + String.join("-", "a", seq, "c"));

    }

    static void characters() {
        // Characters.
        String all = "aZ5 _\t\n~@";
        for (int k = 0; k < all.length(); k++) {
            char ch = all.charAt(k);
            System.out.println((int) ch + " " + Character.isDigit(ch) + " " + Character.isLetter(ch) + " "
                    + Character.isLetterOrDigit(ch) + " " + Character.isUpperCase(ch) + " " + Character.isLowerCase(ch)
                    + " " + Character.isWhitespace(ch) + " " + Character.toUpperCase(ch) + " "
                    + Character.toLowerCase(ch) + " " + Character.getNumericValue(ch) + " " + Character.digit(ch, 16)
                    + " " + Character.digit(ch, 36) + " " + (int) Character.toUpperCase(ch));
        }
        Character boxed = 'q';
        Character other = 'q';
        System.out.println(boxed + " " + boxed.charValue() + " " + boxed.equals(other) + " " + (boxed == other) + " "
                + boxed.compareTo('a') + " " + boxed.hashCode() + " " + Character.toString('t') + " "
                + Character.valueOf('v') + " " + Character.compare('a', 'b') + " " + (char) (boxed + 1) + " "
                + Character.MAX_VALUE / 2 + " " + Character.isDigit('7'));

    }

    static void output() {
        // UTF-8 on the way out.
        System.out.println("café üñ 中文 € 😀 " + "é".length() + " "
                + "😀".length() + " " + (int) "€".charAt(0));
        System.out.println("lone \ud83d surrogate \ude00 pair 😀.");
        System.out.print('é');
        System.out.print("é\n");
        System.out.println(new char[] {'中', 'x'});
        for (int k = 0; k < 22; k++) {
            attempt(k);
        }
    }

    static void printing() {
        System.out.print("a");
        System.out.print('b');
        System.out.print(1);
        System.out.print(2L);
        System.out.print(1.5f);
        System.out.print(2.5);
        System.out.print(true);
        System.out.print((Object) null);
        System.out.print((String) null);
        System.out.print(new char[] {'!', '\n'});
        System.out.println();
        System.out.println((Object) "object");
        System.out.println(new StringBuilder("sb"));
        System.out.println(Integer.valueOf(5));
        System.out.println((String) null);
        System.out.println((Object) null);
        String longText = "x".repeat(5000) + "é".repeat(700) + "end";
        System.out.println(longText);
        System.out.println(longText.length() + " " + longText.hashCode() + " " + longText.indexOf("end") + " "
                + longText.lastIndexOf('x'));
    }

    public static void main(String[] args) {
        part0();
        equality();
        concatenation();
        builders();
        moreBuilders();
        characters();
        output();
        printing();
    }
}
