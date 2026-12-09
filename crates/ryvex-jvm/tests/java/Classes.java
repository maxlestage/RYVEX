import java.util.Locale;

// What a program asks of its classes and of the text of the class
// library beyond the everyday: the classes of the primitive types,
// classes by a name that is a constant, the trace of the stack (which
// has no elements), and text through `Appendable` and `Locale`.
public class Classes {
    static int loaded;

    static class Lazy {
        static { loaded++; }
        static int value = 7;
    }

    static void write(Appendable out, CharSequence text) throws java.io.IOException {
        out.append(text).append(':').append(text, 1, 3);
    }

    public static void main(String[] args) throws Exception {
        Class<?> ints = int.class;
        System.out.println(ints + " " + ints.getName() + " " + ints.isPrimitive() + " " + (ints == Integer.TYPE) + " " + ints.getSuperclass()
            + " " + String.class.isPrimitive() + " " + double.class.getSimpleName() + " " + (boolean.class == Boolean.TYPE) + " "
            + (char.class == Character.TYPE) + " " + ((Object) long.class == ints) + " " + ints.isInterface() + " " + ints.isArray());
        System.out.println(Class.forName("java.lang.String") == String.class);
        System.out.println(loaded);
        Class<?> lazy = Class.forName("Classes$Lazy");
        System.out.println(loaded + " " + lazy.getName() + " " + Lazy.value);
        for (int i = 0; i < 2; i++) {
            try {
                System.out.println(Class.forName("no.such.Thing"));
            } catch (ClassNotFoundException e) {
                System.out.println("not found: " + e.getMessage());
            }
        }
        try {
            System.out.println(Class.forName("int"));
        } catch (ClassNotFoundException e) {
            System.out.println("not found: " + e.getMessage());
        }
        Exception e = new IllegalStateException("x");
        e.setStackTrace(new StackTraceElement[] {new StackTraceElement("C", "m", "C.java", 3)});
        StackTraceElement frame = new StackTraceElement("pkg.C", "run", "C.java", 12);
        System.out.println(frame.getClassName() + " " + frame.getMethodName() + " " + frame.getFileName() + " " + frame.getLineNumber());
        StringBuilder b = new StringBuilder();
        write(b, "abcd");
        write(new StringBuffer(), "xyz");
        System.out.println(b + " " + "MiXed".toUpperCase(Locale.ROOT) + " " + "MiXed".toLowerCase(Locale.ENGLISH));
        String s = "Hello, World, hello";
        System.out.println(s.regionMatches(7, "World", 0, 5) + " " + s.regionMatches(7, "world", 0, 5) + " " + s.regionMatches(true, 7, "wORLd", 0, 5)
            + " " + s.regionMatches(-1, "H", 0, 1) + " " + s.regionMatches(18, "ox", 0, 2) + " " + s.regionMatches(3, "x", 0, 0) + " "
            + s.regionMatches(false, 14, "Hello", 0, 5) + " " + s.regionMatches(0, "Hello", 1, Integer.MAX_VALUE));
        System.out.println(s.lastIndexOf("ello") + " " + s.lastIndexOf("ello", 14) + " " + s.lastIndexOf("ello", 0) + " " + s.lastIndexOf("") + " "
            + s.lastIndexOf("zz") + " " + s.lastIndexOf("Hello", -3) + " " + "aaa".lastIndexOf("aa") + " " + s.lastIndexOf("H", 99));
    }
}
