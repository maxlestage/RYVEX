public class Bytecodes {
    long lf = 5;
    double df = 1.5;
    int f = 3;
    static long sl = 7;
    static double sd = 2.5;
    static int si = 1;
    final Object lock = new Object();

    // The forms of dup: values of one and two slots under one and two.
    static void dups() {
        int[] ia = {1, 2, 3};
        long[] la = {10, 20, 30};
        double[] da = {0.5, 1.5};
        Bytecodes o = new Bytecodes();
        int i = 0;
        int a = ia[i++] += 5;
        int b = ia[i]++;
        int c = ++ia[i];
        long d = la[1] += 7;
        long e = la[2]++;
        long g = --la[0];
        double h = da[0] *= 3;
        double k = da[1]++;
        System.out.println(a + " " + b + " " + c + " " + d + " " + e + " " + g + " " + h + " " + k + " " + ia[0] + ia[1]
                + la[0] + la[1] + la[2] + da[0] + da[1] + " " + i);
        long m = o.lf += 10;
        long n = o.lf++;
        long p = ++o.lf;
        double q = o.df /= 2;
        double r = o.df--;
        int s = o.f <<= 2;
        int t = o.f--;
        long u = sl *= 3;
        long v = sl--;
        double w = sd += 0.25;
        int x = si++ + ++si;
        System.out.println(m + " " + n + " " + p + " " + q + " " + r + " " + s + " " + t + " " + u + " " + v + " " + w
                + " " + x + " " + o.lf + o.df + o.f + sl + sd + si);
        int y, z;
        long yl, zl;
        y = z = 5;
        yl = zl = 1L << 40;
        ia[0] = ia[1] = z + 1;
        la[0] = la[1] = zl + 1;
        o.f = si = 9;
        o.lf = sl = 99;
        System.out.println(y + z + " " + (yl + zl) + " " + ia[0] + ia[1] + " " + la[0] + la[1] + " " + o.f + si + o.lf
                + sl);
        String str = null;
        String text = (str = "set") + str.length();
        Object[] boxes = new Object[2];
        Object got = boxes[0] = boxes[1] = text;
        System.out.println(text + got + boxes[0] + boxes[1]);
    }

    static int labeled() {
        int count = 0;
        outer:
        for (int i = 0; i < 10; i++) {
            int j = 0;
            do {
                if (j == i) {
                    continue outer;
                }
                if (i * j > 20) {
                    break outer;
                }
                count += j;
            } while (++j < 10);
        }
        int k = 0;
        while (true) {
            if (++k > 5) {
                break;
            }
            count += 100;
        }
        return count;
    }

    static String ternaries(int x, long y, double z, Object o) {
        String s = x > 0 ? y > 0 ? "pp" : "pn" : z > 0 ? "np" : o == null ? "nn0" : "nn1";
        long big = (x > 5 ? y : x) + (z > 1 ? 2L : 3);
        double d = x == 0 ? z : y;
        int i = o != null ? o.hashCode() : (x < 0 ? -1 : 1);
        Object picked = x > 0 ? "text" : (Object) Integer.valueOf(x);
        return s + " " + big + " " + d + " " + (o == null ? i : 0) + " " + picked + " "
                + (x > 0 && y > 0 || z > 0 && o == null);
    }

    synchronized int locked(int x) {
        synchronized (lock) {
            if (x < 0) {
                throw new IllegalArgumentException("negative");
            }
            synchronized (this) {
                return x * 2;
            }
        }
    }

    static synchronized long staticLocked(long x) {
        return x + 1;
    }

    static long manyLocals(int a, long b, double c, float d, short e, byte g, char h, boolean k) {
        long l0 = a, l1 = b, l2 = (long) c, l3 = (long) d, l4 = e, l5 = g, l6 = h, l7 = k ? 1 : 0;
        double d0 = a + 0.5, d1 = b * 2.0;
        int i0 = a + 1, i1 = a + 2, i2 = a + 3, i3 = a + 4, i4 = a + 5, i5 = a + 6, i6 = a + 7, i7 = a + 8, i8 = a + 9;
        float f0 = d * 2;
        {
            int scoped = 5;
            l0 += scoped;
        }
        {
            long scoped = 1L << 35;
            l1 += scoped;
        }
        for (int i = 0; i < 300; i++) {
            i8 += i;
        }
        return l0 + l1 + l2 + l3 + l4 + l5 + l6 + l7 + (long) d0 + (long) d1 + i0 + i1 + i2 + i3 + i4 + i5 + i6 + i7
                + i8 + (long) f0;
    }

    static int fib(int n) {
        return n < 2 ? n : fib(n - 1) + fib(n - 2);
    }

    static long ackermann(long m, long n) {
        return m == 0 ? n + 1 : n == 0 ? ackermann(m - 1, 1) : ackermann(m - 1, ackermann(m, n - 1));
    }

    static boolean isEven(int n) {
        return n == 0 || isOdd(n - 1);
    }

    static boolean isOdd(int n) {
        return n != 0 && isEven(n - 1);
    }

    static double mixed(int a, long b, float c, double d, int e, long f, float g, double h, int i, long j) {
        return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8 + i * 9 + j * 10;
    }

    interface Left {
        default String who() {
            return "left";
        }
    }

    interface Right extends Left {
        default String who() {
            return "right over " + Left.super.who();
        }
    }

    static class Both implements Left, Right {
    }

    static class Parent {
        String name = "parent";
        static String kind = "P";

        String name() {
            return name;
        }

        static String kind() {
            return kind;
        }

        private String hidden() {
            return "parent hidden";
        }

        String callHidden() {
            return hidden();
        }
    }

    static class Child extends Parent {
        String name = "child";
        static String kind = "C";

        String name() {
            return name + "/" + super.name + "/" + super.name() + "/" + ((Parent) this).name;
        }

        static String kind() {
            return kind;
        }

        private String hidden() {
            return "child hidden";
        }
    }

    static int comparisons(Object a, Object b, int x, int y) {
        int r = 0;
        if (a == b) r |= 1;
        if (a != b) r |= 2;
        if (a == null) r |= 4;
        if (b != null) r |= 8;
        if (x == y) r |= 16;
        if (x != y) r |= 32;
        if (x < y) r |= 64;
        if (x >= y) r |= 128;
        if (x > y) r |= 256;
        if (x <= y) r |= 512;
        if (x == 0) r |= 1024;
        if (y != 0) r |= 2048;
        if (x < 0) r |= 4096;
        if (y >= 0) r |= 8192;
        if (x > 0) r |= 16384;
        if (y <= 0) r |= 32768;
        return r;
    }

    public static void main(String[] args) {
        dups();
        System.out.println(labeled());
        System.out.println(ternaries(1, 1, 1, null) + " | " + ternaries(1, -1, 0, null) + " | "
                + ternaries(0, 5, 2, null) + " | " + ternaries(-3, 0, -1, null) + " | " + ternaries(7, 2, -1, "o"));
        Bytecodes o = new Bytecodes();
        System.out.println(o.locked(21) + " " + staticLocked(41));
        try {
            o.locked(-1);
        } catch (IllegalArgumentException e) {
            System.out.println("still unlocked: " + o.locked(1));
        }
        try {
            Object none = null;
            synchronized (none) {
                System.out.println("unreachable");
            }
        } catch (NullPointerException e) {
            System.out.println("no monitor on null");
        }
        System.out.println(manyLocals(1, 2, 3.9, 4.9f, (short) -5, (byte) -6, 'A', true));
        System.out.println(fib(20) + " " + ackermann(2, 3) + " " + isEven(500) + " " + isOdd(77) + " "
                + mixed(1, 2, 3, 4, 5, 6, 7, 8, 9, 10));
        System.out.println(new Both().who() + " " + ((Left) new Both()).who());
        Parent parent = new Child();
        System.out.println(parent.name + " " + parent.name() + " " + ((Child) parent).name + " " + Parent.kind() + " "
                + Child.kind() + " " + Parent.kind + Child.kind + " " + parent.callHidden());
        Object same = "s";
        System.out.println(comparisons(same, same, 1, 2) + " " + comparisons(null, same, 0, 0) + " "
                + comparisons(same, null, -5, -5) + " " + comparisons(null, null, 9, -9));
        long big = 0;
        for (long i = Integer.MAX_VALUE - 2L; i < Integer.MAX_VALUE + 3L; i++) {
            big += i;
        }
        System.out.println(big);
        assert big < 0 : "assertions are off";
        System.out.println("end");
    }
}
