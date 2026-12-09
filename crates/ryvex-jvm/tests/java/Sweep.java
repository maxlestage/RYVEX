public class Sweep {
    static long state = 0x243F6A8885A308D3L;
    static long hash;

    static long next() {
        state ^= state << 13;
        state ^= state >>> 7;
        state ^= state << 17;
        return state;
    }

    static void add(String s) {
        long h = hash;
        for (int i = 0; i < s.length(); i++) {
            h = h * 31 + s.charAt(i);
        }
        hash = h * 31 + '\n';
    }

    static void add(long bits) {
        hash = hash * 1000003 + bits;
    }

    // Every 509th float, as text.
    static void floats() {
        int count = 0;
        for (long bits = 0; bits <= 0x7f800000L; bits += 509) {
            float f = Float.intBitsToFloat((int) bits);
            String s = Float.toString(f);
            add(s);
            if (count++ % 400000 == 0) {
                System.out.println(s + " " + -f);
            }
        }
        System.out.println(count + " floats, hash " + hash);
    }

    // Doubles of every size, as text.
    static void doubles(int n) {
        for (int i = 0; i < n; i++) {
            long x = next();
            long bits;
            switch (i % 4) {
                case 0: bits = x; break;
                case 1: bits = x & 0x000fffffffffffffL | ((x >>> 52) % 4) << 52; break;
                case 2: bits = (x & 0x7ff0000000000000L) | (x & 7); break;
                default: bits = (x & 0xfff0000000000000L) | ((x * 3) & 0xfffff) << 32;
            }
            String s = Double.toString(Double.longBitsToDouble(bits));
            add(s);
            if (i % 300000 == 0) {
                System.out.println(s);
            }
        }
        System.out.println(n + " doubles, hash " + hash);
    }

    // The exact operations, on doubles of every size and on close pairs.
    static void operations(int n) {
        for (int i = 0; i < n; i++) {
            double a = Double.longBitsToDouble(next());
            long y = next();
            double b = Double.longBitsToDouble(y);
            // A divisor some exponents away from the dividend.
            double near = Double.longBitsToDouble((Double.doubleToRawLongBits(a) & 0x7fffffffffffffffL)
                    - ((y >>> 40) % 80 << 52) ^ (y & 0xfffff));
            add(Double.doubleToLongBits(Math.sqrt(a)));
            add(Double.doubleToLongBits(Math.sqrt(Math.abs(a))));
            add(Double.doubleToLongBits(Math.floor(a)));
            add(Double.doubleToLongBits(Math.ceil(a)));
            add(Double.doubleToLongBits(Math.rint(a)));
            add(Math.round(a));
            add(Math.round((float) a));
            add(Double.doubleToLongBits(a % b));
            add(Double.doubleToLongBits(a % near));
            add(Float.floatToIntBits((float) a % (float) near));
            add((long) a);
            add((int) a);
            add((long) (float) a);
            add(Float.floatToIntBits((float) a));
            double small = Double.longBitsToDouble((y & 0x800fffffffffffffL) | (1023L + (y >>> 58) << 52));
            add(Double.doubleToLongBits(Math.floor(small)));
            add(Double.doubleToLongBits(Math.rint(small)));
            add(Double.doubleToLongBits(Math.sqrt(Math.abs(small))));
            add(Math.round(small));
            add((long) small);
            add(Double.doubleToLongBits(small % 1.0) + Double.doubleToLongBits(small % 0.3));
            if (i % 200000 == 0) {
                System.out.println(a + " " + near + " " + a % near + " " + Math.sqrt(Math.abs(a)) + " " + small + " "
                        + Math.rint(small) + " " + Math.round(small));
            }
        }
        System.out.println(n + " operations, hash " + hash);
    }

    public static void main(String[] args) {
        floats();
        doubles(3000000);
        operations(1000000);
    }
}
