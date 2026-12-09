public class Enums {
    enum Color {
        RED, GREEN, BLUE
    }

    enum Planet {
        MERCURY(3.303e+23, 2.4397e6), EARTH(5.976e+24, 6.37814e6), JUPITER(1.9e+27, 7.1492e7);

        private final double mass, radius;
        static final double G = 6.67300E-11;
        static int count;

        Planet(double mass, double radius) {
            this.mass = mass;
            this.radius = radius;
        }

        static {
            count = values().length;
        }

        double surfaceGravity() {
            return G * mass / (radius * radius);
        }
    }

    enum Op {
        ADD("+") {
            int apply(int a, int b) {
                return a + b;
            }
        },
        SUB("-") {
            int apply(int a, int b) {
                return a - b;
            }
        },
        MUL("*") {
            int apply(int a, int b) {
                return a * b;
            }

            boolean binds() {
                return true;
            }
        };

        final String symbol;

        Op(String symbol) {
            this.symbol = symbol;
        }

        abstract int apply(int a, int b);

        boolean binds() {
            return false;
        }

        public String toString() {
            return "Op(" + symbol + ")";
        }
    }

    interface Named {
        String label();
    }

    enum Level implements Named {
        LOW, MID, HIGH;

        public String label() {
            return name().toLowerCase() + ordinal();
        }

        Level next() {
            return values()[(ordinal() + 1) % values().length];
        }
    }

    static String describe(Color c) {
        switch (c) {
            case RED: return "warm";
            case BLUE: return "cold";
            default: return "other";
        }
    }

    static int arrow(Level l) {
        return switch (l) {
            case LOW -> 1;
            case MID -> {
                int x = l.ordinal() * 10;
                yield x + 5;
            }
            case HIGH -> 100;
        };
    }

    public static void main(String[] args) {
        for (Color c : Color.values()) {
            System.out.println(c + " " + c.name() + " " + c.ordinal() + " " + describe(c) + " " + c.compareTo(Color.GREEN)
                    + " " + c.equals(Color.RED) + " " + (c == Color.BLUE) + " " + c.getDeclaringClass().getName());
        }
        System.out.println(Color.valueOf("GREEN") + " " + (Color.valueOf("RED") == Color.RED));
        try {
            Color.valueOf("PINK");
        } catch (IllegalArgumentException e) {
            System.out.println(e.getMessage());
        }
        try {
            Color.valueOf(null);
        } catch (NullPointerException e) {
            System.out.println("null name: " + e.getMessage());
        }
        for (Planet p : Planet.values()) {
            System.out.println(p + " " + p.surfaceGravity() + " " + p.mass);
        }
        System.out.println(Planet.count + " " + Planet.valueOf("EARTH").radius);
        for (Op op : Op.values()) {
            System.out.println(op + " " + op.name() + " " + op.apply(6, 3) + " " + op.binds() + " " + op.symbol + " "
                    + op.getClass().getName().startsWith("Enums$Op") + " " + op.getDeclaringClass().getName() + " "
                    + (op instanceof Op) + " " + Op.valueOf(op.name()).ordinal());
        }
        Level l = Level.LOW;
        for (int i = 0; i < 4; i++) {
            Named n = l;
            System.out.println(n.label() + " " + arrow(l) + " " + l.next());
            l = l.next();
        }
        Color[] copy = Color.values();
        copy[0] = Color.BLUE;
        System.out.println(Color.values()[0] + " " + copy[0] + " " + Color.values().length);
        int[] counts = new int[Color.values().length];
        Color[] seq = {Color.RED, Color.BLUE, Color.RED, Color.GREEN, Color.RED};
        for (Color c : seq) {
            counts[c.ordinal()]++;
        }
        System.out.println(counts[0] + " " + counts[1] + " " + counts[2]);
        Comparable<Color> comparable = Color.GREEN;
        System.out.println(comparable.compareTo(Color.BLUE) + " " + Color.RED.hashCode() / Integer.MAX_VALUE + " "
                + Level.valueOf("HIGH").label() + " " + Enum.valueOf(Color.class, "BLUE"));
    }
}
