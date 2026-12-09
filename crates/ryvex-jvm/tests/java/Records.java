import java.util.function.Function;

public class Records {
    record Point(int x, int y) {
        Point {
            if (x < 0) {
                throw new IllegalArgumentException("negative x: " + x);
            }
        }

        Point scaled(int by) {
            return new Point(x * by, y * by);
        }

        static Point origin() {
            return new Point(0, 0);
        }
    }

    record Mixed(boolean flag, byte b, short s, char c, long l, float f, double d, String text, Point point, int[] array) {
    }

    record Empty() {
    }

    record Pair<A, B>(A first, B second) {
        <C> Pair<A, C> withSecond(C c) {
            return new Pair<>(first, c);
        }
    }

    record Named(String name) implements Comparable<Named> {
        public int compareTo(Named other) {
            return name.compareTo(other.name);
        }

        @Override
        public String toString() {
            return "Named:" + name;
        }
    }

    sealed interface Shape permits Circle, Rect, Group {
    }

    record Circle(double radius) implements Shape {
    }

    record Rect(double width, double height) implements Shape {
    }

    record Group(Shape first, Shape second) implements Shape {
    }

    static double area(Shape s) {
        return switch (s) {
            case Circle c -> 3 * c.radius() * c.radius();
            case Rect r -> r.width() * r.height();
            case Group g -> area(g.first()) + area(g.second());
        };
    }

    static String describe(Object o) {
        return switch (o) {
            case null -> "null!";
            case Integer i when i > 100 -> "big integer " + i;
            case Integer i -> "integer " + i;
            case String s when s.isEmpty() -> "empty string";
            case String s -> "string " + s;
            case Point(int x, int y) when x == y -> "diagonal point " + x;
            case Point p -> "point " + p;
            case int[] a -> "ints of length " + a.length;
            case Shape s -> "shape of area " + area(s);
            default -> "something else: " + o;
        };
    }

    static String classify(Object o) {
        if (o instanceof Point(int x, int y) && x > y) {
            return "below the diagonal by " + (x - y);
        }
        if (o instanceof Pair<?, ?>(String a, Integer b)) {
            return a + "#" + b;
        }
        if (o instanceof CharSequence cs && cs.length() > 3) {
            return "long text " + cs;
        }
        return "unclassified";
    }

    public static void main(String[] args) {
        Point p = new Point(3, 4), q = new Point(3, 4), r = new Point(4, 3);
        System.out.println(p + " " + p.x() + " " + p.y() + " " + p.equals(q) + " " + p.equals(r) + " " + (p == q) + " "
                + p.equals(null) + " " + p.equals("p") + " " + (p.hashCode() == q.hashCode()) + " " + p.hashCode()
                + " " + r.hashCode() + " " + p.scaled(3) + " " + Point.origin() + " " + Point.origin().hashCode());
        try {
            new Point(-1, 0);
        } catch (IllegalArgumentException e) {
            System.out.println(e.getMessage());
        }
        int[] array = {1, 2};
        Mixed m = new Mixed(true, (byte) -1, (short) 300, 'c', 1L << 40, 1.5f, -0.0, "text", p, array);
        Mixed same = new Mixed(true, (byte) -1, (short) 300, 'c', 1L << 40, 1.5f, -0.0, "te" + "xt", q, array);
        Mixed zero = new Mixed(true, (byte) -1, (short) 300, 'c', 1L << 40, 1.5f, 0.0, "text", p, array);
        Mixed nan = new Mixed(false, (byte) 0, (short) 0, '0', 0, Float.NaN, Double.NaN, null, null, null);
        Mixed nan2 = new Mixed(false, (byte) 0, (short) 0, '0', 0, Float.NaN, Double.NaN, null, null, null);
        String text = m.toString();
        System.out.println(text.substring(0, text.indexOf("array=")) + " " + m.equals(same) + " " + m.equals(zero) + " "
                + nan.equals(nan2) + " " + nan + " " + nan.hashCode() + " " + (m.hashCode() == same.hashCode()) + " "
                + m.equals(new Mixed(true, (byte) -1, (short) 300, 'c', 1L << 40, 1.5f, -0.0, "text", p, new int[2])));
        System.out.println(new Empty() + " " + new Empty().equals(new Empty()) + " " + new Empty().hashCode());
        Pair<String, Integer> pair = new Pair<>("k", 7);
        System.out.println(pair + " " + pair.withSecond(2.5) + " " + pair.equals(new Pair<>("k", 7)) + " "
                + pair.hashCode() + " " + new Pair<>(null, null) + " " + new Pair<>(null, null).hashCode() + " "
                + new Pair<>(pair, pair).equals(new Pair<>(pair, new Pair<>("k", 7))));
        Named a = new Named("a"), b = new Named("b");
        System.out.println(a + " " + a.compareTo(b) + " " + a.equals(new Named("a")) + " " + a.name() + " "
                + (a.hashCode() == "a".hashCode()) + " " + (p instanceof Record) + " " + p.getClass().getName());
        Shape shape = new Group(new Circle(1), new Group(new Rect(2, 3), new Circle(0.5)));
        System.out.println(area(shape) + " " + shape);
        Object[] things = {null, 5, 500, "", "text", new Point(2, 2), p, new int[3], shape, 2.5, 'c', new Empty()};
        for (Object o : things) {
            System.out.println(describe(o));
        }
        Object[] more = {new Point(9, 2), p, new Pair<>("key", 3), new Pair<>(3, "key"), "long enough", "no", null,
            new StringBuilder("builder")};
        for (Object o : more) {
            System.out.println(classify(o));
        }
        Function<Point, Integer> getter = Point::x;
        System.out.println(getter.apply(p));
    }
}
