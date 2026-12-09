import java.util.function.Supplier;

interface Shape {
    double area();

    default String describe() {
        return name() + " of area " + area();
    }

    String name();

    static Shape unit() {
        return new Square(1);
    }
}

interface Scalable {
    Shape scaled(double by);

    default int rank() {
        return 1;
    }
}

abstract class Base implements Shape {
    static int made;
    protected final String label;

    Base(String label) {
        this.label = label;
        made++;
        System.out.println("Base(" + label + ") sees " + name());
    }

    public String name() {
        return label;
    }

    public String toString() {
        return "Base[" + describe() + "]";
    }

    abstract int corners();
}

class Square extends Base implements Scalable {
    final double side;

    Square(double side) {
        super("square");
        this.side = side;
    }

    public double area() {
        return side * side;
    }

    int corners() {
        return 4;
    }

    public Shape scaled(double by) {
        return new Square(side * by);
    }
}

class Circle extends Base implements Scalable {
    double r = 1.0;
    private int id = next();
    private static int counter = 100;

    Circle(double r) {
        super("circle");
        this.r = r;
    }

    private static int next() {
        return counter++;
    }

    public double area() {
        return 3 * r * r;
    }

    int corners() {
        return 0;
    }

    public String name() {
        return super.name() + "#" + id;
    }

    public Shape scaled(double by) {
        return new Circle(r * by);
    }

    public int rank() {
        return 2 + Scalable.super.rank();
    }
}

class Cube extends Square {
    Cube(double side) {
        super(side);
    }

    public double area() {
        return 6 * super.area();
    }

    public String describe() {
        return "cube: " + super.describe();
    }

    int corners() {
        return 8;
    }
}

class Counter {
    private int count;
    private static int instances;
    int step = 1;
    long big = 1L << 40;
    double ratio = 0.5;
    boolean on;
    char mark = '*';
    byte tiny = -1;
    short small = -2;
    float single = 1.5f;
    String text;
    Counter self;

    {
        instances++;
        count = 10;
    }

    Counter() {
        this(1);
        count++;
    }

    Counter(int step) {
        this.step = step;
        self = this;
    }

    Counter bump() {
        count += step;
        return this;
    }

    int get() {
        return count;
    }

    static int instances() {
        return instances;
    }

    class Inner {
        int twice() {
            return count * 2 + secret();
        }
    }

    private int secret() {
        return 1000;
    }

    static class Nested {
        int peek(Counter c) {
            return c.count + c.secret();
        }
    }
}

public class Objects {
    static int calls;

    static Object pick(int i) {
        switch (i) {
            case 0: return new Square(2);
            case 1: return new Circle(2);
            case 2: return new Cube(1);
            case 3: return "text";
            case 4: return Integer.valueOf(7);
            case 5: return new int[2];
            case 6: return new Counter();
            default: return null;
        }
    }

    static void part0() {
        Shape[] shapes = {new Square(3), new Circle(1), new Cube(2), Shape.unit()};
        for (Shape s : shapes) {
            System.out.println(s.describe() + " | " + s + " | " + s.name() + " " + ((Base) s).corners());
        }
        System.out.println(Base.made);
        for (int i = 0; i < 8; i++) {
            Object o = pick(i);
            String kinds = "";
            if (o instanceof Shape) kinds += "Shape ";
            if (o instanceof Scalable) kinds += "Scalable ";
            if (o instanceof Base) kinds += "Base ";
            if (o instanceof Square) kinds += "Square ";
            if (o instanceof Cube) kinds += "Cube ";
            if (o instanceof Circle) kinds += "Circle ";
            if (o instanceof String) kinds += "String ";
            if (o instanceof Comparable) kinds += "Comparable ";
            if (o instanceof Number) kinds += "Number ";
            if (o instanceof CharSequence) kinds += "CharSequence ";
            if (o instanceof Object) kinds += "Object ";
            if (o instanceof int[]) kinds += "int[] ";
            System.out.println(i + ": " + kinds);
            try {
                Scalable s = (Scalable) o;
                System.out.println("  scalable rank " + (s == null ? -1 : s.rank()));
                Square q = (Square) o;
                System.out.println("  square " + (q == null ? "null" : q.scaled(2).area()));
                Cube c = (Cube) o;
                System.out.println("  cube " + c);
            } catch (ClassCastException e) {
                System.out.println("  " + e.getMessage());
            }
        }
    }

    static void counters() {
        Shape[] shapes = new Shape[0];
        Counter c = new Counter();
        c.bump().bump().bump();
        Counter d = new Counter(5).bump();
        System.out.println(c.get() + " " + d.get() + " " + Counter.instances() + " " + c.step + " " + c.big + " "
                + c.ratio + " " + c.on + " " + c.mark + " " + c.tiny + " " + c.small + " " + c.single + " " + c.text
                + " " + (c.self == c) + " " + (c.self == d));
        Counter.Inner inner = c.new Inner();
        System.out.println(inner.twice() + " " + new Counter.Nested().peek(d));
        c.tiny += 200;
        c.small -= 40000;
        c.mark += 1;
        c.single /= 4;
        c.big *= c.big;
        c.on = !c.on;
        c.text += c.mark;
        System.out.println(c.tiny + " " + c.small + " " + c.mark + " " + c.single + " " + c.big + " " + c.on + " "
                + c.text);
        Object o = new Object();
        Object p = new Object();
        System.out.println(o.equals(o) + " " + o.equals(p) + " " + (o.hashCode() == o.hashCode()) + " "
                + o.toString().startsWith("java.lang.Object@") + " " + new Square(1).equals(new Square(1)) + " "
                + c.getClass().getName() + " " + inner.getClass().getName() + " " + shapes.getClass().getName() + " "
                + (c.getClass() == d.getClass()) + " " + c.getClass().getSuperclass().getName() + " "
                + new Cube(1).getClass().getSuperclass().getSuperclass().getName() + " " + Shape.class.getName()
                + " " + Shape.class.isInterface() + " " + int[].class.getName() + " " + String.class.getSimpleName()
                + " " + Counter.Inner.class.getSimpleName());
    }

    static void inner() {
        Shape anonymous = new Shape() {
            int asked;

            public double area() {
                return ++asked;
            }

            public String name() {
                return "anonymous";
            }
        };
        System.out.println(anonymous.describe() + " " + anonymous.area() + " " + anonymous.getClass().getName());
        final int base = 40;
        class Local implements Supplier<Integer> {
            public Integer get() {
                return base + calls++;
            }
        }
        Supplier<Integer> supplier = new Local();
        System.out.println(supplier.get() + supplier.get() + " " + calls);
    }

    static void nulls() {
        Scalable nothing = null;
        try {
            System.out.println(nothing.rank());
        } catch (NullPointerException e) {
            System.out.println("null receiver: " + e.getMessage());
        }
        try {
            Counter missing = null;
            missing.step = 3;
        } catch (NullPointerException e) {
            System.out.println("null field: " + e.getMessage());
        }
        try {
            Base b = null;
            System.out.println(b.corners());
        } catch (NullPointerException e) {
            System.out.println("null virtual");
        }
    }

    public static void main(String[] args) {
        part0();
        counters();
        inner();
        nulls();
    }
}
