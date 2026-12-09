import java.util.function.BiFunction;
import java.util.function.BinaryOperator;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntBinaryOperator;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.ToIntFunction;
import java.util.function.UnaryOperator;

public class Lambdas {
    interface Visitor<T> {
        void visit(T item, int index);
    }

    interface Maker<T> {
        T make(String name, int size);
    }

    interface LongOp {
        long apply(long a, double b, char c, boolean d);
    }

    interface Cmp<T> {
        int compare(T a, T b);

        default Cmp<T> reversed() {
            return (a, b) -> compare(b, a);
        }
    }

    static class Box {
        final String name;
        final int size;

        Box(String name, int size) {
            this.name = name;
            this.size = size;
        }

        int size() {
            return size;
        }

        String describe(String prefix) {
            return prefix + name + ":" + size;
        }

        static int twice(int x) {
            return 2 * x;
        }

        public String toString() {
            return "Box " + name;
        }
    }

    int field = 7;

    Supplier<Integer> fromField() {
        return () -> field * 2;
    }

    static <T> void each(T[] items, Visitor<T> v) {
        for (int i = 0; i < items.length; i++) {
            v.visit(items[i], i);
        }
    }

    static <T> void sort(T[] items, Cmp<T> cmp) {
        for (int i = 1; i < items.length; i++) {
            for (int j = i; j > 0 && cmp.compare(items[j - 1], items[j]) > 0; j--) {
                T t = items[j];
                items[j] = items[j - 1];
                items[j - 1] = t;
            }
        }
    }

    static int fold(int[] xs, int start, IntBinaryOperator op) {
        int acc = start;
        for (int x : xs) {
            acc = op.applyAsInt(acc, x);
        }
        return acc;
    }

    static Function<Integer, Integer> compose(Function<Integer, Integer> f, Function<Integer, Integer> g) {
        return x -> g.apply(f.apply(x));
    }

    static IntUnaryOperator adder(int n) {
        return x -> x + n;
    }

    static void part0() {
        Runnable r = () -> System.out.println("run");
        r.run();
        int base = 10;
        long wide = 1L << 40;
        double ratio = 0.5;
        String word = "w";
        Supplier<String> captured = () -> word + base + wide + ratio;
        System.out.println(captured.get());
        Function<Integer, Integer> square = x -> x * x;
        Function<Integer, Integer> plusOne = x -> x + 1;
        System.out.println(square.apply(7) + " " + compose(square, plusOne).apply(5) + " "
                + compose(plusOne, square).apply(5));
        IntUnaryOperator add5 = adder(5);
        IntPredicate even = x -> x % 2 == 0;
        System.out.println(add5.applyAsInt(1) + " " + even.test(4) + " " + even.test(5));
    }

    static void folds() {
        int[] xs = {1, 2, 3, 4, 5};
        System.out.println(fold(xs, 0, (a, b) -> a + b) + " " + fold(xs, 1, (a, b) -> a * b) + " "
                + fold(xs, Integer.MIN_VALUE, Math::max) + " " + fold(xs, 0, Integer::sum));
        String[] words = {"pear", "fig", "banana", "kiwi"};
        each(words, (w, i) -> System.out.println(i + "=" + w));
        sort(words, (a, b) -> a.length() - b.length());
        each(words, (w, i) -> System.out.print(w + (i < 3 ? "," : "\n")));
        Cmp<String> alphabetical = String::compareTo;
        sort(words, alphabetical);
        System.out.println(String.join(" ", words));
        sort(words, alphabetical.reversed());
        System.out.println(String.join(" ", words));

    }

    static void references() {
        // Method references of each kind.
        Function<Integer, Integer> twice = Box::twice;
        Maker<Box> maker = Box::new;
        Box box = maker.make("b", 3);
        Supplier<Integer> bound = box::size;
        ToIntFunction<Box> unbound = Box::size;
        BiFunction<Box, String, String> describe = Box::describe;
        Function<String, Integer> length = String::length;
        Supplier<Box> again = () -> new Box("again", 1);
        Function<Object, String> show = Object::toString;
        Function<Integer, int[]> array = int[]::new;
        Consumer<Object> print = System.out::println;
        System.out.println(twice.apply(21) + " " + bound.get() + " " + unbound.applyAsInt(box) + " "
                + describe.apply(box, "> ") + " " + length.apply("four") + " " + again.get() + " " + show.apply(box)
                + " " + array.apply(4).length);
        print.accept(box);
        print.accept(12);

    }

    static void boxes() {
        // Boxes and primitives across the interface.
        LongOp op = (a, b, c, d) -> d ? a + (long) b + c : -1;
        System.out.println(op.apply(1L << 33, 2.9, 'A', true) + " " + op.apply(1, 1, 'x', false));
        BinaryOperator<Long> mul = (a, b) -> a * b;
        UnaryOperator<String> shout = s -> s.toUpperCase() + "!";
        Predicate<String> empty = String::isEmpty;
        BiFunction<Double, Float, Double> mix = (d, f) -> d * f;
        Function<Character, Boolean> upper = Character::isUpperCase;
        Supplier<Long> supplier = () -> 5_000_000_000L;
        Function<Integer, Long> widen = x -> (long) x * x;
        System.out.println(mul.apply(100000L, 100000L) + " " + shout.apply("hey") + " " + empty.test("") + " "
                + empty.test("x") + " " + mix.apply(1.5, 2.0f) + " " + upper.apply('Q') + " " + supplier.get() + " "
                + widen.apply(100000));

    }

    static void captures() {
        String word = "w";
        int base = 10;
        // Lambdas that capture this, and each other.
        Lambdas self = new Lambdas();
        Supplier<Integer> fromField = self.fromField();
        self.field = 50;
        System.out.println(fromField.get());
        Function<Integer, Function<Integer, Function<Integer, Integer>>> curried = a -> b -> c -> a * 100 + b * 10 + c;
        System.out.println(curried.apply(1).apply(2).apply(3));
        Supplier<Supplier<String>> nested = () -> () -> word + base;
        System.out.println(nested.get().get());
        int[] counter = {0};
        Runnable inc = () -> counter[0]++;
        for (int i = 0; i < 5; i++) {
            inc.run();
        }
        System.out.println(counter[0]);
        Runnable[] tasks = new Runnable[3];
        for (int i = 0; i < tasks.length; i++) {
            int id = i;
            tasks[i] = () -> System.out.print("task" + id + " ");
        }
        for (Runnable t : tasks) {
            t.run();
        }
        System.out.println();
    }

    static void intersection() {
        Runnable r = () -> System.out.println("run");
        Object o = (Runnable & java.io.Serializable) () -> System.out.println("both");
        ((Runnable) o).run();
        System.out.println((o instanceof Runnable) + " " + (r instanceof Runnable) + " " + (r != (Runnable) o));
        Function<String, Integer> throwing = s -> Integer.parseInt(s);
        try {
            throwing.apply("nope");
        } catch (NumberFormatException e) {
            System.out.println(e.getMessage());
        }
    }

    public static void main(String[] args) {
        part0();
        folds();
        references();
        boxes();
        captures();
        intersection();
    }
}
