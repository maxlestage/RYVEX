import java.util.function.IntFunction;
import java.util.function.Supplier;

// Every place a reference can live while the collector runs: each part
// keeps its objects reachable from one kind of place only, and makes
// garbage of the same sizes in between.
public class GcRoots {
    static final class Node {
        int value;
        Node next;
        Node[] more;
        String name;

        Node(int value) {
            this.value = value;
        }

        Node(int value, Node next) {
            this.value = value;
            this.next = next;
        }
    }

    static int seed = 12345;

    static int random(int n) {
        seed = seed * 1103515245 + 12345;
        return (seed >>> 16) % n;
    }

    // Garbage of the sizes the parts use; the result is fresh too.
    static int churn() {
        Node list = null;
        for (int i = 0; i < 3; i++) {
            list = new Node(i, list);
            list.more = new Node[i + 1];
            list.name = "n" + i;
        }
        int[] numbers = new int[10 + random(20)];
        char[] text = new char[random(40)];
        return list.value + numbers.length * 0 + text.length * 0;
    }

    static int sum(Node a, int between, Node b, Node c) {
        return a.value + between + b.value + c.value;
    }

    static String join(String a, int between, String b) {
        return a + between + b;
    }

    static String text(int n) {
        return "t" + n;
    }

    // References that live only on the operand stack across a call.
    static void temporaries() {
        int total = 0;
        for (int i = 0; i < 20; i++) {
            total += sum(new Node(i), churn(), new Node(2 * i), new Node(3 * i, new Node(7)));
        }
        System.out.println("temporaries " + total);
        String s = "";
        for (int i = 0; i < 10; i++) {
            s = join(text(i), churn(), text(i + 1)).concat(text(churn())).substring(1);
        }
        System.out.println(s + " " + new Node(churn() + 4, new Node(churn())).next.value);
        int[][] grid = {new int[churn()], new int[churn() + 1], {churn(), churn()}};
        System.out.println(grid[0].length + " " + grid[1].length + " " + grid[2][1]);
    }

    // References that live only in local variables.
    static void locals() {
        Node a = new Node(11);
        int[] numbers = new int[50];
        String name = text(42);
        long total = 0;
        for (int i = 0; i < 30; i++) {
            Node b = new Node(i, a);
            numbers[i] = churn() + i;
            total += b.next.value + a.value + name.length() + numbers[i];
            if (i % 7 == 0) {
                a = new Node(a.value + 1, b);
            }
        }
        System.out.println("locals " + total + " " + a.value + " " + a.next.next.value + " " + name);
    }

    static Node kept;
    static Node[] table = new Node[16];
    static String label;
    static Object anything;
    static int[][] counts;

    // References that live only in static fields.
    static void statics() {
        kept = new Node(77, new Node(78));
        label = text(5) + text(6);
        anything = new long[] {1, 2, 3};
        counts = new int[4][];
        for (int i = 0; i < 16; i++) {
            table[i] = new Node(i * i);
            churn();
        }
        for (int i = 0; i < 4; i++) {
            counts[i] = new int[] {i, churn()};
        }
        long total = 0;
        for (int i = 0; i < 16; i++) {
            total += table[i].value;
        }
        total += kept.value + kept.next.value + ((long[]) anything)[2] + counts[3][0] + counts[2][1];
        System.out.println("statics " + total + " " + label);
        table = null;
        kept = null;
    }

    // References that live only in the elements of arrays.
    static void arrays() {
        Object[] objects = new Object[30];
        for (int i = 0; i < objects.length; i++) {
            switch (i % 3) {
                case 0 -> objects[i] = new Node(i);
                case 1 -> objects[i] = text(i);
                default -> objects[i] = new int[] {i, churn()};
            }
            churn();
        }
        long total = 0;
        for (Object o : objects) {
            if (o instanceof Node n) {
                total += n.value;
            } else if (o instanceof String s) {
                total += s.length();
            } else {
                total += ((int[]) o)[0];
            }
        }
        Node[][][] cube = new Node[3][4][5];
        for (int i = 0; i < 60; i++) {
            cube[i % 3][i % 4][i % 5] = new Node(i);
            churn();
        }
        for (Node[][] plane : cube) {
            for (Node[] row : plane) {
                for (Node n : row) {
                    total += n.value;
                }
            }
        }
        String[] words = new String[20];
        for (int i = 0; i < words.length; i++) {
            words[i] = text(i * 3);
            churn();
        }
        System.out.println("arrays " + total + " " + String.join(",", words));
    }

    // References that live only in the fields of other objects: lists,
    // rings, and objects that point at themselves.
    static void fields() {
        Node head = null;
        for (int i = 0; i < 80; i++) {
            head = new Node(i, head);
            head.name = text(i);
            if (i % 10 == 0) {
                head.more = new Node[] {new Node(-i), head, null};
            }
            churn();
        }
        long total = 0;
        int names = 0;
        for (Node n = head; n != null; n = n.next) {
            total += n.value;
            names += n.name.length();
            if (n.more != null) {
                total += n.more[0].value + (n.more[1] == n ? 1 : 0);
            }
        }
        // Rings nothing refers to any more, and one that is kept.
        Node ring = null;
        for (int round = 0; round < 20; round++) {
            Node first = new Node(round);
            Node last = first;
            for (int i = 0; i < 10; i++) {
                last = new Node(i, last);
            }
            first.next = last;
            first.more = new Node[] {first};
            if (round == 17) {
                ring = first;
            }
        }
        churn();
        int around = 0;
        for (Node n = ring.next; n != ring; n = n.next) {
            around += n.value + 1;
        }
        System.out.println("fields " + total + " " + names + " " + around + " " + ring.more[0].value);
    }

    static final class Failure extends RuntimeException {
        final Node payload;

        Failure(String message, Node payload) {
            super(message);
            this.payload = payload;
        }
    }

    static int fail(int depth, Node held) {
        if (depth == 0) {
            throw new Failure(text(held.value) + " failed", new Node(held.value + 1));
        }
        Node mine = new Node(depth, held);
        try {
            return fail(depth - 1, mine) + mine.value;
        } finally {
            // Runs while the exception is on its way.
            if (churn() < 0 || mine.next != held) {
                System.out.println("lost");
            }
        }
    }

    // Exceptions that unwind through frames with roots, and whose
    // handlers allocate before they look at them.
    static void exceptions() {
        long total = 0;
        StringBuilder messages = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            Node held = new Node(100 + i);
            try {
                total += fail(5 + i % 3, held);
            } catch (Failure e) {
                churn();
                String more = text(churn());
                total += e.payload.value + held.value + more.length();
                if (i % 4 == 0) {
                    messages.append(e.getMessage()).append(';');
                }
            }
        }
        try {
            Object o = text(3);
            Node n = (Node) o;
            total += n.value;
        } catch (ClassCastException e) {
            churn();
            total += e.getMessage() != null ? 1000 : 0;
        }
        try {
            int[] none = new int[churn() - 100];
            total += none.length;
        } catch (NegativeArraySizeException e) {
            churn();
            messages.append(e.getMessage());
        }
        System.out.println("exceptions " + total + " " + messages);
    }

    // Lambdas that hold references.
    static void lambdas() {
        Node captured = new Node(5, new Node(6));
        String word = text(9);
        Supplier<String> supplier = () -> word + captured.next.value;
        IntFunction<Node> maker = i -> new Node(i, captured);
        Supplier<Supplier<String>> nested = () -> {
            String inner = text(churn());
            return () -> inner + word;
        };
        churn();
        Supplier<String> made = nested.get();
        long total = 0;
        for (int i = 0; i < 12; i++) {
            Node n = maker.apply(i);
            churn();
            total += n.value + n.next.value + supplier.get().length() + made.get().length();
        }
        Runnable[] actions = new Runnable[8];
        int[] box = new int[1];
        for (int i = 0; i < actions.length; i++) {
            Node mine = new Node(i);
            actions[i] = () -> box[0] += mine.value + churn();
        }
        churn();
        for (Runnable action : actions) {
            action.run();
        }
        System.out.println("lambdas " + total + " " + box[0] + " " + supplier.get() + " " + made.get());
    }

    static final class Tables {
        static final int[][] SQUARES = new int[20][];
        static final String NAME;
        static final Node ROOT;

        static {
            for (int i = 0; i < SQUARES.length; i++) {
                SQUARES[i] = new int[i + 1];
                for (int k = 0; k <= i; k++) {
                    SQUARES[i][k] = i * k + churn();
                }
            }
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 10; i++) {
                b.append(text(i));
            }
            NAME = b.toString();
            Node n = null;
            for (int i = 0; i < 25; i++) {
                n = new Node(i, n);
                churn();
            }
            ROOT = n;
        }
    }

    enum Color {
        RED("r"), GREEN("g"), BLUE("b");

        final String code;
        final int[] levels;

        Color(String code) {
            this.code = code + text(churn());
            this.levels = new int[] {ordinal(), churn()};
        }
    }

    // Class initializers that allocate.
    static void initializers() {
        churn();
        long total = 0;
        for (int[] row : Tables.SQUARES) {
            for (int x : row) {
                total += x;
            }
        }
        for (Node n = Tables.ROOT; n != null; n = n.next) {
            total += n.value;
        }
        StringBuilder b = new StringBuilder();
        for (Color c : Color.values()) {
            churn();
            b.append(c).append(c.code).append(c.levels[0]);
        }
        System.out.println("initializers " + total + " " + Tables.NAME + " " + b);
    }

    static long deep(int depth, Node above) {
        Node mine = new Node(depth, above);
        String name = depth % 50 == 0 ? text(depth) : null;
        long below = depth == 0 ? churn() : deep(depth - 1, mine);
        return below + mine.value + mine.next.value + (name == null ? 0 : name.length());
    }

    // Deep recursion with references in every frame.
    static void recursion() {
        System.out.println("recursion " + deep(150, new Node(1)) + " " + deep(40, new Node(2)));
    }

    // Strings and boxes, whose parts the library allocates.
    static void library() {
        StringBuilder b = new StringBuilder();
        Integer[] boxes = new Integer[20];
        Object[] mixed = new Object[12];
        for (int i = 0; i < 20; i++) {
            boxes[i] = i * 1000;
            b.append(i).append(i % 2 == 0 ? 'x' : 'y').append(i * 0.5).append(text(i));
            churn();
        }
        for (int i = 0; i < mixed.length; i++) {
            mixed[i] = switch (i % 4) {
                case 0 -> (Object) (long) (i * 1000000007L);
                case 1 -> (Object) (double) (i / 8.0);
                case 2 -> (Object) (char) ('a' + i);
                default -> (Object) Integer.toString(i * 77, 16);
            };
            churn();
        }
        long total = 0;
        for (Integer box : boxes) {
            total += box;
        }
        String s = b.toString();
        String upper = s.toUpperCase().replace('X', '-').trim();
        churn();
        StringBuilder all = new StringBuilder();
        for (Object o : mixed) {
            all.append(o).append(' ');
        }
        System.out.println("library " + total + " " + s.length() + " " + upper.hashCode() + " " + s.substring(20, 40)
                + " " + all + String.valueOf(new char[] {'o', 'k'}) + " " + s.equals(b.toString()));
    }

    public static void main(String[] args) {
        temporaries();
        locals();
        statics();
        arrays();
        fields();
        exceptions();
        lambdas();
        initializers();
        recursion();
        library();
        System.gc();
        Node last = new Node(churn(), new Node(8));
        // The exception leaves `main` with what its message is made of.
        throw new Failure(text(last.next.value) + " at the end", last);
    }
}
