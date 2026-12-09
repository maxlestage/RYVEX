// The heap runs out, and the program goes on: the error is thrown after a
// collection that found nothing to free, and what the handler lets go is
// free for the next allocation.
public class GcOutOfMemory {
    static final class Block {
        final long[] data = new long[500];
        Block next;
    }

    static Block hoard;

    static int fill() {
        int count = 0;
        try {
            while (true) {
                Block b = new Block();
                b.data[count % 500] = count;
                b.next = hoard;
                hoard = b;
                count++;
            }
        } catch (OutOfMemoryError e) {
            int kept = 0;
            for (Block b = hoard; b != null; b = b.next) {
                kept++;
            }
            hoard = null;
            System.out.println("caught: " + e.getMessage() + ", " + (kept == count) + " " + (count > 100));
        }
        return count;
    }

    public static void main(String[] args) {
        int first = fill();
        for (int round = 0; round < 3; round++) {
            // As much fits again.
            int again = fill();
            System.out.println(again > first / 2);
        }
        try {
            long[] huge = new long[Integer.MAX_VALUE / 2];
            System.out.println(huge.length);
        } catch (OutOfMemoryError e) {
            System.out.println("one array: " + e.getMessage());
        }
        try {
            int[][] many = new int[1 << 16][1 << 12];
            System.out.println(many.length);
        } catch (OutOfMemoryError e) {
            System.out.println("arrays of arrays: " + e.getMessage());
        }
        Object[] objects = new Object[1 << 12];
        try {
            for (int i = 0; ; i++) {
                objects[i % objects.length] = new Object[] {objects[(i + 1) % objects.length], new char[2000]};
            }
        } catch (OutOfMemoryError e) {
            objects = null;
            System.out.println("a chain: " + (e instanceof VirtualMachineError));
        }
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 1000; i++) {
            text.append(i);
        }
        System.out.println(text.length());
        Throwable last = null;
        try {
            fill();
            long[] huge = new long[Integer.MAX_VALUE / 2];
        } catch (OutOfMemoryError e) {
            last = e;
        }
        fill();
        System.out.println(last.getMessage() + " " + (last.getCause() == null) + " " + text.length());
    }
}
