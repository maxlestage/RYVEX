import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

// Threads that allocate much more than the heap holds, at once: the
// collector stops them all, and what each keeps must survive.
public class ThreadsGc {
    static final class Node {
        final int value;
        final Node next;
        final int[] payload;

        Node(int value, Node next) {
            this.value = value;
            this.next = next;
            this.payload = new int[value % 16 + 1];
            this.payload[0] = value;
        }
    }

    static long work(int id) {
        long check = 0;
        List<Node> kept = new ArrayList<>();
        for (int round = 0; round < 200; round++) {
            Node list = null;
            for (int i = 0; i < 500; i++) list = new Node(i + id, list);
            long sum = 0;
            for (Node n = list; n != null; n = n.next) sum += n.value + n.payload[0];
            check += sum;
            if (round % 20 == 0) kept.add(list);
            Map<String, Integer> m = new HashMap<>();
            for (int i = 0; i < 50; i++) m.put("k" + i + "-" + id, i);
            check += m.get("k7-" + id);
        }
        for (Node n : kept) check += n.value;
        return check;
    }

    public static void main(String[] args) throws InterruptedException {
        int threads = 6;
        long[] results = new long[threads];
        Thread[] ts = new Thread[threads];
        for (int i = 0; i < threads; i++) {
            final int id = i;
            ts[i] = new Thread(() -> results[id] = work(id));
            ts[i].start();
        }
        long mine = work(100);
        for (Thread t : ts) t.join();
        for (int i = 0; i < threads; i++) System.out.println("thread " + i + ": " + results[i]);
        System.out.println("main: " + mine);
        System.gc();
        System.out.println("done");
    }
}
