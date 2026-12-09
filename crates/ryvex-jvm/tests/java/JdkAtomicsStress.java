import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** References stored by atomic operations, while the collector runs at every allocation. */
public class JdkAtomicsStress {
    public static void main(String[] args) {
        AtomicReference<String> ref = new AtomicReference<>("start");
        AtomicReferenceArray<List<Integer>> lists = new AtomicReferenceArray<>(4);
        ConcurrentHashMap<String, List<Integer>> map = new ConcurrentHashMap<>();
        ConcurrentLinkedQueue<String> queue = new ConcurrentLinkedQueue<>();
        ThreadLocal<StringBuilder> local = ThreadLocal.withInitial(StringBuilder::new);
        Random random = new Random(5);
        for (int i = 0; i < 40; i++) {
            String old = ref.get();
            ref.compareAndSet(old, old.substring(0, Math.min(old.length(), 6)) + i);
            lists.accumulateAndGet(i % 4, List.of(i), (a, b) -> {
                List<Integer> c = new ArrayList<>(a == null ? List.of() : a);
                c.addAll(b);
                return c;
            });
            map.computeIfAbsent("k" + random.nextInt(12), k -> new ArrayList<>()).add(i);
            queue.offer("q" + i);
            if (i % 3 == 0) queue.poll();
            local.get().append(i % 10);
        }
        System.out.println(ref.get() + " " + lists + " " + new TreeMap<>(map) + " " + queue.size() + " " + queue.peek() + " " + local.get());
    }
}
