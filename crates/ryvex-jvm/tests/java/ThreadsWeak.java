import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

// What keeps weak references, with threads: an ArrayBlockingQueue (whose
// iterators the queue follows through weak references) between producers
// and consumers while other threads iterate over it, a WeakHashMap shared
// by threads, a ReferenceQueue a thread waits on while another collects,
// and ThreadLocals made and dropped in threads that live on. The output
// does not depend on the order the threads run in.
public class ThreadsWeak {
    static final int PRODUCERS = 3;
    static final int CONSUMERS = 2;
    static final int ITEMS = 1500;
    static final Integer DONE = -1;

    static void blockingQueue() throws InterruptedException {
        ArrayBlockingQueue<Integer> queue = new ArrayBlockingQueue<>(32);
        AtomicLong consumed = new AtomicLong();
        AtomicInteger taken = new AtomicInteger();
        AtomicInteger bad = new AtomicInteger();
        AtomicInteger iterations = new AtomicInteger();
        List<Thread> threads = new ArrayList<>();
        for (int p = 0; p < PRODUCERS; p++) {
            final int base = p * ITEMS;
            threads.add(new Thread(() -> {
                try {
                    for (int i = 1; i <= ITEMS; i++) queue.put(base + i);
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
            }));
        }
        for (int c = 0; c < CONSUMERS; c++) {
            threads.add(new Thread(() -> {
                try {
                    for (Integer x = queue.take(); !x.equals(DONE); x = queue.take()) {
                        consumed.addAndGet(x);
                        taken.incrementAndGet();
                    }
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
            }));
        }
        // Iterators that the queue keeps in weak references: walked to the
        // end, or left behind half way for the collector.
        Thread walker = new Thread(() -> {
            List<Iterator<Integer>> left = new ArrayList<>();
            for (int round = 0; round < 300; round++) {
                Iterator<Integer> it = queue.iterator();
                int n = 0;
                while (it.hasNext()) {
                    Integer x = it.next();
                    if (x == null || x < -1 || x > PRODUCERS * ITEMS) bad.incrementAndGet();
                    if (round % 3 == 0 && ++n == 2) break;
                }
                if (round % 3 == 0) left.add(it);
                if (left.size() > 20) left.clear();
                if (round % 50 == 0) System.gc();
                iterations.incrementAndGet();
            }
        });
        for (Thread t : threads) t.start();
        walker.start();
        for (int p = 0; p < PRODUCERS; p++) threads.get(p).join();
        for (int c = 0; c < CONSUMERS; c++) queue.put(DONE);
        for (Thread t : threads) t.join();
        walker.join();
        long n = (long) PRODUCERS * ITEMS;
        System.out.println("queue: taken " + taken.get() + ", sum right " + (consumed.get() == n * (n + 1) / 2)
                + ", bad " + bad.get() + ", walks " + iterations.get() + ", left " + queue.size());

        // Iterators left over while the queue changes, then collected.
        for (int i = 0; i < 20; i++) queue.put(i);
        List<Iterator<Integer>> its = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            Iterator<Integer> it = queue.iterator();
            it.next();
            if (i % 2 == 0) its.add(it);
        }
        System.gc();
        for (int i = 0; i < 5; i++) queue.take();
        Iterator<Integer> remover = queue.iterator();
        while (remover.hasNext()) if (remover.next() % 2 == 0) remover.remove();
        System.gc();
        int walked = 0;
        for (Iterator<Integer> it : its) while (it.hasNext()) if (it.next() != null) walked++;
        System.out.println("queue: " + queue + ", the iterators left walked " + (walked > 0));
        queue.clear();
        System.out.println("queue: cleared " + queue.isEmpty() + ", " + its.get(0).hasNext());
    }

    static final class Key {
        final int id;

        Key(int id) {
            this.id = id;
        }

        @Override
        public int hashCode() {
            return id;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Key k && k.id == id;
        }
    }

    static void weakHashMap() throws InterruptedException {
        Map<Key, Integer> map = Collections.synchronizedMap(new WeakHashMap<>());
        List<Key> kept = Collections.synchronizedList(new ArrayList<>());
        Thread[] threads = new Thread[4];
        for (int t = 0; t < threads.length; t++) {
            final int base = t * 1000;
            threads[t] = new Thread(() -> {
                for (int i = 0; i < 400; i++) {
                    Key k = new Key(base + i);
                    if (i % 10 == 0) kept.add(k);
                    map.put(k, i);
                    if (i % 100 == 0) System.gc();
                }
            });
            threads[t].start();
        }
        for (Thread t : threads) t.join();
        boolean gone = false;
        for (int i = 0; i < 200 && !gone; i++) {
            System.gc();
            gone = map.size() == kept.size();
        }
        long sum = 0;
        synchronized (map) {
            for (Key k : map.keySet()) sum += k.id;
        }
        System.out.println("map: " + map.size() + " entries, " + gone + ", sum " + sum);
        Reference.reachabilityFence(kept);
    }

    static List<WeakReference<Object>> referents(ReferenceQueue<Object> queue, int n) {
        List<WeakReference<Object>> refs = new ArrayList<>();
        for (int i = 0; i < n; i++) refs.add(new WeakReference<>(new int[i + 1], queue));
        return refs;
    }

    static void referenceQueue() throws InterruptedException {
        ReferenceQueue<Object> queue = new ReferenceQueue<>();
        List<WeakReference<Object>> refs = referents(queue, 25);
        int[] got = new int[1];
        boolean[] cleared = {true};
        Thread waiter = new Thread(() -> {
            try {
                while (got[0] < 25) {
                    Reference<?> r = queue.remove(10_000);
                    if (r == null) break;
                    if (r.get() != null) cleared[0] = false;
                    got[0]++;
                }
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
        });
        waiter.start();
        for (int i = 0; i < 300 && waiter.isAlive(); i++) {
            System.gc();
            Thread.sleep(10);
        }
        waiter.join();
        System.out.println("references: " + got[0] + " removed, cleared " + cleared[0] + ", then " + queue.poll()
                + " of " + refs.size());
        Thread late = new Thread(() -> {
            try {
                System.out.println("references: none in time " + queue.remove(30));
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
        });
        late.start();
        late.join();
        try {
            queue.remove(-1);
        } catch (IllegalArgumentException e) {
            System.out.println("references: " + e.getMessage());
        }
    }

    static final ThreadLocal<int[]> LONG_LIVED = ThreadLocal.withInitial(() -> new int[] {7});

    // Many ThreadLocals made and dropped in threads that live on: what
    // each thread sees is its own, and those kept keep their values.
    static void threadLocals() throws InterruptedException {
        long[] sums = new long[3];
        Thread[] threads = new Thread[sums.length];
        for (int t = 0; t < threads.length; t++) {
            final int id = t;
            threads[t] = new Thread(() -> {
                LONG_LIVED.get()[0] += id;
                List<ThreadLocal<Integer>> kept = new ArrayList<>();
                long sum = 0;
                for (int i = 0; i < 600; i++) {
                    ThreadLocal<Integer> local = new ThreadLocal<>();
                    local.set(i * 10 + id);
                    if (i % 50 == 0) kept.add(local);
                    sum += local.get();
                    if (i % 100 == 0) System.gc();
                }
                for (ThreadLocal<Integer> local : kept) sum += local.get();
                kept.get(1).remove();
                sum += kept.get(1).get() == null ? 1 : 0;
                sums[id] = sum + LONG_LIVED.get()[0];
            });
            threads[t].start();
        }
        for (Thread t : threads) t.join();
        System.out.println("thread locals: " + java.util.Arrays.toString(sums) + ", main " + LONG_LIVED.get()[0]);
    }

    public static void main(String[] args) throws InterruptedException {
        blockingQueue();
        weakHashMap();
        referenceQueue();
        threadLocals();
    }
}
