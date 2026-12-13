import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

// java.util.concurrent with threads: a latch, a lock, a concurrent map
// and a pool of threads.
public class ThreadsConcurrent {
    static int guarded;

    public static void main(String[] args) throws Exception {
        // Workers wait for a latch, then count down another.
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(6);
        ReentrantLock lock = new ReentrantLock();
        ConcurrentHashMap<String, Integer> words = new ConcurrentHashMap<>();
        for (int i = 0; i < 6; i++) {
            final int id = i;
            new Thread(() -> {
                try {
                    start.await();
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
                for (int j = 0; j < 5000; j++) {
                    lock.lock();
                    try {
                        guarded++;
                    } finally {
                        lock.unlock();
                    }
                    words.merge("w" + (j % 50), 1, Integer::sum);
                    words.merge("t" + id, 1, Integer::sum);
                }
                done.countDown();
            }).start();
        }
        start.countDown();
        done.await();
        System.out.println("guarded " + guarded + " held " + lock.isLocked());
        Map<String, Integer> sorted = new TreeMap<>(words);
        System.out.println("map " + sorted.size() + " " + sorted.get("w0") + " " + sorted.get("w49") + " " + sorted.get("t5"));
        int sum = 0;
        for (int v : words.values()) sum += v;
        System.out.println("map total " + sum);

        // A pool of 4 threads sums ranges.
        ExecutorService pool = Executors.newFixedThreadPool(4);
        List<Future<Long>> parts = new ArrayList<>();
        for (int k = 0; k < 16; k++) {
            final long from = k * 100_000L, to = (k + 1) * 100_000L;
            parts.add(pool.submit(() -> {
                long s = 0;
                for (long x = from; x < to; x++) s += x;
                return s;
            }));
        }
        long total = 0;
        for (Future<Long> f : parts) total += f.get();
        System.out.println("pool sum " + total);
        final long all = total;
        Future<Integer> failing = pool.submit(() -> {
            if (all > 0) throw new IllegalStateException("bad task");
            return 1;
        });
        try {
            failing.get();
        } catch (ExecutionException e) {
            System.out.println("task failed: " + e.getCause());
        }
        pool.shutdown();
        System.out.println("terminated " + pool.awaitTermination(10, TimeUnit.SECONDS) + " " + pool.isShutdown());
    }
}
