import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

// The executors of java.util.concurrent and what their tasks share:
// futures, invokeAll, a completion service, a single thread, a cached
// pool, a scheduled one, a semaphore, a barrier, a blocking queue.
public class ThreadsExecutors {
    static long sumRange(long from, long to) {
        long s = 0;
        for (long x = from; x < to; x++) s += x * x % 7;
        return s;
    }

    public static void main(String[] args) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(4);

        // submit, with Callables and Runnables.
        List<Future<Long>> parts = new ArrayList<>();
        for (int k = 0; k < 20; k++) {
            final long from = k * 10_000L;
            parts.add(pool.submit(() -> sumRange(from, from + 10_000)));
        }
        long total = 0;
        for (Future<Long> f : parts) total += f.get();
        System.out.println("submit " + total + " " + parts.get(3).isDone());
        AtomicInteger ran = new AtomicInteger();
        Future<?> r = pool.submit(() -> { ran.incrementAndGet(); });
        System.out.println("runnable " + r.get() + " " + ran.get());
        Future<String> withResult = pool.submit(() -> { ran.incrementAndGet(); }, "done");
        System.out.println("runnable with a result " + withResult.get() + " " + ran.get());

        // invokeAll keeps the order of the tasks.
        List<Callable<String>> tasks = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            final int n = i;
            tasks.add(() -> "t" + n + "=" + sumRange(0, 1000 * (n + 1)));
        }
        StringBuilder sb = new StringBuilder();
        for (Future<String> f : pool.invokeAll(tasks)) sb.append(f.get()).append(' ');
        System.out.println("invokeAll " + sb.toString().trim());
        // invokeAny: every task gives the same answer.
        List<Callable<Integer>> same = new ArrayList<>();
        for (int i = 0; i < 5; i++) same.add(() -> 6 * 7);
        System.out.println("invokeAny " + pool.invokeAny(same));

        // A task that fails, and one cancelled before it runs.
        Future<Integer> failing = pool.submit(() -> {
            if (ran.get() > 0) throw new IllegalArgumentException("no such thing");
            return 1;
        });
        try {
            failing.get();
        } catch (ExecutionException e) {
            System.out.println("failed: " + e.getCause() + " / " + e.getMessage());
        }

        // A completion service: the results in the order they end, summed.
        CompletionService<Integer> cs = new ExecutorCompletionService<>(pool);
        for (int i = 1; i <= 10; i++) {
            final int n = i;
            cs.submit(() -> n * n);
        }
        int squares = 0;
        for (int i = 0; i < 10; i++) squares += cs.take().get();
        System.out.println("completion service " + squares);

        // A semaphore lets two tasks at a time in.
        Semaphore permits = new Semaphore(2);
        AtomicInteger inside = new AtomicInteger(), most = new AtomicInteger();
        List<Future<?>> waits = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            waits.add(pool.submit(() -> {
                try {
                    permits.acquire();
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
                try {
                    int now = inside.incrementAndGet();
                    most.accumulateAndGet(now, Math::max);
                    sumRange(0, 2000);
                    inside.decrementAndGet();
                } finally {
                    permits.release();
                }
            }));
        }
        for (Future<?> f : waits) f.get();
        System.out.println("semaphore at most " + (most.get() <= 2) + ", permits " + permits.availablePermits());

        // A barrier for four parties, crossed three times.
        AtomicInteger trips = new AtomicInteger();
        CyclicBarrier barrier = new CyclicBarrier(4, trips::incrementAndGet);
        LongAdder adder = new LongAdder();
        CountDownLatch crossed = new CountDownLatch(4);
        for (int i = 0; i < 4; i++) {
            pool.execute(() -> {
                try {
                    for (int round = 0; round < 3; round++) {
                        adder.add(round + 1);
                        barrier.await();
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
                crossed.countDown();
            });
        }
        crossed.await();
        System.out.println("barrier " + trips.get() + " trips, sum " + adder.sum());
        pool.shutdown();
        System.out.println("fixed pool terminated " + pool.awaitTermination(30, TimeUnit.SECONDS) + " " + pool.isTerminated());

        // One thread: the tasks run in the order they are given.
        ExecutorService single = Executors.newSingleThreadExecutor();
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            final int n = i;
            single.execute(() -> order.add(n));
        }
        single.shutdown();
        single.awaitTermination(30, TimeUnit.SECONDS);
        System.out.println("single " + order);

        // A cached pool, producers and consumers over a bounded queue.
        ExecutorService cached = Executors.newCachedThreadPool();
        BlockingQueue<Integer> queue = new LinkedBlockingQueue<>(8);
        AtomicLong consumed = new AtomicLong();
        ConcurrentLinkedQueue<String> log = new ConcurrentLinkedQueue<>();
        List<Future<?>> producers = new ArrayList<>();
        for (int p = 0; p < 3; p++) {
            final int base = p * 1000;
            producers.add(cached.submit(() -> {
                for (int i = 1; i <= 500; i++) {
                    try {
                        queue.put(base + i);
                    } catch (InterruptedException e) {
                        throw new RuntimeException(e);
                    }
                }
                log.add("producer " + base);
            }));
        }
        List<Future<Integer>> consumers = new ArrayList<>();
        for (int c = 0; c < 2; c++) {
            consumers.add(cached.submit(() -> {
                int got = 0;
                while (true) {
                    int v = queue.take();
                    if (v < 0) return got;
                    consumed.addAndGet(v);
                    got++;
                }
            }));
        }
        for (Future<?> f : producers) f.get();
        queue.put(-1);
        queue.put(-1);
        int taken = 0;
        for (Future<Integer> f : consumers) taken += f.get();
        System.out.println("queue " + taken + " " + consumed.get() + " " + log.size());
        cached.shutdown();
        System.out.println("cached terminated " + cached.awaitTermination(30, TimeUnit.SECONDS));

        // A scheduled pool: a delay, then a task at a fixed rate, cancelled.
        ScheduledExecutorService timer = Executors.newScheduledThreadPool(2);
        ScheduledFuture<String> later = timer.schedule(() -> "later", 20, TimeUnit.MILLISECONDS);
        System.out.println("scheduled " + later.get());
        CountDownLatch ticks = new CountDownLatch(5);
        ScheduledFuture<?> repeating = timer.scheduleAtFixedRate(ticks::countDown, 0, 5, TimeUnit.MILLISECONDS);
        ticks.await();
        repeating.cancel(false);
        System.out.println("ticks " + ticks.getCount() + " cancelled " + repeating.isCancelled());
        timer.shutdown();
        System.out.println("timer terminated " + timer.awaitTermination(30, TimeUnit.SECONDS));

        // A concurrent map that the tasks of a pool fill.
        ConcurrentHashMap<Integer, Integer> counts = new ConcurrentHashMap<>();
        ExecutorService four = Executors.newFixedThreadPool(4);
        List<Future<?>> fill = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            fill.add(four.submit(() -> {
                for (int i = 0; i < 4000; i++) {
                    counts.merge(i % 37, 1, Integer::sum);
                    counts.compute(1000 + i % 5, (k, v) -> v == null ? 1 : v + 1);
                }
            }));
        }
        for (Future<?> f : fill) f.get();
        Map<Integer, Integer> sorted = new TreeMap<>(counts);
        System.out.println("map " + sorted.size() + " " + sorted.get(0) + " " + sorted.get(36) + " " + sorted.get(1004));
        System.out.println("map reduce " + counts.reduceValuesToLong(1, Integer::longValue, 0L, Long::sum));
        four.shutdownNow();
        System.out.println("shutdownNow " + four.awaitTermination(30, TimeUnit.SECONDS));
    }
}
