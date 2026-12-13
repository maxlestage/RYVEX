import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CountedCompleter;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.ForkJoinTask;
import java.util.concurrent.ForkJoinWorkerThread;
import java.util.concurrent.RecursiveAction;
import java.util.concurrent.RecursiveTask;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

// ForkJoinPool: tasks that fork and join in a pool of their own and in
// the common one, actions on arrays, completers, failures.
public class ThreadsForkJoin {
    static class Fib extends RecursiveTask<Long> {
        final int n;
        Fib(int n) { this.n = n; }
        protected Long compute() {
            if (n < 12) return seq(n);
            Fib a = new Fib(n - 1);
            a.fork();
            Fib b = new Fib(n - 2);
            return b.compute() + a.join();
        }
        static long seq(int n) { return n < 2 ? n : seq(n - 1) + seq(n - 2); }
    }

    // Sums a range of an array, split in halves.
    static class Sum extends RecursiveTask<Long> {
        final long[] a; final int lo, hi;
        Sum(long[] a, int lo, int hi) { this.a = a; this.lo = lo; this.hi = hi; }
        protected Long compute() {
            if (hi - lo <= 1000) {
                long s = 0;
                for (int i = lo; i < hi; i++) s += a[i];
                return s;
            }
            int mid = (lo + hi) >>> 1;
            Sum left = new Sum(a, lo, mid), right = new Sum(a, mid, hi);
            invokeAll(left, right);
            return left.join() + right.join();
        }
    }

    // Sorts an array in place: halves sorted in parallel, then merged.
    static class MergeSort extends RecursiveAction {
        final int[] a, tmp; final int lo, hi;
        MergeSort(int[] a, int[] tmp, int lo, int hi) { this.a = a; this.tmp = tmp; this.lo = lo; this.hi = hi; }
        protected void compute() {
            if (hi - lo <= 64) {
                Arrays.sort(a, lo, hi);
                return;
            }
            int mid = (lo + hi) >>> 1;
            invokeAll(new MergeSort(a, tmp, lo, mid), new MergeSort(a, tmp, mid, hi));
            int i = lo, j = mid, k = lo;
            while (i < mid && j < hi) tmp[k++] = a[i] <= a[j] ? a[i++] : a[j++];
            while (i < mid) tmp[k++] = a[i++];
            while (j < hi) tmp[k++] = a[j++];
            System.arraycopy(tmp, lo, a, lo, hi - lo);
        }
    }

    // Counts the elements of a range that are even, with completers.
    static class CountEven extends CountedCompleter<Void> {
        final int[] a; final int lo, hi; final AtomicInteger count;
        CountEven(CountedCompleter<?> parent, int[] a, int lo, int hi, AtomicInteger count) {
            super(parent);
            this.a = a; this.lo = lo; this.hi = hi; this.count = count;
        }
        public void compute() {
            int l = lo, h = hi;
            while (h - l > 500) {
                int mid = (l + h) >>> 1;
                addToPendingCount(1);
                new CountEven(this, a, mid, h, count).fork();
                h = mid;
            }
            int c = 0;
            for (int i = l; i < h; i++) if (a[i] % 2 == 0) c++;
            count.addAndGet(c);
            tryComplete();
        }
    }

    static class Failing extends RecursiveTask<Integer> {
        final int depth;
        Failing(int depth) { this.depth = depth; }
        protected Integer compute() {
            if (depth == 0) throw new ArithmeticException("deep down");
            Failing f = new Failing(depth - 1);
            f.fork();
            return f.join() + 1;
        }
    }

    public static void main(String[] args) throws Exception {
        ForkJoinPool pool = new ForkJoinPool(4);
        System.out.println("parallelism " + pool.getParallelism());
        System.out.println("fib " + pool.invoke(new Fib(24)));

        long[] numbers = new long[200_000];
        for (int i = 0; i < numbers.length; i++) numbers[i] = (i * 31L) % 1000;
        System.out.println("sum " + pool.invoke(new Sum(numbers, 0, numbers.length)));
        ForkJoinTask<Long> submitted = pool.submit(new Sum(numbers, 1000, 150_000));
        System.out.println("submitted " + submitted.get() + " " + submitted.isDone());

        int[] values = new int[50_000];
        long seed = 12345;
        for (int i = 0; i < values.length; i++) {
            seed = seed * 6364136223846793005L + 1442695040888963407L;
            values[i] = (int) (seed >>> 33) % 100_000;
        }
        int[] sorted = values.clone();
        pool.invoke(new MergeSort(sorted, new int[sorted.length], 0, sorted.length));
        int[] expected = values.clone();
        Arrays.sort(expected);
        System.out.println("merge sort " + Arrays.equals(sorted, expected) + " " + sorted[0] + " " + sorted[sorted.length - 1]);

        AtomicInteger evens = new AtomicInteger();
        pool.invoke(new CountEven(null, values, 0, values.length, evens));
        int check = 0;
        for (int v : values) if (v % 2 == 0) check++;
        System.out.println("completers " + (evens.get() == check));

        try {
            pool.invoke(new Failing(5));
        } catch (ArithmeticException e) {
            System.out.println("failed: " + e.getClass().getName());
        }
        ForkJoinTask<Integer> f = pool.submit(new Failing(3));
        try {
            f.join();
        } catch (ArithmeticException e) {
            System.out.println("join failed " + f.isCompletedAbnormally() + " " + (f.getException() instanceof ArithmeticException));
        }

        // The tasks run in the threads of the pool, which ThreadLocalRandom
        // gives numbers of their own. (A thread that joins a task may run
        // it itself: this one waits for a latch instead.)
        AtomicLong inPool = new AtomicLong(), inRange = new AtomicLong();
        CountDownLatch ran = new CountDownLatch(40);
        for (int i = 0; i < 40; i++) {
            pool.execute(() -> {
                if (Thread.currentThread() instanceof ForkJoinWorkerThread w && w.getPool() == pool) inPool.incrementAndGet();
                int r = ThreadLocalRandom.current().nextInt(10, 20);
                if (r >= 10 && r < 20) inRange.incrementAndGet();
                ran.countDown();
            });
        }
        ran.await();
        System.out.println("in the pool " + inPool.get() + ", in range " + inRange.get());
        pool.shutdown();
        System.out.println("terminated " + pool.awaitTermination(30, TimeUnit.SECONDS) + " " + pool.isShutdown());

        // The common pool, from the main thread and by invoke: as many
        // threads as the processors but one.
        int processors = Runtime.getRuntime().availableProcessors();
        System.out.println("common parallelism " + (ForkJoinPool.getCommonPoolParallelism() == Math.max(1, processors - 1)));
        System.out.println("common fib " + new Fib(22).invoke());
        System.out.println("common sum " + ForkJoinPool.commonPool().invoke(new Sum(numbers, 0, 100_000)));
        ForkJoinTask<?> fork = new Fib(20).fork();
        System.out.println("forked from main " + fork.join());
        List<Fib> fibs = new ArrayList<>();
        for (int i = 10; i < 20; i++) fibs.add(new Fib(i));
        StringBuilder sb = new StringBuilder();
        for (Fib t : ForkJoinTask.invokeAll(fibs)) sb.append(t.join()).append(' ');
        System.out.println("invokeAll " + sb.toString().trim());
        System.out.println("common quiescent " + ForkJoinPool.commonPool().awaitQuiescence(30, TimeUnit.SECONDS));
    }
}
