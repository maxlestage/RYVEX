import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

// CompletableFuture: tasks of the common pool and of an executor, their
// stages, combinations and failures.
public class ThreadsCompletable {
    static long work(int n) {
        long s = 0;
        for (int i = 0; i < 20_000 * n; i++) s += i % (n + 3);
        return s;
    }

    public static void main(String[] args) throws Exception {
        CompletableFuture<Integer> a = CompletableFuture.supplyAsync(() -> 20);
        CompletableFuture<Integer> b = CompletableFuture.supplyAsync(() -> (int) (work(3) % 1000));
        CompletableFuture<Integer> sum = a.thenApply(x -> x + 1).thenCombine(b, (x, y) -> x * 1000 + y);
        System.out.println("combine " + sum.join());
        System.out.println("compose " + a.thenCompose(x -> CompletableFuture.supplyAsync(() -> x * 2)).get());
        System.out.println("apply async " + a.thenApplyAsync(x -> "v" + x).join());

        // Many tasks, all of them awaited.
        List<CompletableFuture<Long>> parts = new ArrayList<>();
        for (int i = 1; i <= 16; i++) {
            final int n = i;
            parts.add(CompletableFuture.supplyAsync(() -> work(n)));
        }
        CompletableFuture.allOf(parts.toArray(new CompletableFuture[0])).join();
        long total = 0;
        for (CompletableFuture<Long> p : parts) total += p.getNow(-1L);
        System.out.println("allOf " + total);
        System.out.println("anyOf " + CompletableFuture.anyOf(
            CompletableFuture.supplyAsync(() -> "same"), CompletableFuture.supplyAsync(() -> "same")).join());

        // Runs, and what is done when a stage ends.
        AtomicInteger runs = new AtomicInteger();
        CompletableFuture<Void> r = CompletableFuture.runAsync(runs::incrementAndGet)
            .thenRun(runs::incrementAndGet)
            .thenAccept(v -> runs.addAndGet(10));
        r.join();
        System.out.println("runs " + runs.get() + " " + r.isDone());
        StringBuilder seen = new StringBuilder();
        CompletableFuture.supplyAsync(() -> "x").whenComplete((v, e) -> seen.append(v).append(e)).join();
        System.out.println("whenComplete " + seen);

        // Failures: join wraps them, get wraps them otherwise.
        CompletableFuture<Integer> failing = CompletableFuture.supplyAsync(() -> {
            if (runs.get() > 0) throw new IllegalStateException("boom");
            return 1;
        });
        try {
            failing.join();
        } catch (CompletionException e) {
            System.out.println("join: " + e.getCause());
        }
        try {
            failing.get();
        } catch (ExecutionException e) {
            System.out.println("get: " + e.getCause().getMessage());
        }
        System.out.println("exceptionally " + failing.exceptionally(e -> -1).join());
        System.out.println("handle " + failing.handle((v, e) -> e != null ? "failed " + e.getCause().getMessage() : "ok").join());
        System.out.println("failed " + failing.isCompletedExceptionally());

        // Completed by hand, by another thread.
        CompletableFuture<String> manual = new CompletableFuture<>();
        CountDownLatch waiting = new CountDownLatch(1);
        Thread t = new Thread(() -> {
            try {
                waiting.await();
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            manual.complete("by hand");
        });
        t.start();
        CompletableFuture<Integer> length = manual.thenApply(String::length);
        waiting.countDown();
        System.out.println("manual " + manual.get() + " " + length.join());
        t.join();
        System.out.println("completed " + CompletableFuture.completedFuture(5).thenApply(x -> x * x).join());

        // An executor of its own.
        ExecutorService pool = Executors.newFixedThreadPool(3);
        CompletableFuture<String> chain = CompletableFuture.supplyAsync(() -> work(2), pool)
            .thenApplyAsync(v -> v % 97, pool)
            .thenCombineAsync(CompletableFuture.supplyAsync(() -> 3L, pool), (x, y) -> x + "/" + y, pool);
        System.out.println("executor " + chain.get(30, TimeUnit.SECONDS));
        pool.shutdown();
        System.out.println("terminated " + pool.awaitTermination(30, TimeUnit.SECONDS));

        // A wait that runs out.
        CompletableFuture<String> never = new CompletableFuture<>();
        try {
            never.get(10, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            System.out.println("timed out");
        }
        System.out.println("cancel " + never.cancel(true) + " " + never.isCancelled());
    }
}
