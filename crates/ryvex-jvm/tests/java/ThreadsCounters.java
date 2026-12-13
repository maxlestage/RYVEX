import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

// Counters that several threads add to: with synchronized methods and
// blocks, with atomics, and a volatile flag that starts them together.
public class ThreadsCounters {
    static int plain;
    static long viaBlock;
    static final Object LOCK = new Object();
    static final AtomicInteger atomic = new AtomicInteger();
    static final AtomicLong atomicLong = new AtomicLong();
    static volatile boolean go;
    static volatile int ready;

    static synchronized void add(int n) {
        plain += n;
    }

    int own;

    synchronized void addOwn() {
        own++;
    }

    public static void main(String[] args) throws InterruptedException {
        final int threads = 8, rounds = 20000;
        ThreadsCounters shared = new ThreadsCounters();
        Thread[] ts = new Thread[threads];
        for (int i = 0; i < threads; i++) {
            final int id = i;
            ts[i] = new Thread(() -> {
                synchronized (LOCK) {
                    ready++;
                }
                while (!go) {
                    Thread.onSpinWait();
                }
                for (int j = 0; j < rounds; j++) {
                    add(1);
                    synchronized (LOCK) {
                        viaBlock += id;
                    }
                    atomic.incrementAndGet();
                    atomicLong.addAndGet(j);
                    shared.addOwn();
                }
            }, "counter-" + i);
        }
        for (Thread t : ts) t.start();
        while (true) {
            synchronized (LOCK) {
                if (ready == threads) break;
            }
            Thread.yield();
        }
        go = true;
        for (Thread t : ts) t.join();
        System.out.println("plain " + plain);
        System.out.println("block " + viaBlock);
        System.out.println("atomic " + atomic.get());
        System.out.println("atomic long " + atomicLong.get());
        System.out.println("own " + shared.own);
        // compareAndSet loops of the threads of the program.
        AtomicInteger max = new AtomicInteger(Integer.MIN_VALUE);
        Thread[] more = new Thread[4];
        for (int i = 0; i < more.length; i++) {
            final int base = i * 1000;
            more[i] = new Thread(() -> {
                for (int j = 0; j < 1000; j++) {
                    int v = base + j;
                    int seen;
                    do {
                        seen = max.get();
                    } while (v > seen && !max.compareAndSet(seen, v));
                }
            });
            more[i].start();
        }
        for (Thread t : more) t.join();
        System.out.println("max " + max.get());
        for (Thread t : ts) System.out.println(t.getName() + " " + t.isAlive() + " " + t.getState());
    }
}
