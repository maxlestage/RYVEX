// A producer and consumers around a bounded buffer with wait and
// notifyAll, then threads that join one another in a chain.
public class ThreadsWaitNotify {
    static final class Buffer {
        private final int[] items = new int[4];
        private int head, count;
        private boolean closed;

        synchronized void put(int x) throws InterruptedException {
            while (count == items.length) {
                wait();
            }
            items[(head + count) % items.length] = x;
            count++;
            notifyAll();
        }

        synchronized void close() {
            closed = true;
            notifyAll();
        }

        /** The next item, or -1 once closed and empty. */
        synchronized int take() throws InterruptedException {
            while (count == 0) {
                if (closed) return -1;
                wait();
            }
            int x = items[head];
            head = (head + 1) % items.length;
            count--;
            notifyAll();
            return x;
        }
    }

    static long total;
    static int taken;

    public static void main(String[] args) throws InterruptedException {
        Buffer buffer = new Buffer();
        Thread[] consumers = new Thread[3];
        for (int i = 0; i < consumers.length; i++) {
            consumers[i] = new Thread(() -> {
                long sum = 0;
                int n = 0;
                try {
                    for (int x; (x = buffer.take()) >= 0; ) {
                        sum += x;
                        n++;
                    }
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
                synchronized (ThreadsWaitNotify.class) {
                    total += sum;
                    taken += n;
                }
            });
            consumers[i].start();
        }
        Thread producer = new Thread(() -> {
            try {
                for (int i = 1; i <= 5000; i++) buffer.put(i);
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            buffer.close();
        });
        producer.start();
        producer.join();
        for (Thread c : consumers) c.join();
        System.out.println("taken " + taken + " total " + total);

        // Each thread waits for the one before it, then writes its number:
        // the numbers come in order whatever order the threads run in.
        StringBuilder order = new StringBuilder();
        Thread[] chain = new Thread[6];
        for (int i = 0; i < chain.length; i++) {
            final int n = i;
            final Thread before = i == 0 ? null : chain[i - 1];
            chain[i] = new Thread(() -> {
                try {
                    if (before != null) {
                        // A thread not started yet is not waited for.
                        while (before.getState() == Thread.State.NEW) Thread.onSpinWait();
                        before.join();
                    }
                } catch (InterruptedException e) {
                    throw new RuntimeException(e);
                }
                synchronized (order) {
                    order.append(n).append(' ');
                }
            });
        }
        for (int i = chain.length - 1; i >= 0; i--) chain[i].start();
        chain[chain.length - 1].join();
        System.out.println("order " + order.toString().trim());

        // wait with a timeout that passes, and notify with nobody waiting.
        Object o = new Object();
        synchronized (o) {
            o.notify();
            long start = System.nanoTime();
            o.wait(20);
            System.out.println("waited " + (System.nanoTime() - start >= 15_000_000L));
        }
        try {
            o.notify();
        } catch (IllegalMonitorStateException e) {
            System.out.println("not the owner: " + e.getMessage());
        }
        try {
            o.wait();
        } catch (IllegalMonitorStateException e) {
            System.out.println("not the owner: " + e.getMessage());
        }
    }
}
