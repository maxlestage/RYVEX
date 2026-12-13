// An exception a thread leaves (printed as java prints it, the program
// goes on), a handler of uncaught exceptions, ThreadLocal values of each
// thread, interrupting a sleeping thread.
public class ThreadsExceptions {
    static final ThreadLocal<StringBuilder> LOG = ThreadLocal.withInitial(StringBuilder::new);
    static final ThreadLocal<Integer> NUMBER = new ThreadLocal<>();

    public static void main(String[] args) throws InterruptedException {
        Thread bad = new Thread(() -> {
            throw new IllegalStateException("broken in a thread");
        }, "worker-1");
        bad.start();
        bad.join();
        System.out.println("after the exception, alive: " + bad.isAlive());

        Thread caught = new Thread(() -> {
            throw new RuntimeException("for the handler", new ArithmeticException("cause"));
        });
        caught.setUncaughtExceptionHandler((t, e) -> System.out.println("handler of " + t.getName() + ": " + e));
        caught.start();
        caught.join();

        // Each thread sees its own values.
        Thread[] ts = new Thread[4];
        String[] results = new String[ts.length];
        for (int i = 0; i < ts.length; i++) {
            final int id = i;
            ts[i] = new Thread(() -> {
                NUMBER.set(id * 10);
                for (int j = 0; j < 3; j++) LOG.get().append(id).append(j);
                Thread.yield();
                results[id] = LOG.get() + "/" + NUMBER.get();
                NUMBER.remove();
            });
            ts[i].start();
        }
        for (Thread t : ts) t.join();
        for (String r : results) System.out.println(r);
        System.out.println("main: " + LOG.get().length() + " " + NUMBER.get());

        // A sleep that is interrupted.
        Thread sleeper = new Thread(() -> {
            try {
                Thread.sleep(60_000);
                System.out.println("slept");
            } catch (InterruptedException e) {
                System.out.println("interrupted: " + e.getMessage() + " " + Thread.currentThread().isInterrupted());
            }
        });
        sleeper.start();
        Thread.sleep(50);
        sleeper.interrupt();
        sleeper.join();
        Thread.currentThread().interrupt();
        System.out.println("interrupted itself: " + Thread.interrupted() + " " + Thread.interrupted());
        Thread.sleep(5);
        System.out.println("daemon " + new Thread(() -> {}).isDaemon() + ", main " + Thread.currentThread().getName());
        throw new IllegalArgumentException("main ends badly");
    }
}
